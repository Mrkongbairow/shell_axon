#![allow(dead_code, private_interfaces, clippy::too_many_arguments)]

//! Real Docker-backed native atomic SFTP text-save integration tests.
//!
//! Drives the real OpenSSH / SFTP container fixture through the complete
//! Tauri API boundary:
//!   `read_sftp_editor_text_impl` -> `prepare_sftp_write_text_impl` -> `approve_operation_proposal_impl`
//!
//! # Safety & Execution Contract
//! - All five integration tests are explicitly `#[ignore]` with a Docker-fixture explanation.
//! - When selected via `--ignored`, missing or malformed fixture configuration fails immediately (FAIL, never silent skip).
//! - Target address MUST be `127.0.0.1` on an explicit dynamic ephemeral port; ports 22 and 2222 or any fallback are strictly forbidden.
//! - Bounded setup and execution under strict timeout with guaranteed, observed session teardown.
//! - Saved host/session identities bind to the authenticated connection; only public fixture data/accounts are used.

use super::*;
use crate::hosts::model::{AuthMethod, HostProfile, HostProtocol};
use crate::security::confirmation::FakeConfirmator;
use crate::security::ids::ProposalId;
use crate::session::transport::{SshExecOutput, SshSessionHandle};
use crate::settings::secrets::{InMemorySecretStore, SecretStore};
use crate::storage::StorageManager;
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const EXPECTED_IMAGE: &str = "shellaxon-e2e-sshd:sftp-atomic-20261109-08";
const EXPECTED_IMAGE_ID: &str =
    "sha256:ca08efa03bc372433437d7a7c3b11ac6d61aaba53fb482eea76afdd0e3be7427";
const FIXED_FIXTURE_USER: &str = "shellaxon";
const FIXED_FIXTURE_PASSWORD: &str = "shellaxon-e2e";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DockerFixtureManifest {
    target_job: String,
    fixture_root: String,
    container_id: String,
    container_image: String,
    container_image_id: String,
    job_label: String,
    nonce_label: String,
    host: String,
    port: u16,
    fingerprint: String,
    user: String,
}

#[derive(Debug, Clone)]
struct DockerFixtureConfig {
    host: String,
    port: u16,
    fingerprint: String,
    nonce: String,
    user: String,
    password: String,
    remote_dir: String,
    marker_path: String,
    fixtures_dir: PathBuf,
}

fn fixture_job(root: &Path, manifest: &Path) -> Option<String> {
    let state = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()?
        .join(".agy-worker-state");
    let job = root.file_name()?.to_str()?.strip_suffix(".fixtures")?;
    if job.is_empty()
        || !job.starts_with(|c: char| c.is_ascii_alphanumeric())
        || !job
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
        || root.as_os_str() != state.join(format!("{job}.fixtures")).as_os_str()
        || manifest.as_os_str() != root.join("docker-fixture-manifest.json").as_os_str()
    {
        return None;
    }
    Some(job.to_owned())
}

#[test]
fn docker_manifest_is_scoped_to_the_current_fixture() {
    let state = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join(".agy-worker-state");
    let root = state.join("native-ci-1.fixtures");
    let path = root.join("docker-fixture-manifest.json");
    assert_eq!(fixture_job(&root, &path).as_deref(), Some("native-ci-1"));
    assert!(fixture_job(&state.join("other.fixtures"), &path).is_none());
    assert!(fixture_job(&root, &root.join("other.json")).is_none());
    for bad in [
        "..",
        "bad.name.fixtures",
        "nested/other.fixtures",
        "x/../y.fixtures",
    ] {
        let dir = state.join(bad);
        assert!(fixture_job(&dir, &dir.join("docker-fixture-manifest.json")).is_none());
    }
}

impl DockerFixtureConfig {
    fn load_or_fail() -> Self {
        let manifest_env = std::env::var("SHELLAXON_DOCKER_MANIFEST").unwrap_or_else(|_| {
            panic!(
                "DOCKER FIXTURE REFUSAL: Missing required env var SHELLAXON_DOCKER_MANIFEST. \
                 Tests require an active owned Docker container manifest produced by verify runner."
            );
        });

        let manifest_path = PathBuf::from(manifest_env.trim());
        let root = PathBuf::from(
            std::env::var_os("SHELLAXON_TEST_FIXTURES_DIR")
                .expect("DOCKER FIXTURE REFUSAL: Missing SHELLAXON_TEST_FIXTURES_DIR"),
        );
        let job = fixture_job(&root, &manifest_path).expect(
            "DOCKER FIXTURE REFUSAL: Expected the current job's manifest in .agy-worker-state",
        );
        crate::runtime_profile::check_path_and_ancestors_for_links(&manifest_path)
            .expect("DOCKER FIXTURE REFUSAL: Linked fixture path");
        if !manifest_path.is_file() {
            panic!(
                "DOCKER FIXTURE REFUSAL: Manifest file does not exist or is not a file: {:?}",
                manifest_path
            );
        }

        let manifest_bytes = std::fs::read(&manifest_path).unwrap_or_else(|e| {
            panic!(
                "DOCKER FIXTURE REFUSAL: Failed to read manifest file {:?}: {}",
                manifest_path, e
            );
        });

        let manifest: DockerFixtureManifest = serde_json::from_slice(&manifest_bytes)
            .unwrap_or_else(|e| {
                panic!(
                    "DOCKER FIXTURE REFUSAL: Failed to parse manifest JSON {:?}: {}",
                    manifest_path, e
                );
            });

        // Bind the manifest to the runner's directory, independently of its contents.
        if manifest.target_job != job || manifest.job_label != job {
            panic!(
                "DOCKER FIXTURE REFUSAL: Target job mismatch. Expected '{}', got target_job='{}', job_label='{}'.",
                job, manifest.target_job, manifest.job_label
            );
        }

        // 2. Absolute canonical fixture root under this project
        assert_eq!(
            Path::new(&manifest.fixture_root).as_os_str(),
            root.as_os_str(),
            "DOCKER FIXTURE REFUSAL: Fixture root mismatch"
        );
        let canonical_fixture_root = std::fs::canonicalize(&root)
            .expect("DOCKER FIXTURE REFUSAL: Cannot canonicalize fixture root");

        // 3. Container ID and Image
        if manifest.container_id.len() != 64
            || !manifest.container_id.chars().all(|c| c.is_ascii_hexdigit())
        {
            panic!(
                "DOCKER FIXTURE REFUSAL: Malformed container ID '{}'. Must be 64 hex characters.",
                manifest.container_id
            );
        }
        if manifest.container_image != EXPECTED_IMAGE {
            panic!(
                "DOCKER FIXTURE REFUSAL: Container image mismatch. Expected '{}', got '{}'.",
                EXPECTED_IMAGE, manifest.container_image
            );
        }
        if manifest.container_image_id != EXPECTED_IMAGE_ID {
            panic!(
                "DOCKER FIXTURE REFUSAL: Container image ID mismatch. Expected '{}', got '{}'.",
                EXPECTED_IMAGE_ID, manifest.container_image_id
            );
        }

        // 4. Nonce token restriction
        let nonce = manifest.nonce_label.trim();
        if nonce.len() < 5
            || nonce.len() > 32
            || !nonce.starts_with("run-")
            || !nonce.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            panic!(
                "DOCKER FIXTURE REFUSAL: Malformed nonce '{}'. Must be short ASCII alphanumeric/hyphen token starting with 'run-'.",
                nonce
            );
        }

        // 5. Host and Port
        if manifest.host != "127.0.0.1" {
            panic!(
                "DOCKER FIXTURE REFUSAL: Invalid fixture host '{}'. Only exact '127.0.0.1' is permitted.",
                manifest.host
            );
        }
        if manifest.port <= 1024 || manifest.port == 2222 {
            panic!(
                "DOCKER FIXTURE REFUSAL: Disallowed fixture port {}. Port must be a dynamic ephemeral port (>1024 and !=2222).",
                manifest.port
            );
        }

        // 6. Host-key fingerprint
        if !manifest.fingerprint.starts_with("SHA256:")
            || manifest.fingerprint.len() < 43
            || !manifest.fingerprint["SHA256:".len()..]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=')
        {
            panic!(
                "DOCKER FIXTURE REFUSAL: Malformed host-key fingerprint '{}'. Must start with 'SHA256:'.",
                manifest.fingerprint
            );
        }

        // 7. Fixed public fixture credentials
        if manifest.user != FIXED_FIXTURE_USER {
            panic!(
                "DOCKER FIXTURE REFUSAL: Unauthorized fixture user '{}'. Only fixed '{}' is permitted.",
                manifest.user, FIXED_FIXTURE_USER
            );
        }

        let remote_dir = format!("/srv/shellaxon-e2e/{}", nonce);
        let marker_path = format!("{}/fixture.marker", remote_dir);

        Self {
            host: manifest.host,
            port: manifest.port,
            fingerprint: manifest.fingerprint,
            nonce: nonce.to_string(),
            user: FIXED_FIXTURE_USER.to_string(),
            password: FIXED_FIXTURE_PASSWORD.to_string(),
            remote_dir,
            marker_path,
            fixtures_dir: canonical_fixture_root,
        }
    }
}

struct DockerTestContext {
    state: Arc<AppState>,
    session_id: String,
    host_id: String,
    config: DockerFixtureConfig,
    handle: Arc<SshSessionHandle>,
}

impl DockerTestContext {
    async fn validate_marker(&self) {
        let read_req = SftpPathRequest {
            session_id: self.session_id.clone(),
            path: self.config.marker_path.clone(),
        };
        let marker_read = read_sftp_editor_text_impl(&self.state, read_req)
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "REMOTE SCOPE REFUSAL: Failed to read fixture marker at '{}': {}. \
                     Refusing any remote mutation without verified owned marker.",
                    self.config.marker_path, e
                );
            });

        let expected_nonce_marker = format!("shellaxon-fixture-nonce:{}", self.config.nonce);
        let content_trimmed = marker_read.content.trim_end_matches(['\r', '\n']);
        if content_trimmed != expected_nonce_marker {
            panic!(
                "REMOTE SCOPE REFUSAL: Marker at '{}' contains '{}', expected exact '{}'. \
                 Refusing any remote mutation due to nonce mismatch.",
                self.config.marker_path, content_trimmed, expected_nonce_marker
            );
        }
    }

    async fn exec_remote(&self, command: &str) -> SshExecOutput {
        self.handle
            .exec_bounded(
                command,
                &self.host_id,
                self.handle.generation,
                Duration::from_secs(10),
                65536,
            )
            .await
            .unwrap_or_else(|e| {
                panic!("exec_remote failed for command '{}': {}", command, e);
            })
    }
}

struct SessionTracker {
    state: Arc<AppState>,
    host_id: Option<String>,
    session_id: Option<String>,
}

impl SessionTracker {
    fn new(state: Arc<AppState>) -> Self {
        Self {
            state,
            host_id: None,
            session_id: None,
        }
    }

    fn set_host_id(&mut self, host_id: String) {
        self.host_id = Some(host_id);
    }

    fn record_session(&mut self, session_id: String) {
        self.session_id = Some(session_id);
    }

    async fn teardown(&mut self) -> Result<(), String> {
        let mut target_sessions = Vec::new();
        if let Some(session_id) = self.session_id.take() {
            target_sessions.push(session_id);
        }
        for s in self.state.sessions.list_sessions() {
            if let Some(ref hid) = self.host_id {
                if &s.host_id != hid {
                    continue;
                }
            }
            if !target_sessions.contains(&s.session_id) {
                target_sessions.push(s.session_id);
            }
        }

        for session_id in target_sessions {
            let close_fut = close_session_impl(&self.state, &session_id);
            let report = match tokio::time::timeout(Duration::from_secs(10), close_fut).await {
                Ok(Ok(rep)) => rep,
                Ok(Err(e)) => {
                    return Err(format!("close_session_impl failed for {session_id}: {e}"));
                }
                Err(_) => {
                    return Err(format!("close_session_impl timed out for {session_id}"));
                }
            };
            if !report.closed {
                return Err(format!(
                    "close_session_impl returned closed=false for {session_id}"
                ));
            }
            if self.state.sessions.get_session(&session_id).is_some() {
                return Err(format!(
                    "session {session_id} remains active in SessionManager after close"
                ));
            }
        }
        Ok(())
    }
}

async fn run_docker_test<F, Fut>(test_name: &str, f: F)
where
    F: FnOnce(DockerTestContext) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let config = DockerFixtureConfig::load_or_fail();

    let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    let storage_path = config.fixtures_dir.join(format!("storage-{test_name}"));
    std::fs::create_dir_all(&storage_path).expect("create test storage dir");
    let storage = StorageManager::new(&storage_path);

    let state = Arc::new(
        AppState::try_new(secrets.clone(), Some(storage))
            .expect("initialize AppState for docker test"),
    );

    let mut tracker = SessionTracker::new(Arc::clone(&state));

    let run_body = async {
        let host_id = format!("docker-{test_name}-{}", config.nonce);
        tracker.set_host_id(host_id.clone());

        let now = chrono::Utc::now().timestamp();

        state
            .sessions
            .insert_trusted_host_key_for_test(
                &config.host,
                config.port,
                &config.fingerprint,
                "ssh-ed25519",
                now,
            )
            .expect("trust fixture host key");

        let host_profile = HostProfile {
            id: host_id.clone(),
            name: format!("Docker E2E {test_name}"),
            host: config.host.clone(),
            port: config.port,
            protocol: HostProtocol::Ssh,
            username: config.user.clone(),
            auth_method: AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "docker-e2e".to_string(),
            os: "Linux".to_string(),
            notes: "Automated Docker integration test host".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };
        crate::settings::secrets::set_bound_host_password(
            secrets.as_ref(),
            &host_profile,
            &config.password,
        )
        .unwrap();
        state
            .hosts
            .lock()
            .unwrap()
            .save(host_profile, now)
            .expect("save host profile");

        let session_info = connect_session_impl(&state, host_id.clone())
            .await
            .expect("connect_session_impl to docker fixture");

        let session_id = session_info.session_id.clone();
        tracker.record_session(session_id.clone());

        assert_eq!(
            session_info.status,
            SessionStatus::Connected,
            "session must be connected"
        );
        assert!(!session_info.is_demo, "fixture session must not be demo");

        let handle = state
            .sessions
            .get_ssh_handle(&session_id)
            .await
            .expect("ssh session handle must be present");

        let ctx = DockerTestContext {
            state: Arc::clone(&state),
            session_id,
            host_id,
            config,
            handle,
        };

        ctx.validate_marker().await;

        f(ctx).await;
    };

    let bounded_fut = tokio::time::timeout(Duration::from_secs(45), run_body);
    let run_res =
        futures_util::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(bounded_fut)).await;

    let teardown_res = tokio::time::timeout(Duration::from_secs(15), tracker.teardown())
        .await
        .map_err(|_| "teardown total deadline expired".to_string())
        .and_then(|res| res);

    match run_res {
        Ok(Ok(())) => {
            if let Err(teardown_err) = teardown_res {
                panic!("Test '{test_name}' passed, but teardown failed: {teardown_err}");
            }
        }
        Ok(Err(_timeout)) => {
            if let Err(teardown_err) = teardown_res {
                panic!(
                    "Test '{test_name}' timed out after 45 seconds AND teardown failed: {teardown_err}"
                );
            }
            panic!("Test '{test_name}' timed out after 45 seconds");
        }
        Err(panic_payload) => {
            if let Err(teardown_err) = teardown_res {
                eprintln!(
                    "CRITICAL: Teardown failed following panic in '{test_name}': {teardown_err}"
                );
            }
            std::panic::resume_unwind(panic_payload);
        }
    }
}

// ---------------------------------------------------------------------------
// 1. Acknowledged Unicode+CRLF save and one-shot replay refusal
// ---------------------------------------------------------------------------
#[tokio::test]
#[ignore = "Docker-backed integration test requiring running owned container; run via verify runner"]
async fn test_docker_atomic_save_unicode_crlf_and_one_shot_replay_refused() {
    run_docker_test("unicode_crlf", |ctx| async move {
        let remote_file = format!("{}/test1_unicode_crlf.txt", ctx.config.remote_dir);

        // Capture baseline metadata before save (mode, uid, gid)
        let stat_before = ctx
            .exec_remote(&format!("stat -c '%a %u %g' '{}'", remote_file))
            .await;
        assert_eq!(stat_before.exit_status, 0);
        let before_meta = stat_before.stdout.trim().to_string();

        // 1. Read existing baseline text through the native API
        let read_req = SftpPathRequest {
            session_id: ctx.session_id.clone(),
            path: remote_file.clone(),
        };
        let read1 = read_sftp_editor_text_impl(&ctx.state, read_req)
            .await
            .expect("read baseline text");

        assert_eq!(read1.host_id, ctx.host_id);
        assert_eq!(read1.session_id, ctx.session_id);
        assert_eq!(read1.path, remote_file);
        assert!(!read1.is_demo);
        assert!(
            read1.save_supported,
            "Real-host read DTO returns save_supported=true when native save is enabled"
        );
        let token1 = read1
            .revision_token
            .expect("revision token must be present for real host read");
        assert!(!token1.is_empty());

        // 2. Prepare new text with Unicode characters and CRLF line endings
        let new_content =
            "Hello, Shellaxon OpenSSH SFTP! 🦀 🚀\r\nLine 2: 统一码测试 (UTF-8 CRLF)\r\nLine 3: End of text.\r\n";
        let prep_req = SftpWriteTextRequest {
            session_id: ctx.session_id.clone(),
            path: remote_file.clone(),
            content: new_content.to_string(),
            revision_token: Some(token1.clone()),
        };
        let prep = prepare_sftp_write_text_impl(&ctx.state, prep_req)
            .await
            .expect("prepare text proposal");

        assert!(prep.permitted);
        assert_eq!(prep.host_id, ctx.host_id);
        assert_eq!(prep.session_id, ctx.session_id);
        assert_eq!(prep.capability, "sftp:write_text");
        let proposal_id = prep.proposal_id;
        let digest = prep.digest;

        // 3. Approve proposal via native broker confirmation
        ctx.state
            .set_confirmator(Arc::new(FakeConfirmator::allow_all()));
        let approval_req = ProductionApprovalRequest {
            proposal_id: proposal_id.clone(),
            digest: digest.clone(),
        };
        let approval = approve_operation_proposal_impl(&ctx.state, approval_req)
            .await
            .expect("approve operation proposal");

        assert!(approval.success, "approval message: {}", approval.message);
        assert!(approval.native_broker_verified);
        assert!(approval.audit_recorded);

        let save_res = approval
            .sftp_save_result
            .expect("sftp_save_result must be present in approval response");
        assert_eq!(save_res.status, SftpTextSaveStatus::Confirmed);
        assert_eq!(save_res.host_id, ctx.host_id);
        assert_eq!(save_res.session_id, ctx.session_id);
        assert_eq!(save_res.generation, ctx.handle.generation);
        assert_eq!(save_res.path, remote_file);
        assert!(!save_res.reconnect_required);
        assert!(save_res.reread_required);
        assert_eq!(save_res.temporary_path, None);

        // 4. One-shot replay refusal: repeat approval must fail closed
        let replay_req = ProductionApprovalRequest {
            proposal_id: proposal_id.clone(),
            digest: digest.clone(),
        };
        let replay_res = approve_operation_proposal_impl(&ctx.state, replay_req).await;
        assert!(
            replay_res.is_err(),
            "replay of consumed proposal must be refused"
        );

        // 5. Reread through native API to verify updated content and fresh revision token
        let reread_req = SftpPathRequest {
            session_id: ctx.session_id.clone(),
            path: remote_file.clone(),
        };
        let reread = read_sftp_editor_text_impl(&ctx.state, reread_req)
            .await
            .expect("reread updated text");

        assert_eq!(reread.content, new_content);
        let token2 = reread
            .revision_token
            .expect("fresh revision token must be returned");
        assert_ne!(
            token2, token1,
            "reread token must be freshly minted and distinct from original token"
        );

        // 6. Direct observed I/O check on remote container filesystem: exact saved bytes
        let cat_out = ctx.exec_remote(&format!("cat '{}'", remote_file)).await;
        assert_eq!(cat_out.exit_status, 0);
        assert_eq!(cat_out.stdout, new_content);
        assert_eq!(cat_out.stdout.len(), new_content.len());

        // 7. Verify exact saved bytes and retained mode/uid/gid
        let stat_after = ctx
            .exec_remote(&format!("stat -c '%s %a %u %g' '{}'", remote_file))
            .await;
        assert_eq!(stat_after.exit_status, 0);
        let expected_stat = format!("{} {}", new_content.len(), before_meta);
        assert_eq!(
            stat_after.stdout.trim(),
            expected_stat,
            "exact saved bytes and retained mode/uid/gid must match"
        );

        // 8. Verify owned temporary file cleanup: no leftover temporary files in target directory
        let ls_out = ctx
            .exec_remote(&format!("ls -a '{}'", ctx.config.remote_dir))
            .await;
        assert_eq!(ls_out.exit_status, 0);
        for entry in ls_out.stdout.lines() {
            let trimmed = entry.trim();
            assert!(
                !trimmed.starts_with(".shellaxon-text-"),
                "found leftover temporary file '{}'",
                trimmed
            );
        }
    })
    .await;
}

// ---------------------------------------------------------------------------
// 2. Empty and multi-chunk / 512KiB replacement and readback
// ---------------------------------------------------------------------------
#[tokio::test]
#[ignore = "Docker-backed integration test requiring running owned container; run via verify runner"]
async fn test_docker_atomic_save_empty_and_multichunk_512kib_replacement_readback() {
    run_docker_test("empty_and_multichunk", |ctx| async move {
        let remote_file = format!("{}/test2_chunks.txt", ctx.config.remote_dir);

        // Capture baseline metadata before save (mode, uid, gid)
        let stat_before = ctx
            .exec_remote(&format!("stat -c '%a %u %g' '{}'", remote_file))
            .await;
        assert_eq!(stat_before.exit_status, 0);
        let before_meta = stat_before.stdout.trim().to_string();

        // Read initial non-empty baseline
        let read1 = read_sftp_editor_text_impl(
            &ctx.state,
            SftpPathRequest {
                session_id: ctx.session_id.clone(),
                path: remote_file.clone(),
            },
        )
        .await
        .expect("read baseline text");
        let token1 = read1.revision_token.expect("token1");

        // --- Phase 1: Replace with empty content ---
        let prep_empty = prepare_sftp_write_text_impl(
            &ctx.state,
            SftpWriteTextRequest {
                session_id: ctx.session_id.clone(),
                path: remote_file.clone(),
                content: String::new(),
                revision_token: Some(token1),
            },
        )
        .await
        .expect("prepare empty text");

        ctx.state
            .set_confirmator(Arc::new(FakeConfirmator::allow_all()));
        let app_empty = approve_operation_proposal_impl(
            &ctx.state,
            ProductionApprovalRequest {
                proposal_id: prep_empty.proposal_id,
                digest: prep_empty.digest,
            },
        )
        .await
        .expect("approve empty text save");

        assert!(app_empty.success);
        let save_empty = app_empty.sftp_save_result.expect("sftp_save_result");
        assert_eq!(save_empty.status, SftpTextSaveStatus::Confirmed);

        // Readback empty file
        let read_empty = read_sftp_editor_text_impl(
            &ctx.state,
            SftpPathRequest {
                session_id: ctx.session_id.clone(),
                path: remote_file.clone(),
            },
        )
        .await
        .expect("readback empty text");

        assert_eq!(read_empty.content, "");
        let token_empty = read_empty.revision_token.expect("token_empty");

        // Remote filesystem stat verification: size 0, retained mode/uid/gid
        let stat_empty = ctx
            .exec_remote(&format!("stat -c '%s %a %u %g' '{}'", remote_file))
            .await;
        assert_eq!(stat_empty.exit_status, 0);
        assert_eq!(stat_empty.stdout.trim(), format!("0 {}", before_meta));

        // Check no temporary files leftover after empty write
        let ls_empty = ctx
            .exec_remote(&format!("ls -a '{}'", ctx.config.remote_dir))
            .await;
        assert_eq!(ls_empty.exit_status, 0);
        for entry in ls_empty.stdout.lines() {
            let trimmed = entry.trim();
            assert!(
                !trimmed.starts_with(".shellaxon-text-"),
                "found leftover temporary file '{}'",
                trimmed
            );
        }

        // --- Phase 2: Multi-chunk replacement with exactly 512 KiB (524,288 bytes) ---
        // 8192 lines * 64 bytes/line = 524,288 bytes
        let mut large_text = String::with_capacity(524288);
        for i in 0..8192 {
            use std::fmt::Write;
            write!(&mut large_text, "{:062}\r\n", i).unwrap();
        }
        assert_eq!(large_text.len(), 524288);
        assert_eq!(
            large_text.len() as u64,
            crate::session::sftp::MAX_PREVIEW_BYTES
        );

        let prep_large = prepare_sftp_write_text_impl(
            &ctx.state,
            SftpWriteTextRequest {
                session_id: ctx.session_id.clone(),
                path: remote_file.clone(),
                content: large_text.clone(),
                revision_token: Some(token_empty),
            },
        )
        .await
        .expect("prepare 512KiB text");

        let app_large = approve_operation_proposal_impl(
            &ctx.state,
            ProductionApprovalRequest {
                proposal_id: prep_large.proposal_id,
                digest: prep_large.digest,
            },
        )
        .await
        .expect("approve 512KiB text save");

        assert!(app_large.success);
        let save_large = app_large.sftp_save_result.expect("sftp_save_result");
        assert_eq!(save_large.status, SftpTextSaveStatus::Confirmed);

        // Readback 512 KiB text and verify complete exact content
        let read_large = read_sftp_editor_text_impl(
            &ctx.state,
            SftpPathRequest {
                session_id: ctx.session_id.clone(),
                path: remote_file.clone(),
            },
        )
        .await
        .expect("readback 512KiB text");

        assert_eq!(read_large.content.len(), 524288);
        assert_eq!(read_large.content, large_text);

        // Remote filesystem stat verification: size exactly 524288, retained mode/uid/gid
        let stat_large = ctx
            .exec_remote(&format!("stat -c '%s %a %u %g' '{}'", remote_file))
            .await;
        assert_eq!(stat_large.exit_status, 0);
        assert_eq!(stat_large.stdout.trim(), format!("524288 {}", before_meta));

        // Check no temporary files leftover after large write
        let ls_large = ctx
            .exec_remote(&format!("ls -a '{}'", ctx.config.remote_dir))
            .await;
        assert_eq!(ls_large.exit_status, 0);
        for entry in ls_large.stdout.lines() {
            let trimmed = entry.trim();
            assert!(
                !trimmed.starts_with(".shellaxon-text-"),
                "found leftover temporary file '{}'",
                trimmed
            );
        }
    })
    .await;
}

// ---------------------------------------------------------------------------
// 3. Same-size / same-mtime change before prepare is refused
// ---------------------------------------------------------------------------
#[tokio::test]
#[ignore = "Docker-backed integration test requiring running owned container; run via verify runner"]
async fn test_docker_atomic_save_same_size_same_mtime_change_before_prepare_refused() {
    run_docker_test("drift_before_prepare", |ctx| async move {
        let remote_file = format!("{}/test3_drift_before_prepare.txt", ctx.config.remote_dir);

        // Read initial baseline (17 bytes: "Original Content!")
        let read1 = read_sftp_editor_text_impl(
            &ctx.state,
            SftpPathRequest {
                session_id: ctx.session_id.clone(),
                path: remote_file.clone(),
            },
        )
        .await
        .expect("read baseline text");

        assert_eq!(read1.content, "Original Content!");
        let token1 = read1.revision_token.expect("token1");

        // Observe initial size and mtime before mutation
        let stat_before = ctx
            .exec_remote(&format!("stat -c '%s %Y %a %u %g' '{}'", remote_file))
            .await;
        assert_eq!(stat_before.exit_status, 0);
        let before_stat = stat_before.stdout.trim().to_string();

        // External mutation before prepare: change content to another 17-byte string ("Modified Content!")
        // while preserving exact same mtime using reference touch
        let ref_file = format!("{}/test3_ref.tmp", ctx.config.remote_dir);
        let script = format!(
            "touch -r '{0}' '{1}' && printf 'Modified Content!' > '{0}' && touch -r '{1}' '{0}' && rm -f '{1}'",
            remote_file, ref_file
        );
        let exec_res = ctx.exec_remote(&script).await;
        assert_eq!(exec_res.exit_status, 0);

        // Observe equality of old and new size and mtime (plus mode, uid, gid)
        let stat_mutated = ctx
            .exec_remote(&format!("stat -c '%s %Y %a %u %g' '{}'", remote_file))
            .await;
        assert_eq!(stat_mutated.exit_status, 0);
        assert_eq!(
            stat_mutated.stdout.trim(),
            before_stat,
            "size and mtime must remain equal before and after external mutation"
        );

        let cat_check = ctx.exec_remote(&format!("cat '{}'", remote_file)).await;
        assert_eq!(cat_check.exit_status, 0);
        assert_eq!(cat_check.stdout, "Modified Content!");

        // Attempt prepare_sftp_write_text_impl: fresh read must detect content conflict and fail closed
        let prep_res = prepare_sftp_write_text_impl(
            &ctx.state,
            SftpWriteTextRequest {
                session_id: ctx.session_id.clone(),
                path: remote_file.clone(),
                content: "Attempted save payload that must not be written\r\n".to_string(),
                revision_token: Some(token1),
            },
        )
        .await;

        assert!(
            prep_res.is_err(),
            "prepare must refuse proposal creation when original file content has drifted"
        );
        let err_msg = prep_res.unwrap_err();
        assert!(
            err_msg.contains("Remote content SHA-256 hash changed"),
            "unexpected error message: {}",
            err_msg
        );

        // Verify remote file was NOT modified by the attempted save payload
        let final_cat = ctx.exec_remote(&format!("cat '{}'", remote_file)).await;
        assert_eq!(final_cat.exit_status, 0);
        assert_eq!(final_cat.stdout, "Modified Content!");

        // Verify no pending proposals left in broker (drop lock before any remote await)
        {
            let broker = ctx.state.broker.lock().unwrap();
            assert_eq!(broker.pending_proposals_count(), 0);
        }

        // Verify no temporary files created
        let ls_out = ctx
            .exec_remote(&format!("ls -a '{}'", ctx.config.remote_dir))
            .await;
        assert_eq!(ls_out.exit_status, 0);
        for entry in ls_out.stdout.lines() {
            let trimmed = entry.trim();
            assert!(
                !trimmed.starts_with(".shellaxon-text-"),
                "found leftover temporary file '{}'",
                trimmed
            );
        }
    })
    .await;
}

// ---------------------------------------------------------------------------
// 4. Change after proposal but before approval causes conflict
// ---------------------------------------------------------------------------
#[tokio::test]
#[ignore = "Docker-backed integration test requiring running owned container; run via verify runner"]
async fn test_docker_atomic_save_change_after_proposal_before_approval_conflict() {
    run_docker_test("drift_before_approval", |ctx| async move {
        let remote_file = format!("{}/test4_drift_before_approval.txt", ctx.config.remote_dir);

        // Baseline metadata (mode, uid, gid)
        let stat_meta = ctx
            .exec_remote(&format!("stat -c '%a %u %g' '{}'", remote_file))
            .await;
        assert_eq!(stat_meta.exit_status, 0);
        let orig_meta = stat_meta.stdout.trim().to_string();

        // 1. Read baseline
        let read1 = read_sftp_editor_text_impl(
            &ctx.state,
            SftpPathRequest {
                session_id: ctx.session_id.clone(),
                path: remote_file.clone(),
            },
        )
        .await
        .expect("read baseline text");
        let token1 = read1.revision_token.expect("token1");

        // 2. Prepare write proposal while remote file is still in baseline state
        let prep = prepare_sftp_write_text_impl(
            &ctx.state,
            SftpWriteTextRequest {
                session_id: ctx.session_id.clone(),
                path: remote_file.clone(),
                content: "Proposed new text that should conflict\r\n".to_string(),
                revision_token: Some(token1),
            },
        )
        .await
        .expect("prepare proposal succeeds");

        assert!(prep.permitted);
        let proposal_id = prep.proposal_id;
        let digest = prep.digest;

        // 3. AFTER proposal creation, mutate the remote file before approval
        let concurrent_text = "Concurrent external modification on server\r\n";
        let drift_script = format!("printf '{}' > '{}'", concurrent_text, remote_file);
        let drift_res = ctx.exec_remote(&drift_script).await;
        assert_eq!(drift_res.exit_status, 0);

        // Verify server target was modified
        let cat_drift = ctx.exec_remote(&format!("cat '{}'", remote_file)).await;
        assert_eq!(cat_drift.exit_status, 0);
        assert_eq!(cat_drift.stdout, concurrent_text);

        // 4. Approve operation proposal: writer pre-commit verification must detect fingerprint change
        ctx.state
            .set_confirmator(Arc::new(FakeConfirmator::allow_all()));
        let app = approve_operation_proposal_impl(
            &ctx.state,
            ProductionApprovalRequest {
                proposal_id,
                digest,
            },
        )
        .await
        .expect("approve returns typed response");

        assert!(!app.success, "save execution must report false on conflict");
        let save_res = app.sftp_save_result.expect("save_result present");
        assert_eq!(save_res.status, SftpTextSaveStatus::Conflict);
        assert!(save_res.reread_required);
        assert!(!save_res.reconnect_required);
        assert_eq!(
            save_res.temporary_path, None,
            "temporary file must be cleanly removed on conflict"
        );

        // 5. Verify remote file on disk was NOT overwritten by the proposed replacement
        let final_cat = ctx.exec_remote(&format!("cat '{}'", remote_file)).await;
        assert_eq!(final_cat.exit_status, 0);
        assert_eq!(final_cat.stdout, concurrent_text);

        // 6. Verify mode, uid, gid preserved
        let final_stat = ctx
            .exec_remote(&format!("stat -c '%a %u %g' '{}'", remote_file))
            .await;
        assert_eq!(final_stat.exit_status, 0);
        assert_eq!(final_stat.stdout.trim(), orig_meta);

        // 7. Verify remote temporary file was cleanly cleaned up
        let ls_out = ctx
            .exec_remote(&format!("ls -a '{}'", ctx.config.remote_dir))
            .await;
        assert_eq!(ls_out.exit_status, 0);
        for entry in ls_out.stdout.lines() {
            let trimmed = entry.trim();
            assert!(
                !trimmed.starts_with(".shellaxon-text-"),
                "found leftover temporary file '{}'",
                trimmed
            );
        }
    })
    .await;
}

// ---------------------------------------------------------------------------
// 5. Denied native confirmation with original unchanged
// ---------------------------------------------------------------------------
#[tokio::test]
#[ignore = "Docker-backed integration test requiring running owned container; run via verify runner"]
async fn test_docker_atomic_save_denied_native_confirmation_original_unchanged() {
    run_docker_test("denied_save", |ctx| async move {
        let remote_file = format!("{}/test5_denied.txt", ctx.config.remote_dir);

        // Capture initial stat (size, mode, uid, gid)
        let stat_before = ctx
            .exec_remote(&format!("stat -c '%s %a %u %g' '{}'", remote_file))
            .await;
        assert_eq!(stat_before.exit_status, 0);
        let before_stat = stat_before.stdout.trim().to_string();

        // 1. Read baseline text
        let read1 = read_sftp_editor_text_impl(
            &ctx.state,
            SftpPathRequest {
                session_id: ctx.session_id.clone(),
                path: remote_file.clone(),
            },
        )
        .await
        .expect("read baseline text");

        let initial_content = read1.content.clone();
        let token1 = read1.revision_token.expect("token1");

        // 2. Prepare write proposal
        let prep = prepare_sftp_write_text_impl(
            &ctx.state,
            SftpWriteTextRequest {
                session_id: ctx.session_id.clone(),
                path: remote_file.clone(),
                content: "Dangerous replacement content that must be rejected\r\n".to_string(),
                revision_token: Some(token1),
            },
        )
        .await
        .expect("prepare proposal succeeds");

        let proposal_id = prep.proposal_id;
        let digest = prep.digest;

        // 3. Set confirmator to deny all
        ctx.state
            .set_confirmator(Arc::new(FakeConfirmator::deny_all()));

        // 4. Attempt approval: must fail closed at native dialog gate
        let app_res = approve_operation_proposal_impl(
            &ctx.state,
            ProductionApprovalRequest {
                proposal_id: proposal_id.clone(),
                digest: digest.clone(),
            },
        )
        .await;

        assert!(
            app_res.is_err(),
            "denied native confirmation must return Err"
        );
        let err_msg = app_res.unwrap_err();
        assert!(
            err_msg.contains("用户在原生对话框中取消或拒绝了该操作"),
            "unexpected error message: {}",
            err_msg
        );

        // 5. Verify remote file is completely unchanged
        let final_cat = ctx.exec_remote(&format!("cat '{}'", remote_file)).await;
        assert_eq!(final_cat.exit_status, 0);
        assert_eq!(final_cat.stdout, initial_content);

        let stat_after = ctx
            .exec_remote(&format!("stat -c '%s %a %u %g' '{}'", remote_file))
            .await;
        assert_eq!(stat_after.exit_status, 0);
        assert_eq!(stat_after.stdout.trim(), before_stat);

        // 6. Verify proposal was invalidated in broker (scope guard before await)
        {
            let broker = ctx.state.broker.lock().unwrap();
            assert!(
                broker
                    .get_pending_proposal(&ProposalId::new(proposal_id))
                    .is_none(),
                "proposal must be invalidated upon denial"
            );
        }

        // 7. Verify no temporary file was created
        let ls_out = ctx
            .exec_remote(&format!("ls -a '{}'", ctx.config.remote_dir))
            .await;
        assert_eq!(ls_out.exit_status, 0);
        for entry in ls_out.stdout.lines() {
            let trimmed = entry.trim();
            assert!(
                !trimmed.starts_with(".shellaxon-text-"),
                "found unexpected temporary file '{}'",
                trimmed
            );
        }
    })
    .await;
}
