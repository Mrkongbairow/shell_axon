//! Shellaxon Application Library.
#![forbid(unsafe_code)]

pub mod api;
pub mod assistant;
pub mod hosts;
pub mod runtime_profile;
pub mod security;
pub mod session;
pub mod settings;
pub mod storage;

use api::AppState;
use std::sync::Arc;
use tauri::Manager;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    match run_with_args(std::env::args_os()) {
        Ok(()) => {}
        Err(err) => {
            eprintln!("Shellaxon 启动失败: {}", err);
            std::process::exit(1);
        }
    }
}

pub fn run_with_args<I, T>(args: I) -> Result<(), String>
where
    I: IntoIterator<Item = T>,
    T: AsRef<std::ffi::OsStr>,
{
    let launch_mode = crate::runtime_profile::parse_launch_args(args)?;

    let (app_state, trial_profile) = match launch_mode {
        crate::runtime_profile::ProfileLaunchMode::Production => {
            let state = match AppState::try_default() {
                Ok(s) => s,
                Err(_) => {
                    eprintln!("Shellaxon 无法初始化安全暂存区，已停止启动");
                    return Err("无法初始化安全暂存区".to_string());
                }
            };
            (state, None)
        }
        crate::runtime_profile::ProfileLaunchMode::IsolatedTrial(profile) => {
            let state = AppState::try_for_profile(Some(&profile))?;
            (state, Some(profile))
        }
    };

    let mut context = tauri::generate_context!();

    if let Some(profile) = &trial_profile {
        crate::runtime_profile::configure_trial_window_context(&mut context, profile);
    }

    let profile_clone = trial_profile.clone();

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(app_state)
        .setup(move |app| {
            let state = app.state::<AppState>();
            let sink = Arc::new(api::TauriEventSink::new(app.handle().clone()));
            state.sessions.set_event_sink(sink.clone());
            state.sessions.sftp().set_event_sink(sink);
            state.set_confirmator(Arc::new(
                crate::security::confirmation::TauriDialogConfirmator::new(app.handle().clone()),
            ));

            #[cfg(desktop)]
            if let Some(profile) = &profile_clone {
                for win_config in &app.config().app.windows {
                    let mut builder =
                        tauri::WebviewWindowBuilder::from_config(app.handle(), win_config)?
                            .data_directory(profile.webview2_dir().to_path_buf());
                    if !win_config.title.contains("[Isolated Trial]") {
                        builder = builder.title(format!("{} [Isolated Trial]", win_config.title));
                    }
                    builder.build()?;
                }
            }

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            api::evaluate_demo_proposal,
            api::approve_demo_proposal,
            api::evaluate_operation_proposal,
            api::approve_operation_proposal,
            api::get_pending_proposal_review,
            api::get_security_policy_summary,
            api::preview_context_redaction,
            api::preview_ai_context,
            api::verify_audit_log,
            api::get_audit_events,
            api::list_hosts,
            api::list_recent_hosts,
            api::save_host,
            api::delete_host,
            api::delete_host_with_report,
            api::toggle_favorite_host,
            api::list_host_groups,
            api::create_host_group,
            api::rename_host_group,
            api::delete_host_group,
            api::reorder_host_groups,
            api::get_host_credential_status,
            api::set_host_credentials,
            api::delete_host_credentials,
            api::get_jump_links,
            api::set_jump_link,
            api::connect_session,
            api::open_local_terminal,
            api::attach_local_terminal,
            api::write_local_terminal,
            api::resize_local_terminal,
            api::connect_rdp_session,
            api::cancel_rdp_connect,
            api::disconnect_session,
            api::close_session,
            api::list_active_sessions,
            api::send_terminal_input,
            api::get_terminal_buffer,
            api::clear_terminal,
            api::resize_terminal,
            api::send_rdp_input,
            api::list_rdp_certificates,
            api::remove_rdp_certificate,
            api::confirm_host_key_trust,
            api::list_known_hosts,
            api::remove_known_host,
            api::list_sftp_files,
            api::read_sftp_file,
            api::read_sftp_editor_text,
            api::release_sftp_editor_revision,
            api::read_remote_log_tail,
            api::resolve_sftp_home,
            api::prepare_sftp_create_file,
            api::prepare_sftp_create_dir,
            api::prepare_sftp_rename,
            api::prepare_sftp_delete,
            api::prepare_sftp_write_text,
            api::prepare_sftp_upload,
            api::download_sftp_file,
            api::cancel_sftp_transfer,
            api::create_sftp_file,
            api::delete_sftp_file,
            api::rename_sftp_file,
            api::list_port_forwards,
            api::start_port_forward,
            api::pause_port_forward,
            api::delete_port_forward,
            api::list_saved_port_forwards,
            api::reload_saved_port_forwards,
            api::save_port_forward_definition,
            api::start_saved_port_forward,
            api::stop_saved_port_forward,
            api::delete_saved_port_forward,
            api::list_host_processes,
            api::list_docker_containers,
            api::list_cron_tasks,
            api::get_docker_logs,
            api::propose_kill_process,
            api::propose_restart_container,
            api::get_app_settings,
            api::get_local_data_inventory,
            api::export_configuration,
            api::import_configuration,
            api::get_workspace_layout,
            api::save_workspace_layout,
            api::get_workspace_catalog,
            api::switch_workspace,
            api::create_workspace,
            api::rename_workspace,
            api::delete_workspace,
            api::save_app_settings,
            api::list_ai_providers,
            api::save_ai_provider,
            api::delete_ai_provider,
            api::test_ai_provider,
            api::fetch_ai_provider_models,
            api::send_ai_chat_message,
            api::cancel_ai_chat_request,
            api::list_ai_conversations,
            api::create_ai_conversation,
            api::get_ai_conversation,
            api::delete_ai_conversation,
            api::clear_ai_conversation,
            api::get_runtime_profile_status,
        ])
        .run(context)
        .map_err(|e| format!("error while running shellaxon tauri application: {}", e))
}

#[cfg(test)]
mod tests {
    use regex::Regex;
    use std::collections::{BTreeSet, HashSet};

    /// Strips line and block comments from source code, preserving string literals
    /// and newline counts. Replaces block comment bodies with spaces.
    fn strip_comments(src: &str) -> String {
        let mut result = String::with_capacity(src.len());
        let mut chars = src.chars().peekable();
        let mut in_string = false;
        let mut escape = false;
        let mut depth = 0usize;

        while let Some(ch) = chars.next() {
            if in_string {
                result.push(ch);
                if escape {
                    escape = false;
                } else if ch == '\\' {
                    escape = true;
                } else if ch == '"' {
                    in_string = false;
                }
            } else if depth > 0 {
                if ch == '/' && chars.peek() == Some(&'*') {
                    chars.next();
                    depth += 1;
                } else if ch == '*' && chars.peek() == Some(&'/') {
                    chars.next();
                    depth -= 1;
                } else if ch == '\n' {
                    result.push('\n');
                } else {
                    result.push(' ');
                }
            } else {
                // Guard against char literal `'"'` toggling fake in_string
                if ch == '\'' && chars.peek() == Some(&'"') {
                    result.push('\'');
                    result.push(chars.next().unwrap());
                    if chars.peek() == Some(&'\'') {
                        result.push(chars.next().unwrap());
                    }
                } else if ch == '"' {
                    in_string = true;
                    result.push(ch);
                } else if ch == '/' && chars.peek() == Some(&'/') {
                    chars.next();
                    // Line comment: skip until newline
                    while let Some(&next_ch) = chars.peek() {
                        if next_ch == '\n' {
                            break;
                        }
                        chars.next();
                    }
                } else if ch == '/' && chars.peek() == Some(&'*') {
                    chars.next();
                    depth = 1;
                } else {
                    result.push(ch);
                }
            }
        }
        result
    }

    /// Truncates the source at the module-level `#[cfg(test)] mod tests`, so test helpers
    /// or synthetic strings inside test modules are never parsed as production commands.
    fn split_before_cfg_test(source: &str) -> &str {
        for (idx, _) in source.match_indices("#[cfg(test)]") {
            let line_start = source[..idx].rfind('\n').map(|i| i + 1).unwrap_or(0);
            let prefix = source[line_start..idx].trim();
            if prefix.is_empty() {
                let rest = source[idx + "#[cfg(test)]".len()..].trim_start();
                if rest.starts_with("mod ") || rest.starts_with("pub mod ") {
                    return &source[..line_start];
                }
            }
        }
        source
    }

    /// Extracts the body slice inside `generate_handler![ ... ]` (or `(` / `{`).
    fn extract_generate_handler_block(source: &str) -> Result<&str, String> {
        let macro_needle = "generate_handler!";
        let start_pos = match source.find(macro_needle) {
            Some(pos) => pos + macro_needle.len(),
            None => return Err("generate_handler! invocation not found in source".to_string()),
        };

        let remainder = &source[start_pos..];
        let mut chars = remainder.char_indices();

        let (open_idx, open_delim) =
            loop {
                match chars.next() {
                    Some((idx, ch)) if ch == '[' || ch == '(' || ch == '{' => break (idx, ch),
                    Some((_, ch)) if ch.is_whitespace() => continue,
                    Some((_, other)) => {
                        return Err(format!(
                            "Expected '[', '(', or '{{' after generate_handler!, found '{}'",
                            other
                        ))
                    }
                    None => return Err(
                        "Unexpected EOF while looking for opening delimiter of generate_handler!"
                            .to_string(),
                    ),
                }
            };

        let close_delim = match open_delim {
            '[' => ']',
            '(' => ')',
            '{' => '}',
            _ => unreachable!(),
        };

        let content_start = start_pos + open_idx + open_delim.len_utf8();
        let mut depth = 1usize;
        let mut content_end = None;

        for (idx, ch) in remainder[open_idx + open_delim.len_utf8()..].char_indices() {
            if ch == open_delim {
                depth += 1;
            } else if ch == close_delim {
                depth -= 1;
                if depth == 0 {
                    content_end = Some(content_start + idx);
                    break;
                }
            }
        }

        let end_idx =
            match content_end {
                Some(idx) => idx,
                None => return Err(
                    "Unclosed generate_handler! invocation (matching closing delimiter not found)"
                        .to_string(),
                ),
            };

        if source[end_idx..].contains(macro_needle) {
            return Err(
                "Multiple generate_handler! invocations found in production source".to_string(),
            );
        }

        Ok(&source[content_start..end_idx])
    }

    /// Parses registered command names from a Tauri handler registration file (e.g. `lib.rs`).
    /// Registration items must be strictly `api::<identifier>` with no extra path segments.
    fn parse_registered_commands(source: &str) -> Result<Vec<String>, String> {
        let clean = strip_comments(source);
        let prod = split_before_cfg_test(&clean);
        let block = extract_generate_handler_block(prod)?;

        let item_re = Regex::new(r"^api::([a-zA-Z_][a-zA-Z0-9_]*)$")
            .map_err(|e| format!("Failed to compile item regex: {}", e))?;

        let mut commands = Vec::new();
        for raw_item in block.split(',') {
            let item = raw_item.trim();
            if item.is_empty() {
                continue;
            }
            if let Some(caps) = item_re.captures(item) {
                commands.push(caps[1].to_string());
            } else {
                return Err(format!(
                    "Malformed generate_handler entry: '{}' must be exactly 'api::<identifier>'",
                    item
                ));
            }
        }
        Ok(commands)
    }

    /// Parses declared command names from `#[tauri::command]` functions in `api.rs`.
    /// Rejects malformed syntax or unassociated attributes; ignores non-command helper functions.
    fn parse_declared_commands(source: &str) -> Result<Vec<String>, String> {
        let clean = strip_comments(source);
        let prod = split_before_cfg_test(&clean);

        let attr_re = Regex::new(r"^#\[\s*tauri::command(?:\(.*\))?\s*\]$")
            .map_err(|e| format!("Failed to compile attr regex: {}", e))?;
        let other_attr_re = Regex::new(r"^#\[.*\]$")
            .map_err(|e| format!("Failed to compile other_attr regex: {}", e))?;
        let fn_re =
            Regex::new(r"^(?:pub(?:\([^\)]*\))?\s+)?(?:async\s+)?fn\s+([a-zA-Z_][a-zA-Z0-9_]*)")
                .map_err(|e| format!("Failed to compile fn regex: {}", e))?;

        let mut commands = Vec::new();
        let mut expecting_fn: Option<usize> = None;

        for (line_idx, line) in prod.lines().enumerate() {
            let line_num = line_idx + 1;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            if attr_re.is_match(trimmed) {
                if let Some(prev_line) = expecting_fn {
                    return Err(format!(
                        "Malformed command declaration at line {}: unexpected #[tauri::command] while already expecting function for attribute at line {}",
                        line_num, prev_line
                    ));
                }
                expecting_fn = Some(line_num);
            } else if other_attr_re.is_match(trimmed) {
                // Another attribute (e.g. #[allow(...)]); keep expecting function if previously armed
            } else if let Some(caps) = fn_re.captures(trimmed) {
                if expecting_fn.is_some() {
                    commands.push(caps[1].to_string());
                    expecting_fn = None;
                }
                // If expecting_fn is None, this is an unannotated helper (e.g. save_host_impl). Ignore.
            } else if let Some(prev_line) = expecting_fn {
                return Err(format!(
                    "Malformed command declaration at line {}: expected function after #[tauri::command] at line {}, found: '{}'",
                    line_num, prev_line, trimmed
                ));
            }
        }

        if let Some(prev_line) = expecting_fn {
            return Err(format!(
                "Malformed command declaration: reached end of source while expecting function for #[tauri::command] at line {}",
                prev_line
            ));
        }

        Ok(commands)
    }

    /// Finds duplicate elements in order of sorting.
    fn find_duplicates(items: &[String]) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut dupes = BTreeSet::new();
        for item in items {
            if !seen.insert(item) {
                dupes.insert(item.clone());
            }
        }
        dupes.into_iter().collect()
    }

    #[derive(Debug, PartialEq, Eq)]
    struct DriftReport {
        declared_count: usize,
        registered_count: usize,
        missing: Vec<String>,
        extra: Vec<String>,
        declared_duplicates: Vec<String>,
        registered_duplicates: Vec<String>,
    }

    impl DriftReport {
        fn is_clean(&self) -> bool {
            self.declared_count > 0
                && self.registered_count > 0
                && self.missing.is_empty()
                && self.extra.is_empty()
                && self.declared_duplicates.is_empty()
                && self.registered_duplicates.is_empty()
        }

        fn format_diagnostics(&self) -> String {
            let mut msg = String::new();
            msg.push_str("Tauri IPC registration drift detected:\n");
            msg.push_str(&format!(
                "  Total declared in api.rs: {}\n  Total registered in lib.rs: {}\n",
                self.declared_count, self.registered_count
            ));

            if self.declared_count == 0 {
                msg.push_str(
                    "  [ERROR] No declared commands found in api.rs (parsing found 0 commands)!\n",
                );
            }
            if self.registered_count == 0 {
                msg.push_str(
                    "  [ERROR] No registered commands found in lib.rs (parsing found 0 commands)!\n",
                );
            }
            if !self.missing.is_empty() {
                msg.push_str(&format!(
                    "  Missing from lib.rs generate_handler! (declared in api.rs but unregistered, count {}):\n",
                    self.missing.len()
                ));
                for cmd in &self.missing {
                    msg.push_str(&format!("    - {}\n", cmd));
                }
            }
            if !self.extra.is_empty() {
                msg.push_str(&format!(
                    "  Extra in lib.rs generate_handler! (registered in lib.rs but not declared, count {}):\n",
                    self.extra.len()
                ));
                for cmd in &self.extra {
                    msg.push_str(&format!("    - {}\n", cmd));
                }
            }
            if !self.declared_duplicates.is_empty() {
                msg.push_str(&format!(
                    "  Duplicate declarations in api.rs (count {}):\n",
                    self.declared_duplicates.len()
                ));
                for cmd in &self.declared_duplicates {
                    msg.push_str(&format!("    - {}\n", cmd));
                }
            }
            if !self.registered_duplicates.is_empty() {
                msg.push_str(&format!(
                    "  Duplicate registrations in lib.rs (count {}):\n",
                    self.registered_duplicates.len()
                ));
                for cmd in &self.registered_duplicates {
                    msg.push_str(&format!("    - {}\n", cmd));
                }
            }
            msg
        }
    }

    fn assess_drift(declared: &[String], registered: &[String]) -> DriftReport {
        let declared_duplicates = find_duplicates(declared);
        let registered_duplicates = find_duplicates(registered);

        let declared_set: BTreeSet<&str> = declared.iter().map(|s| s.as_str()).collect();
        let registered_set: BTreeSet<&str> = registered.iter().map(|s| s.as_str()).collect();

        let missing: Vec<String> = declared_set
            .difference(&registered_set)
            .map(|s| s.to_string())
            .collect();

        let extra: Vec<String> = registered_set
            .difference(&declared_set)
            .map(|s| s.to_string())
            .collect();

        DriftReport {
            declared_count: declared.len(),
            registered_count: registered.len(),
            missing,
            extra,
            declared_duplicates,
            registered_duplicates,
        }
    }

    fn check_ipc_registration_drift(
        api_source: &str,
        lib_source: &str,
    ) -> Result<DriftReport, String> {
        let declared = parse_declared_commands(api_source)?;
        let registered = parse_registered_commands(lib_source)?;
        let report = assess_drift(&declared, &registered);
        if report.is_clean() {
            Ok(report)
        } else {
            Err(report.format_diagnostics())
        }
    }

    #[test]
    fn test_tauri_ipc_registration_drift_guard() {
        let api_source = include_str!("api.rs");
        let lib_source = include_str!("lib.rs");

        match check_ipc_registration_drift(api_source, lib_source) {
            Ok(report) => {
                assert!(
                    report.declared_count > 0,
                    "Expected declared commands in api.rs"
                );
                assert_eq!(
                    report.declared_count, report.registered_count,
                    "Declared count must match registered count"
                );
                assert!(report.missing.is_empty(), "Missing commands must be empty");
                assert!(report.extra.is_empty(), "Extra commands must be empty");
                assert!(
                    report.declared_duplicates.is_empty(),
                    "No duplicate declarations allowed"
                );
                assert!(
                    report.registered_duplicates.is_empty(),
                    "No duplicate registrations allowed"
                );
            }
            Err(diag) => {
                panic!("\n{}", diag);
            }
        }
    }

    #[test]
    fn test_drift_detector_synthetic_happy_path() {
        let api_src = r#"
            #[tauri::command]
            pub fn cmd_alpha() -> Result<(), String> { Ok(()) }

            #[tauri::command]
            pub async fn cmd_beta() -> Result<(), String> { Ok(()) }
        "#;
        let lib_src = r#"
            tauri::generate_handler![
                api::cmd_alpha,
                api::cmd_beta,
            ]
        "#;
        let report = check_ipc_registration_drift(api_src, lib_src)
            .expect("Synthetic happy path must succeed");
        assert_eq!(report.declared_count, 2);
        assert_eq!(report.registered_count, 2);
        assert!(report.is_clean());
    }

    #[test]
    fn test_drift_detector_synthetic_missing_command() {
        let api_src = r#"
            #[tauri::command]
            pub fn cmd_alpha() {}

            #[tauri::command]
            pub fn cmd_missing() {}
        "#;
        let lib_src = r#"
            tauri::generate_handler![
                api::cmd_alpha,
            ]
        "#;
        let err = check_ipc_registration_drift(api_src, lib_src)
            .expect_err("Must fail when command is missing in generate_handler!");
        assert!(err.contains("Missing from lib.rs generate_handler!"));
        assert!(err.contains("cmd_missing"));
    }

    #[test]
    fn test_drift_detector_synthetic_extra_command() {
        let api_src = r#"
            #[tauri::command]
            pub fn cmd_alpha() {}
        "#;
        let lib_src = r#"
            tauri::generate_handler![
                api::cmd_alpha,
                api::cmd_extra,
            ]
        "#;
        let err = check_ipc_registration_drift(api_src, lib_src)
            .expect_err("Must fail when extra command is registered in generate_handler!");
        assert!(err.contains("Extra in lib.rs generate_handler!"));
        assert!(err.contains("cmd_extra"));
    }

    #[test]
    fn test_drift_detector_synthetic_duplicate_declared() {
        let api_src = r#"
            #[tauri::command]
            pub fn cmd_alpha() {}

            #[tauri::command]
            pub fn cmd_alpha() {}
        "#;
        let lib_src = r#"
            tauri::generate_handler![
                api::cmd_alpha,
            ]
        "#;
        let err = check_ipc_registration_drift(api_src, lib_src)
            .expect_err("Must fail when duplicate declared commands exist");
        assert!(err.contains("Duplicate declarations in api.rs"));
        assert!(err.contains("cmd_alpha"));
    }

    #[test]
    fn test_drift_detector_synthetic_duplicate_registered() {
        let api_src = r#"
            #[tauri::command]
            pub fn cmd_alpha() {}
        "#;
        let lib_src = r#"
            tauri::generate_handler![
                api::cmd_alpha,
                api::cmd_alpha,
            ]
        "#;
        let err = check_ipc_registration_drift(api_src, lib_src)
            .expect_err("Must fail when duplicate registered commands exist");
        assert!(err.contains("Duplicate registrations in lib.rs"));
        assert!(err.contains("cmd_alpha"));
    }

    #[test]
    fn test_drift_detector_synthetic_commented_out_ignored() {
        let api_src = r#"
            // #[tauri::command]
            // pub fn cmd_commented_line() {}

            /*
            #[tauri::command]
            pub fn cmd_commented_block() {}
            */

            #[tauri::command]
            pub fn cmd_live() {}
        "#;
        let lib_src = r#"
            tauri::generate_handler![
                // api::cmd_commented_line,
                /* api::cmd_commented_block, */
                api::cmd_live,
            ]
        "#;
        let report = check_ipc_registration_drift(api_src, lib_src)
            .expect("Commented-out commands must be ignored");
        assert_eq!(report.declared_count, 1);
        assert_eq!(report.registered_count, 1);
        assert!(report.is_clean());
    }

    #[test]
    fn test_drift_detector_synthetic_impl_helpers_ignored() {
        let api_src = r#"
            #[tauri::command]
            pub async fn real_cmd() -> Result<(), String> {
                real_cmd_impl().await
            }

            pub async fn real_cmd_impl() -> Result<(), String> {
                Ok(())
            }

            fn internal_helper() {}
        "#;
        let lib_src = r#"
            tauri::generate_handler![
                api::real_cmd,
            ]
        "#;
        let report = check_ipc_registration_drift(api_src, lib_src)
            .expect("Unannotated impl helpers must not be treated as commands");
        assert_eq!(report.declared_count, 1);
        assert_eq!(report.registered_count, 1);
        assert!(report.is_clean());
    }

    #[test]
    fn test_drift_detector_synthetic_malformed_syntax() {
        let api_bad_item = r#"
            #[tauri::command]
            struct NotAFunction;
        "#;
        let lib_good = "tauri::generate_handler![ api::cmd ]";
        assert!(check_ipc_registration_drift(api_bad_item, lib_good).is_err());

        let api_dangling = r#"
            #[tauri::command]
        "#;
        assert!(check_ipc_registration_drift(api_dangling, lib_good).is_err());

        let api_good = r#"
            #[tauri::command]
            pub fn cmd() {}
        "#;
        let lib_bad_entry = "tauri::generate_handler![ api::cmd(123) ]";
        assert!(check_ipc_registration_drift(api_good, lib_bad_entry).is_err());

        let lib_unclosed = "tauri::generate_handler![ api::cmd";
        assert!(check_ipc_registration_drift(api_good, lib_unclosed).is_err());
    }

    #[test]
    fn test_drift_detector_synthetic_wrong_module_same_name() {
        let api_src = r#"
            #[tauri::command]
            pub fn save_host() {}
        "#;
        let lib_src = r#"
            tauri::generate_handler![
                other::save_host,
            ]
        "#;
        let err = check_ipc_registration_drift(api_src, lib_src).expect_err(
            "Must fail when registration uses wrong module even if terminal name matches",
        );
        assert!(err.contains("other::save_host"));
        assert!(err.contains("must be exactly 'api::<identifier>'"));
    }

    #[test]
    fn test_drift_detector_synthetic_nested_path_same_name() {
        let api_src = r#"
            #[tauri::command]
            pub fn save_host() {}
        "#;
        let lib_src = r#"
            tauri::generate_handler![
                api::nested::save_host,
            ]
        "#;
        let err = check_ipc_registration_drift(api_src, lib_src).expect_err(
            "Must fail when registration uses nested path even if terminal name matches",
        );
        assert!(err.contains("api::nested::save_host"));
        assert!(err.contains("must be exactly 'api::<identifier>'"));
    }

    #[test]
    fn test_drift_detector_synthetic_bare_name_same_name() {
        let api_src = r#"
            #[tauri::command]
            pub fn save_host() {}
        "#;
        let lib_src = r#"
            tauri::generate_handler![
                save_host,
            ]
        "#;
        let err = check_ipc_registration_drift(api_src, lib_src)
            .expect_err("Must fail when registration uses bare name without api:: prefix");
        assert!(err.contains("save_host"));
        assert!(err.contains("must be exactly 'api::<identifier>'"));
    }

    #[test]
    fn test_drift_detector_synthetic_zero_commands() {
        let api_empty = "// empty api";
        let lib_empty = "tauri::generate_handler![]";
        let err = check_ipc_registration_drift(api_empty, lib_empty)
            .expect_err("Must fail when zero commands are found");
        assert!(err.contains("parsing found 0 commands"));
    }
}
