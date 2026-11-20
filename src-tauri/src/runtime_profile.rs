//! Runtime profile selection and isolation management.
//!
//! Provides explicit opt-in `--isolated-trial <DIR>` profile bootstrap
//! before AppState, default secret store, staging directory, and Tauri window
//! initialization.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const PROFILE_MARKER_FILENAME: &str = ".shellaxon_isolated_trial_profile";
pub const PROFILE_MARKER_MAGIC: &str = "shellaxon-isolated-trial-profile";

/// Status reported to frontend or audit logs about the active runtime profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeProfileStatus {
    pub is_isolated_trial: bool,
    pub profile_dir: Option<String>,
    pub data_dir: Option<String>,
    pub staging_dir: Option<String>,
    pub webview2_dir: Option<String>,
    pub memory_only_credentials: bool,
    #[serde(default)]
    pub ssh_agent_supported: bool,
}

impl RuntimeProfileStatus {
    /// Normal production profile status using default system storage roots and OS keyring.
    pub fn default_production() -> Self {
        Self {
            is_isolated_trial: false,
            profile_dir: None,
            data_dir: Some(
                crate::storage::StorageManager::default_app_data_dir()
                    .to_string_lossy()
                    .to_string(),
            ),
            staging_dir: None,
            webview2_dir: None,
            memory_only_credentials: false,
            ssh_agent_supported: cfg!(windows),
        }
    }
}

/// Metadata stored in the profile marker file for verified restart reuse.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileMarkerPayload {
    pub marker: String,
    pub version: u32,
    pub profile_dir: String,
    pub created_at_utc: String,
}

/// Normalizes an absolute path lexically without resolving symlinks.
///
/// Resolves redundant separators, `.` and `..` components lexically,
/// normalizes Windows drive letters to uppercase, and strictly rejects
/// unsupported device namespaces (e.g. `\\?\`, `\\.\`), UNC network shares,
/// and invalid parent traversals above root.
pub fn normalize_lexically(path: &Path) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err(format!(
            "Trial profile path must be an absolute path, found: '{}'",
            path.display()
        ));
    }

    let path_str = path.to_string_lossy();
    // Reject Windows verbatim, device namespaces, NT paths, or UNC shares
    if path_str.starts_with(r"\\?\")
        || path_str.starts_with(r"\??\")
        || path_str.starts_with(r"\\.\")
        || path_str.starts_with(r"\\")
        || path_str.starts_with("//")
    {
        return Err(format!(
            "Trial profile path cannot use device namespaces, verbatim prefixes, or network shares: '{}'",
            path.display()
        ));
    }

    let mut prefix: Option<PathBuf> = None;
    let mut normalized_parts: Vec<std::ffi::OsString> = Vec::new();

    for comp in path.components() {
        match comp {
            std::path::Component::Prefix(p) => {
                #[cfg(windows)]
                {
                    match p.kind() {
                        std::path::Prefix::Disk(d) => {
                            let drive_char = (d as char).to_ascii_uppercase();
                            prefix = Some(PathBuf::from(format!("{}:\\", drive_char)));
                        }
                        _ => {
                            return Err(format!(
                                "Unsupported filesystem prefix or share type in path: '{}'",
                                path.display()
                            ));
                        }
                    }
                }
                #[cfg(not(windows))]
                {
                    return Err(format!("Unsupported prefix in path: '{}'", path.display()));
                }
            }
            std::path::Component::RootDir => {
                if prefix.is_none() {
                    prefix = Some(PathBuf::from(std::path::MAIN_SEPARATOR.to_string()));
                }
            }
            std::path::Component::CurDir => {
                // Ignore '.'
            }
            std::path::Component::ParentDir => {
                if normalized_parts.pop().is_none() {
                    return Err(format!(
                        "Trial profile path contains invalid parent traversals above root: '{}'",
                        path.display()
                    ));
                }
            }
            std::path::Component::Normal(part) => {
                let part_str = part.to_string_lossy();
                let trimmed = part_str.trim_end_matches([' ', '.']);
                if trimmed.is_empty() {
                    return Err(format!(
                        "Trial profile path contains invalid empty or dot component: '{}'",
                        path.display()
                    ));
                }
                #[cfg(windows)]
                {
                    let upper = trimmed.to_ascii_uppercase();
                    let reserved = [
                        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6",
                        "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6",
                        "LPT7", "LPT8", "LPT9",
                    ];
                    if reserved.contains(&upper.as_str()) {
                        return Err(format!(
                            "Trial profile path contains reserved device name '{}': '{}'",
                            upper,
                            path.display()
                        ));
                    }
                }
                normalized_parts.push(std::ffi::OsString::from(trimmed));
            }
        }
    }

    let mut result =
        prefix.ok_or_else(|| format!("Failed to determine root for path: '{}'", path.display()))?;

    for part in normalized_parts {
        result.push(part);
    }

    Ok(result)
}

/// Returns true if `target` is equal to or a subpath of `base`, evaluated component-by-component.
/// On Windows, component comparisons are case-insensitive.
pub fn is_same_or_descendant(target: &Path, base: &Path) -> bool {
    let target_comps: Vec<_> = target.components().collect();
    let base_comps: Vec<_> = base.components().collect();

    if target_comps.len() < base_comps.len() {
        return false;
    }

    for (t, b) in target_comps.iter().zip(base_comps.iter()) {
        if !components_equal(t, b) {
            return false;
        }
    }

    true
}

fn components_equal(a: &std::path::Component, b: &std::path::Component) -> bool {
    #[cfg(windows)]
    {
        let a_str = a.as_os_str().to_string_lossy().to_ascii_lowercase();
        let b_str = b.as_os_str().to_string_lossy().to_ascii_lowercase();
        a_str == b_str
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

/// An active isolated trial profile with strictly bounded subdirectories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeProfile {
    profile_dir: PathBuf,
    data_dir: PathBuf,
    staging_dir: PathBuf,
    webview2_dir: PathBuf,
}

impl RuntimeProfile {
    /// Initializes and validates an isolated trial profile directory using system defaults.
    pub fn initialize(raw_path: &Path) -> Result<Self, String> {
        Self::initialize_with_policy(raw_path, None, None, &[])
    }

    /// Initializes and validates an isolated trial profile directory with injected forbidden roots policy.
    ///
    /// Must be an absolute path, not a broad/system/user/workspace root, and free of symlinks
    /// and reparse points across all existing ancestors and child elements.
    pub fn initialize_with_policy(
        raw_path: &Path,
        custom_default_appdata: Option<&Path>,
        custom_workspace_root: Option<&Path>,
        extra_forbidden: &[&Path],
    ) -> Result<Self, String> {
        // Lexically normalize path before any IO or side-effects
        let profile_dir = normalize_lexically(raw_path)?;

        // Check for broad, system, user, or workspace roots using component semantics
        validate_not_forbidden_root_with_policy(
            &profile_dir,
            custom_default_appdata,
            custom_workspace_root,
            extra_forbidden,
        )?;

        // Inspect all existing ancestors for symlinks or reparse points
        check_path_and_ancestors_for_links(&profile_dir)?;

        let marker_path = profile_dir.join(PROFILE_MARKER_FILENAME);
        let data_dir = profile_dir.join("data");
        let staging_dir = profile_dir.join("staging");
        let webview2_dir = profile_dir.join("webview2");

        if profile_dir.exists() {
            // Path exists: check that it is a directory and not a symlink/reparse point
            if !profile_dir.is_dir() {
                return Err(format!(
                    "Trial profile path exists but is not a directory: '{}'",
                    profile_dir.display()
                ));
            }

            if is_reparse_point_or_link(&profile_dir)
                .map_err(|e| format!("Failed reading trial profile directory metadata: {}", e))?
            {
                return Err(format!(
                    "Trial profile directory itself is a symlink or reparse point: '{}'",
                    profile_dir.display()
                ));
            }

            // Inspect all existing children for symlinks or reparse points
            check_directory_children_for_links(&profile_dir)?;

            // If non-empty, must contain valid application-marked isolated profile marker
            let entries: Vec<_> = std::fs::read_dir(&profile_dir)
                .map_err(|e| format!("Failed reading trial profile directory: {}", e))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("Failed reading trial profile entry: {}", e))?;

            if !entries.is_empty() {
                if !marker_path.exists() {
                    return Err(format!(
                        "Trial profile directory '{}' is not empty and does not contain a verified Shellaxon trial profile marker; choose a fresh, empty leaf directory",
                        profile_dir.display()
                    ));
                }

                // Verify marker content
                let marker_bytes = std::fs::read(&marker_path)
                    .map_err(|e| format!("Failed reading trial profile marker file: {}", e))?;
                let payload: ProfileMarkerPayload = serde_json::from_slice(&marker_bytes)
                    .map_err(|_| "Trial profile marker is corrupted or invalid".to_string())?;

                if payload.marker != PROFILE_MARKER_MAGIC {
                    return Err("Unrecognized trial profile marker signature".to_string());
                }

                if payload.version != 1 {
                    return Err(format!(
                        "Unsupported trial profile marker version: {}",
                        payload.version
                    ));
                }

                // Selected normalized profile identity must match, not a copied foreign marker
                let marker_profile_norm = normalize_lexically(Path::new(&payload.profile_dir))
                    .map_err(|_| "Invalid profile_dir in trial marker".to_string())?;
                if !is_same_or_descendant(&profile_dir, &marker_profile_norm)
                    || !is_same_or_descendant(&marker_profile_norm, &profile_dir)
                {
                    return Err(format!(
                        "Trial profile marker bound to foreign directory '{}', does not match current profile '{}'",
                        payload.profile_dir,
                        profile_dir.display()
                    ));
                }

                // Verify that only expected trial profile contents exist in directory
                for entry in entries {
                    let file_name = entry.file_name();
                    let name_str = file_name.to_string_lossy();
                    if name_str != PROFILE_MARKER_FILENAME
                        && name_str != "data"
                        && name_str != "staging"
                        && name_str != "webview2"
                    {
                        return Err(format!(
                            "Trial profile directory '{}' contains unexpected foreign content '{}'; refusing to adopt foreign contents",
                            profile_dir.display(),
                            name_str
                        ));
                    }
                }
            }
        }

        // Safely create subdirectories (fallible creation; fail closed without default-root fallback)
        std::fs::create_dir_all(&data_dir).map_err(|e| {
            format!(
                "Failed to create trial data directory '{}': {}",
                data_dir.display(),
                e
            )
        })?;
        std::fs::create_dir_all(&staging_dir).map_err(|e| {
            format!(
                "Failed to create trial staging directory '{}': {}",
                staging_dir.display(),
                e
            )
        })?;
        std::fs::create_dir_all(&webview2_dir).map_err(|e| {
            format!(
                "Failed to create trial webview2 directory '{}': {}",
                webview2_dir.display(),
                e
            )
        })?;

        // Write profile marker if not already present
        if !marker_path.exists() {
            let marker = ProfileMarkerPayload {
                marker: PROFILE_MARKER_MAGIC.to_string(),
                version: 1,
                profile_dir: profile_dir.to_string_lossy().to_string(),
                created_at_utc: chrono::Utc::now().to_rfc3339(),
            };
            let marker_json = serde_json::to_string_pretty(&marker)
                .map_err(|e| format!("Failed serializing profile marker: {}", e))?;
            std::fs::write(&marker_path, marker_json)
                .map_err(|e| format!("Failed writing profile marker file: {}", e))?;
        }

        Ok(Self {
            profile_dir,
            data_dir,
            staging_dir,
            webview2_dir,
        })
    }

    pub fn profile_dir(&self) -> &Path {
        &self.profile_dir
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn staging_dir(&self) -> &Path {
        &self.staging_dir
    }

    pub fn webview2_dir(&self) -> &Path {
        &self.webview2_dir
    }

    pub fn status(&self) -> RuntimeProfileStatus {
        RuntimeProfileStatus {
            is_isolated_trial: true,
            profile_dir: Some(self.profile_dir.to_string_lossy().to_string()),
            data_dir: Some(self.data_dir.to_string_lossy().to_string()),
            staging_dir: Some(self.staging_dir.to_string_lossy().to_string()),
            webview2_dir: Some(self.webview2_dir.to_string_lossy().to_string()),
            memory_only_credentials: true,
            ssh_agent_supported: false,
        }
    }
}

/// Outcome of parsing process launch arguments for profile selection.
#[derive(Debug, PartialEq, Eq)]
pub enum ProfileLaunchMode {
    Production,
    IsolatedTrial(RuntimeProfile),
}

/// Parses CLI arguments looking for `--isolated-trial <DIR>`.
///
/// Missing, duplicate, malformed, or empty arguments fail closed with clear errors,
/// never falling back to normal production mode.
pub fn parse_launch_args<I, T>(args: I) -> Result<ProfileLaunchMode, String>
where
    I: IntoIterator<Item = T>,
    T: AsRef<std::ffi::OsStr>,
{
    let args_vec: Vec<std::ffi::OsString> = args
        .into_iter()
        .map(|a| a.as_ref().to_os_string())
        .collect();

    let mut trial_dirs = Vec::new();
    let mut i = 0;
    while i < args_vec.len() {
        let arg = &args_vec[i];
        let arg_str = arg.to_string_lossy();

        if arg_str == "--isolated-trial" {
            if i + 1 >= args_vec.len() {
                return Err("Missing directory argument after '--isolated-trial'".to_string());
            }
            let next_arg = &args_vec[i + 1];
            let next_str = next_arg.to_string_lossy();
            if next_str.starts_with('-') || next_str.trim().is_empty() {
                return Err(
                    "Invalid or missing directory argument for '--isolated-trial'".to_string(),
                );
            }
            trial_dirs.push(PathBuf::from(next_arg));
            i += 2;
            continue;
        } else if let Some(val) = arg_str.strip_prefix("--isolated-trial=") {
            if val.trim().is_empty() {
                return Err(
                    "Invalid empty directory argument in '--isolated-trial=<DIR>'".to_string(),
                );
            }
            trial_dirs.push(PathBuf::from(val));
        } else if arg_str.starts_with("--isolated-trial") {
            return Err(format!("Unrecognized or malformed argument: '{}'", arg_str));
        }
        i += 1;
    }

    if trial_dirs.is_empty() {
        return Ok(ProfileLaunchMode::Production);
    }

    if trial_dirs.len() > 1 {
        return Err("Duplicate '--isolated-trial' flag specified".to_string());
    }

    let profile_path = trial_dirs.pop().unwrap();
    let profile = RuntimeProfile::initialize(&profile_path)?;
    Ok(ProfileLaunchMode::IsolatedTrial(profile))
}

/// Applies isolated trial configuration to a Tauri window config before construction.
///
/// Ensures the explicit webview2 directory is configured and the window title
/// displays a clear `[Isolated Trial]` marker, while preserving window sizing and options.
pub fn apply_trial_to_window_config(
    window: &mut tauri::utils::config::WindowConfig,
    trial_profile: &RuntimeProfile,
) {
    window.data_directory = Some(trial_profile.webview2_dir().to_path_buf());
    if !window.title.contains("[Isolated Trial]") {
        window.title = format!("{} [Isolated Trial]", window.title);
    }
    // Prevent default window auto-creation so setup can build it with explicit data directory
    window.create = false;
}

/// Configures all windows in a Tauri context for isolated trial operation.
pub fn configure_trial_window_context<R: tauri::Runtime>(
    context: &mut tauri::Context<R>,
    trial_profile: &RuntimeProfile,
) {
    for window in &mut context.config_mut().app.windows {
        apply_trial_to_window_config(window, trial_profile);
    }
}

/// Checks whether a given path is a symlink or reparse point without following it.
#[cfg(windows)]
pub fn is_reparse_point_or_link(path: &Path) -> Result<bool, std::io::Error> {
    use std::os::windows::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path)?;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    Ok(meta.file_type().is_symlink()
        || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0))
}

#[cfg(not(windows))]
pub fn is_reparse_point_or_link(path: &Path) -> Result<bool, std::io::Error> {
    let meta = std::fs::symlink_metadata(path)?;
    Ok(meta.file_type().is_symlink())
}

/// Inspects the given path and all existing ancestor directories for symlinks or reparse points.
pub fn check_path_and_ancestors_for_links(path: &Path) -> Result<(), String> {
    if path.exists() || path.symlink_metadata().is_ok() {
        match is_reparse_point_or_link(path) {
            Ok(true) => {
                return Err(format!(
                    "Path is a symlink or reparse point: '{}'",
                    path.display()
                ));
            }
            Ok(false) => {}
            Err(e) => {
                return Err(format!(
                    "Failed to inspect metadata for '{}': {}",
                    path.display(),
                    e
                ));
            }
        }
    }

    for ancestor in path.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        if ancestor.exists() || ancestor.symlink_metadata().is_ok() {
            match is_reparse_point_or_link(ancestor) {
                Ok(true) => {
                    return Err(format!(
                        "Ancestor path is a symlink or reparse point: '{}'",
                        ancestor.display()
                    ));
                }
                Ok(false) => {}
                Err(e) => {
                    return Err(format!(
                        "Failed to inspect metadata for ancestor '{}': {}",
                        ancestor.display(),
                        e
                    ));
                }
            }
        }
    }

    Ok(())
}

/// Recursively checks all existing children of a directory for symlinks or reparse points.
pub fn check_directory_children_for_links(dir: &Path) -> Result<(), String> {
    if !dir.exists() {
        return Ok(());
    }
    let entries = std::fs::read_dir(dir)
        .map_err(|e| format!("Failed to read directory '{}': {}", dir.display(), e))?;

    for entry in entries {
        let entry = entry.map_err(|e| format!("Failed reading entry: {}", e))?;
        let entry_path = entry.path();
        if is_reparse_point_or_link(&entry_path).map_err(|e| {
            format!(
                "Failed to inspect child metadata for '{}': {}",
                entry_path.display(),
                e
            )
        })? {
            return Err(format!(
                "Directory child is a symlink or reparse point: '{}'",
                entry_path.display()
            ));
        }

        if entry_path.is_dir() {
            check_directory_children_for_links(&entry_path)?;
        }
    }
    Ok(())
}

/// Rejects paths that correspond to drive roots, user homes, standard appdata, or the workspace.
pub fn validate_not_forbidden_root(path: &Path) -> Result<(), String> {
    validate_not_forbidden_root_with_policy(path, None, None, &[])
}

/// Rejects paths that correspond to drive roots, user homes, standard appdata, workspace, or injected forbidden roots.
pub fn validate_not_forbidden_root_with_policy(
    path: &Path,
    default_appdata: Option<&Path>,
    workspace_root: Option<&Path>,
    extra_forbidden: &[&Path],
) -> Result<(), String> {
    let norm_path = normalize_lexically(path)?;

    // Reject filesystem / drive roots (count <= 1 e.g. "C:\" or "/")
    if norm_path.parent().is_none() || norm_path.components().count() <= 1 {
        return Err(format!(
            "Trial profile path cannot be a filesystem root or drive root: '{}'",
            path.display()
        ));
    }

    // Check custom extra forbidden roots first (e.g. synthetic test roots)
    for forbidden in extra_forbidden {
        if let Ok(norm_forbidden) = normalize_lexically(forbidden) {
            if is_same_or_descendant(&norm_path, &norm_forbidden)
                || is_same_or_descendant(&norm_forbidden, &norm_path)
            {
                return Err(format!(
                    "Trial profile path conflicts with forbidden root directory '{}': '{}'",
                    forbidden.display(),
                    path.display()
                ));
            }
        }
    }

    // Check default appdata dir
    let app_data = default_appdata
        .map(|p| p.to_path_buf())
        .unwrap_or_else(crate::storage::StorageManager::default_app_data_dir);
    if let Ok(norm_app_data) = normalize_lexically(&app_data) {
        if is_same_or_descendant(&norm_path, &norm_app_data)
            || is_same_or_descendant(&norm_app_data, &norm_path)
        {
            return Err(
                "Trial profile path cannot equal or contain the default application data directory"
                    .to_string(),
            );
        }
    }

    // Check workspace root if known: broad workspace root cannot equal the workspace root
    // or be an ancestor containing it, but narrow child directories within the workspace
    // are allowed.
    let ws = match workspace_root {
        Some(w) => Some(w.to_path_buf()),
        None => std::env::current_dir().ok(),
    };
    if let Some(ws_path) = ws {
        if let Ok(norm_ws) = normalize_lexically(&ws_path) {
            if is_same_or_descendant(&norm_ws, &norm_path) {
                return Err(
                    "Trial profile path cannot be or contain the project workspace root"
                        .to_string(),
                );
            }
            // Protect workspace internal infrastructure if trial profile is located inside workspace
            for reserved_child in &[".git", "node_modules", "target"] {
                let reserved_path = norm_ws.join(reserved_child);
                if is_same_or_descendant(&norm_path, &reserved_path)
                    || is_same_or_descendant(&reserved_path, &norm_path)
                {
                    return Err(format!(
                        "Trial profile path conflicts with protected workspace directory '{}'",
                        reserved_child
                    ));
                }
            }
        }
    }

    // Check user profiles: broad user roots (USERPROFILE, HOME) cannot equal the user root
    // or be an ancestor containing it, but narrow child directories within user home/profile
    // are permitted.
    for env_var in &["USERPROFILE", "HOME"] {
        if let Ok(val) = std::env::var(env_var) {
            if val.trim().is_empty() {
                continue;
            }
            let user_path = PathBuf::from(val);
            if let Ok(norm_user) = normalize_lexically(&user_path) {
                if is_same_or_descendant(&norm_user, &norm_path) {
                    return Err(format!(
                        "Trial profile path cannot be or contain user home directory from %{}%",
                        env_var
                    ));
                }
            }
        }
    }

    // Protected application data and system directories: cannot equal, contain, or be within.
    for env_var in &[
        "LOCALAPPDATA",
        "APPDATA",
        "SystemRoot",
        "ProgramFiles",
        "ProgramFiles(x86)",
    ] {
        if let Ok(val) = std::env::var(env_var) {
            if val.trim().is_empty() {
                continue;
            }
            let sys_path = PathBuf::from(val);
            if let Ok(norm_sys) = normalize_lexically(&sys_path) {
                if is_same_or_descendant(&norm_path, &norm_sys)
                    || is_same_or_descendant(&norm_sys, &norm_path)
                {
                    return Err(format!(
                        "Trial profile path cannot equal, contain, or be within protected system/appdata directory from %{}%",
                        env_var
                    ));
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get_test_fixture_base() -> PathBuf {
        let env_val = std::env::var("SHELLAXON_TEST_FIXTURES_DIR").map_err(|_| {
            "SHELLAXON_TEST_FIXTURES_DIR environment variable must be explicitly set for native test execution; fallback to historical/OS temp roots is disallowed"
        }).expect("SHELLAXON_TEST_FIXTURES_DIR required");
        let trimmed = env_val.trim();
        if trimmed.is_empty() {
            panic!("SHELLAXON_TEST_FIXTURES_DIR cannot be empty");
        }
        let base_path = PathBuf::from(trimmed);
        if !base_path.is_absolute() {
            panic!(
                "SHELLAXON_TEST_FIXTURES_DIR must be an absolute path: '{}'",
                trimmed
            );
        }
        let normalized = normalize_lexically(&base_path).expect("valid fixture base path");
        let norm_str = normalized.to_string_lossy();
        if norm_str.contains("20261022-01") || norm_str.contains("20261022-02") {
            panic!(
                "SHELLAXON_TEST_FIXTURES_DIR points to historical run fixture: '{}'",
                norm_str
            );
        }
        std::fs::create_dir_all(&normalized).expect("create test fixture base dir");
        normalized
    }

    fn create_test_fixture_dir(prefix: &str) -> PathBuf {
        let base = get_test_fixture_base();
        let unique_name = format!("{}_{}", prefix, uuid::Uuid::new_v4());
        let child_dir = base.join(unique_name);
        std::fs::create_dir_all(&child_dir).expect("create unique per-test child fixture dir");
        child_dir
    }

    fn get_test_fixture_root() -> PathBuf {
        create_test_fixture_dir("fixture")
    }

    #[test]
    fn test_cli_parser_normal_production_default() {
        let no_args: Vec<&str> = vec![];
        let res = parse_launch_args(no_args).expect("default production mode");
        assert_eq!(res, ProfileLaunchMode::Production);

        let other_args = vec!["shellaxon", "--minimized", "--port=22"];
        let res2 = parse_launch_args(other_args).expect("default production mode with other flags");
        assert_eq!(res2, ProfileLaunchMode::Production);
    }

    #[test]
    fn test_cli_parser_missing_value_fails_closed() {
        let args = vec!["shellaxon", "--isolated-trial"];
        let err = parse_launch_args(args).expect_err("must fail on missing directory argument");
        assert!(err.contains("Missing directory argument after '--isolated-trial'"));

        let args2 = vec!["shellaxon", "--isolated-trial", "--another-flag"];
        let err2 = parse_launch_args(args2).expect_err("must fail when followed by flag");
        assert!(err2.contains("Invalid or missing directory argument"));

        let args3 = vec!["shellaxon", "--isolated-trial", "  "];
        let err3 = parse_launch_args(args3).expect_err("must fail on whitespace");
        assert!(err3.contains("Invalid or missing directory argument"));

        let args4 = vec!["shellaxon", "--isolated-trial="];
        let err4 = parse_launch_args(args4).expect_err("must fail on empty assignment");
        assert!(err4.contains("Invalid empty directory argument"));
    }

    #[test]
    fn test_cli_parser_duplicate_flag_fails_closed() {
        let fixture_root = get_test_fixture_root();
        let dir1 = fixture_root.join("p1");
        let dir2 = fixture_root.join("p2");
        let args = vec![
            "shellaxon",
            "--isolated-trial",
            dir1.to_str().unwrap(),
            "--isolated-trial",
            dir2.to_str().unwrap(),
        ];
        let err = parse_launch_args(args).expect_err("must fail on duplicate flag");
        assert!(err.contains("Duplicate '--isolated-trial' flag specified"));
    }

    #[test]
    fn test_cli_parser_malformed_flag_fails_closed() {
        let args = vec!["shellaxon", "--isolated-trial-something"];
        let err = parse_launch_args(args).expect_err("must fail on malformed flag");
        assert!(err.contains("Unrecognized or malformed argument"));
    }

    #[test]
    fn test_profile_relative_path_rejected() {
        let rel_path = Path::new("some/relative/profile/path");
        let err = RuntimeProfile::initialize(rel_path).expect_err("must reject relative path");
        assert!(err.contains("must be an absolute path"));
    }

    #[test]
    fn test_profile_lexical_normalization_and_alias_rejection() {
        let fixture_root = get_test_fixture_root();
        let canonical_base = fixture_root.join("norm_target");

        // Trailing slash normalization
        let with_trailing = format!("{}/", canonical_base.to_str().unwrap());
        let norm1 =
            normalize_lexically(Path::new(&with_trailing)).expect("normalize trailing slash");
        assert_eq!(norm1, canonical_base);

        // Dot components
        let with_dots = format!("{}/./sub/../", canonical_base.to_str().unwrap());
        let norm2 = normalize_lexically(Path::new(&with_dots)).expect("normalize dot components");
        assert_eq!(norm2, canonical_base);

        // Device namespace / verbatim path rejection
        #[cfg(windows)]
        {
            let verbatim = format!(r"\\?\{}", canonical_base.to_str().unwrap());
            let err_verb = normalize_lexically(Path::new(&verbatim)).expect_err("reject verbatim");
            assert!(err_verb.contains("cannot use device namespaces"));

            let unc = r"\\network_server\share\profile";
            let err_unc = normalize_lexically(Path::new(unc)).expect_err("reject UNC");
            assert!(err_unc.contains("cannot use device namespaces"));
        }

        // Parent traversal above root
        #[cfg(windows)]
        {
            let above_root = Path::new(r"C:\..\..\..\forbidden");
            let err_above = normalize_lexically(above_root).expect_err("reject parent above root");
            assert!(err_above.contains("traversals above root"));
        }
    }

    #[test]
    fn test_profile_forbidden_roots_synthetic_policy() {
        let fixture_root = get_test_fixture_root();
        let synth_appdata = fixture_root.join("synthetic_appdata");
        let synth_workspace = fixture_root.join("synthetic_workspace");
        let synth_forbidden = fixture_root.join("synthetic_forbidden");

        // 1. Target exactly equals forbidden root
        let err1 = validate_not_forbidden_root_with_policy(
            &synth_appdata,
            Some(&synth_appdata),
            Some(&synth_workspace),
            &[&synth_forbidden],
        )
        .expect_err("must reject path matching appdata");
        assert!(err1.contains("default application data directory"));

        // 2. Target inside forbidden root
        let sub_forbidden = synth_forbidden.join("leaf_child");
        let err2 = validate_not_forbidden_root_with_policy(
            &sub_forbidden,
            Some(&synth_appdata),
            Some(&synth_workspace),
            &[&synth_forbidden],
        )
        .expect_err("must reject path inside forbidden root");
        assert!(err2.contains("conflicts with forbidden root directory"));

        // 3. Target is ancestor containing forbidden root
        let parent_forbidden = fixture_root.clone();
        let err3 = validate_not_forbidden_root_with_policy(
            &parent_forbidden,
            Some(&synth_appdata),
            Some(&synth_workspace),
            &[&synth_forbidden],
        )
        .expect_err("must reject path that is ancestor of forbidden root");
        assert!(err3.contains("conflicts with forbidden root directory"));

        // 4. Sibling directory with shared prefix must NOT be rejected (path-component semantics)
        let sibling_non_conflict = fixture_root.join("synthetic_forbidden_sibling_allowed");
        let ok = validate_not_forbidden_root_with_policy(
            &sibling_non_conflict,
            Some(&synth_appdata),
            Some(&synth_workspace),
            &[&synth_forbidden],
        );
        assert!(
            ok.is_ok(),
            "component-based validation must not falsely reject siblings sharing prefix"
        );
    }

    #[test]
    fn test_profile_file_instead_of_directory_rejected() {
        let fixture_root = get_test_fixture_root();
        let file_path = fixture_root.join("not_a_directory.txt");
        std::fs::write(&file_path, b"file content").expect("write regular file");

        let err = RuntimeProfile::initialize(&file_path)
            .expect_err("must reject path that is a regular file");
        assert!(err.contains("exists but is not a directory"));
    }

    #[test]
    fn test_valid_isolated_trial_initialization_and_restart_reuse() {
        let fixture_root = get_test_fixture_root();
        let trial_dir = fixture_root.join("trial_profile_leaf");

        // Fresh initialization
        let profile =
            RuntimeProfile::initialize(&trial_dir).expect("valid fresh profile initialization");
        assert_eq!(profile.profile_dir(), trial_dir.as_path());
        assert!(profile.data_dir().exists());
        assert!(profile.staging_dir().exists());
        assert!(profile.webview2_dir().exists());

        let marker_file = trial_dir.join(PROFILE_MARKER_FILENAME);
        assert!(marker_file.exists());
        let marker_content = std::fs::read_to_string(&marker_file).unwrap();
        assert!(marker_content.contains(PROFILE_MARKER_MAGIC));

        let status = profile.status();
        assert!(status.is_isolated_trial);
        assert!(status.memory_only_credentials);
        assert_eq!(
            status.profile_dir,
            Some(trial_dir.to_string_lossy().to_string())
        );
        assert_eq!(
            status.data_dir,
            Some(profile.data_dir().to_string_lossy().to_string())
        );
        assert_eq!(
            status.staging_dir,
            Some(profile.staging_dir().to_string_lossy().to_string())
        );
        assert_eq!(
            status.webview2_dir,
            Some(profile.webview2_dir().to_string_lossy().to_string())
        );

        // Put some valid data into data directory
        let sample_file = profile.data_dir().join("settings.json");
        std::fs::write(&sample_file, b"{\"test\":true}").expect("write trial data");

        // Restart reuse: initializing the same directory again must succeed and preserve valid trial data
        let profile_reuse =
            RuntimeProfile::initialize(&trial_dir).expect("re-opening existing marked profile");
        assert_eq!(profile_reuse, profile);
        assert!(sample_file.exists());
        assert_eq!(std::fs::read(&sample_file).unwrap(), b"{\"test\":true}");
    }

    #[test]
    fn test_profile_foreign_content_or_missing_marker_rejected() {
        let fixture_root = get_test_fixture_root();
        let foreign_dir = fixture_root.join("foreign_non_empty");
        std::fs::create_dir_all(&foreign_dir).unwrap();
        let foreign_file = foreign_dir.join("user_document.docx");
        std::fs::write(&foreign_file, b"secret user document").unwrap();

        // 1. Missing marker in non-empty directory -> rejected
        let err1 = RuntimeProfile::initialize(&foreign_dir)
            .expect_err("must reject non-empty directory lacking marker");
        assert!(err1.contains("does not contain a verified Shellaxon trial profile marker"));
        // User data must be preserved, never deleted on initialization rejection
        assert!(foreign_file.exists());

        // 2. Retry after removing foreign content and creating valid profile
        std::fs::remove_file(&foreign_file).unwrap();
        let retry_profile = RuntimeProfile::initialize(&foreign_dir)
            .expect("retry after cleaning foreign content must succeed");
        assert!(retry_profile.data_dir().exists());
    }

    #[test]
    fn test_profile_invalid_marker_magic_and_version_rejected() {
        let fixture_root = get_test_fixture_root();

        // Invalid magic
        let bad_magic_dir = fixture_root.join("bad_magic_dir");
        std::fs::create_dir_all(&bad_magic_dir).unwrap();
        let marker1 = ProfileMarkerPayload {
            marker: "wrong-magic-signature".to_string(),
            version: 1,
            profile_dir: bad_magic_dir.to_string_lossy().to_string(),
            created_at_utc: chrono::Utc::now().to_rfc3339(),
        };
        std::fs::write(
            bad_magic_dir.join(PROFILE_MARKER_FILENAME),
            serde_json::to_string(&marker1).unwrap(),
        )
        .unwrap();

        let err1 = RuntimeProfile::initialize(&bad_magic_dir)
            .expect_err("must reject invalid magic signature");
        assert!(err1.contains("Unrecognized trial profile marker signature"));

        // Unsupported version
        let bad_ver_dir = fixture_root.join("bad_ver_dir");
        std::fs::create_dir_all(&bad_ver_dir).unwrap();
        let marker2 = ProfileMarkerPayload {
            marker: PROFILE_MARKER_MAGIC.to_string(),
            version: 99,
            profile_dir: bad_ver_dir.to_string_lossy().to_string(),
            created_at_utc: chrono::Utc::now().to_rfc3339(),
        };
        std::fs::write(
            bad_ver_dir.join(PROFILE_MARKER_FILENAME),
            serde_json::to_string(&marker2).unwrap(),
        )
        .unwrap();

        let err2 =
            RuntimeProfile::initialize(&bad_ver_dir).expect_err("must reject unsupported version");
        assert!(err2.contains("Unsupported trial profile marker version"));
    }

    #[test]
    fn test_profile_copied_foreign_marker_rejected() {
        let fixture_root = get_test_fixture_root();
        let dir_target = fixture_root.join("target_profile");
        let dir_foreign = fixture_root.join("other_profile");
        std::fs::create_dir_all(&dir_target).unwrap();

        // Marker claiming to belong to `dir_foreign` placed into `dir_target`
        let foreign_marker = ProfileMarkerPayload {
            marker: PROFILE_MARKER_MAGIC.to_string(),
            version: 1,
            profile_dir: dir_foreign.to_string_lossy().to_string(),
            created_at_utc: chrono::Utc::now().to_rfc3339(),
        };
        std::fs::write(
            dir_target.join(PROFILE_MARKER_FILENAME),
            serde_json::to_string(&foreign_marker).unwrap(),
        )
        .unwrap();

        let err = RuntimeProfile::initialize(&dir_target)
            .expect_err("must reject marker copied from another profile directory");
        assert!(err.contains("bound to foreign directory"));
    }

    #[test]
    fn test_in_memory_secrets_isolation_and_vanishing() {
        use crate::settings::secrets::{InMemorySecretStore, SecretStore};

        let store1 = InMemorySecretStore::new();
        assert_eq!(store1.get_secret("host:alpha:password").unwrap(), None);

        store1
            .set_secret("host:alpha:password", "secret_pass_123")
            .unwrap();
        assert_eq!(
            store1.get_secret("host:alpha:password").unwrap(),
            Some("secret_pass_123".to_string())
        );

        // A second instance (simulating restart or isolated process) has zero residual secrets
        let store2 = InMemorySecretStore::new();
        assert_eq!(store2.get_secret("host:alpha:password").unwrap(), None);
    }

    #[test]
    fn test_window_trial_configuration_applies_correctly() {
        let fixture_root = get_test_fixture_root();
        let trial_dir = fixture_root.join("window_trial_profile");
        let profile = RuntimeProfile::initialize(&trial_dir).unwrap();

        let mut win_config = tauri::utils::config::WindowConfig {
            title: "Shellaxon".to_string(),
            width: 1380.0,
            height: 860.0,
            resizable: true,
            create: true,
            data_directory: None,
            ..Default::default()
        };

        apply_trial_to_window_config(&mut win_config, &profile);

        assert_eq!(
            win_config.data_directory,
            Some(profile.webview2_dir().to_path_buf())
        );
        assert_eq!(win_config.title, "Shellaxon [Isolated Trial]");
        assert!(
            !win_config.create,
            "create flag must be false so setup builds it with explicit data directory"
        );
        assert_eq!(win_config.width, 1380.0);
        assert_eq!(win_config.height, 860.0);
        assert!(win_config.resizable);
    }

    #[test]
    fn test_trial_app_state_staging_and_credential_routing() {
        let fixture_root = get_test_fixture_root();
        let trial_dir = fixture_root.join("app_state_trial_profile");
        let profile = RuntimeProfile::initialize(&trial_dir).unwrap();

        let state = crate::api::AppState::try_for_profile(Some(&profile))
            .expect("AppState::try_for_profile must succeed");

        // Profile status check
        assert!(state.runtime_profile.is_isolated_trial);
        assert!(state.runtime_profile.memory_only_credentials);
        assert_eq!(
            state.runtime_profile.profile_dir,
            Some(trial_dir.to_string_lossy().to_string())
        );

        // Storage root check
        assert_eq!(state.storage.base_dir(), profile.data_dir());

        // Local data inventory routing check
        let inv = crate::api::local_data_inventory_impl(&state);
        assert_eq!(
            inv.data_directory,
            profile.data_dir().to_string_lossy().to_string()
        );
        assert!(!inv.credential_query_failed);

        // Staging directory routing check: actual backend SFTP staging directory must reside in trial staging
        let sftp = state.sessions.sftp();
        let actual_staging = sftp.staging_dir();
        assert!(
            is_same_or_descendant(actual_staging, profile.staging_dir()),
            "SessionManager SFTP staging root '{}' must be rooted in trial staging dir '{}'",
            actual_staging.display(),
            profile.staging_dir().display()
        );

        // Create a staging file via backend tickets store and verify its path is inside trial staging
        let (staging_file_path, _file) = state
            .sessions
            .sftp()
            .tickets()
            .staging()
            .create_staging_file()
            .expect("create_staging_file in trial staging");
        assert!(
            is_same_or_descendant(&staging_file_path, profile.staging_dir()),
            "Ticket staging file path '{}' must reside inside trial staging dir '{}'",
            staging_file_path.display(),
            profile.staging_dir().display()
        );
        let _ = std::fs::remove_file(staging_file_path);

        // Credential routing check: verify secrets reside strictly in memory
        let secret_key = "host:trial-server:password";
        state
            .settings
            .lock()
            .unwrap()
            .secret_store()
            .set_secret(secret_key, "trial_secret_pw")
            .expect("set_secret in trial AppState");

        assert_eq!(
            state
                .settings
                .lock()
                .unwrap()
                .secret_store()
                .get_secret(secret_key)
                .expect("get_secret in trial AppState"),
            Some("trial_secret_pw".to_string())
        );

        // Empty starting state: no demo fixtures seeded
        assert!(state.hosts.lock().unwrap().list().is_empty());
        assert!(state.sessions.list_sessions().is_empty());
    }

    #[test]
    fn test_synthetic_workspace_policy_allows_owned_child_and_rejects_broad_roots() {
        let fixture_root = create_test_fixture_dir("synth_ws_policy");
        let ws_container = fixture_root.join("ws_container");
        let synth_ws = ws_container.join("synthetic_workspace");
        let synth_appdata = fixture_root.join("synthetic_appdata");
        std::fs::create_dir_all(&synth_ws).expect("create synthetic workspace");
        std::fs::create_dir_all(&synth_appdata).expect("create synthetic appdata");

        let child_profile = synth_ws.join("owned_child_trial_profile");

        // 1. Narrow owned child profile below workspace initializes successfully
        let profile = RuntimeProfile::initialize_with_policy(
            &child_profile,
            Some(&synth_appdata),
            Some(&synth_ws),
            &[],
        )
        .expect("narrow owned child below synthetic workspace root must succeed");
        assert_eq!(profile.profile_dir(), child_profile.as_path());
        assert!(profile.data_dir().exists());
        assert!(profile.staging_dir().exists());
        assert!(profile.webview2_dir().exists());
        assert!(child_profile.join(PROFILE_MARKER_FILENAME).exists());

        // 2. Exact broad workspace root must be rejected
        let err_exact_ws = RuntimeProfile::initialize_with_policy(
            &synth_ws,
            Some(&synth_appdata),
            Some(&synth_ws),
            &[],
        )
        .expect_err("exact workspace root must be rejected");
        assert!(
            err_exact_ws.contains("cannot be or contain the project workspace root"),
            "expected workspace root error: {}",
            err_exact_ws
        );

        // 3. Ancestor containing workspace root must be rejected
        let err_ancestor_ws = RuntimeProfile::initialize_with_policy(
            &ws_container,
            Some(&synth_appdata),
            Some(&synth_ws),
            &[],
        )
        .expect_err("ancestor of workspace root must be rejected");
        assert!(
            err_ancestor_ws.contains("cannot be or contain the project workspace root"),
            "expected workspace root error: {}",
            err_ancestor_ws
        );

        // 4. Genuine protected appdata root must be rejected
        let err_appdata = RuntimeProfile::initialize_with_policy(
            &synth_appdata,
            Some(&synth_appdata),
            Some(&synth_ws),
            &[],
        )
        .expect_err("default appdata root must be rejected");
        assert!(
            err_appdata.contains("cannot equal or contain the default application data directory"),
            "expected appdata error: {}",
            err_appdata
        );

        // 5. Child inside genuine protected appdata must be rejected
        let appdata_child = synth_appdata.join("illegal_leaf");
        let err_appdata_child = RuntimeProfile::initialize_with_policy(
            &appdata_child,
            Some(&synth_appdata),
            Some(&synth_ws),
            &[],
        )
        .expect_err("child inside default appdata must be rejected");
        assert!(
            err_appdata_child
                .contains("cannot equal or contain the default application data directory"),
            "expected appdata error: {}",
            err_appdata_child
        );
    }

    #[test]
    #[cfg(windows)]
    fn test_profile_reparse_point_and_link_rejection() {
        let fixture_root = create_test_fixture_dir("reparse_link");
        let target_dir = fixture_root.join("real_target_data");
        std::fs::create_dir_all(&target_dir).expect("create target dir");
        let preserved_file = target_dir.join("preserved_user_data.txt");
        std::fs::write(&preserved_file, b"user data must never be deleted")
            .expect("write preserved file");

        let link_dir = fixture_root.join("junction_link");
        println!(
            "[MANDATORY_JUNCTION_TEST] Creating top-level junction {:?} -> {:?}",
            link_dir, target_dir
        );
        let status = std::process::Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                link_dir.to_str().unwrap(),
                target_dir.to_str().unwrap(),
            ])
            .output()
            .expect("mandatory top mklink process invocation must execute on Windows");

        if !status.status.success() {
            let stderr_str = String::from_utf8_lossy(&status.stderr);
            let stdout_str = String::from_utf8_lossy(&status.stdout);
            panic!(
                "Mandatory Windows junction setup failed (exit {:?}): stdout: '{}', stderr: '{}'",
                status.status.code(),
                stdout_str.trim(),
                stderr_str.trim()
            );
        }

        assert!(
            is_reparse_point_or_link(&link_dir).expect("reading top link metadata"),
            "created junction must be detected as reparse point"
        );

        // 1. Exact trial profile path itself is a junction
        let err1 = RuntimeProfile::initialize(&link_dir)
            .expect_err("must reject profile path that is a junction / reparse point");
        assert!(
            err1.contains("symlink or reparse point"),
            "error message should indicate symlink or reparse point: {}",
            err1
        );
        assert!(
            preserved_file.exists(),
            "target data must be preserved when junction path rejected"
        );

        // 2. Ancestor of trial profile path is a junction
        let child_under_link = link_dir.join("sub_profile");
        let err2 = RuntimeProfile::initialize(&child_under_link)
            .expect_err("must reject profile path whose ancestor is a junction / reparse point");
        assert!(
            err2.contains("Ancestor path is a symlink or reparse point"),
            "error message should indicate ancestor is a reparse point: {}",
            err2
        );
        assert!(
            preserved_file.exists(),
            "target data must be preserved when ancestor junction rejected"
        );
        println!("[MANDATORY_JUNCTION_TEST] Subcase 1 (exact link) and Subcase 2 (ancestor link) passed rejection assertions.");

        // 3. Child inside trial profile path is a junction
        let profile_with_child_link = fixture_root.join("profile_with_child_link");
        std::fs::create_dir_all(&profile_with_child_link).expect("create profile dir");
        let child_junction = profile_with_child_link.join("child_link");
        println!(
            "[MANDATORY_JUNCTION_TEST] Creating child junction {:?} -> {:?}",
            child_junction, target_dir
        );
        let child_status = std::process::Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                child_junction.to_str().unwrap(),
                target_dir.to_str().unwrap(),
            ])
            .output()
            .expect("mandatory child mklink process invocation must execute on Windows");

        if !child_status.status.success() {
            let stderr_str = String::from_utf8_lossy(&child_status.stderr);
            let stdout_str = String::from_utf8_lossy(&child_status.stdout);
            panic!(
                "Mandatory Windows child junction setup failed (exit {:?}): stdout: '{}', stderr: '{}'",
                child_status.status.code(),
                stdout_str.trim(),
                stderr_str.trim()
            );
        }

        assert!(
            is_reparse_point_or_link(&child_junction).expect("reading child link metadata"),
            "created child junction must be detected as reparse point"
        );

        let err3 = RuntimeProfile::initialize(&profile_with_child_link)
            .expect_err("must reject profile path with child junction");
        assert!(
            err3.contains("Directory child is a symlink or reparse point"),
            "error message should indicate child is a reparse point: {}",
            err3
        );
        assert!(
            preserved_file.exists(),
            "target data must be preserved when child junction rejected"
        );
        println!(
            "[MANDATORY_JUNCTION_TEST] Subcase 3 (child junction) passed rejection assertions."
        );

        // Safe cleanup: delete only the exact created links without following link target.
        // Surface unlink failures immediately to retain unsafe fixture rather than broad traversal.
        std::fs::remove_dir(&child_junction)
            .expect("safe unlinking of child junction must succeed");
        assert!(
            !child_junction.exists(),
            "child junction must be absent after unlinking"
        );

        std::fs::remove_dir(&link_dir).expect("safe unlinking of top junction must succeed");
        assert!(
            !link_dir.exists(),
            "top junction must be absent after unlinking"
        );

        // Verify target data is intact and fixture tree is left free of reparse points
        assert!(
            preserved_file.exists(),
            "target data must still exist after junctions unlinked"
        );
        assert_eq!(
            std::fs::read(&preserved_file).expect("reading preserved file"),
            b"user data must never be deleted"
        );
        println!("[MANDATORY_JUNCTION_TEST] Safe unlinking complete; target user data strictly preserved.");
    }

    #[test]
    #[cfg(not(windows))]
    fn test_profile_reparse_point_and_link_rejection() {
        println!("[PLATFORM_SCOPE] Reparse point test is Windows NTFS specific; not applicable on non-Windows");
    }

    #[test]
    fn test_profile_initialization_failure_fails_closed_and_retry_behavior() {
        let fixture_root = create_test_fixture_dir("init_failure_retry");

        // 1. Controlled initialization failure via injected filesystem obstruction
        let obstructed_dir = fixture_root.join("obstructed_profile");
        std::fs::create_dir_all(&obstructed_dir).expect("create obstructed dir");
        // Write valid marker first so marker verification succeeds
        let marker = ProfileMarkerPayload {
            marker: PROFILE_MARKER_MAGIC.to_string(),
            version: 1,
            profile_dir: obstructed_dir.to_string_lossy().to_string(),
            created_at_utc: chrono::Utc::now().to_rfc3339(),
        };
        std::fs::write(
            obstructed_dir.join(PROFILE_MARKER_FILENAME),
            serde_json::to_string(&marker).unwrap(),
        )
        .expect("write valid marker");
        // Place a regular file at 'staging' path so create_dir_all(&staging_dir) fails
        let staging_obstruction = obstructed_dir.join("staging");
        std::fs::write(
            &staging_obstruction,
            b"obstruction file preventing staging directory creation",
        )
        .expect("write obstruction");

        let err_obstructed = RuntimeProfile::initialize(&obstructed_dir)
            .expect_err("initialization must fail when subdirectory creation is obstructed");
        assert!(
            err_obstructed.contains("Failed to create trial staging directory"),
            "error should indicate subdirectory creation failure: {}",
            err_obstructed
        );
        // Verify obstruction content is preserved and no silent fallback occurred
        assert!(staging_obstruction.exists());
        assert_eq!(
            std::fs::read(&staging_obstruction).unwrap(),
            b"obstruction file preventing staging directory creation"
        );

        // 2. Incomplete unmarked directory fail-closed policy
        let incomplete_dir = fixture_root.join("incomplete_unmarked_profile");
        std::fs::create_dir_all(incomplete_dir.join("partial_child")).expect("create partial dir");
        let partial_file = incomplete_dir.join("partial_child").join("partial.bin");
        std::fs::write(&partial_file, b"partial data").expect("write partial file");

        let err_unmarked = RuntimeProfile::initialize(&incomplete_dir)
            .expect_err("must fail closed on non-empty directory lacking valid marker");
        assert!(
            err_unmarked.contains("does not contain a verified Shellaxon trial profile marker"),
            "error should cite missing verified marker: {}",
            err_unmarked
        );
        assert!(
            err_unmarked.contains("choose a fresh, empty leaf directory"),
            "error must provide documented guidance to choose a fresh leaf: {}",
            err_unmarked
        );
        // Contents preserved
        assert!(partial_file.exists());

        // 3. Truthful retry with a fresh leaf directory succeeds completely
        let fresh_retry_leaf = fixture_root.join("fresh_retry_leaf");
        let profile = RuntimeProfile::initialize(&fresh_retry_leaf)
            .expect("retry with a fresh leaf directory must succeed");
        assert_eq!(profile.profile_dir(), fresh_retry_leaf.as_path());
        assert!(profile.data_dir().exists());
        assert!(profile.staging_dir().exists());
        assert!(profile.webview2_dir().exists());
        assert!(fresh_retry_leaf.join(PROFILE_MARKER_FILENAME).exists());
    }

    #[test]
    fn test_runtime_profile_status_capability_mapping() {
        let normal = RuntimeProfileStatus::default_production();
        assert!(!normal.is_isolated_trial);
        assert!(!normal.memory_only_credentials);
        #[cfg(windows)]
        assert!(normal.ssh_agent_supported);
        #[cfg(not(windows))]
        assert_eq!(normal.ssh_agent_supported, false);

        // Test isolated trial status
        let fixture_root = create_test_fixture_dir("trial_status_capability");
        let profile = RuntimeProfile::initialize(&fixture_root).expect("initialize profile");
        let trial_status = profile.status();
        assert!(trial_status.is_isolated_trial);
        assert!(trial_status.memory_only_credentials);
        assert!(!trial_status.ssh_agent_supported);
    }

    #[test]
    fn test_runtime_profile_status_serde_and_legacy_compatibility() {
        // Legacy JSON without sshAgentSupported field defaults to false
        let legacy_json = r#"{"isIsolatedTrial":false,"memoryOnlyCredentials":false}"#;
        let deserialized: RuntimeProfileStatus =
            serde_json::from_str(legacy_json).expect("deserialize legacy json");
        assert!(!deserialized.is_isolated_trial);
        assert!(!deserialized.memory_only_credentials);
        assert!(!deserialized.ssh_agent_supported);

        // Explicit true capability
        let explicit_true_json =
            r#"{"isIsolatedTrial":false,"memoryOnlyCredentials":false,"sshAgentSupported":true}"#;
        let deserialized_true: RuntimeProfileStatus =
            serde_json::from_str(explicit_true_json).expect("deserialize true json");
        assert!(deserialized_true.ssh_agent_supported);

        // Explicit false capability
        let explicit_false_json =
            r#"{"isIsolatedTrial":false,"memoryOnlyCredentials":false,"sshAgentSupported":false}"#;
        let deserialized_false: RuntimeProfileStatus =
            serde_json::from_str(explicit_false_json).expect("deserialize false json");
        assert!(!deserialized_false.ssh_agent_supported);

        // Serializing produces camelCase sshAgentSupported
        let status = RuntimeProfileStatus {
            is_isolated_trial: false,
            profile_dir: None,
            data_dir: None,
            staging_dir: None,
            webview2_dir: None,
            memory_only_credentials: false,
            ssh_agent_supported: true,
        };
        let serialized = serde_json::to_string(&status).expect("serialize status");
        assert!(serialized.contains("\"sshAgentSupported\":true"));
    }
}
