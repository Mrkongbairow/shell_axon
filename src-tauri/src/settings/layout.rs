//! Persisted workspace layout.
//!
//! Why this is its own record
//! --------------------------
//! Panel visibility and sizes are per-user view state, not security policy. Keeping
//! them out of `AppSettings` means a layout write can never touch a setting that
//! governs execution.
//!
//! Every size is clamped in Rust. The UI's drag handles are a convenience; a
//! corrupted or hand-edited file must not be able to produce a zero-width panel
//! that the user cannot recover from.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::session::sftp::canonicalize_remote_path;
use crate::storage::{PersistedEnvelope, StorageManager};

/// File the layout is persisted to.
pub const LAYOUT_FILE: &str = "workspace_layout.json";

/// Bounds for the host list panel, in pixels.
pub const HOST_PANEL_MIN_WIDTH: u32 = 200;
pub const HOST_PANEL_MAX_WIDTH: u32 = 560;
/// Bounds for the AI assistant panel, in pixels.
pub const AI_PANEL_MIN_WIDTH: u32 = 280;
pub const AI_PANEL_MAX_WIDTH: u32 = 720;
/// Bounds for the SFTP panel, in pixels.
pub const SFTP_PANEL_MIN_HEIGHT: u32 = 140;
pub const SFTP_PANEL_MAX_HEIGHT: u32 = 720;

/// Conservative maximum tab count kept in view state.
pub const MAX_OPEN_HOST_TABS: usize = 50;
/// Strict per-ID maximum length in bytes/chars.
pub const MAX_HOST_ID_LENGTH: usize = 64;
/// Conservative maximum last SFTP directory entries kept in view state.
pub const MAX_SFTP_LAST_PATHS: usize = 50;

pub fn is_valid_host_id(id: &str) -> bool {
    let trimmed = id.trim();
    !trimmed.is_empty()
        && trimmed.len() <= MAX_HOST_ID_LENGTH
        && !trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        && trimmed != "__proto__"
        && trimmed != "constructor"
        && trimmed != "prototype"
}

fn default_host_panel_width() -> u32 {
    260
}

fn default_ai_panel_width() -> u32 {
    380
}

fn default_sftp_panel_height() -> u32 {
    240
}

fn default_true() -> bool {
    true
}

/// Visibility default for panels that start collapsed.
///
/// The default workspace is the host list plus the terminal; the AI and SFTP
/// panels are expanded on demand. Used both by `Default` and by the serde
/// fallback so the two definitions of "the default" cannot drift apart.
fn default_false() -> bool {
    false
}

/// Selected tool tab in the workspace SFTP / host-tools panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum HostToolTab {
    #[default]
    Sftp,
    Ports,
    Processes,
    Docker,
    Snippets,
    Tasks,
}

impl HostToolTab {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sftp => "sftp",
            Self::Ports => "ports",
            Self::Processes => "processes",
            Self::Docker => "docker",
            Self::Snippets => "snippets",
            Self::Tasks => "tasks",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim() {
            "ports" => Self::Ports,
            "processes" => Self::Processes,
            "docker" => Self::Docker,
            "snippets" => Self::Snippets,
            "tasks" => Self::Tasks,
            _ => Self::Sftp,
        }
    }
}

fn default_host_tool_tab() -> HostToolTab {
    HostToolTab::Sftp
}

fn deserialize_host_tool_tab<'de, D>(deserializer: D) -> Result<HostToolTab, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val = serde_json::Value::deserialize(deserializer)?;
    match val {
        serde_json::Value::String(s) => Ok(HostToolTab::parse(&s)),
        _ => Ok(HostToolTab::default()),
    }
}

/// Which panels are visible and how large they are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkspaceLayout {
    #[serde(default = "default_true")]
    pub host_panel_visible: bool,
    #[serde(default = "default_false")]
    pub sftp_panel_visible: bool,
    #[serde(default = "default_false")]
    pub ai_panel_visible: bool,
    #[serde(default = "default_true")]
    pub demo_log_visible: bool,

    #[serde(default = "default_host_panel_width")]
    pub host_panel_width: u32,
    #[serde(default = "default_ai_panel_width")]
    pub ai_panel_width: u32,
    #[serde(default = "default_sftp_panel_height")]
    pub sftp_panel_height: u32,

    #[serde(default, alias = "open_host_ids")]
    pub open_host_ids: Vec<String>,
    #[serde(default, alias = "active_host_id")]
    pub active_host_id: Option<String>,

    #[serde(default, alias = "sftp_last_paths")]
    pub sftp_last_paths: BTreeMap<String, String>,

    #[serde(
        default = "default_host_tool_tab",
        deserialize_with = "deserialize_host_tool_tab",
        alias = "host_tool_tab"
    )]
    pub host_tool_tab: HostToolTab,
}

impl Default for WorkspaceLayout {
    fn default() -> Self {
        Self {
            host_panel_visible: true,
            sftp_panel_visible: false,
            ai_panel_visible: false,
            demo_log_visible: true,
            host_panel_width: default_host_panel_width(),
            ai_panel_width: default_ai_panel_width(),
            sftp_panel_height: default_sftp_panel_height(),
            open_host_ids: Vec::new(),
            active_host_id: None,
            sftp_last_paths: BTreeMap::new(),
            host_tool_tab: HostToolTab::Sftp,
        }
    }
}

impl WorkspaceLayout {
    /// Clamps every size into its valid range.
    ///
    /// Returns the layout so callers can use it inline. Clamping rather than
    /// rejecting is deliberate: a layout is cosmetic, and refusing to load it
    /// because one number is out of range would lose the rest of the user's setup.
    pub fn clamped(mut self) -> Self {
        self.host_panel_width = self
            .host_panel_width
            .clamp(HOST_PANEL_MIN_WIDTH, HOST_PANEL_MAX_WIDTH);
        self.ai_panel_width = self
            .ai_panel_width
            .clamp(AI_PANEL_MIN_WIDTH, AI_PANEL_MAX_WIDTH);
        self.sftp_panel_height = self
            .sftp_panel_height
            .clamp(SFTP_PANEL_MIN_HEIGHT, SFTP_PANEL_MAX_HEIGHT);

        let mut seen = std::collections::HashSet::new();
        let mut cleaned_open = Vec::with_capacity(self.open_host_ids.len().min(MAX_OPEN_HOST_TABS));
        for id in self.open_host_ids {
            let trimmed = id.trim();
            if is_valid_host_id(trimmed) {
                let s = trimmed.to_string();
                if seen.insert(s.clone()) {
                    cleaned_open.push(s);
                    if cleaned_open.len() >= MAX_OPEN_HOST_TABS {
                        break;
                    }
                }
            }
        }
        self.open_host_ids = cleaned_open;

        self.active_host_id = self
            .active_host_id
            .as_deref()
            .map(str::trim)
            .filter(|id| is_valid_host_id(id) && self.open_host_ids.iter().any(|open| open == *id))
            .map(str::to_string)
            .or_else(|| self.open_host_ids.first().cloned());

        let mut cleaned_sftp = BTreeMap::new();
        for (host_id, path) in self.sftp_last_paths {
            let trimmed_host = host_id.trim();
            if is_valid_host_id(trimmed_host) {
                if let Ok(canon_path) = canonicalize_remote_path(&path) {
                    if cleaned_sftp.len() < MAX_SFTP_LAST_PATHS
                        || cleaned_sftp.contains_key(trimmed_host)
                    {
                        cleaned_sftp.insert(trimmed_host.to_string(), canon_path);
                    }
                }
            }
        }
        self.sftp_last_paths = cleaned_sftp;

        self
    }

    /// True when at least one panel is visible.
    ///
    /// The UI uses this to avoid a state where every panel is hidden and the
    /// workspace looks broken with no obvious way back.
    pub fn has_any_visible_panel(&self) -> bool {
        self.host_panel_visible
            || self.sftp_panel_visible
            || self.ai_panel_visible
            || self.demo_log_visible
    }
}

#[derive(Debug, Default)]
pub struct LayoutStore {
    layout: WorkspaceLayout,
    storage: Option<StorageManager>,
}

impl LayoutStore {
    pub fn new(storage: Option<StorageManager>) -> Self {
        let mut store = Self {
            layout: WorkspaceLayout::default(),
            storage,
        };
        store.load_from_storage();
        store
    }

    fn load_from_storage(&mut self) {
        let Some(ref storage) = self.storage else {
            return;
        };
        if let Ok(Some(envelope)) = storage.load_envelope::<WorkspaceLayout>(LAYOUT_FILE) {
            self.layout = envelope.payload.clamped();
        }
    }

    pub fn get(&self) -> WorkspaceLayout {
        self.layout.clone()
    }

    /// Persists a layout, clamped into range.
    pub fn save(
        &mut self,
        layout: WorkspaceLayout,
        now_utc: i64,
    ) -> Result<WorkspaceLayout, String> {
        let candidate = layout.clamped();
        if let Some(ref storage) = self.storage {
            let envelope = PersistedEnvelope::new(candidate.clone(), now_utc);
            storage.save_envelope(LAYOUT_FILE, &envelope)?;
        }
        self.layout = candidate;
        Ok(self.layout.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_show_only_hosts_and_terminal_at_sane_sizes() {
        let layout = WorkspaceLayout::default();
        // The default workspace is the host list plus the terminal. The AI and
        // SFTP panels start collapsed and are expanded on demand, so the default
        // visibility is asserted explicitly: a regression that quietly re-enables
        // them would otherwise leave the suite green.
        assert!(
            layout.host_panel_visible,
            "the host list is visible by default"
        );
        assert!(
            !layout.ai_panel_visible,
            "the AI panel starts collapsed by default"
        );
        assert!(
            !layout.sftp_panel_visible,
            "the SFTP panel starts collapsed by default"
        );
        assert_eq!(
            layout.host_tool_tab,
            HostToolTab::Sftp,
            "host_tool_tab defaults to sftp"
        );
        assert!(layout.has_any_visible_panel());
        assert_eq!(
            layout,
            layout.clone().clamped(),
            "defaults must already be in range"
        );
    }

    #[test]
    fn a_layout_file_missing_visibility_fields_falls_back_to_the_default() {
        // A hand-edited or older layout file may omit the visibility flags. The
        // serde fallback must agree with `Default` — hosts visible, AI and SFTP
        // collapsed — or the two definitions of "the default" could drift apart.
        let layout: WorkspaceLayout =
            serde_json::from_str(r#"{"hostPanelVisible": true}"#).expect("deserialize");
        assert!(layout.host_panel_visible);
        assert!(
            !layout.ai_panel_visible,
            "a missing aiPanelVisible must fall back to collapsed"
        );
        assert!(
            !layout.sftp_panel_visible,
            "a missing sftpPanelVisible must fall back to collapsed"
        );
        assert_eq!(
            layout.host_tool_tab,
            HostToolTab::Sftp,
            "missing hostToolTab must fall back to sftp"
        );
    }

    #[test]
    fn host_tool_tab_deserializes_all_six_variants_and_aliases_preserving_layout() {
        let cases = [
            ("sftp", HostToolTab::Sftp),
            ("ports", HostToolTab::Ports),
            ("processes", HostToolTab::Processes),
            ("docker", HostToolTab::Docker),
            ("snippets", HostToolTab::Snippets),
            ("tasks", HostToolTab::Tasks),
        ];

        for (str_val, expected) in cases {
            // camelCase test
            let camel_json = format!(
                r#"{{"hostToolTab": "{}", "hostPanelWidth": 310, "openHostIds": ["node-1"]}}"#,
                str_val
            );
            let parsed: WorkspaceLayout =
                serde_json::from_str(&camel_json).expect("deserialize camelCase hostToolTab");
            assert_eq!(parsed.host_tool_tab, expected);
            assert_eq!(parsed.host_panel_width, 310);
            assert_eq!(parsed.open_host_ids, vec!["node-1"]);

            // snake_case alias test
            let snake_json = format!(
                r#"{{"host_tool_tab": "{}", "hostPanelWidth": 310, "openHostIds": ["node-1"]}}"#,
                str_val
            );
            let parsed_snake: WorkspaceLayout =
                serde_json::from_str(&snake_json).expect("deserialize snake_case host_tool_tab");
            assert_eq!(parsed_snake.host_tool_tab, expected);
            assert_eq!(parsed_snake.host_panel_width, 310);
            assert_eq!(parsed_snake.open_host_ids, vec!["node-1"]);
        }
    }

    #[test]
    fn host_tool_tab_invalid_empty_wrong_type_or_missing_falls_back_to_sftp_without_rejecting_layout(
    ) {
        let invalid_samples = [
            r#"{"hostToolTab": "unknown_tool", "hostPanelWidth": 330}"#,
            r#"{"hostToolTab": "", "hostPanelWidth": 330}"#,
            r#"{"hostToolTab": "  ", "hostPanelWidth": 330}"#,
            r#"{"hostToolTab": 12345, "hostPanelWidth": 330}"#,
            r#"{"hostToolTab": true, "hostPanelWidth": 330}"#,
            r#"{"hostToolTab": false, "hostPanelWidth": 330}"#,
            r#"{"hostToolTab": ["ports"], "hostPanelWidth": 330}"#,
            r#"{"hostToolTab": {"name": "docker"}, "hostPanelWidth": 330}"#,
            r#"{"hostToolTab": null, "hostPanelWidth": 330}"#,
            r#"{"host_tool_tab": 999, "hostPanelWidth": 330}"#,
            r#"{"hostPanelWidth": 330}"#, // missing completely
        ];

        for json in invalid_samples {
            let parsed: WorkspaceLayout = serde_json::from_str(json)
                .expect("must not reject valid layout with invalid hostToolTab");
            assert_eq!(
                parsed.host_tool_tab,
                HostToolTab::Sftp,
                "invalid sample should fall back to Sftp: {}",
                json
            );
            assert_eq!(
                parsed.host_panel_width, 330,
                "unrelated layout fields must be preserved: {}",
                json
            );
        }
    }

    #[test]
    fn host_tool_tab_serialization_is_camel_case_without_duplicates() {
        let layout = WorkspaceLayout {
            host_tool_tab: HostToolTab::Docker,
            ..WorkspaceLayout::default()
        };
        let serialized = serde_json::to_string(&layout).expect("serialize");
        assert!(
            serialized.contains(r#""hostToolTab":"docker""#),
            "must serialize as camelCase hostToolTab: {}",
            serialized
        );
        assert!(
            !serialized.contains("host_tool_tab"),
            "must not contain duplicate snake_case field: {}",
            serialized
        );
    }

    #[test]
    fn host_tool_tab_persistence_across_layout_store_restart() {
        let fixture = TestFixtureGuard::new("host_tool_tab_persist");
        let temp_dir = fixture.path();
        let storage = StorageManager::new(temp_dir);

        {
            let mut store = LayoutStore::new(Some(storage.clone()));
            let saved = store
                .save(
                    WorkspaceLayout {
                        host_tool_tab: HostToolTab::Snippets,
                        ..WorkspaceLayout::default()
                    },
                    100,
                )
                .expect("save layout with non-sftp host_tool_tab");
            assert_eq!(saved.host_tool_tab, HostToolTab::Snippets);
        }

        let reopened = LayoutStore::new(Some(storage));
        assert_eq!(reopened.get().host_tool_tab, HostToolTab::Snippets);
    }

    #[test]
    fn out_of_range_sizes_are_clamped_not_rejected() {
        let tiny = WorkspaceLayout {
            host_panel_width: 1,
            ai_panel_width: 0,
            sftp_panel_height: 1,
            ..WorkspaceLayout::default()
        }
        .clamped();
        assert_eq!(tiny.host_panel_width, HOST_PANEL_MIN_WIDTH);
        assert_eq!(tiny.ai_panel_width, AI_PANEL_MIN_WIDTH);
        assert_eq!(tiny.sftp_panel_height, SFTP_PANEL_MIN_HEIGHT);

        let huge = WorkspaceLayout {
            host_panel_width: u32::MAX,
            ai_panel_width: u32::MAX,
            sftp_panel_height: u32::MAX,
            ..WorkspaceLayout::default()
        }
        .clamped();
        assert_eq!(huge.host_panel_width, HOST_PANEL_MAX_WIDTH);
        assert_eq!(huge.ai_panel_width, AI_PANEL_MAX_WIDTH);
        assert_eq!(huge.sftp_panel_height, SFTP_PANEL_MAX_HEIGHT);
    }

    #[test]
    fn a_layout_with_no_visible_panel_is_representable_but_detectable() {
        // The user may legitimately hide everything; the flag lets the UI offer a
        // way back instead of leaving an apparently broken screen.
        let hidden = WorkspaceLayout {
            host_panel_visible: false,
            sftp_panel_visible: false,
            ai_panel_visible: false,
            demo_log_visible: false,
            ..WorkspaceLayout::default()
        };
        assert!(!hidden.has_any_visible_panel());
    }

    #[test]
    fn layout_persists_across_a_store_restart() {
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_layout_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);

        {
            let mut store = LayoutStore::new(Some(storage.clone()));
            store
                .save(
                    WorkspaceLayout {
                        ai_panel_visible: false,
                        host_panel_width: 320,
                        ..WorkspaceLayout::default()
                    },
                    10,
                )
                .expect("save layout");
        }

        let reopened = LayoutStore::new(Some(storage));
        let layout = reopened.get();
        assert!(!layout.ai_panel_visible);
        assert_eq!(layout.host_panel_width, 320);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn a_corrupt_size_on_disk_is_clamped_on_load() {
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_layout_bad_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);

        storage
            .save_envelope(
                LAYOUT_FILE,
                &PersistedEnvelope::new(
                    WorkspaceLayout {
                        host_panel_width: 5,
                        ..WorkspaceLayout::default()
                    },
                    1,
                ),
            )
            .expect("seed");

        let store = LayoutStore::new(Some(storage));
        assert_eq!(store.get().host_panel_width, HOST_PANEL_MIN_WIDTH);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn old_layout_migration_and_defaults() {
        let legacy_json = r#"{
            "hostPanelVisible": true,
            "sftpPanelVisible": false,
            "aiPanelVisible": false,
            "demoLogVisible": true,
            "hostPanelWidth": 260,
            "aiPanelWidth": 380,
            "sftpPanelHeight": 240
        }"#;

        let migrated: WorkspaceLayout =
            serde_json::from_str(legacy_json).expect("deserialize old layout");
        assert_eq!(migrated.open_host_ids, Vec::<String>::new());
        assert_eq!(migrated.active_host_id, None);
        assert_eq!(migrated.host_panel_width, 260);

        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_layout_old_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);

        storage
            .save_envelope(LAYOUT_FILE, &PersistedEnvelope::new(migrated, 1))
            .expect("seed old layout envelope");

        let store = LayoutStore::new(Some(storage));
        let loaded = store.get();
        assert!(loaded.open_host_ids.is_empty());
        assert_eq!(loaded.active_host_id, None);
        assert_eq!(loaded.host_panel_width, 260);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn save_reload_preserving_order_and_active_id() {
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_layout_tabs_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);

        {
            let mut store = LayoutStore::new(Some(storage.clone()));
            let saved = store
                .save(
                    WorkspaceLayout {
                        open_host_ids: vec![
                            "host-bravo".to_string(),
                            "host-alpha".to_string(),
                            "host-charlie".to_string(),
                        ],
                        active_host_id: Some("host-alpha".to_string()),
                        ..WorkspaceLayout::default()
                    },
                    42,
                )
                .expect("save layout");
            assert_eq!(
                saved.open_host_ids,
                vec!["host-bravo", "host-alpha", "host-charlie"]
            );
            assert_eq!(saved.active_host_id, Some("host-alpha".to_string()));
        }

        let reopened = LayoutStore::new(Some(storage));
        let layout = reopened.get();
        assert_eq!(
            layout.open_host_ids,
            vec!["host-bravo", "host-alpha", "host-charlie"]
        );
        assert_eq!(layout.active_host_id, Some("host-alpha".to_string()));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn duplicate_stale_oversized_input_normalization() {
        let oversized_id = "x".repeat(65);
        let max_len_id = "y".repeat(64);

        let mut many_ids = Vec::new();
        for i in 0..70 {
            many_ids.push(format!("host-tab-{i:02}"));
        }

        let dirty = WorkspaceLayout {
            open_host_ids: vec![
                "  h1  ".to_string(),
                "".to_string(),
                "   ".to_string(),
                "h2".to_string(),
                "h1".to_string(),
                oversized_id,
                max_len_id.clone(),
                "invalid id with spaces".to_string(),
                "invalid\nid".to_string(),
                "h3".to_string(),
                "h2".to_string(),
            ],
            active_host_id: Some("h2".to_string()),
            ..WorkspaceLayout::default()
        }
        .clamped();

        assert_eq!(dirty.open_host_ids, vec!["h1", "h2", &max_len_id, "h3"]);
        assert_eq!(dirty.active_host_id, Some("h2".to_string()));

        let stale_active = WorkspaceLayout {
            open_host_ids: vec!["h1".to_string(), "h2".to_string()],
            active_host_id: Some("nonexistent-or-stale".to_string()),
            ..WorkspaceLayout::default()
        }
        .clamped();
        assert_eq!(stale_active.active_host_id, Some("h1".to_string()));

        let empty_tabs = WorkspaceLayout {
            open_host_ids: vec![],
            active_host_id: Some("h1".to_string()),
            ..WorkspaceLayout::default()
        }
        .clamped();
        assert_eq!(empty_tabs.active_host_id, None);

        let capped = WorkspaceLayout {
            open_host_ids: many_ids,
            active_host_id: None,
            ..WorkspaceLayout::default()
        }
        .clamped();
        assert_eq!(capped.open_host_ids.len(), MAX_OPEN_HOST_TABS);
        assert_eq!(capped.open_host_ids[0], "host-tab-00");
        assert_eq!(capped.open_host_ids[49], "host-tab-49");
        assert_eq!(capped.active_host_id, Some("host-tab-00".to_string()));

        let snake_json = r#"{
            "open_host_ids": ["node-1", "node-2"],
            "active_host_id": "node-2"
        }"#;
        let parsed: WorkspaceLayout =
            serde_json::from_str(snake_json).expect("deserialize snake_case");
        assert_eq!(parsed.open_host_ids, vec!["node-1", "node-2"]);
        assert_eq!(parsed.active_host_id, Some("node-2".to_string()));
    }

    #[test]
    fn sftp_last_paths_legacy_migration_and_defaults() {
        let legacy_json = r#"{
            "hostPanelVisible": true,
            "sftpPanelVisible": false,
            "aiPanelVisible": false,
            "demoLogVisible": true,
            "hostPanelWidth": 260,
            "aiPanelWidth": 380,
            "sftpPanelHeight": 240,
            "openHostIds": ["h1"],
            "activeHostId": "h1"
        }"#;
        let migrated: WorkspaceLayout =
            serde_json::from_str(legacy_json).expect("deserialize layout without sftp_last_paths");
        assert!(migrated.sftp_last_paths.is_empty());

        let temp_dir = std::env::temp_dir().join(format!(
            "shellaxon_layout_sftp_old_{}",
            uuid::Uuid::new_v4()
        ));
        let storage = StorageManager::new(&temp_dir);

        storage
            .save_envelope(LAYOUT_FILE, &PersistedEnvelope::new(migrated, 1))
            .expect("seed old layout envelope");

        let store = LayoutStore::new(Some(storage));
        let loaded = store.get();
        assert!(loaded.sftp_last_paths.is_empty());

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn sftp_last_paths_camel_and_snake_case_deserialization() {
        let camel_json = r#"{
            "sftpLastPaths": {
                "host-1": "/var/log",
                "host-2": "/home/admin"
            }
        }"#;
        let parsed_camel: WorkspaceLayout =
            serde_json::from_str(camel_json).expect("deserialize camelCase sftpLastPaths");
        assert_eq!(
            parsed_camel.sftp_last_paths.get("host-1"),
            Some(&"/var/log".to_string())
        );
        assert_eq!(
            parsed_camel.sftp_last_paths.get("host-2"),
            Some(&"/home/admin".to_string())
        );

        let snake_json = r#"{
            "sftp_last_paths": {
                "host-alpha": "/srv/data",
                "host-beta": "/etc/nginx"
            }
        }"#;
        let parsed_snake: WorkspaceLayout =
            serde_json::from_str(snake_json).expect("deserialize snake_case sftp_last_paths");
        assert_eq!(
            parsed_snake.sftp_last_paths.get("host-alpha"),
            Some(&"/srv/data".to_string())
        );
        assert_eq!(
            parsed_snake.sftp_last_paths.get("host-beta"),
            Some(&"/etc/nginx".to_string())
        );
    }

    #[test]
    fn sftp_last_paths_validation_normalization_and_capping() {
        let mut raw_map = BTreeMap::new();

        // Valid paths to collapse
        raw_map.insert("h-valid-1".to_string(), "///var//log/./nginx//".to_string());
        raw_map.insert("  h-valid-2  ".to_string(), "/home/user".to_string());
        raw_map.insert("h-root".to_string(), "///".to_string());

        // Invalid host IDs (should be dropped)
        raw_map.insert("".to_string(), "/valid/path".to_string());
        raw_map.insert("   ".to_string(), "/valid/path".to_string());
        raw_map.insert(
            "invalid id with spaces".to_string(),
            "/valid/path".to_string(),
        );
        raw_map.insert("bad\nhost".to_string(), "/valid/path".to_string());
        raw_map.insert("x".repeat(65), "/valid/path".to_string());
        raw_map.insert("__proto__".to_string(), "/valid/path".to_string());
        raw_map.insert("constructor".to_string(), "/valid/path".to_string());
        raw_map.insert("prototype".to_string(), "/valid/path".to_string());

        // Invalid paths (should be dropped, never repaired)
        raw_map.insert("h-bad-rel".to_string(), "var/log".to_string());
        raw_map.insert("h-bad-empty".to_string(), "".to_string());
        raw_map.insert("h-bad-ws".to_string(), " /var/log ".to_string());
        raw_map.insert(
            "h-bad-traversal".to_string(),
            "/var/www/../etc/passwd".to_string(),
        );
        raw_map.insert("h-bad-backslash".to_string(), "/var\\log".to_string());
        raw_map.insert("h-bad-nul".to_string(), "/var/\0/app".to_string());
        raw_map.insert("h-bad-ctrl".to_string(), "/var/\n/app".to_string());
        raw_map.insert("h-bad-huge".to_string(), format!("/{}", "a".repeat(4097)));

        let clamped = WorkspaceLayout {
            sftp_last_paths: raw_map,
            ..WorkspaceLayout::default()
        }
        .clamped();

        assert_eq!(clamped.sftp_last_paths.len(), 3);
        assert_eq!(
            clamped.sftp_last_paths.get("h-valid-1"),
            Some(&"/var/log/nginx".to_string())
        );
        assert_eq!(
            clamped.sftp_last_paths.get("h-valid-2"),
            Some(&"/home/user".to_string())
        );
        assert_eq!(
            clamped.sftp_last_paths.get("h-root"),
            Some(&"/".to_string())
        );

        // Capping test: 60 valid entries capped to MAX_SFTP_LAST_PATHS (50)
        let mut many_map = BTreeMap::new();
        for i in 0..60 {
            many_map.insert(format!("host-{i:03}"), format!("/path/{i:03}"));
        }
        let capped = WorkspaceLayout {
            sftp_last_paths: many_map,
            ..WorkspaceLayout::default()
        }
        .clamped();

        assert_eq!(capped.sftp_last_paths.len(), MAX_SFTP_LAST_PATHS);
        assert_eq!(
            capped.sftp_last_paths.get("host-000"),
            Some(&"/path/000".to_string())
        );
        assert_eq!(
            capped.sftp_last_paths.get("host-049"),
            Some(&"/path/049".to_string())
        );
        assert_eq!(capped.sftp_last_paths.get("host-050"), None);

        // Deterministic ordering: keys are sorted ascending
        let keys: Vec<_> = capped.sftp_last_paths.keys().cloned().collect();
        let mut sorted_keys = keys.clone();
        sorted_keys.sort();
        assert_eq!(keys, sorted_keys);
    }

    #[test]
    fn sftp_last_paths_persistence_across_layout_store_restart() {
        let temp_dir = std::env::temp_dir().join(format!(
            "shellaxon_layout_sftp_persist_{}",
            uuid::Uuid::new_v4()
        ));
        let storage = StorageManager::new(&temp_dir);

        let mut initial_paths = BTreeMap::new();
        initial_paths.insert(
            "host-omega".to_string(),
            "///opt//app/./config//".to_string(),
        );
        initial_paths.insert("host-alpha".to_string(), "/etc/nginx".to_string());

        {
            let mut store = LayoutStore::new(Some(storage.clone()));
            let saved = store
                .save(
                    WorkspaceLayout {
                        sftp_last_paths: initial_paths,
                        ..WorkspaceLayout::default()
                    },
                    100,
                )
                .expect("save layout");
            assert_eq!(
                saved.sftp_last_paths.get("host-omega"),
                Some(&"/opt/app/config".to_string())
            );
            assert_eq!(
                saved.sftp_last_paths.get("host-alpha"),
                Some(&"/etc/nginx".to_string())
            );
        }

        let reopened = LayoutStore::new(Some(storage));
        let layout = reopened.get();
        assert_eq!(layout.sftp_last_paths.len(), 2);
        assert_eq!(
            layout.sftp_last_paths.get("host-alpha"),
            Some(&"/etc/nginx".to_string())
        );
        assert_eq!(
            layout.sftp_last_paths.get("host-omega"),
            Some(&"/opt/app/config".to_string())
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    struct TestFixtureGuard {
        dir: std::path::PathBuf,
    }

    impl TestFixtureGuard {
        fn new(name: &str) -> Self {
            let base = if let Ok(custom) = std::env::var("SHELLAXON_TEST_FIXTURES_DIR") {
                let trimmed = custom.trim();
                if !trimmed.is_empty() {
                    let path = std::path::PathBuf::from(trimmed);
                    std::fs::create_dir_all(&path)
                        .expect("failed to create custom test fixtures root");
                    path
                } else {
                    std::env::temp_dir()
                }
            } else {
                std::env::temp_dir()
            };
            let dir = base.join(format!("layout_test_{}_{}", name, uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).expect("failed to create test fixture directory");
            Self { dir }
        }

        fn path(&self) -> &std::path::Path {
            &self.dir
        }
    }

    impl Drop for TestFixtureGuard {
        fn drop(&mut self) {
            if self.dir.is_dir() {
                let _ = std::fs::remove_dir_all(&self.dir);
            }
        }
    }

    #[test]
    fn no_storage_save_succeeds_and_clamps_in_memory() {
        let mut store = LayoutStore::new(None);
        assert_eq!(store.get(), WorkspaceLayout::default());

        let unconstrained = WorkspaceLayout {
            host_panel_width: 50,
            ai_panel_width: 1000,
            sftp_panel_height: 50,
            host_panel_visible: false,
            ai_panel_visible: true,
            sftp_panel_visible: false,
            demo_log_visible: false,
            open_host_ids: vec!["in-memory-host".to_string()],
            active_host_id: Some("in-memory-host".to_string()),
            sftp_last_paths: BTreeMap::new(),
            ..WorkspaceLayout::default()
        };

        let res = store.save(unconstrained, 10);
        assert!(res.is_ok(), "in-memory save with storage=None must succeed");
        let saved = res.unwrap();
        assert_eq!(saved.host_panel_width, HOST_PANEL_MIN_WIDTH);
        assert_eq!(saved.ai_panel_width, AI_PANEL_MAX_WIDTH);
        assert_eq!(saved.sftp_panel_height, SFTP_PANEL_MIN_HEIGHT);
        assert_eq!(saved.open_host_ids, vec!["in-memory-host".to_string()]);
        assert_eq!(saved.active_host_id, Some("in-memory-host".to_string()));
        assert_eq!(store.get(), saved);
    }

    #[test]
    fn successful_disk_save_clamps_persists_and_reloads() {
        let fixture = TestFixtureGuard::new("disk_save_ok");
        let temp_dir = fixture.path();
        let storage = StorageManager::new(temp_dir);

        let mut store = LayoutStore::new(Some(storage.clone()));
        assert_eq!(store.get(), WorkspaceLayout::default());

        let candidate = WorkspaceLayout {
            host_panel_width: 330,
            ai_panel_width: 420,
            sftp_panel_height: 260,
            host_panel_visible: true,
            ai_panel_visible: false,
            sftp_panel_visible: true,
            demo_log_visible: true,
            open_host_ids: vec!["host-alpha".to_string(), "host-beta".to_string()],
            active_host_id: Some("host-alpha".to_string()),
            sftp_last_paths: BTreeMap::new(),
            ..WorkspaceLayout::default()
        };

        let res = store.save(candidate.clone(), 100);
        assert!(res.is_ok(), "successful disk save must return Ok");
        let saved = res.unwrap();
        assert_eq!(saved.host_panel_width, 330);
        assert_eq!(store.get(), saved);

        let target_file = temp_dir.join(LAYOUT_FILE);
        assert!(
            target_file.exists(),
            "target layout file must exist on disk"
        );

        let reopened = LayoutStore::new(Some(storage));
        assert_eq!(
            reopened.get(),
            saved,
            "reopened store must load persisted layout"
        );
    }

    #[test]
    fn forced_write_failure_preserves_confirmed_state_and_stored_bytes_and_retries() {
        let fixture = TestFixtureGuard::new("write_fail");
        let temp_dir = fixture.path();
        let storage = StorageManager::new(temp_dir);

        let mut store = LayoutStore::new(Some(storage.clone()));

        // 1. Establish an initial valid confirmed layout on disk.
        let initial_layout = WorkspaceLayout {
            host_panel_width: 300,
            ai_panel_width: 380,
            sftp_panel_height: 240,
            open_host_ids: vec!["prior-host".to_string()],
            active_host_id: Some("prior-host".to_string()),
            ..WorkspaceLayout::default()
        };
        let confirmed = store
            .save(initial_layout, 100)
            .expect("initial save must succeed");
        assert_eq!(store.get(), confirmed);

        let target_file = temp_dir.join(LAYOUT_FILE);
        assert!(target_file.exists());
        let prior_bytes = std::fs::read(&target_file).expect("read prior stored bytes");
        assert!(!prior_bytes.is_empty());

        // 2. Force write failure by blocking the temporary file path.
        // In StorageManager::save_envelope, tmp_path is LAYOUT_FILE.tmp.
        let tmp_path = temp_dir.join(format!("{}.tmp", LAYOUT_FILE));
        std::fs::create_dir_all(&tmp_path).expect("create blocking tmp directory");

        let failing_candidate = WorkspaceLayout {
            host_panel_width: 450,
            ai_panel_width: 500,
            sftp_panel_height: 300,
            open_host_ids: vec!["unpersisted-host".to_string()],
            active_host_id: Some("unpersisted-host".to_string()),
            ..WorkspaceLayout::default()
        };

        let err_res = store.save(failing_candidate.clone(), 200);
        assert!(
            err_res.is_err(),
            "save must return Err on temporary file write failure"
        );
        let err_msg = err_res.err().unwrap();
        assert!(
            err_msg.contains("Failed to create temporary file"),
            "error message must describe temporary file failure, got: {}",
            err_msg
        );

        // 3. Verify previous confirmed in-memory state is preserved.
        assert_eq!(
            store.get(),
            confirmed,
            "in-memory confirmed layout must NOT advance when persistence fails"
        );
        assert_eq!(store.get().host_panel_width, 300);
        assert_eq!(store.get().open_host_ids, vec!["prior-host".to_string()]);

        // 4. Verify prior stored bytes on disk remain valid and untouched.
        let bytes_after_failure =
            std::fs::read(&target_file).expect("read stored bytes after failure");
        assert_eq!(
            bytes_after_failure, prior_bytes,
            "stored bytes on disk must remain unchanged when write fails"
        );

        // 5. Restore writability by removing the blocking tmp directory.
        std::fs::remove_dir(&tmp_path).expect("remove blocking tmp directory");

        // 6. Retry succeeds, clamps normally, and updates in-memory and disk state.
        let retry_candidate = WorkspaceLayout {
            host_panel_width: 1000, // tests clamping on retry (should clamp to HOST_PANEL_MAX_WIDTH)
            ..failing_candidate
        };
        let retried = store
            .save(retry_candidate, 300)
            .expect("retry must succeed once writability is restored");
        assert_eq!(retried.host_panel_width, HOST_PANEL_MAX_WIDTH);
        assert_eq!(retried.open_host_ids, vec!["unpersisted-host".to_string()]);
        assert_eq!(store.get(), retried);

        // 7. Verify new state is re-readable across a reopened store.
        let reopened = LayoutStore::new(Some(storage));
        assert_eq!(reopened.get(), retried);
    }

    #[test]
    #[cfg(windows)]
    fn windows_sharing_lock_forced_replace_failure_preserves_confirmed_state_and_stored_bytes_and_retries(
    ) {
        let fixture = TestFixtureGuard::new("replace_fail");
        let temp_dir = fixture.path();
        let storage = StorageManager::new(temp_dir);

        let mut store = LayoutStore::new(Some(storage.clone()));

        // 1. Establish initial valid layout.
        let initial_layout = WorkspaceLayout {
            host_panel_width: 280,
            ai_panel_width: 360,
            sftp_panel_height: 220,
            open_host_ids: vec!["initial-host".to_string()],
            active_host_id: Some("initial-host".to_string()),
            ..WorkspaceLayout::default()
        };
        let confirmed = store
            .save(initial_layout, 100)
            .expect("initial save succeeds");
        assert_eq!(store.get(), confirmed);

        let target_file = temp_dir.join(LAYOUT_FILE);
        let prior_bytes = std::fs::read(&target_file).expect("read initial bytes");

        // 2. Acquire lock on target file allowing read but prohibiting delete/replace sharing (share_mode 1 on Windows).
        let lock_handle = {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .read(true)
                .share_mode(1)
                .open(&target_file)
                .expect("open target with non-delete lock")
        };

        let mutated = WorkspaceLayout {
            host_panel_width: 480,
            ai_panel_width: 520,
            sftp_panel_height: 280,
            open_host_ids: vec!["mutated-host".to_string()],
            active_host_id: Some("mutated-host".to_string()),
            ..WorkspaceLayout::default()
        };

        let err_res = store.save(mutated.clone(), 200);
        assert!(
            err_res.is_err(),
            "save must fail when target file cannot be replaced"
        );
        let err_msg = err_res.unwrap_err();
        assert!(
            err_msg.contains("Failed to atomically rename file"),
            "error message must describe rename/replace failure, got: {}",
            err_msg
        );

        // 3. In-memory confirmed state must be untouched.
        assert_eq!(
            store.get(),
            confirmed,
            "in-memory state must not advance when replace fails"
        );
        assert_eq!(store.get().host_panel_width, 280);

        // 4. Release lock to restore target file writability and verify stored bytes remain unchanged.
        drop(lock_handle);
        let bytes_after_fail = std::fs::read(&target_file).expect("read after fail");
        assert_eq!(bytes_after_fail, prior_bytes);

        // Clean up leftover tmp file if present from failed rename
        let tmp_path = temp_dir.join(format!("{}.tmp", LAYOUT_FILE));
        let _ = std::fs::remove_file(&tmp_path);

        // 6. Retry succeeds.
        let retried = store
            .save(mutated, 300)
            .expect("retry must succeed once target is writable");
        assert_eq!(retried.host_panel_width, 480);
        assert_eq!(retried.open_host_ids, vec!["mutated-host".to_string()]);
        assert_eq!(store.get(), retried);

        let reopened = LayoutStore::new(Some(storage));
        assert_eq!(reopened.get(), retried);
    }
}
