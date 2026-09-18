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

use serde::{Deserialize, Serialize};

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
    pub fn save(&mut self, layout: WorkspaceLayout, now_utc: i64) -> WorkspaceLayout {
        self.layout = layout.clamped();
        if let Some(ref storage) = self.storage {
            let envelope = PersistedEnvelope::new(self.layout.clone(), now_utc);
            let _ = storage.save_envelope(LAYOUT_FILE, &envelope);
        }
        self.layout.clone()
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
            store.save(
                WorkspaceLayout {
                    ai_panel_visible: false,
                    host_panel_width: 320,
                    ..WorkspaceLayout::default()
                },
                10,
            );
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
}
