//! Settings and AI provider configuration module.

pub mod layout;
pub mod model;
pub mod portable;
pub mod secrets;
pub mod store;
pub mod workspaces;

pub use layout::{
    LayoutStore, WorkspaceLayout, AI_PANEL_MAX_WIDTH, AI_PANEL_MIN_WIDTH, HOST_PANEL_MAX_WIDTH,
    HOST_PANEL_MIN_WIDTH, LAYOUT_FILE, MAX_HOST_ID_LENGTH, MAX_OPEN_HOST_TABS, MAX_SFTP_LAST_PATHS,
    SFTP_PANEL_MAX_HEIGHT, SFTP_PANEL_MIN_HEIGHT,
};
pub use model::{AiProviderConfig, AppSettings, GenerationParams, ProviderStatus};
pub use portable::{
    PortableConfig, PortableExport, PortableProvider, MAX_IMPORT_BYTES, PORTABLE_FORMAT_VERSION,
};
pub use secrets::{create_secret_store, InMemorySecretStore, OsKeyringSecretStore, SecretStore};
pub use store::SettingsStore;
