//! Settings and AI provider configuration module.

pub mod model;
pub mod secrets;
pub mod store;

pub use model::{AiProviderConfig, AppSettings, ProviderStatus};
pub use secrets::{create_secret_store, InMemorySecretStore, OsKeyringSecretStore, SecretStore};
pub use store::SettingsStore;
