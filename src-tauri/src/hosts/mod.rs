//! Host management module.

pub mod model;
pub mod store;

pub use model::{AuthMethod, HostProfile, HostProtocol};
pub use store::HostStore;
