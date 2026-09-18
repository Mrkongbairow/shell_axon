//! Host management module.

pub mod groups;
pub mod model;
pub mod store;

pub use groups::{
    normalize_group_name, validate_group_name, GroupStore, HostGroup, GROUPS_FILE, MAX_GROUPS,
    MAX_GROUP_NAME_CHARS, UNGROUPED_LABEL,
};
pub use model::{AuthMethod, HostProfile, HostProtocol};
pub use store::HostStore;
