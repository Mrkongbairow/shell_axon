//! Persisted host groups.
//!
//! Why groups are a first-class entity
//! -----------------------------------
//! Groups used to exist only as a string field on each host, with the "new group"
//! list held in frontend memory. That makes an empty group impossible to keep:
//! creating one and restarting loses it, and a group cannot be renamed, reordered
//! or deleted without rewriting every member host.
//!
//! Here a group is its own persisted record. Membership is still expressed by
//! [`crate::hosts::model::HostProfile::group`], so a host whose group no longer
//! exists simply falls into the ungrouped bucket rather than becoming orphaned.
//!
//! Validation is authoritative in Rust: the UI's checks are a convenience, not a
//! boundary.

use serde::{Deserialize, Serialize};

use crate::storage::{PersistedEnvelope, StorageManager};

/// Maximum characters in a group name.
pub const MAX_GROUP_NAME_CHARS: usize = 64;
/// Maximum number of groups retained.
pub const MAX_GROUPS: usize = 200;
/// File the groups are persisted to.
pub const GROUPS_FILE: &str = "host_groups.json";

/// The implicit bucket for hosts with no group.
///
/// It is not a real group and cannot be created, renamed or deleted: it always
/// exists and always comes last.
pub const UNGROUPED_LABEL: &str = "未分组";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostGroup {
    pub id: String,
    pub name: String,
    /// Display order, ascending. Ties are broken by name for determinism.
    pub order: u32,
    pub created_at_utc: i64,
    pub updated_at_utc: i64,
}

/// Normalises a group name.
///
/// Collapses internal whitespace and trims, so `" prod   env "` and `"prod env"`
/// are the same group rather than two that look identical in the UI.
pub fn normalize_group_name(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Validates a group name.
///
/// Rejects control characters (which would break the layout), the reserved
/// ungrouped label, and over-long names.
///
/// Control characters are checked on the **raw** input, before whitespace
/// normalisation: a newline in a group name is almost always a paste accident, and
/// silently folding it into a space would hide the mistake instead of reporting it.
/// Tab is the one exception, since it reads as ordinary spacing.
pub fn validate_group_name(name: &str) -> Result<String, String> {
    if name.chars().any(|c| c.is_control() && c != '\t') {
        return Err("分组名称不能包含控制字符".to_string());
    }

    let normalized = normalize_group_name(name);
    if normalized.is_empty() {
        return Err("分组名称不能为空".to_string());
    }
    if normalized.chars().count() > MAX_GROUP_NAME_CHARS {
        return Err(format!("分组名称不能超过 {} 个字符", MAX_GROUP_NAME_CHARS));
    }
    if normalized == UNGROUPED_LABEL {
        return Err(format!(
            "「{}」是系统保留名称，不能用作分组名",
            UNGROUPED_LABEL
        ));
    }
    Ok(normalized)
}

/// Case-insensitive comparison key.
///
/// Uses Unicode-aware lowercasing so `"Prod"` and `"prod"` collide, and also
/// `"ＰＲＯＤ"`-style fullwidth variants where the case mapping applies.
fn comparison_key(name: &str) -> String {
    name.to_lowercase()
}

#[derive(Debug, Default)]
pub struct GroupStore {
    groups: Vec<HostGroup>,
    storage: Option<StorageManager>,
}

impl GroupStore {
    pub fn new(storage: Option<StorageManager>) -> Self {
        let mut store = Self {
            groups: Vec::new(),
            storage,
        };
        store.load_from_storage();
        store
    }

    fn load_from_storage(&mut self) {
        let Some(ref storage) = self.storage else {
            return;
        };
        if let Ok(Some(envelope)) = storage.load_envelope::<Vec<HostGroup>>(GROUPS_FILE) {
            self.groups = envelope.payload;
            // A file from a future version may hold duplicates; keep the store
            // self-consistent rather than surfacing them.
            self.dedupe_by_name();
            self.normalize_order();
        }
    }

    fn persist(&self, now_utc: i64) {
        let Some(ref storage) = self.storage else {
            return;
        };
        let envelope = PersistedEnvelope::new(self.groups.clone(), now_utc);
        let _ = storage.save_envelope(GROUPS_FILE, &envelope);
    }

    /// Groups in display order.
    pub fn list(&self) -> Vec<HostGroup> {
        let mut list = self.groups.clone();
        list.sort_by(|a, b| {
            a.order
                .cmp(&b.order)
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.id.cmp(&b.id))
        });
        list
    }

    pub fn get(&self, id: &str) -> Option<&HostGroup> {
        self.groups.iter().find(|g| g.id == id)
    }

    fn find_by_name(&self, name: &str) -> Option<&HostGroup> {
        let key = comparison_key(name);
        self.groups.iter().find(|g| comparison_key(&g.name) == key)
    }

    /// Creates a group. Fails when the name is invalid or already taken.
    pub fn create(&mut self, name: &str, now_utc: i64) -> Result<HostGroup, String> {
        let normalized = validate_group_name(name)?;
        if self.find_by_name(&normalized).is_some() {
            return Err(format!("分组「{}」已存在", normalized));
        }
        if self.groups.len() >= MAX_GROUPS {
            return Err(format!("分组数量已达上限 ({})", MAX_GROUPS));
        }

        let next_order = self.groups.iter().map(|g| g.order).max().unwrap_or(0) + 1;
        let group = HostGroup {
            id: format!("grp-{}", uuid::Uuid::new_v4()),
            name: normalized,
            order: next_order,
            created_at_utc: now_utc,
            updated_at_utc: now_utc,
        };
        self.groups.push(group.clone());
        self.persist(now_utc);
        Ok(group)
    }

    /// Renames a group. Fails when the new name is invalid or collides with a
    /// different group.
    pub fn rename(&mut self, id: &str, new_name: &str, now_utc: i64) -> Result<HostGroup, String> {
        let normalized = validate_group_name(new_name)?;

        // A collision with a *different* group is an error; renaming to a
        // different case of the same name is allowed.
        if let Some(existing) = self.find_by_name(&normalized) {
            if existing.id != id {
                return Err(format!("分组「{}」已存在", normalized));
            }
        }

        let old_name = {
            let group = self
                .groups
                .iter_mut()
                .find(|g| g.id == id)
                .ok_or_else(|| "未找到指定分组".to_string())?;
            let old = group.name.clone();
            group.name = normalized.clone();
            group.updated_at_utc = now_utc;
            old
        };

        self.persist(now_utc);
        let updated = self
            .groups
            .iter()
            .find(|g| g.id == id)
            .cloned()
            .expect("just mutated");
        // The caller needs the previous name to re-point member hosts.
        let _ = old_name;
        Ok(updated)
    }

    /// Deletes a group. Callers must move member hosts first; this store does not
    /// own hosts and will not cascade.
    pub fn delete(&mut self, id: &str, now_utc: i64) -> Result<HostGroup, String> {
        let index = self
            .groups
            .iter()
            .position(|g| g.id == id)
            .ok_or_else(|| "未找到指定分组".to_string())?;
        let removed = self.groups.remove(index);
        self.normalize_order();
        self.persist(now_utc);
        Ok(removed)
    }

    /// Reorders groups to match `ids`.
    ///
    /// Ids that are unknown are ignored, and groups missing from `ids` keep a
    /// position after the listed ones. A partial or stale list therefore cannot
    /// drop a group.
    pub fn reorder(&mut self, ids: &[String], now_utc: i64) -> Result<Vec<HostGroup>, String> {
        let mut position = 1u32;
        for id in ids {
            if let Some(group) = self.groups.iter_mut().find(|g| &g.id == id) {
                group.order = position;
                group.updated_at_utc = now_utc;
                position += 1;
            }
        }
        // Anything not mentioned keeps a stable place at the end.
        let mut remaining: Vec<String> = self
            .groups
            .iter()
            .filter(|g| !ids.contains(&g.id))
            .map(|g| g.id.clone())
            .collect();
        remaining.sort();
        for id in remaining {
            if let Some(group) = self.groups.iter_mut().find(|g| g.id == id) {
                group.order = position;
                position += 1;
            }
        }

        self.persist(now_utc);
        Ok(self.list())
    }

    fn normalize_order(&mut self) {
        let mut list = self.list();
        for (index, group) in list.iter_mut().enumerate() {
            group.order = index as u32 + 1;
        }
        self.groups = list;
    }

    fn dedupe_by_name(&mut self) {
        let mut seen: Vec<String> = Vec::new();
        self.groups.retain(|g| {
            let key = comparison_key(&g.name);
            if seen.contains(&key) {
                false
            } else {
                seen.push(key);
                true
            }
        });
    }

    pub fn count(&self) -> usize {
        self.groups.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_normalisation_collapses_whitespace() {
        assert_eq!(normalize_group_name("  prod   env  "), "prod env");
        assert_eq!(normalize_group_name("生产\t环境"), "生产 环境");
    }

    #[test]
    fn name_validation_rejects_the_documented_shapes() {
        assert!(validate_group_name("").is_err());
        assert!(validate_group_name("   ").is_err());
        assert!(validate_group_name(&"a".repeat(MAX_GROUP_NAME_CHARS + 1)).is_err());
        assert!(validate_group_name("bad\u{0}name").is_err());
        assert!(validate_group_name("bad\nname").is_err());
        // The ungrouped bucket is implicit and cannot be created as a real group.
        assert!(validate_group_name(UNGROUPED_LABEL).is_err());

        assert_eq!(validate_group_name("  生产环境 ").unwrap(), "生产环境");
        let at_limit = "a".repeat(MAX_GROUP_NAME_CHARS);
        assert_eq!(
            validate_group_name(&at_limit).unwrap().chars().count(),
            MAX_GROUP_NAME_CHARS
        );
    }

    #[test]
    fn creation_rejects_case_insensitive_duplicates() {
        let mut store = GroupStore::new(None);
        store.create("Production", 1).expect("create");

        assert!(store.create("production", 2).is_err());
        assert!(store.create("PRODUCTION", 3).is_err());
        // Whitespace differences are the same name.
        assert!(store.create("  Production  ", 4).is_err());
    }

    #[test]
    fn unicode_names_are_handled_without_panicking() {
        let mut store = GroupStore::new(None);
        store.create("生产环境", 1).expect("create cjk");
        store.create("開発環境", 2).expect("create japanese");
        store.create("🚀 集群", 3).expect("create emoji");

        assert_eq!(store.count(), 3);
        // A name longer than the limit in bytes but not in characters is fine.
        let long_cjk: String = "生".repeat(MAX_GROUP_NAME_CHARS);
        assert!(store.create(&long_cjk, 4).is_ok());
    }

    #[test]
    fn rename_rejects_collision_with_another_group_but_allows_case_change() {
        let mut store = GroupStore::new(None);
        let a = store.create("Alpha", 1).expect("a");
        let b = store.create("Beta", 2).expect("b");

        assert!(store.rename(&b.id, "Alpha", 3).is_err());
        assert!(store.rename(&b.id, "alpha", 3).is_err());

        // Renaming a group to a different case of its own name is fine.
        let renamed = store.rename(&a.id, "ALPHA", 4).expect("self rename");
        assert_eq!(renamed.name, "ALPHA");
        assert_eq!(store.count(), 2);
    }

    #[test]
    fn rename_and_delete_report_missing_ids() {
        let mut store = GroupStore::new(None);
        assert!(store.rename("nope", "x", 1).is_err());
        assert!(store.delete("nope", 1).is_err());
    }

    #[test]
    fn delete_removes_only_the_target() {
        let mut store = GroupStore::new(None);
        let a = store.create("A", 1).expect("a");
        store.create("B", 2).expect("b");

        let removed = store.delete(&a.id, 3).expect("delete");
        assert_eq!(removed.name, "A");
        assert_eq!(store.count(), 1);
        assert_eq!(store.list()[0].name, "B");
    }

    #[test]
    fn reorder_applies_the_given_order_and_keeps_unlisted_groups() {
        let mut store = GroupStore::new(None);
        let a = store.create("A", 1).expect("a");
        let b = store.create("B", 2).expect("b");
        let c = store.create("C", 3).expect("c");

        // A stale list that omits C must not drop it.
        let reordered = store
            .reorder(&[c.id.clone(), a.id.clone()], 4)
            .expect("reorder");
        assert_eq!(reordered.len(), 3);

        let names: Vec<&str> = reordered.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(names[0], "C");
        assert_eq!(names[1], "A");
        assert_eq!(names[2], "B");
        assert!(reordered.iter().any(|g| g.id == b.id));

        // Unknown ids are ignored rather than erroring.
        assert!(store.reorder(&["grp-unknown".to_string()], 5).is_ok());
        assert_eq!(store.count(), 3);
    }

    #[test]
    fn groups_persist_across_a_store_restart() {
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_groups_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);

        let created_id = {
            let mut store = GroupStore::new(Some(storage.clone()));
            let g = store.create("生产环境", 10).expect("create");
            store.create("开发环境", 11).expect("create");
            g.id
        };

        let reopened = GroupStore::new(Some(storage));
        assert_eq!(reopened.count(), 2);
        let restored = reopened.get(&created_id).expect("restored");
        assert_eq!(restored.name, "生产环境");
        assert_eq!(restored.created_at_utc, 10);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn a_duplicate_laden_file_is_normalised_on_load() {
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_groups_dup_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);

        let duplicate = vec![
            HostGroup {
                id: "grp-1".to_string(),
                name: "Prod".to_string(),
                order: 1,
                created_at_utc: 1,
                updated_at_utc: 1,
            },
            HostGroup {
                id: "grp-2".to_string(),
                name: "prod".to_string(),
                order: 2,
                created_at_utc: 2,
                updated_at_utc: 2,
            },
        ];
        storage
            .save_envelope(GROUPS_FILE, &PersistedEnvelope::new(duplicate, 3))
            .expect("seed");

        let store = GroupStore::new(Some(storage));
        assert_eq!(
            store.count(),
            1,
            "case-insensitive duplicates must collapse"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
