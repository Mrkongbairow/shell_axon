//! Named workspace snapshots.
//!
//! A workspace remembers which tabs and panels were open. It does not own hosts,
//! credentials, or execution policy. Switching restores that view and nothing else:
//! it does not dial SSH and it does not read the OS credential store.

use serde::{Deserialize, Serialize};

use crate::settings::layout::{is_valid_host_id, LayoutStore, WorkspaceLayout};
use crate::storage::{PersistedEnvelope, StorageManager};

pub const WORKSPACES_FILE: &str = "workspaces.json";
pub const DEFAULT_WORKSPACE_ID: &str = "personal";
pub const DEFAULT_WORKSPACE_NAME: &str = "个人工作区";
pub const MAX_WORKSPACES: usize = 12;
pub const MAX_WORKSPACE_NAME_CHARS: usize = 32;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceEntry {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceCatalogView {
    pub active_id: String,
    pub workspaces: Vec<WorkspaceEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceSwitchOutcome {
    pub catalog: WorkspaceCatalogView,
    pub layout: WorkspaceLayout,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WorkspaceRecord {
    id: String,
    name: String,
    layout: WorkspaceLayout,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WorkspaceCatalog {
    active_id: String,
    workspaces: Vec<WorkspaceRecord>,
}

impl WorkspaceCatalog {
    fn from_layout(layout: WorkspaceLayout) -> Self {
        Self {
            active_id: DEFAULT_WORKSPACE_ID.to_string(),
            workspaces: vec![WorkspaceRecord {
                id: DEFAULT_WORKSPACE_ID.to_string(),
                name: DEFAULT_WORKSPACE_NAME.to_string(),
                layout: layout.clamped(),
            }],
        }
    }

    fn view(&self) -> WorkspaceCatalogView {
        WorkspaceCatalogView {
            active_id: self.active_id.clone(),
            workspaces: self
                .workspaces
                .iter()
                .map(|workspace| WorkspaceEntry {
                    id: workspace.id.clone(),
                    name: workspace.name.clone(),
                })
                .collect(),
        }
    }

    fn active_layout(&self) -> Result<WorkspaceLayout, String> {
        self.workspaces
            .iter()
            .find(|workspace| workspace.id == self.active_id)
            .map(|workspace| workspace.layout.clone())
            .ok_or_else(|| "当前工作区不存在".to_string())
    }
}

pub fn normalize_workspace_name(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    let count = trimmed.chars().count();
    if count == 0 || count > MAX_WORKSPACE_NAME_CHARS {
        return Err("工作区名称需要 1 到 32 个字符".to_string());
    }
    if trimmed.chars().any(|ch| ch.is_control()) {
        return Err("工作区名称含有不可见字符".to_string());
    }
    Ok(trimmed.to_string())
}

fn validate_catalog(catalog: &WorkspaceCatalog) -> Result<(), String> {
    if catalog.workspaces.is_empty() || catalog.workspaces.len() > MAX_WORKSPACES {
        return Err("工作区数量无效".to_string());
    }
    let mut ids = std::collections::HashSet::new();
    let mut names = std::collections::HashSet::new();
    for workspace in &catalog.workspaces {
        if !is_valid_host_id(&workspace.id) || !ids.insert(workspace.id.clone()) {
            return Err("工作区标识无效或重复".to_string());
        }
        let name = normalize_workspace_name(&workspace.name)?;
        if name != workspace.name || !names.insert(name) {
            return Err("工作区名称无效或重复".to_string());
        }
    }
    if !catalog
        .workspaces
        .iter()
        .any(|workspace| workspace.id == catalog.active_id)
    {
        return Err("当前工作区不在目录中".to_string());
    }
    Ok(())
}

fn load_saved(
    storage: &StorageManager,
) -> Result<Option<PersistedEnvelope<WorkspaceCatalog>>, String> {
    let path = storage.base_dir().join(WORKSPACES_FILE);
    if !path.exists() {
        return Ok(None);
    }
    match storage.load_envelope::<WorkspaceCatalog>(WORKSPACES_FILE)? {
        Some(envelope) => {
            validate_catalog(&envelope.payload)?;
            Ok(Some(envelope))
        }
        None => Err("工作区记录无法读取，已保留损坏备份，未覆盖原文件".to_string()),
    }
}

fn catalog_or_default(
    storage: &StorageManager,
    current: &WorkspaceLayout,
) -> Result<
    (
        Option<PersistedEnvelope<WorkspaceCatalog>>,
        WorkspaceCatalog,
    ),
    String,
> {
    match load_saved(storage)? {
        Some(envelope) => Ok((Some(envelope.clone()), envelope.payload)),
        None => Ok((None, WorkspaceCatalog::from_layout(current.clone()))),
    }
}

fn write_catalog(
    storage: &StorageManager,
    catalog: &WorkspaceCatalog,
    now_utc: i64,
) -> Result<(), String> {
    validate_catalog(catalog)?;
    let envelope = PersistedEnvelope::new(catalog.clone(), now_utc);
    storage.save_envelope(WORKSPACES_FILE, &envelope)
}

fn restore_catalog(
    storage: &StorageManager,
    previous: &Option<PersistedEnvelope<WorkspaceCatalog>>,
) -> Result<(), String> {
    match previous {
        Some(envelope) => storage.save_envelope(WORKSPACES_FILE, envelope),
        None => {
            storage.delete_file(WORKSPACES_FILE)?;
            Ok(())
        }
    }
}

fn commit_active_layout(
    storage: &StorageManager,
    layouts: &mut LayoutStore,
    previous: &Option<PersistedEnvelope<WorkspaceCatalog>>,
    catalog: &WorkspaceCatalog,
    layout: WorkspaceLayout,
    now_utc: i64,
) -> Result<WorkspaceSwitchOutcome, String> {
    let layout = layout.clamped();
    write_catalog(storage, catalog, now_utc)?;
    match layouts.save(layout.clone(), now_utc) {
        Ok(saved) => Ok(WorkspaceSwitchOutcome {
            catalog: catalog.view(),
            layout: saved,
        }),
        Err(err) => {
            if let Err(rollback_err) = restore_catalog(storage, previous) {
                return Err(format!("{err}；回滚工作区目录也失败：{rollback_err}"));
            }
            Err(err)
        }
    }
}

pub fn catalog_view(
    storage: &StorageManager,
    current: &WorkspaceLayout,
) -> Result<WorkspaceCatalogView, String> {
    Ok(catalog_or_default(storage, current)?.1.view())
}

pub fn switch_workspace(
    storage: &StorageManager,
    layouts: &mut LayoutStore,
    target_id: &str,
    current: WorkspaceLayout,
    now_utc: i64,
) -> Result<WorkspaceSwitchOutcome, String> {
    let target_id = target_id.trim();
    if !is_valid_host_id(target_id) {
        return Err("工作区标识无效".to_string());
    }
    let (previous, mut catalog) = catalog_or_default(storage, &current)?;
    if !catalog
        .workspaces
        .iter()
        .any(|workspace| workspace.id == target_id)
    {
        return Err("工作区不存在".to_string());
    }
    let current = current.clamped();
    let active_id = catalog.active_id.clone();
    if let Some(active) = catalog
        .workspaces
        .iter_mut()
        .find(|workspace| workspace.id == active_id)
    {
        active.layout = current;
    }
    catalog.active_id = target_id.to_string();
    let layout = catalog.active_layout()?;
    commit_active_layout(storage, layouts, &previous, &catalog, layout, now_utc)
}

pub fn create_workspace(
    storage: &StorageManager,
    layouts: &mut LayoutStore,
    name: &str,
    current: WorkspaceLayout,
    now_utc: i64,
) -> Result<WorkspaceSwitchOutcome, String> {
    let name = normalize_workspace_name(name)?;
    let (previous, mut catalog) = catalog_or_default(storage, &current)?;
    if catalog.workspaces.len() >= MAX_WORKSPACES {
        return Err(format!("最多保留 {MAX_WORKSPACES} 个工作区"));
    }
    if catalog
        .workspaces
        .iter()
        .any(|workspace| workspace.name == name)
    {
        return Err("已有同名工作区".to_string());
    }
    let current = current.clamped();
    let active_id = catalog.active_id.clone();
    if let Some(active) = catalog
        .workspaces
        .iter_mut()
        .find(|workspace| workspace.id == active_id)
    {
        active.layout = current;
    }
    let id = format!("w{}", uuid::Uuid::new_v4().simple());
    let fresh = WorkspaceLayout::default();
    catalog.workspaces.push(WorkspaceRecord {
        id: id.clone(),
        name,
        layout: fresh.clone(),
    });
    catalog.active_id = id;
    commit_active_layout(storage, layouts, &previous, &catalog, fresh, now_utc)
}

pub fn rename_workspace(
    storage: &StorageManager,
    current: &WorkspaceLayout,
    workspace_id: &str,
    name: &str,
    now_utc: i64,
) -> Result<WorkspaceCatalogView, String> {
    let name = normalize_workspace_name(name)?;
    let workspace_id = workspace_id.trim();
    let (previous, mut catalog) = catalog_or_default(storage, current)?;
    if catalog
        .workspaces
        .iter()
        .any(|workspace| workspace.id != workspace_id && workspace.name == name)
    {
        return Err("已有同名工作区".to_string());
    }
    let Some(workspace) = catalog
        .workspaces
        .iter_mut()
        .find(|workspace| workspace.id == workspace_id)
    else {
        return Err("工作区不存在".to_string());
    };
    workspace.name = name;
    write_catalog(storage, &catalog, now_utc).inspect_err(|_| {
        let _ = restore_catalog(storage, &previous);
    })?;
    Ok(catalog.view())
}

pub fn delete_workspace(
    storage: &StorageManager,
    current: &WorkspaceLayout,
    workspace_id: &str,
    now_utc: i64,
) -> Result<WorkspaceCatalogView, String> {
    let workspace_id = workspace_id.trim();
    let (previous, mut catalog) = catalog_or_default(storage, current)?;
    if catalog.workspaces.len() == 1 {
        return Err("至少保留一个工作区".to_string());
    }
    if catalog.active_id == workspace_id {
        return Err("请先切换到其他工作区，再删除当前工作区".to_string());
    }
    let before = catalog.workspaces.len();
    catalog
        .workspaces
        .retain(|workspace| workspace.id != workspace_id);
    if catalog.workspaces.len() == before {
        return Err("工作区不存在".to_string());
    }
    write_catalog(storage, &catalog, now_utc).inspect_err(|_| {
        let _ = restore_catalog(storage, &previous);
    })?;
    Ok(catalog.view())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_dir(name: &str) -> std::path::PathBuf {
        let root = std::path::PathBuf::from(
            std::env::var("SHELLAXON_TEST_FIXTURES_DIR").expect(
                "SHELLAXON_TEST_FIXTURES_DIR environment variable must be explicitly provided by the test runner",
            ),
        );
        let dir = root.join(format!(
            "shellaxon-workspaces-{name}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).expect("fixture dir");
        dir
    }

    fn layout_with_host(host_id: &str, width: u32) -> WorkspaceLayout {
        WorkspaceLayout {
            host_panel_width: width,
            open_host_ids: vec![host_id.to_string()],
            active_host_id: Some(host_id.to_string()),
            ..WorkspaceLayout::default()
        }
    }

    #[test]
    fn missing_catalog_stays_on_the_personal_workspace_without_writing() {
        let dir = fixture_dir("missing");
        let storage = StorageManager::new(&dir);
        let view = catalog_view(&storage, &WorkspaceLayout::default()).expect("view");
        assert_eq!(view.active_id, DEFAULT_WORKSPACE_ID);
        assert_eq!(view.workspaces.len(), 1);
        assert_eq!(view.workspaces[0].name, DEFAULT_WORKSPACE_NAME);
        assert!(!dir.join(WORKSPACES_FILE).exists());
    }

    #[test]
    fn switch_restores_the_previous_tabs_and_clamps_width() {
        let dir = fixture_dir("switch");
        let storage = StorageManager::new(&dir);
        let mut layouts = LayoutStore::new(Some(storage.clone()));
        let created = create_workspace(
            &storage,
            &mut layouts,
            "值班",
            layout_with_host("host-a", 9_999),
            10,
        )
        .expect("create");
        assert_eq!(created.catalog.active_id.len(), 33);
        assert!(created.layout.open_host_ids.is_empty());
        assert_ne!(created.catalog.active_id, DEFAULT_WORKSPACE_ID);

        let personal = created
            .catalog
            .workspaces
            .iter()
            .find(|workspace| workspace.id == DEFAULT_WORKSPACE_ID)
            .expect("personal");
        let restored = switch_workspace(
            &storage,
            &mut layouts,
            &personal.id,
            WorkspaceLayout::default(),
            11,
        )
        .expect("switch back");
        assert_eq!(restored.catalog.active_id, DEFAULT_WORKSPACE_ID);
        assert_eq!(restored.layout.open_host_ids, vec!["host-a".to_string()]);
        assert_eq!(restored.layout.host_panel_width, 560);
        assert_eq!(layouts.get().open_host_ids, vec!["host-a".to_string()]);
    }

    #[test]
    fn unknown_switch_does_not_create_a_catalog_file() {
        let dir = fixture_dir("unknown");
        let storage = StorageManager::new(&dir);
        let mut layouts = LayoutStore::new(Some(storage.clone()));
        let err = switch_workspace(
            &storage,
            &mut layouts,
            "missing",
            WorkspaceLayout::default(),
            1,
        )
        .expect_err("missing workspace");
        assert!(err.contains("不存在"));
        assert!(!dir.join(WORKSPACES_FILE).exists());
    }

    #[test]
    fn rename_rejects_duplicates_and_delete_refuses_the_active_workspace() {
        let dir = fixture_dir("rename");
        let storage = StorageManager::new(&dir);
        let mut layouts = LayoutStore::new(Some(storage.clone()));
        let created = create_workspace(
            &storage,
            &mut layouts,
            "值班",
            WorkspaceLayout::default(),
            2,
        )
        .expect("create");
        let err = rename_workspace(
            &storage,
            &WorkspaceLayout::default(),
            &created.catalog.active_id,
            "个人工作区",
            3,
        )
        .expect_err("duplicate");
        assert!(err.contains("同名"));
        let renamed = rename_workspace(
            &storage,
            &WorkspaceLayout::default(),
            &created.catalog.active_id,
            "夜班",
            4,
        )
        .expect("rename");
        assert!(renamed
            .workspaces
            .iter()
            .any(|workspace| workspace.name == "夜班"));
        let err = delete_workspace(
            &storage,
            &WorkspaceLayout::default(),
            &created.catalog.active_id,
            5,
        )
        .expect_err("active");
        assert!(err.contains("先切换"));
        let removed = delete_workspace(
            &storage,
            &WorkspaceLayout::default(),
            DEFAULT_WORKSPACE_ID,
            6,
        )
        .expect("delete inactive");
        assert_eq!(removed.workspaces.len(), 1);
        assert_eq!(removed.active_id, created.catalog.active_id);
        let err = delete_workspace(&storage, &WorkspaceLayout::default(), &removed.active_id, 7)
            .expect_err("last");
        assert!(err.contains("至少保留"));
    }

    #[test]
    fn layout_write_failure_rolls_the_catalog_back() {
        let dir = fixture_dir("rollback");
        let storage = StorageManager::new(&dir);
        let mut layouts = LayoutStore::new(Some(storage.clone()));
        create_workspace(
            &storage,
            &mut layouts,
            "值班",
            layout_with_host("host-a", 260),
            8,
        )
        .expect("seed");
        let before = std::fs::read(dir.join(WORKSPACES_FILE)).expect("catalog bytes");
        let blocker = dir.join(format!("{}.tmp", crate::settings::layout::LAYOUT_FILE));
        std::fs::create_dir_all(&blocker).expect("block layout temp file");
        let err = switch_workspace(
            &storage,
            &mut layouts,
            DEFAULT_WORKSPACE_ID,
            WorkspaceLayout::default(),
            9,
        )
        .expect_err("layout save blocked");
        assert!(err.contains("temporary file") || err.contains("Failed to create"));
        let after = std::fs::read(dir.join(WORKSPACES_FILE)).expect("catalog still present");
        assert_eq!(before, after);
        assert_eq!(layouts.get().open_host_ids, Vec::<String>::new());
    }
}
