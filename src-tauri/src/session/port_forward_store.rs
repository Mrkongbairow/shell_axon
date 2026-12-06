//! Configuration store for durable port forwarding rules.
//!
//! Stores user-defined port forward definitions (local tunnel targets and reservations)
//! under the explicitly injected `StorageManager` root. In-memory mode is selected by passing
//! `None` as the storage manager; it never defaults to real system APPDATA or home directories.
//!
//! Security and persistence invariants:
//! * Stores configuration definitions ONLY: id, explicit owner, forward type, local port,
//!   remote target, and description.
//! * NEVER serializes runtime session IDs, generation counters, live sockets, listeners,
//!   stats/counters, credentials, or automatic startup flags.
//! * Candidate-first mutations: validates and persists candidates to an unpredictable
//!   sibling temporary file, then renames to the target without deleting acknowledged data first.
//! * Memory commits ONLY on successful persistence.
//! * Unreadable or corrupt persistence files are preserved untouched (no `.corrupted.bak` creation,
//!   no automatic wipe to empty), blocking mutations until a successful explicit reload.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::session::port_forward::{
    ForwardStatus, PortForwardManager, PortForwardRule, PortForwardType, MAX_PORT_FORWARDS,
};
use crate::storage::{PersistedEnvelope, StorageManager, CURRENT_SCHEMA_VERSION};

pub const PORT_FORWARDS_FILE_NAME: &str = "port_forwards.json";
pub const MAX_PORT_FORWARDS_FILE_BYTES: u64 = 1024 * 1024; // 1 MiB limit
pub const MAX_HOST_ID_CHARS: usize = 128;

/// Tagged ownership discriminant for a persisted port forward definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PortForwardOwner {
    Host { host_id: String },
    Reservation,
}

impl<'de> Deserialize<'de> for PortForwardOwner {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
        enum OwnerRaw {
            Host { host_id: String },
            Reservation {},
        }

        match OwnerRaw::deserialize(deserializer)? {
            OwnerRaw::Host { host_id } => Ok(PortForwardOwner::Host { host_id }),
            OwnerRaw::Reservation {} => Ok(PortForwardOwner::Reservation),
        }
    }
}

impl PortForwardOwner {
    pub fn is_reservation(&self) -> bool {
        matches!(self, PortForwardOwner::Reservation)
    }

    pub fn host_id(&self) -> Option<&str> {
        match self {
            PortForwardOwner::Host { host_id } => Some(host_id.as_str()),
            PortForwardOwner::Reservation => None,
        }
    }
}

/// Validates an explicit host identifier.
///
/// Ensures non-empty, bounded length, and absence of whitespace or control characters.
pub fn validate_host_id(host_id: &str) -> Result<(), String> {
    if host_id.is_empty() {
        return Err("主机 ID 不能为空".to_string());
    }
    if host_id.chars().count() > MAX_HOST_ID_CHARS {
        return Err(format!("主机 ID 长度不能超过 {} 个字符", MAX_HOST_ID_CHARS));
    }
    if host_id
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err("主机 ID 不能包含空白字符或控制字符".to_string());
    }
    Ok(())
}

/// Helper checking whether metadata represents a symbolic link or Windows reparse point.
fn is_reparse_point_or_symlink(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & 0x400) != 0 {
            return true;
        }
    }
    false
}

/// Validates that any existing ancestor of `dir` from root downwards is a real directory
/// and neither a symbolic link nor a Windows reparse point.
fn validate_path_ancestors(dir: &Path) -> Result<(), String> {
    let mut ancestors: Vec<&Path> = dir.ancestors().collect();
    ancestors.reverse();
    for ancestor in ancestors {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        match fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                if is_reparse_point_or_symlink(&meta) {
                    return Err(format!(
                        "路径组件 {:?} 是符号链接或重解析点，拒绝访问",
                        ancestor
                    ));
                }
                if !meta.is_dir() {
                    return Err(format!("路径组件 {:?} 不是目录，拒绝访问", ancestor));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Ancestor does not exist yet; stop checking deeper non-existent ancestors.
                break;
            }
            Err(e) => {
                return Err(format!("无法读取路径组件元数据 {:?}: {}", ancestor, e));
            }
        }
    }
    Ok(())
}

/// Persisted configuration definition for a port forward rule.
///
/// Contains only static configuration. Live runtime attributes (listeners, session IDs,
/// counters, connection stats) are strictly excluded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedPortForward {
    pub id: String,
    pub owner: PortForwardOwner,
    pub forward_type: PortForwardType,
    pub local_port: u16,
    pub remote_target: String,
    pub description: String,
}

impl PersistedPortForward {
    /// Validates the persisted definition against static domain rules.
    pub fn validate(&self) -> Result<(), String> {
        if self.id.trim().is_empty() {
            return Err("端口规则 ID 不能为空".to_string());
        }
        match &self.owner {
            PortForwardOwner::Host { host_id } => {
                validate_host_id(host_id)?;
            }
            PortForwardOwner::Reservation => {}
        }

        // Dynamic and remote forwarding need a live SSH channel, so an offline
        // port reservation cannot represent either of them.
        if self.forward_type == PortForwardType::Dynamic
            && self.owner == PortForwardOwner::Reservation
        {
            return Err("动态 (SOCKS5) 转发必须绑定 SSH 主机，不能作为本地预留".to_string());
        }
        if self.forward_type == PortForwardType::Remote
            && self.owner == PortForwardOwner::Reservation
        {
            return Err("远程 (Remote) 转发必须绑定 SSH 主机，不能作为本地预留".to_string());
        }

        let temp_rule = self.to_validation_template();
        PortForwardManager::validate_rule(&temp_rule)?;
        Ok(())
    }

    /// Private static-validation helper returning Paused with empty session/zero generation/counters
    /// and no automatic start interpretation. Actual runtime creation belongs to the coordinator layer.
    fn to_validation_template(&self) -> PortForwardRule {
        PortForwardRule {
            id: self.id.clone(),
            forward_type: self.forward_type.clone(),
            local_port: self.local_port,
            remote_target: self.remote_target.clone(),
            description: self.description.clone(),
            status: ForwardStatus::Paused,
            error_message: None,
            session_id: String::new(),
            session_generation: 0,
            is_tunnel: false,
            active_connections: 0,
            total_connections: 0,
            bytes_sent: 0,
            bytes_received: 0,
        }
    }
}

/// Strict envelope DTO for reading persisted files with unknown field rejection.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictEnvelope<T> {
    pub schema_version: u32,
    pub updated_at_utc: i64,
    pub payload: T,
}

/// Truthful snapshot of the store's confirmed definitions and operational readiness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortForwardStoreSnapshot {
    pub definitions: Vec<PersistedPortForward>,
    pub is_ready: bool,
    pub load_error: Option<String>,
    pub last_updated_at_utc: Option<i64>,
}

/// Durable and in-memory store for port forward configurations.
#[derive(Debug, Clone)]
pub struct PortForwardStore {
    definitions: Vec<PersistedPortForward>,
    storage: Option<StorageManager>,
    load_error: Option<String>,
    last_updated_at_utc: Option<i64>,
    #[cfg(test)]
    temp_file_name_override: Option<String>,
}

impl PortForwardStore {
    /// Creates a new port forward store rooted at the injected `StorageManager`.
    ///
    /// If `storage` is `None`, operates in deliberate in-memory mode.
    /// If the backing file does not exist, starts ready and empty.
    /// If the backing file is malformed, retains the load error without aborting process startup.
    pub fn new(storage: Option<StorageManager>) -> Self {
        let mut store = Self {
            definitions: Vec::new(),
            storage,
            load_error: None,
            last_updated_at_utc: None,
            #[cfg(test)]
            temp_file_name_override: None,
        };
        if store.storage.is_some() {
            let _ = store.reload();
        }
        store
    }

    #[cfg(test)]
    pub fn set_temp_file_name_override(&mut self, name: Option<String>) {
        self.temp_file_name_override = name;
    }

    /// Looks up a confirmed definition by rule ID.
    pub fn get(&self, id: &str) -> Option<&PersistedPortForward> {
        self.definitions.iter().find(|d| d.id == id)
    }

    /// Returns a truthful snapshot of confirmed definitions and current readiness.
    pub fn snapshot(&self) -> PortForwardStoreSnapshot {
        PortForwardStoreSnapshot {
            definitions: self.definitions.clone(),
            is_ready: self.load_error.is_none(),
            load_error: self.load_error.clone(),
            last_updated_at_utc: self.last_updated_at_utc,
        }
    }

    /// Reloads definitions from backing storage.
    ///
    /// On failure, preserves previously confirmed definitions in memory, flags `load_error`,
    /// and blocks mutations until an explicit reload succeeds.
    pub fn reload(&mut self) -> Result<(), String> {
        let Some(ref storage) = self.storage else {
            self.load_error = None;
            return Ok(());
        };

        match Self::read_definitions_from_storage(storage) {
            Ok((defs, updated_at)) => {
                self.definitions = defs;
                self.load_error = None;
                self.last_updated_at_utc = updated_at;
                Ok(())
            }
            Err(err) => {
                self.load_error = Some(err.clone());
                Err(err)
            }
        }
    }

    /// Inserts or updates a port forward definition using candidate-first persistence.
    ///
    /// Preserves memory and disk on validation or I/O failure. Disallows silent owner changes
    /// for existing IDs. Updating an existing ID at capacity 64 is permitted; adding a 65th fails.
    pub fn upsert(
        &mut self,
        definition: PersistedPortForward,
        updated_at_utc: i64,
    ) -> Result<(), String> {
        if let Some(ref err) = self.load_error {
            return Err(format!("存储处于未就绪错误状态，已阻止变更操作: {}", err));
        }

        definition.validate()?;

        let existing_idx = self.definitions.iter().position(|d| d.id == definition.id);
        if let Some(idx) = existing_idx {
            if self.definitions[idx].owner != definition.owner {
                return Err(format!(
                    "规则 ID '{}' 已存在但所属者不同（原所属者: {:?}, 新所属者: {:?}）。禁止静默更改所属者，请先显式删除旧规则",
                    definition.id, self.definitions[idx].owner, definition.owner
                ));
            }
        } else if self.definitions.len() >= MAX_PORT_FORWARDS {
            return Err(format!(
                "端口规则数量已达上限 ({})，无法新增规则",
                MAX_PORT_FORWARDS
            ));
        }

        let mut candidate = self.definitions.clone();
        if let Some(idx) = existing_idx {
            candidate[idx] = definition;
        } else {
            candidate.push(definition);
        }
        candidate.sort_by(|a, b| a.id.cmp(&b.id));

        self.persist_definitions(&candidate, updated_at_utc)?;

        self.definitions = candidate;
        self.last_updated_at_utc = Some(updated_at_utc);
        Ok(())
    }

    /// Removes a single rule definition by ID.
    ///
    /// If the ID does not exist, returns `Ok(false)` without writing to disk.
    pub fn remove(&mut self, id: &str, updated_at_utc: i64) -> Result<bool, String> {
        if let Some(ref err) = self.load_error {
            return Err(format!("存储处于未就绪错误状态，已阻止变更操作: {}", err));
        }

        let existing_idx = match self.definitions.iter().position(|d| d.id == id) {
            Some(idx) => idx,
            None => return Ok(false),
        };

        let mut candidate = self.definitions.clone();
        candidate.remove(existing_idx);

        self.persist_definitions(&candidate, updated_at_utc)?;

        self.definitions = candidate;
        self.last_updated_at_utc = Some(updated_at_utc);
        Ok(true)
    }

    /// Removes all rules associated with a specific host identifier.
    ///
    /// Leaves definitions belonging to other hosts and explicit reservations intact.
    /// If no rules match the host, returns `Ok(0)` without writing to disk.
    pub fn remove_for_host(&mut self, host_id: &str, updated_at_utc: i64) -> Result<usize, String> {
        if let Some(ref err) = self.load_error {
            return Err(format!("存储处于未就绪错误状态，已阻止变更操作: {}", err));
        }
        validate_host_id(host_id)?;

        let count_before = self.definitions.len();
        let candidate: Vec<PersistedPortForward> = self
            .definitions
            .iter()
            .filter(|d| match &d.owner {
                PortForwardOwner::Host { host_id: h } => h != host_id,
                PortForwardOwner::Reservation => true,
            })
            .cloned()
            .collect();

        let removed_count = count_before - candidate.len();
        if removed_count == 0 {
            return Ok(0);
        }

        self.persist_definitions(&candidate, updated_at_utc)?;

        self.definitions = candidate;
        self.last_updated_at_utc = Some(updated_at_utc);
        Ok(removed_count)
    }

    /// Scoped bounded reader enforcing size ceilings, strict UTF-8, schema checks,
    /// duplicate ID rejection, and individual definition validation.
    fn read_definitions_from_storage(
        storage: &StorageManager,
    ) -> Result<(Vec<PersistedPortForward>, Option<i64>), String> {
        let base_dir = storage.base_dir();
        validate_path_ancestors(base_dir)?;

        match fs::symlink_metadata(base_dir) {
            Ok(base_meta) => {
                if is_reparse_point_or_symlink(&base_meta) {
                    return Err(format!(
                        "配置目录 {:?} 是符号链接或重解析点，已拒绝读取",
                        base_dir
                    ));
                }
                if !base_meta.is_dir() {
                    return Err(format!("配置目录 {:?} 不是目录，已拒绝读取", base_dir));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok((Vec::new(), None));
            }
            Err(e) => {
                return Err(format!("无法读取配置目录元数据 {:?}: {}", base_dir, e));
            }
        }

        let target_path = base_dir.join(PORT_FORWARDS_FILE_NAME);

        let meta = match fs::symlink_metadata(&target_path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok((Vec::new(), None));
            }
            Err(e) => {
                return Err(format!("无法读取目标文件元数据 {:?}: {}", target_path, e));
            }
        };

        if is_reparse_point_or_symlink(&meta) || !meta.file_type().is_file() {
            return Err(format!(
                "文件 {:?} 不是常规文件或为符号链接/重解析点，已拒绝读取",
                target_path
            ));
        }

        if meta.len() > MAX_PORT_FORWARDS_FILE_BYTES {
            return Err(format!(
                "文件 {:?} 大小 {} 字节超过上限 {} 字节，已拒绝读取",
                target_path,
                meta.len(),
                MAX_PORT_FORWARDS_FILE_BYTES
            ));
        }

        let mut file = File::open(&target_path)
            .map_err(|e| format!("无法打开文件 {:?}: {}", target_path, e))?;

        let mut content = Vec::new();
        (&mut file)
            .take(MAX_PORT_FORWARDS_FILE_BYTES.saturating_add(1))
            .read_to_end(&mut content)
            .map_err(|e| format!("读取文件 {:?} 失败: {}", target_path, e))?;

        if content.len() as u64 > MAX_PORT_FORWARDS_FILE_BYTES {
            return Err(format!(
                "文件 {:?} 在读取期间超过上限 {} 字节，已拒绝解析",
                target_path, MAX_PORT_FORWARDS_FILE_BYTES
            ));
        }

        let text = std::str::from_utf8(&content)
            .map_err(|e| format!("文件 {:?} 包含无效 UTF-8 编码: {}", target_path, e))?;

        let envelope: StrictEnvelope<Vec<PersistedPortForward>> = serde_json::from_str(text)
            .map_err(|e| format!("解析端口规则文件 {:?} 失败: {}", target_path, e))?;

        if envelope.schema_version > CURRENT_SCHEMA_VERSION {
            return Err(format!(
                "文件 {:?} 的 schema_version {} 高于当前支持的版本 {}",
                target_path, envelope.schema_version, CURRENT_SCHEMA_VERSION
            ));
        }
        if envelope.schema_version == 0 {
            return Err(format!("文件 {:?} 的 schema_version 无效 (0)", target_path));
        }

        if envelope.payload.len() > MAX_PORT_FORWARDS {
            return Err(format!(
                "文件 {:?} 包含 {} 条规则，超过上限 {}",
                target_path,
                envelope.payload.len(),
                MAX_PORT_FORWARDS
            ));
        }

        let mut seen_ids = std::collections::HashSet::new();
        for def in &envelope.payload {
            if !seen_ids.insert(&def.id) {
                return Err(format!(
                    "文件 {:?} 包含重复的规则 ID: '{}'",
                    target_path, def.id
                ));
            }
            def.validate()?;
        }

        let mut sorted = envelope.payload;
        sorted.sort_by(|a, b| a.id.cmp(&b.id));

        Ok((sorted, Some(envelope.updated_at_utc)))
    }

    /// Scoped writer that persists candidates atomically via an unpredictable sibling temporary file.
    ///
    /// Replaces the target using `fs::rename` without pre-deleting the acknowledged target file.
    fn persist_definitions(
        &self,
        definitions: &[PersistedPortForward],
        updated_at_utc: i64,
    ) -> Result<(), String> {
        let Some(ref storage) = self.storage else {
            return Ok(());
        };

        if storage.is_protected(PORT_FORWARDS_FILE_NAME) {
            return Err(format!(
                "文件 {:?} 处于受保护状态（可能由更新版本写入），拒绝覆盖以避免丢失用户数据",
                PORT_FORWARDS_FILE_NAME
            ));
        }

        let base_dir = storage.base_dir();
        validate_path_ancestors(base_dir)?;

        match fs::symlink_metadata(base_dir) {
            Ok(base_meta) => {
                if is_reparse_point_or_symlink(&base_meta) {
                    return Err(format!(
                        "配置目录 {:?} 是符号链接或重解析点，拒绝写入",
                        base_dir
                    ));
                }
                if !base_meta.is_dir() {
                    return Err(format!("配置目录 {:?} 不是目录，拒绝写入", base_dir));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir_all(base_dir)
                    .map_err(|e| format!("无法创建配置目录 {:?}: {}", base_dir, e))?;
                let base_meta = fs::symlink_metadata(base_dir)
                    .map_err(|e| format!("无法读取配置目录元数据 {:?}: {}", base_dir, e))?;
                if is_reparse_point_or_symlink(&base_meta) {
                    return Err(format!(
                        "新建配置目录 {:?} 是符号链接或重解析点，拒绝写入",
                        base_dir
                    ));
                }
                if !base_meta.is_dir() {
                    return Err(format!("新建配置目录 {:?} 不是目录，拒绝写入", base_dir));
                }
            }
            Err(e) => {
                return Err(format!("无法读取配置目录元数据 {:?}: {}", base_dir, e));
            }
        }

        let target_path = base_dir.join(PORT_FORWARDS_FILE_NAME);

        match fs::symlink_metadata(&target_path) {
            Ok(target_meta) => {
                if is_reparse_point_or_symlink(&target_meta) || !target_meta.file_type().is_file() {
                    return Err(format!(
                        "目标文件 {:?} 不是常规文件或为符号链接/重解析点，拒绝写入",
                        target_path
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Target absent is valid for first-time persistence.
            }
            Err(e) => {
                return Err(format!("无法读取目标文件元数据 {:?}: {}", target_path, e));
            }
        }

        let envelope = PersistedEnvelope::new(definitions.to_vec(), updated_at_utc);
        let json_bytes = serde_json::to_vec_pretty(&envelope)
            .map_err(|e| format!("序列化端口规则失败: {}", e))?;

        #[cfg(test)]
        let tmp_file_name = self
            .temp_file_name_override
            .clone()
            .unwrap_or_else(|| format!(".port_forwards-{}.tmp", uuid::Uuid::new_v4()));

        #[cfg(not(test))]
        let tmp_file_name = format!(".port_forwards-{}.tmp", uuid::Uuid::new_v4());

        let tmp_path = base_dir.join(&tmp_file_name);

        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| format!("无法创建临时文件 {:?}: {}", tmp_path, e))?;

        let write_res = (|| -> Result<(), String> {
            tmp_file
                .write_all(&json_bytes)
                .map_err(|e| format!("写入临时文件失败: {}", e))?;
            tmp_file
                .sync_all()
                .map_err(|e| format!("刷新临时文件失败: {}", e))?;
            drop(tmp_file);

            // Atomic replace WITHOUT deleting existing target first
            fs::rename(&tmp_path, &target_path).map_err(|e| {
                format!(
                    "原子重命名临时文件 {:?} 到 {:?} 失败: {}",
                    tmp_path, target_path, e
                )
            })?;
            Ok(())
        })();

        if let Err(ref err) = write_res {
            match fs::symlink_metadata(&tmp_path) {
                Ok(_) => {
                    if let Err(clean_err) = fs::remove_file(&tmp_path) {
                        return Err(format!(
                            "{} (且清理临时文件 {:?} 失败: {})",
                            err, tmp_path, clean_err
                        ));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(format!(
                        "{} (且检查临时文件 {:?} 失败: {})",
                        err, tmp_path, e
                    ));
                }
            }
        }

        write_res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn require_env_path(name: &str) -> PathBuf {
        let raw = std::env::var(name).unwrap_or_else(|_| {
            panic!(
                "缺少必需的环境变量 {}: 测试必须在显式配置的环境中运行",
                name
            )
        });
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            panic!("环境变量 {} 不能为空", name);
        }
        let p = PathBuf::from(trimmed);
        if !p.is_absolute() {
            panic!("环境变量 {} 必须是绝对路径: {:?}", name, p);
        }
        p
    }

    fn test_fixture_dir(sub: &str) -> PathBuf {
        let base = require_env_path("SHELLAXON_TEST_FIXTURES_DIR");
        validate_path_ancestors(&base)
            .expect("环境变量 SHELLAXON_TEST_FIXTURES_DIR 祖先路径包含符号链接或重解析点");
        if !base.is_dir() {
            panic!(
                "环境变量 SHELLAXON_TEST_FIXTURES_DIR 指向的路径不存在或不是目录: {:?}",
                base
            );
        }
        let path = base.join(format!("pf_store_{}_{}", sub, uuid::Uuid::new_v4()));
        fs::create_dir_all(&path).expect("创建测试子夹具目录必须成功");
        validate_path_ancestors(&path).expect("创建的测试子夹具路径包含符号链接或重解析点");
        path
    }

    fn make_valid_rule(id: &str, host_id: &str) -> PersistedPortForward {
        PersistedPortForward {
            id: id.to_string(),
            owner: PortForwardOwner::Host {
                host_id: host_id.to_string(),
            },
            forward_type: PortForwardType::Local,
            local_port: 8080,
            remote_target: "127.0.0.1:80".to_string(),
            description: "valid forward rule".to_string(),
        }
    }

    fn make_reservation_rule(id: &str, local_port: u16) -> PersistedPortForward {
        PersistedPortForward {
            id: id.to_string(),
            owner: PortForwardOwner::Reservation,
            forward_type: PortForwardType::Local,
            local_port,
            remote_target: "127.0.0.1:9090".to_string(),
            description: "port reservation rule".to_string(),
        }
    }

    /// Dynamic definitions are host-only and carry no fixed target.
    #[test]
    fn test_dynamic_forward_definition_rules() {
        let dir = test_fixture_dir("dynamic-validation");
        let mut store = PortForwardStore::new(Some(StorageManager::new(&dir)));

        let mut dynamic = make_valid_rule("pf-dyn-1", "host-1");
        dynamic.forward_type = PortForwardType::Dynamic;
        dynamic.remote_target = String::new();
        dynamic.validate().expect("dynamic host rule is valid");
        store
            .upsert(dynamic, 100)
            .expect("dynamic host rule must persist");

        let mut fixed_target = make_valid_rule("pf-dyn-2", "host-1");
        fixed_target.forward_type = PortForwardType::Dynamic;
        assert!(
            fixed_target.validate().is_err(),
            "dynamic rule must not carry a fixed target"
        );

        let mut reservation = make_reservation_rule("pf-dyn-3", 8090);
        reservation.forward_type = PortForwardType::Dynamic;
        reservation.remote_target = String::new();
        assert!(
            reservation.validate().is_err(),
            "dynamic rule must not be an offline reservation"
        );

        let mut empty_local = make_valid_rule("pf-dyn-4", "host-1");
        empty_local.remote_target = String::new();
        assert!(
            empty_local.validate().is_err(),
            "local rule still requires a target"
        );
    }

    /// Remote definitions are host-only, with a loopback-only local target.
    #[test]
    fn test_remote_forward_definition_rules() {
        let dir = test_fixture_dir("remote-validation");
        let mut store = PortForwardStore::new(Some(StorageManager::new(&dir)));

        let mut remote = make_valid_rule("pf-rem-1", "host-1");
        remote.forward_type = PortForwardType::Remote;
        remote.remote_target = "127.0.0.1:3000".to_string();
        remote.validate().expect("remote host rule is valid");
        store
            .upsert(remote, 100)
            .expect("remote host rule must persist");

        for target in ["localhost:3000", "0.0.0.0:3000", "10.0.0.5:3000", ""] {
            let mut invalid = make_valid_rule("pf-rem-2", "host-1");
            invalid.forward_type = PortForwardType::Remote;
            invalid.remote_target = target.to_string();
            assert!(
                invalid.validate().is_err(),
                "remote target {target:?} must be rejected"
            );
        }

        let mut reservation = make_reservation_rule("pf-rem-3", 8090);
        reservation.forward_type = PortForwardType::Remote;
        reservation.remote_target = "127.0.0.1:3000".to_string();
        assert!(
            reservation.validate().is_err(),
            "remote rule must not be an offline reservation"
        );
    }

    /// CORE01: Safe private validation template helper returns Paused with empty session/zero counters.
    #[test]
    fn test_safe_validation_template_status_and_counters() {
        let host_rule = make_valid_rule("pf-tmpl-1", "host-tmpl");
        let tmpl_host = host_rule.to_validation_template();
        assert_eq!(tmpl_host.id, "pf-tmpl-1");
        assert_eq!(tmpl_host.status, ForwardStatus::Paused);
        assert_eq!(tmpl_host.session_id, "");
        assert_eq!(tmpl_host.session_generation, 0);
        assert!(!tmpl_host.is_tunnel);
        assert_eq!(tmpl_host.active_connections, 0);
        assert_eq!(tmpl_host.total_connections, 0);
        assert_eq!(tmpl_host.bytes_sent, 0);
        assert_eq!(tmpl_host.bytes_received, 0);
        assert!(tmpl_host.error_message.is_none());

        let res_rule = make_reservation_rule("pf-tmpl-2", 9090);
        let tmpl_res = res_rule.to_validation_template();
        assert_eq!(tmpl_res.id, "pf-tmpl-2");
        assert_eq!(tmpl_res.status, ForwardStatus::Paused);
        assert_eq!(tmpl_res.session_id, "");
        assert_eq!(tmpl_res.session_generation, 0);
        assert!(!tmpl_res.is_tunnel);
    }

    /// 1. Missing-file and in-memory cases, host/reservation roundtrip and deterministic ordering;
    ///    recreate store at same synthetic root and verify identical definitions, with no live fields
    ///    in serialized JSON. Separate injected roots remain isolated.
    #[test]
    fn test_missing_file_in_memory_and_roundtrip_isolation() {
        // In-memory case: no filesystem access
        let mut mem_store = PortForwardStore::new(None);
        let mem_snap = mem_store.snapshot();
        assert!(mem_snap.is_ready);
        assert!(mem_snap.definitions.is_empty());
        assert!(mem_snap.load_error.is_none());

        let mem_rule = make_valid_rule("pf-mem-1", "host-mem");
        mem_store
            .upsert(mem_rule.clone(), 1000)
            .expect("mem upsert");
        assert_eq!(mem_store.get("pf-mem-1"), Some(&mem_rule));

        // Missing file case: starts ready and empty
        let dir_a = test_fixture_dir("roundtrip_a");
        let mut store_a = PortForwardStore::new(Some(StorageManager::new(&dir_a)));
        let init_snap = store_a.snapshot();
        assert!(init_snap.is_ready);
        assert!(init_snap.definitions.is_empty());
        assert!(init_snap.load_error.is_none());

        // Insert rules in reverse order to verify deterministic sorting by ID
        let rule_b = make_valid_rule("pf-b", "host-b");
        let rule_a = make_reservation_rule("pf-a", 9001);
        store_a.upsert(rule_b.clone(), 1001).expect("upsert rule_b");
        store_a.upsert(rule_a.clone(), 1002).expect("upsert rule_a");

        let snap_a = store_a.snapshot();
        assert_eq!(snap_a.definitions.len(), 2);
        assert_eq!(snap_a.definitions[0].id, "pf-a");
        assert_eq!(snap_a.definitions[1].id, "pf-b");

        // Verify serialized JSON contains no live runtime fields
        let file_path = dir_a.join(PORT_FORWARDS_FILE_NAME);
        let raw_json = fs::read_to_string(&file_path).expect("read raw json");
        assert!(!raw_json.contains("session_id"));
        assert!(!raw_json.contains("session_generation"));
        assert!(!raw_json.contains("is_tunnel"));
        assert!(!raw_json.contains("active_connections"));
        assert!(!raw_json.contains("total_connections"));
        assert!(!raw_json.contains("bytes_sent"));
        assert!(!raw_json.contains("bytes_received"));
        assert!(!raw_json.contains("error_message"));

        // Recreate store at same synthetic root and verify identical definitions
        let store_a_recreated = PortForwardStore::new(Some(StorageManager::new(&dir_a)));
        assert_eq!(store_a_recreated.snapshot().definitions, snap_a.definitions);
        assert_eq!(store_a_recreated.snapshot().last_updated_at_utc, Some(1002));

        // Separate injected root remains completely isolated
        let dir_b = test_fixture_dir("roundtrip_b");
        let store_b = PortForwardStore::new(Some(StorageManager::new(&dir_b)));
        assert!(store_b.snapshot().definitions.is_empty());
        assert!(store_b.get("pf-a").is_none());
    }

    /// 2. Required owner/unknown/missing/null/bad-ID and service target/type/port rejection;
    ///    duplicate IDs and actual 64->65 bound with at-capacity update. Failed validation cannot change persisted bytes/memory.
    #[test]
    fn test_validation_rejection_and_capacity_bounds() {
        // Owner serde rejection tests
        let missing_owner = r#"{"id":"pf-1","forward_type":"local","local_port":8080,"remote_target":"127.0.0.1:80","description":"test"}"#;
        assert!(serde_json::from_str::<PersistedPortForward>(missing_owner).is_err());

        let null_owner = r#"{"id":"pf-1","owner":null,"forward_type":"local","local_port":8080,"remote_target":"127.0.0.1:80","description":"test"}"#;
        assert!(serde_json::from_str::<PersistedPortForward>(null_owner).is_err());

        let unknown_owner_kind = r#"{"id":"pf-1","owner":{"kind":"dynamic"},"forward_type":"local","local_port":8080,"remote_target":"127.0.0.1:80","description":"test"}"#;
        assert!(serde_json::from_str::<PersistedPortForward>(unknown_owner_kind).is_err());

        let unknown_owner_field = r#"{"id":"pf-1","owner":{"kind":"reservation","extra":true},"forward_type":"local","local_port":8080,"remote_target":"127.0.0.1:80","description":"test"}"#;
        assert!(serde_json::from_str::<PersistedPortForward>(unknown_owner_field).is_err());

        // CORE04: reservation with extra host_id field must be rejected
        let res_with_host_id = r#"{"id":"pf-1","owner":{"kind":"reservation","host_id":"host-1"},"forward_type":"local","local_port":8080,"remote_target":"127.0.0.1:80","description":"test"}"#;
        assert!(serde_json::from_str::<PersistedPortForward>(res_with_host_id).is_err());

        let host_with_extra = r#"{"id":"pf-1","owner":{"kind":"host","host_id":"host-1","extra":true},"forward_type":"local","local_port":8080,"remote_target":"127.0.0.1:80","description":"test"}"#;
        assert!(serde_json::from_str::<PersistedPortForward>(host_with_extra).is_err());

        let unknown_root_field = r#"{"id":"pf-1","owner":{"kind":"reservation"},"forward_type":"local","local_port":8080,"remote_target":"127.0.0.1:80","description":"test","extra":"bad"}"#;
        assert!(serde_json::from_str::<PersistedPortForward>(unknown_root_field).is_err());

        // Host ID validation tests
        assert!(validate_host_id("").is_err());
        assert!(validate_host_id("  ").is_err());
        assert!(validate_host_id("web prod 01").is_err());
        assert!(validate_host_id("web\tprod").is_err());
        assert!(validate_host_id("web\nprod").is_err());
        assert!(validate_host_id(&"x".repeat(129)).is_err());
        assert!(validate_host_id("web-prod-01").is_ok());

        // Rule fields validation
        let dir = test_fixture_dir("validation");
        let mut store = PortForwardStore::new(Some(StorageManager::new(&dir)));

        // Remote forwarding rejects a non-loopback local target
        let mut invalid_rule = make_valid_rule("pf-bad-1", "host-1");
        invalid_rule.forward_type = PortForwardType::Remote;
        invalid_rule.remote_target = "10.0.0.5:80".to_string();
        assert!(store.upsert(invalid_rule, 100).is_err());

        // Low port rejected
        let mut invalid_rule = make_valid_rule("pf-bad-2", "host-1");
        invalid_rule.local_port = 80;
        assert!(store.upsert(invalid_rule, 100).is_err());

        // Empty remote target rejected
        let mut invalid_rule = make_valid_rule("pf-bad-3", "host-1");
        invalid_rule.remote_target = "".to_string();
        assert!(store.upsert(invalid_rule, 100).is_err());

        // Empty description rejected
        let mut invalid_rule = make_valid_rule("pf-bad-4", "host-1");
        invalid_rule.description = "   ".to_string();
        assert!(store.upsert(invalid_rule, 100).is_err());

        // Empty ID rejected
        let invalid_rule = make_valid_rule("", "host-1");
        assert!(store.upsert(invalid_rule, 100).is_err());

        // Nothing was written
        assert!(store.snapshot().definitions.is_empty());
        assert!(fs::symlink_metadata(dir.join(PORT_FORWARDS_FILE_NAME)).is_err());

        // Duplicate ID in file rejection
        let dup_json = serde_json::json!({
            "schema_version": 1,
            "updated_at_utc": 100,
            "payload": [
                {
                    "id": "pf-dup",
                    "owner": { "kind": "reservation" },
                    "forward_type": "local",
                    "local_port": 8080,
                    "remote_target": "127.0.0.1:80",
                    "description": "first"
                },
                {
                    "id": "pf-dup",
                    "owner": { "kind": "reservation" },
                    "forward_type": "local",
                    "local_port": 8081,
                    "remote_target": "127.0.0.1:81",
                    "description": "second"
                }
            ]
        });
        fs::write(
            dir.join(PORT_FORWARDS_FILE_NAME),
            serde_json::to_string(&dup_json).unwrap(),
        )
        .unwrap();
        assert!(store.reload().is_err());
        assert!(!store.snapshot().is_ready);

        // Capacity bounds: fill to 64
        let dir_cap = test_fixture_dir("capacity");
        let mut store_cap = PortForwardStore::new(Some(StorageManager::new(&dir_cap)));
        for i in 0..MAX_PORT_FORWARDS {
            let rule = make_reservation_rule(&format!("pf-{:03}", i), 2000 + i as u16);
            store_cap.upsert(rule, 200 + i as i64).expect("fill store");
        }
        assert_eq!(store_cap.snapshot().definitions.len(), MAX_PORT_FORWARDS);

        // Updating existing ID at full 64 capacity is allowed
        let mut updated_existing = make_reservation_rule("pf-000", 2999);
        updated_existing.description = "updated at full capacity".to_string();
        store_cap
            .upsert(updated_existing, 500)
            .expect("update at capacity succeeds");
        assert_eq!(store_cap.snapshot().definitions.len(), MAX_PORT_FORWARDS);
        assert_eq!(
            store_cap.get("pf-000").unwrap().description,
            "updated at full capacity"
        );

        // Adding 65th rule errors without changing disk or memory
        let file_bytes_before = fs::read(dir_cap.join(PORT_FORWARDS_FILE_NAME)).unwrap();
        let rule_65 = make_reservation_rule("pf-064", 3064);
        let res_65 = store_cap.upsert(rule_65, 501);
        assert!(res_65.is_err());
        assert_eq!(store_cap.snapshot().definitions.len(), MAX_PORT_FORWARDS);
        let file_bytes_after = fs::read(dir_cap.join(PORT_FORWARDS_FILE_NAME)).unwrap();
        assert_eq!(file_bytes_before, file_bytes_after);
    }

    /// 3. Corrupt/schema-newer/oversize input preserved; reload failure after a valid snapshot
    ///    keeps confirmed definitions but blocks writes; restore valid file and explicit reload recovers.
    ///    CORE04: Assert exact byte preservation and full confirmed snapshot on each failure branch.
    #[test]
    fn test_corruption_newer_schema_oversize_and_reload_recovery() {
        let dir = test_fixture_dir("corruption_recovery");
        let mut store = PortForwardStore::new(Some(StorageManager::new(&dir)));

        // Setup valid initial confirmed state
        let rule_initial = make_valid_rule("pf-init", "host-init");
        store
            .upsert(rule_initial.clone(), 100)
            .expect("initial upsert");
        let file_path = dir.join(PORT_FORWARDS_FILE_NAME);
        let confirmed_snap = store.snapshot();
        assert!(confirmed_snap.is_ready);

        // 1. Write corrupt JSON bytes
        let corrupt_bytes = b"{\"invalid_json_payload: [[";
        fs::write(&file_path, corrupt_bytes).unwrap();

        // Reload must fail
        assert!(store.reload().is_err());

        // Full confirmed snapshot preserved
        let snap_corrupt = store.snapshot();
        assert!(!snap_corrupt.is_ready);
        assert!(snap_corrupt.load_error.is_some());
        assert_eq!(snap_corrupt.definitions, confirmed_snap.definitions);
        assert_eq!(
            snap_corrupt.last_updated_at_utc,
            confirmed_snap.last_updated_at_utc
        );

        // Mutations must be blocked while in error state
        let candidate = make_valid_rule("pf-new", "host-init");
        assert!(store.upsert(candidate.clone(), 101).is_err());
        assert!(store.remove("pf-init", 102).is_err());
        assert!(store.remove_for_host("host-init", 103).is_err());

        // Corrupt file was preserved byte-identical; no .corrupted.bak created
        assert_eq!(fs::read(&file_path).unwrap(), corrupt_bytes);
        assert!(fs::symlink_metadata(dir.join("port_forwards.json.corrupted.bak")).is_err());

        // 2. Test newer schema preservation
        let newer_json = serde_json::json!({
            "schema_version": CURRENT_SCHEMA_VERSION + 99,
            "updated_at_utc": 200,
            "payload": []
        });
        let newer_bytes = serde_json::to_vec_pretty(&newer_json).unwrap();
        fs::write(&file_path, &newer_bytes).unwrap();
        assert!(store.reload().is_err());

        // Assert exact bytes and full confirmed snapshot unchanged; blocked mutation
        let snap_newer = store.snapshot();
        assert!(!snap_newer.is_ready);
        assert!(snap_newer.load_error.is_some());
        assert_eq!(snap_newer.definitions, confirmed_snap.definitions);
        assert_eq!(
            snap_newer.last_updated_at_utc,
            confirmed_snap.last_updated_at_utc
        );
        assert!(store.upsert(candidate.clone(), 101).is_err());
        assert!(store.remove("pf-init", 102).is_err());
        assert!(store.remove_for_host("host-init", 103).is_err());
        assert_eq!(fs::read(&file_path).unwrap(), newer_bytes);

        // 3. Test oversize preservation
        let oversize_bytes = vec![b' '; (MAX_PORT_FORWARDS_FILE_BYTES + 1024) as usize];
        fs::write(&file_path, &oversize_bytes).unwrap();
        assert!(store.reload().is_err());

        // Assert exact bytes and full confirmed snapshot unchanged; blocked mutation
        let snap_oversize = store.snapshot();
        assert!(!snap_oversize.is_ready);
        assert!(snap_oversize.load_error.is_some());
        assert_eq!(snap_oversize.definitions, confirmed_snap.definitions);
        assert_eq!(
            snap_oversize.last_updated_at_utc,
            confirmed_snap.last_updated_at_utc
        );
        assert!(store.upsert(candidate.clone(), 101).is_err());
        assert!(store.remove("pf-init", 102).is_err());
        assert!(store.remove_for_host("host-init", 103).is_err());
        assert_eq!(fs::read(&file_path).unwrap(), oversize_bytes);

        // 4. Restore valid file and verify explicit reload recovers
        let valid_json = serde_json::json!({
            "schema_version": CURRENT_SCHEMA_VERSION,
            "updated_at_utc": 300,
            "payload": [
                {
                    "id": "pf-recovered",
                    "owner": { "kind": "reservation" },
                    "forward_type": "local",
                    "local_port": 8888,
                    "remote_target": "127.0.0.1:80",
                    "description": "recovered rule"
                }
            ]
        });
        fs::write(&file_path, serde_json::to_string(&valid_json).unwrap()).unwrap();

        store.reload().expect("recovery reload must succeed");
        let recovered_snap = store.snapshot();
        assert!(recovered_snap.is_ready);
        assert!(recovered_snap.load_error.is_none());
        assert_eq!(recovered_snap.definitions.len(), 1);
        assert_eq!(recovered_snap.definitions[0].id, "pf-recovered");

        // Mutations are unblocked
        let new_rule = make_valid_rule("pf-after", "host-init");
        store.upsert(new_rule, 400).expect("upsert unblocked");
        assert_eq!(store.snapshot().definitions.len(), 2);
    }

    /// 4. Real filesystem write/replace failure: preserve old bytes and memory for upsert/delete/bulk
    ///    host removal, and allow a later successful retry.
    ///    CORE03 & CORE04: Portable deterministic collision test + Windows target rename lock test.
    #[test]
    fn test_real_filesystem_failure_preserves_old_target_and_recovers() {
        let dir = test_fixture_dir("fs_failure");
        let mut store = PortForwardStore::new(Some(StorageManager::new(&dir)));

        let rule_1 = make_valid_rule("pf-01", "host-a");
        let rule_2 = make_valid_rule("pf-02", "host-b");
        store.upsert(rule_1.clone(), 100).expect("upsert 1");
        store.upsert(rule_2.clone(), 101).expect("upsert 2");

        let file_path = dir.join(PORT_FORWARDS_FILE_NAME);
        let acknowledged_bytes = fs::read(&file_path).expect("read acknowledged bytes");
        let snap_before = store.snapshot();
        assert_eq!(snap_before.definitions.len(), 2);

        // Portable collision failure: pre-create an owned colliding sibling temp file
        let collision_name = ".port_forwards-collision.tmp";
        let collision_path = dir.join(collision_name);
        let collision_data = b"COLLISION_DATA_PRESERVED_DO_NOT_DELETE";
        fs::write(&collision_path, collision_data).expect("pre-create collision file");

        store.set_temp_file_name_override(Some(collision_name.to_string()));

        // 1. Upsert failure on temporary file collision
        let rule_3 = make_valid_rule("pf-03", "host-c");
        let upsert_res = store.upsert(rule_3.clone(), 102);
        assert!(upsert_res.is_err(), "upsert must fail on temp collision");
        assert_eq!(fs::read(&file_path).unwrap(), acknowledged_bytes);
        assert_eq!(store.snapshot(), snap_before);
        assert_eq!(fs::read(&collision_path).unwrap(), collision_data);

        // 2. Individual delete failure on temporary file collision
        let del_res = store.remove("pf-01", 103);
        assert!(del_res.is_err(), "delete must fail on temp collision");
        assert_eq!(fs::read(&file_path).unwrap(), acknowledged_bytes);
        assert_eq!(store.snapshot(), snap_before);
        assert_eq!(fs::read(&collision_path).unwrap(), collision_data);

        // 3. Bulk host removal failure on temporary file collision
        let host_del_res = store.remove_for_host("host-a", 104);
        assert!(
            host_del_res.is_err(),
            "remove_for_host must fail on temp collision"
        );
        assert_eq!(fs::read(&file_path).unwrap(), acknowledged_bytes);
        assert_eq!(store.snapshot(), snap_before);
        assert_eq!(fs::read(&collision_path).unwrap(), collision_data);

        // Clear temporary basename override for retry
        store.set_temp_file_name_override(None);

        // Retry must succeed cleanly and unblock mutation
        store.upsert(rule_3, 105).expect("retry upsert succeeds");
        assert_eq!(store.snapshot().definitions.len(), 3);
        assert!(store.get("pf-03").is_some());
        assert_eq!(fs::read(&collision_path).unwrap(), collision_data);

        // Windows real target-sharing-lock RENAME failure test
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let snap_win_before = store.snapshot();
            let win_acknowledged_bytes = fs::read(&file_path).expect("read win bytes");

            // Open target file without FILE_SHARE_DELETE, causing atomic rename replacement to fail
            let locked_target = OpenOptions::new()
                .read(true)
                .share_mode(1) // FILE_SHARE_READ only
                .open(&file_path)
                .expect("open locked target file");

            let rule_4 = make_valid_rule("pf-04", "host-d");
            let win_upsert_res = store.upsert(rule_4.clone(), 106);
            assert!(
                win_upsert_res.is_err(),
                "upsert must fail on rename locked target"
            );
            assert_eq!(fs::read(&file_path).unwrap(), win_acknowledged_bytes);
            assert_eq!(store.snapshot(), snap_win_before);

            let win_del_res = store.remove("pf-01", 107);
            assert!(
                win_del_res.is_err(),
                "delete must fail on rename locked target"
            );
            assert_eq!(fs::read(&file_path).unwrap(), win_acknowledged_bytes);
            assert_eq!(store.snapshot(), snap_win_before);

            let win_host_del_res = store.remove_for_host("host-a", 108);
            assert!(
                win_host_del_res.is_err(),
                "remove_for_host must fail on rename locked target"
            );
            assert_eq!(fs::read(&file_path).unwrap(), win_acknowledged_bytes);
            assert_eq!(store.snapshot(), snap_win_before);

            drop(locked_target);

            store
                .upsert(rule_4, 109)
                .expect("retry upsert after unlock succeeds");
            assert_eq!(store.snapshot().definitions.len(), 4);
            assert!(store.get("pf-04").is_some());
        }
    }

    /// 5. Owner change rejection, absent delete/no mutation, host removal preserves other host/reservation definitions.
    #[test]
    fn test_owner_immutability_absent_delete_and_bulk_host_removal() {
        let dir = test_fixture_dir("owner_ops");
        let mut store = PortForwardStore::new(Some(StorageManager::new(&dir)));

        let rule_h1 = make_valid_rule("pf-h1", "host-alpha");
        let rule_h2 = make_valid_rule("pf-h2", "host-beta");
        let rule_res = make_reservation_rule("pf-res", 8088);

        store.upsert(rule_h1.clone(), 100).expect("insert h1");
        store.upsert(rule_h2.clone(), 101).expect("insert h2");
        store.upsert(rule_res.clone(), 102).expect("insert res");

        let bytes_before = fs::read(dir.join(PORT_FORWARDS_FILE_NAME)).unwrap();

        // 1. Silent owner change rejection (Host A -> Host B)
        let modified_owner_host = make_valid_rule("pf-h1", "host-gamma");
        let res_owner_change = store.upsert(modified_owner_host, 103);
        assert!(res_owner_change.is_err());
        assert_eq!(
            store.get("pf-h1").unwrap().owner,
            PortForwardOwner::Host {
                host_id: "host-alpha".to_string()
            }
        );

        // Silent owner change rejection (Host -> Reservation)
        let modified_owner_res = make_reservation_rule("pf-h1", 8080);
        let res_to_res = store.upsert(modified_owner_res, 104);
        assert!(res_to_res.is_err());
        assert_eq!(
            store.get("pf-h1").unwrap().owner,
            PortForwardOwner::Host {
                host_id: "host-alpha".to_string()
            }
        );

        // Memory and disk unchanged
        assert_eq!(
            fs::read(dir.join(PORT_FORWARDS_FILE_NAME)).unwrap(),
            bytes_before
        );

        // 2. Absent delete returns false without mutation
        let del_absent = store
            .remove("pf-nonexistent", 105)
            .expect("absent delete ok");
        assert!(!del_absent);
        assert_eq!(
            fs::read(dir.join(PORT_FORWARDS_FILE_NAME)).unwrap(),
            bytes_before
        );
        assert_eq!(store.snapshot().definitions.len(), 3);

        // 3. Host removal preserves other host and reservation definitions
        let removed_count = store
            .remove_for_host("host-alpha", 106)
            .expect("remove for host");
        assert_eq!(removed_count, 1);
        assert_eq!(store.snapshot().definitions.len(), 2);
        assert!(store.get("pf-h1").is_none());
        assert!(store.get("pf-h2").is_some());
        assert!(store.get("pf-res").is_some());

        // Removing non-existent host returns 0 and leaves data untouched
        let bytes_after_remove = fs::read(dir.join(PORT_FORWARDS_FILE_NAME)).unwrap();
        let removed_none = store
            .remove_for_host("host-unknown", 107)
            .expect("remove unknown host");
        assert_eq!(removed_none, 0);
        assert_eq!(
            fs::read(dir.join(PORT_FORWARDS_FILE_NAME)).unwrap(),
            bytes_after_remove
        );
    }

    /// CORE02: Root not directory and non-regular target rejection.
    #[test]
    fn test_read_and_write_reject_non_directory_root_and_non_regular_target() {
        // Non-directory root rejection
        let parent = test_fixture_dir("not_dir_root");
        let file_as_root = parent.join("file_as_root");
        fs::write(&file_as_root, b"regular file pretending to be storage root").unwrap();

        let mut store_bad_root = PortForwardStore::new(Some(StorageManager::new(&file_as_root)));
        assert!(store_bad_root.reload().is_err());
        assert!(!store_bad_root.snapshot().is_ready);

        let rule = make_valid_rule("pf-nd-1", "host-1");
        assert!(store_bad_root.upsert(rule, 100).is_err());

        // Target path is a directory instead of a regular file
        let dir = test_fixture_dir("target_is_dir");
        let target_path = dir.join(PORT_FORWARDS_FILE_NAME);
        fs::create_dir_all(&target_path).unwrap();

        let mut store_target_dir = PortForwardStore::new(Some(StorageManager::new(&dir)));
        assert!(store_target_dir.reload().is_err());
        assert!(!store_target_dir.snapshot().is_ready);

        let rule2 = make_valid_rule("pf-nd-2", "host-1");
        assert!(store_target_dir.upsert(rule2, 101).is_err());
    }

    /// CORE02: Platform-specific symlink/reparse rejection test using an externally-prepared fixture.
    #[test]
    fn test_symlink_rejection() {
        let fixture_root = require_env_path("SHELLAXON_TEST_FIXTURES_DIR");
        let reparse_root = require_env_path("SHELLAXON_PF_REPARSE_ROOT");
        let reparse_target = require_env_path("SHELLAXON_PF_REPARSE_TARGET");

        if fixture_root
            .components()
            .any(|c| c == std::path::Component::ParentDir)
            || reparse_root
                .components()
                .any(|c| c == std::path::Component::ParentDir)
            || reparse_target
                .components()
                .any(|c| c == std::path::Component::ParentDir)
        {
            panic!("夹具路径不得包含 '..' 组件");
        }

        if reparse_root == reparse_target {
            panic!("SHELLAXON_PF_REPARSE_ROOT 与 SHELLAXON_PF_REPARSE_TARGET 不能相同");
        }
        if !reparse_root.starts_with(&fixture_root) || reparse_root == fixture_root {
            panic!("SHELLAXON_PF_REPARSE_ROOT 必须是 SHELLAXON_TEST_FIXTURES_DIR 的子孙路径");
        }
        if !reparse_target.starts_with(&fixture_root) || reparse_target == fixture_root {
            panic!("SHELLAXON_PF_REPARSE_TARGET 必须是 SHELLAXON_TEST_FIXTURES_DIR 的子孙路径");
        }

        validate_path_ancestors(&fixture_root)
            .expect("SHELLAXON_TEST_FIXTURES_DIR 祖先路径包含符号链接或重解析点");
        validate_path_ancestors(&reparse_target)
            .expect("SHELLAXON_PF_REPARSE_TARGET 祖先路径包含符号链接或重解析点");

        let link_parent = reparse_root
            .parent()
            .expect("SHELLAXON_PF_REPARSE_ROOT 必须有父目录");
        validate_path_ancestors(link_parent)
            .expect("SHELLAXON_PF_REPARSE_ROOT 父路径包含符号链接或重解析点");

        let reparse_meta =
            fs::symlink_metadata(&reparse_root).expect("无法读取 SHELLAXON_PF_REPARSE_ROOT 元数据");
        if !is_reparse_point_or_symlink(&reparse_meta) {
            panic!("SHELLAXON_PF_REPARSE_ROOT 必须是重解析点或符号链接");
        }

        let target_meta = fs::symlink_metadata(&reparse_target)
            .expect("无法读取 SHELLAXON_PF_REPARSE_TARGET 元数据");
        if is_reparse_point_or_symlink(&target_meta) {
            panic!("SHELLAXON_PF_REPARSE_TARGET 不能是重解析点或符号链接");
        }
        if !target_meta.is_dir() {
            panic!("SHELLAXON_PF_REPARSE_TARGET 必须是实际目录");
        }

        let canon_reparse =
            fs::canonicalize(&reparse_root).expect("canonicalize reparse_root 必须成功");
        let canon_target =
            fs::canonicalize(&reparse_target).expect("canonicalize reparse_target 必须成功");
        let canon_fixture =
            fs::canonicalize(&fixture_root).expect("canonicalize fixture_root 必须成功");

        assert_eq!(
            canon_reparse, canon_target,
            "规范化后的 reparse_root 必须指向规范化后的 reparse_target"
        );
        assert!(
            canon_target.starts_with(&canon_fixture) && canon_target != canon_fixture,
            "规范化后的 target 必须位于规范化后的 fixture_root 之内且为子路径"
        );

        let target_file = reparse_target.join(PORT_FORWARDS_FILE_NAME);
        let target_bytes = fs::read(&target_file)
            .expect("读取目标 port_forwards.json 失败：测试夹具必须由外部运行器预先创建");
        if target_bytes.is_empty() {
            panic!("目标 port_forwards.json 不能为空");
        }

        let mut store = PortForwardStore::new(Some(StorageManager::new(&reparse_root)));
        assert!(
            !store.snapshot().is_ready,
            "重解析点存储根目录不应进入就绪状态"
        );
        assert!(
            store.snapshot().load_error.is_some(),
            "重解析点存储根目录应记录 load_error"
        );
        assert!(
            store.reload().is_err(),
            "重解析点存储根目录上的 reload 必须失败"
        );

        let rule = make_valid_rule("pf-sym", "host-sym");
        assert!(
            store.upsert(rule, 100).is_err(),
            "重解析点存储根目录上的 upsert 必须失败"
        );

        let after_bytes = fs::read(&target_file).expect("重新读取目标 port_forwards.json 失败");
        assert_eq!(
            target_bytes, after_bytes,
            "目标文件内容在操作被拒绝后不得发生任何修改"
        );
        assert!(
            store.snapshot().definitions.is_empty(),
            "不得通过符号链接/重解析点静默加载任何规则定义"
        );
    }
}
