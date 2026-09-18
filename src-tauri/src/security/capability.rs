//! Strongly typed operation capabilities.

use crate::security::broker::SecurityError;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
    Reload,
}

impl ServiceAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            ServiceAction::Start => "start",
            ServiceAction::Stop => "stop",
            ServiceAction::Restart => "restart",
            ServiceAction::Reload => "reload",
        }
    }

    pub fn canonical_tag(&self) -> u32 {
        match self {
            ServiceAction::Start => 1,
            ServiceAction::Stop => 2,
            ServiceAction::Restart => 3,
            ServiceAction::Reload => 4,
        }
    }

    pub fn parse(s: &str) -> Result<Self, SecurityError> {
        match s.trim().to_lowercase().as_str() {
            "start" => Ok(ServiceAction::Start),
            "stop" => Ok(ServiceAction::Stop),
            "restart" => Ok(ServiceAction::Restart),
            "reload" => Ok(ServiceAction::Reload),
            other => {
                let _ = other;
                Err(SecurityError::Validation(
                    "Unknown or invalid service action".into(),
                ))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", content = "details")]
pub enum Capability {
    /// Read-only inspection of service status (e.g. systemctl is-active).
    ServiceInspect { service_name: String },
    /// Service lifecycle control (start, stop, restart, reload).
    ServiceControl {
        service_name: String,
        action: ServiceAction,
    },
    /// Read-only file inspection.
    FileRead { path: String },
    /// File modification or creation.
    FileWrite { path: String },
    /// Generic arbitrary shell command execution.
    GenericShellCommand { command: String },
    /// Graceful process termination (`kill -15 <pid>`).
    ProcessTerminate { pid: u32 },
    /// Docker container restart (`docker restart <container_id>`).
    DockerRestart { container_id: String },
    /// Create empty file over SFTP
    SftpCreateFile { path: String },
    /// Create directory over SFTP
    SftpCreateDir { path: String },
    /// Rename/move path over SFTP
    SftpRename {
        source_path: String,
        destination_path: String,
    },
    /// Delete file or empty directory over SFTP
    SftpDelete { path: String, is_dir: bool },
    /// Save bounded UTF-8 edited text over SFTP
    SftpWriteText {
        path: String,
        size_bytes: u64,
        content_hash: String,
    },
    /// Upload file snapshot over SFTP
    SftpUpload {
        remote_path: String,
        size_bytes: u64,
        file_hash: String,
        display_filename: String,
    },
    /// Unknown or malformed capability.
    Unknown { raw: String },
}

impl Capability {
    pub fn is_generic_shell(&self) -> bool {
        matches!(self, Capability::GenericShellCommand { .. })
    }

    pub fn is_mutating(&self) -> bool {
        match self {
            Capability::ServiceInspect { .. } | Capability::FileRead { .. } => false,
            Capability::ServiceControl { .. }
            | Capability::FileWrite { .. }
            | Capability::GenericShellCommand { .. }
            | Capability::ProcessTerminate { .. }
            | Capability::DockerRestart { .. }
            | Capability::SftpCreateFile { .. }
            | Capability::SftpCreateDir { .. }
            | Capability::SftpRename { .. }
            | Capability::SftpDelete { .. }
            | Capability::SftpWriteText { .. }
            | Capability::SftpUpload { .. }
            | Capability::Unknown { .. } => true,
        }
    }

    /// Whether this capability is currently executable by the production SSH executor.
    pub fn is_production_executable(&self) -> bool {
        matches!(
            self,
            Capability::ServiceInspect { .. }
                | Capability::ServiceControl { .. }
                | Capability::FileRead { .. }
                | Capability::ProcessTerminate { .. }
                | Capability::DockerRestart { .. }
                | Capability::SftpCreateFile { .. }
                | Capability::SftpCreateDir { .. }
                | Capability::SftpRename { .. }
                | Capability::SftpDelete { .. }
                | Capability::SftpWriteText { .. }
                | Capability::SftpUpload { .. }
        )
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Capability::ServiceInspect { .. } => "service:inspect",
            Capability::ServiceControl { .. } => "service:control",
            Capability::FileRead { .. } => "file:read",
            Capability::FileWrite { .. } => "file:write",
            Capability::ProcessTerminate { .. } => "process:terminate",
            Capability::DockerRestart { .. } => "docker:restart",
            Capability::SftpCreateFile { .. } => "sftp:create_file",
            Capability::SftpCreateDir { .. } => "sftp:create_dir",
            Capability::SftpRename { .. } => "sftp:rename",
            Capability::SftpDelete { .. } => "sftp:delete",
            Capability::SftpWriteText { .. } => "sftp:write_text",
            Capability::SftpUpload { .. } => "sftp:upload",
            Capability::GenericShellCommand { .. } => "shell:execute",
            Capability::Unknown { .. } => "unknown",
        }
    }

    /// Fixed canonical numerical tag for deterministic digest calculation.
    pub fn canonical_tag(&self) -> u32 {
        match self {
            Capability::ServiceInspect { .. } => 1,
            Capability::FileRead { .. } => 2,
            Capability::ServiceControl { .. } => 3,
            Capability::FileWrite { .. } => 4,
            Capability::ProcessTerminate { .. } => 5,
            Capability::DockerRestart { .. } => 6,
            Capability::SftpCreateFile { .. } => 10,
            Capability::SftpCreateDir { .. } => 11,
            Capability::SftpRename { .. } => 12,
            Capability::SftpDelete { .. } => 13,
            Capability::SftpWriteText { .. } => 14,
            Capability::SftpUpload { .. } => 15,
            Capability::GenericShellCommand { .. } => 99,
            Capability::Unknown { .. } => 999,
        }
    }

    /// Returns the human-readable display command preview uniquely derived from the typed capability.
    /// Security Invariant: The display preview is derived on the native side.
    /// A caller or model cannot pair a capability with an unrelated command string.
    pub fn display_preview(&self) -> String {
        match self {
            Capability::ServiceInspect { service_name } => {
                format!("systemctl is-active {}", service_name)
            }
            Capability::ServiceControl {
                service_name,
                action,
            } => {
                format!("sudo systemctl {} {}", action.as_str(), service_name)
            }
            Capability::FileRead { path } => {
                format!("cat {}", path)
            }
            Capability::FileWrite { path } => {
                format!("write {}", path)
            }
            Capability::ProcessTerminate { pid } => {
                format!("kill -15 {}", pid)
            }
            Capability::DockerRestart { container_id } => {
                format!("docker restart {}", container_id)
            }
            Capability::SftpCreateFile { path } => {
                format!("sftp touch {}", path)
            }
            Capability::SftpCreateDir { path } => {
                format!("sftp mkdir {}", path)
            }
            Capability::SftpRename {
                source_path,
                destination_path,
            } => {
                format!("sftp mv {} -> {}", source_path, destination_path)
            }
            Capability::SftpDelete { path, is_dir } => {
                if *is_dir {
                    format!("sftp rmdir {}", path)
                } else {
                    format!("sftp rm {}", path)
                }
            }
            Capability::SftpWriteText {
                path,
                size_bytes,
                content_hash,
            } => {
                let short_hash = if content_hash.len() >= 12 {
                    &content_hash[..12]
                } else {
                    content_hash
                };
                format!(
                    "sftp save_text {} ({} 字节, sha256: {}...)",
                    path, size_bytes, short_hash
                )
            }
            Capability::SftpUpload {
                remote_path,
                size_bytes,
                file_hash,
                display_filename,
            } => {
                let short_hash = if file_hash.len() >= 12 {
                    &file_hash[..12]
                } else {
                    file_hash
                };
                format!(
                    "sftp upload {} -> {} ({} 字节, sha256: {}...)",
                    display_filename, remote_path, size_bytes, short_hash
                )
            }
            Capability::GenericShellCommand { command } => command.clone(),
            Capability::Unknown { raw } => raw.clone(),
        }
    }

    /// Explicit validation failing closed for empty/overlong names or unknown capabilities.
    pub fn validate(&self) -> Result<(), SecurityError> {
        match self {
            Capability::ServiceInspect { service_name } => {
                Self::validate_service_name(service_name)
            }
            Capability::ServiceControl { service_name, .. } => {
                Self::validate_service_name(service_name)
            }
            Capability::FileRead { path } => Self::validate_path(path),
            Capability::FileWrite { path } => Self::validate_path(path),
            Capability::ProcessTerminate { pid } => {
                if *pid <= 1 || *pid > 4_194_304 {
                    return Err(SecurityError::Validation(format!(
                        "Invalid PID {}: PID must be between 2 and 4194304 (PID 0 and 1 rejected)",
                        pid
                    )));
                }
                Ok(())
            }
            Capability::DockerRestart { container_id } => Self::validate_docker_id(container_id),
            Capability::SftpCreateFile { path } => {
                Self::validate_remote_path(path)?;
                if path == "/" {
                    return Err(SecurityError::Validation(
                        "Cannot create file at root path".into(),
                    ));
                }
                Ok(())
            }
            Capability::SftpCreateDir { path } => {
                Self::validate_remote_path(path)?;
                if path == "/" {
                    return Err(SecurityError::Validation(
                        "Cannot create root directory".into(),
                    ));
                }
                Ok(())
            }
            Capability::SftpRename {
                source_path,
                destination_path,
            } => {
                Self::validate_remote_path(source_path)?;
                Self::validate_remote_path(destination_path)?;
                if source_path == "/" || destination_path == "/" {
                    return Err(SecurityError::Validation(
                        "Cannot rename or replace root path".into(),
                    ));
                }
                if source_path == destination_path {
                    return Err(SecurityError::Validation(
                        "Source and destination paths cannot be identical".into(),
                    ));
                }
                Ok(())
            }
            Capability::SftpDelete { path, .. } => {
                Self::validate_remote_path(path)?;
                if path == "/" {
                    return Err(SecurityError::Validation("Cannot delete root path".into()));
                }
                Ok(())
            }
            Capability::SftpWriteText {
                path,
                size_bytes,
                content_hash,
            } => {
                Self::validate_remote_path(path)?;
                if path == "/" {
                    return Err(SecurityError::Validation(
                        "Cannot write text to root path".into(),
                    ));
                }
                if *size_bytes > 512 * 1024 {
                    return Err(SecurityError::Validation(format!(
                        "Edited text size {} exceeds maximum of 512 KiB (524288 bytes)",
                        size_bytes
                    )));
                }
                if content_hash.len() != 64 || !content_hash.chars().all(|c| c.is_ascii_hexdigit())
                {
                    return Err(SecurityError::Validation(
                        "Invalid content SHA-256 hash: must be 64 hexadecimal characters".into(),
                    ));
                }
                Ok(())
            }
            Capability::SftpUpload {
                remote_path,
                size_bytes,
                file_hash,
                display_filename,
            } => {
                Self::validate_remote_path(remote_path)?;
                if remote_path == "/" {
                    return Err(SecurityError::Validation(
                        "Cannot upload directly to root path without target filename".into(),
                    ));
                }
                if *size_bytes > 512 * 1024 * 1024 {
                    return Err(SecurityError::Validation(format!(
                        "Upload snapshot size {} exceeds maximum of 512 MiB",
                        size_bytes
                    )));
                }
                if file_hash.len() != 64 || !file_hash.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err(SecurityError::Validation(
                        "Invalid upload SHA-256 hash: must be 64 hexadecimal characters".into(),
                    ));
                }
                let trimmed_name = display_filename.trim();
                if trimmed_name.is_empty() || trimmed_name.len() > 256 {
                    return Err(SecurityError::Validation(
                        "Display filename must be between 1 and 256 characters".into(),
                    ));
                }
                if trimmed_name.contains('/')
                    || trimmed_name.contains('\\')
                    || trimmed_name.chars().any(|c| c.is_control())
                {
                    return Err(SecurityError::Validation(
                        "Display filename contains invalid characters or path separators".into(),
                    ));
                }
                Ok(())
            }
            Capability::GenericShellCommand { command } => {
                if command.trim().is_empty() {
                    return Err(SecurityError::Validation("Command cannot be empty".into()));
                }
                if command.len() > 4096 {
                    return Err(SecurityError::Validation(
                        "Command exceeds maximum length of 4096 bytes".into(),
                    ));
                }
                Err(SecurityError::Validation(
                    "Generic shell command capability is prohibited in Phase 1".into(),
                ))
            }
            Capability::Unknown { .. } => Err(SecurityError::Validation(
                "Unknown capability rejected: capability not recognized".into(),
            )),
        }
    }

    pub fn validate_remote_path(path: &str) -> Result<(), SecurityError> {
        if path.is_empty() {
            return Err(SecurityError::Validation(
                "Remote path cannot be empty".into(),
            ));
        }
        if path.len() > 4096 {
            return Err(SecurityError::Validation(
                "Remote path exceeds maximum length of 4096 bytes".into(),
            ));
        }
        if !path.starts_with('/') {
            return Err(SecurityError::Validation(
                "Remote path must be an absolute Unix-style path starting with '/'".into(),
            ));
        }
        if path.contains('\0') {
            return Err(SecurityError::Validation(
                "Remote path contains null character".into(),
            ));
        }
        if path.contains('\\') {
            return Err(SecurityError::Validation(
                "Remote path contains invalid character '\\'".into(),
            ));
        }
        if path.chars().any(|c| c.is_control()) {
            return Err(SecurityError::Validation(
                "Remote path contains control characters".into(),
            ));
        }
        for comp in path.split('/') {
            if comp == ".." {
                return Err(SecurityError::Validation(
                    "Path traversal ('..') is strictly prohibited in remote paths".into(),
                ));
            }
        }
        Ok(())
    }

    fn validate_path(path: &str) -> Result<(), SecurityError> {
        if path.trim().is_empty() {
            return Err(SecurityError::Validation("Path cannot be empty".into()));
        }
        if path.len() > 1024 {
            return Err(SecurityError::Validation(
                "Path exceeds maximum length of 1024 bytes".into(),
            ));
        }
        if path.contains('\0') {
            return Err(SecurityError::Validation("Path contains null byte".into()));
        }
        Ok(())
    }

    fn validate_service_name(name: &str) -> Result<(), SecurityError> {
        if name.trim().is_empty() {
            return Err(SecurityError::Validation(
                "Service name cannot be empty".into(),
            ));
        }
        if name.len() > 64 {
            return Err(SecurityError::Validation(
                "Service name exceeds maximum length of 64 bytes".into(),
            ));
        }
        if !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
        {
            return Err(SecurityError::Validation(
                "Service name contains invalid characters".into(),
            ));
        }
        // Reject option prefixes.
        //
        // `-` and `.` are legal *inside* a unit name, but a name that starts with
        // either would be parsed by `systemctl` as an option (or as a path) rather
        // than as a unit. `systemctl is-active -H evil` style confusion is exactly
        // the injection this grammar exists to prevent.
        let first = name.chars().next().expect("non-empty checked above");
        if !first.is_ascii_alphanumeric() {
            return Err(SecurityError::Validation(
                "Service name must start with an alphanumeric character".into(),
            ));
        }
        // A name ending in '-' or '.' is not a valid unit name either.
        let last = name.chars().next_back().expect("non-empty checked above");
        if !last.is_ascii_alphanumeric() {
            return Err(SecurityError::Validation(
                "Service name must end with an alphanumeric character".into(),
            ));
        }
        Ok(())
    }

    pub fn validate_docker_id(id: &str) -> Result<(), SecurityError> {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(SecurityError::Validation(
                "Docker container ID cannot be empty".into(),
            ));
        }
        if trimmed.len() < 12 || trimmed.len() > 64 {
            return Err(SecurityError::Validation(format!(
                "Docker container ID length must be between 12 and 64 characters (got {})",
                trimmed.len()
            )));
        }
        if !trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(SecurityError::Validation(
                "Docker container ID must contain only hexadecimal characters [0-9a-fA-F]".into(),
            ));
        }
        Ok(())
    }

    /// Canonical payload bytes for deterministic hashing with length-prefixed fields.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        let tag = self.canonical_tag();
        bytes.extend_from_slice(&tag.to_le_bytes());
        match self {
            Capability::ServiceInspect { service_name } => {
                let s_bytes = service_name.as_bytes();
                let len = u32::try_from(s_bytes.len()).expect("service name fits u32");
                bytes.extend_from_slice(&len.to_le_bytes());
                bytes.extend_from_slice(s_bytes);
            }
            Capability::ServiceControl {
                service_name,
                action,
            } => {
                let s_bytes = service_name.as_bytes();
                let len = u32::try_from(s_bytes.len()).expect("service name fits u32");
                bytes.extend_from_slice(&len.to_le_bytes());
                bytes.extend_from_slice(s_bytes);

                let act_tag = action.canonical_tag();
                bytes.extend_from_slice(&act_tag.to_le_bytes());
            }
            Capability::FileRead { path } => {
                let p_bytes = path.as_bytes();
                let len = u32::try_from(p_bytes.len()).expect("path fits u32");
                bytes.extend_from_slice(&len.to_le_bytes());
                bytes.extend_from_slice(p_bytes);
            }
            Capability::FileWrite { path } => {
                let p_bytes = path.as_bytes();
                let len = u32::try_from(p_bytes.len()).expect("path fits u32");
                bytes.extend_from_slice(&len.to_le_bytes());
                bytes.extend_from_slice(p_bytes);
            }
            Capability::ProcessTerminate { pid } => {
                bytes.extend_from_slice(&pid.to_le_bytes());
            }
            Capability::DockerRestart { container_id } => {
                let c_bytes = container_id.as_bytes();
                let len = u32::try_from(c_bytes.len()).expect("docker id fits u32");
                bytes.extend_from_slice(&len.to_le_bytes());
                bytes.extend_from_slice(c_bytes);
            }
            Capability::SftpCreateFile { path } => {
                let p_bytes = path.as_bytes();
                let len = u32::try_from(p_bytes.len()).expect("path fits u32");
                bytes.extend_from_slice(&len.to_le_bytes());
                bytes.extend_from_slice(p_bytes);
            }
            Capability::SftpCreateDir { path } => {
                let p_bytes = path.as_bytes();
                let len = u32::try_from(p_bytes.len()).expect("path fits u32");
                bytes.extend_from_slice(&len.to_le_bytes());
                bytes.extend_from_slice(p_bytes);
            }
            Capability::SftpRename {
                source_path,
                destination_path,
            } => {
                let s_bytes = source_path.as_bytes();
                let s_len = u32::try_from(s_bytes.len()).expect("source path fits u32");
                bytes.extend_from_slice(&s_len.to_le_bytes());
                bytes.extend_from_slice(s_bytes);

                let d_bytes = destination_path.as_bytes();
                let d_len = u32::try_from(d_bytes.len()).expect("dest path fits u32");
                bytes.extend_from_slice(&d_len.to_le_bytes());
                bytes.extend_from_slice(d_bytes);
            }
            Capability::SftpDelete { path, is_dir } => {
                let p_bytes = path.as_bytes();
                let len = u32::try_from(p_bytes.len()).expect("path fits u32");
                bytes.extend_from_slice(&len.to_le_bytes());
                bytes.extend_from_slice(p_bytes);
                bytes.push(if *is_dir { 1 } else { 0 });
            }
            Capability::SftpWriteText {
                path,
                size_bytes,
                content_hash,
            } => {
                let p_bytes = path.as_bytes();
                let len = u32::try_from(p_bytes.len()).expect("path fits u32");
                bytes.extend_from_slice(&len.to_le_bytes());
                bytes.extend_from_slice(p_bytes);

                bytes.extend_from_slice(&size_bytes.to_le_bytes());

                let h_bytes = content_hash.as_bytes();
                let h_len = u32::try_from(h_bytes.len()).expect("hash fits u32");
                bytes.extend_from_slice(&h_len.to_le_bytes());
                bytes.extend_from_slice(h_bytes);
            }
            Capability::SftpUpload {
                remote_path,
                size_bytes,
                file_hash,
                display_filename,
            } => {
                let p_bytes = remote_path.as_bytes();
                let len = u32::try_from(p_bytes.len()).expect("path fits u32");
                bytes.extend_from_slice(&len.to_le_bytes());
                bytes.extend_from_slice(p_bytes);

                bytes.extend_from_slice(&size_bytes.to_le_bytes());

                let h_bytes = file_hash.as_bytes();
                let h_len = u32::try_from(h_bytes.len()).expect("hash fits u32");
                bytes.extend_from_slice(&h_len.to_le_bytes());
                bytes.extend_from_slice(h_bytes);

                let f_bytes = display_filename.as_bytes();
                let f_len = u32::try_from(f_bytes.len()).expect("filename fits u32");
                bytes.extend_from_slice(&f_len.to_le_bytes());
                bytes.extend_from_slice(f_bytes);
            }
            Capability::GenericShellCommand { command } => {
                let c_bytes = command.as_bytes();
                let len = u32::try_from(c_bytes.len()).expect("command fits u32");
                bytes.extend_from_slice(&len.to_le_bytes());
                bytes.extend_from_slice(c_bytes);
            }
            Capability::Unknown { raw } => {
                let r_bytes = raw.as_bytes();
                let len = u32::try_from(r_bytes.len()).expect("raw fits u32");
                bytes.extend_from_slice(&len.to_le_bytes());
                bytes.extend_from_slice(r_bytes);
            }
        }
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The service-name grammar is the only thing standing between a model-supplied
    /// string and `systemctl`'s argument parser, so it is tested directly.
    #[test]
    fn test_service_name_grammar_rejects_injection_shapes() {
        let accepted = ["nginx", "app.service", "my_service-1", "a"];
        for name in accepted {
            assert!(
                Capability::ServiceInspect {
                    service_name: name.to_string()
                }
                .validate()
                .is_ok(),
                "expected {name} to be accepted"
            );
        }

        let rejected = [
            "",                      // empty
            "   ",                   // whitespace only
            "-H",                    // option prefix
            "--user",                // long option prefix
            "-",                     // bare option marker
            ".hidden",               // leading dot
            "nginx; rm -rf /",       // command separator
            "nginx && whoami",       // shell chaining
            "nginx|cat /etc/passwd", // pipe
            "nginx`id`",             // command substitution
            "nginx$(id)",            // command substitution
            "nginx name",            // space
            "../../etc/passwd",      // traversal
            "nginx\nother",          // newline
            "nginx'",                // quote
            "nginx\"",               // quote
            "nginx>out",             // redirection
            "nginx*",                // glob
            "nginx.service-",        // trailing separator
        ];
        for name in rejected {
            assert!(
                Capability::ServiceInspect {
                    service_name: name.to_string()
                }
                .validate()
                .is_err(),
                "expected {name:?} to be rejected"
            );
        }
    }

    #[test]
    fn test_service_control_verb_comes_from_a_closed_enum() {
        // Every accepted verb is a fixed keyword; the model cannot supply a
        // subcommand, only choose one of these.
        for action in [
            ServiceAction::Start,
            ServiceAction::Stop,
            ServiceAction::Restart,
            ServiceAction::Reload,
        ] {
            let cap = Capability::ServiceControl {
                service_name: "nginx".to_string(),
                action,
            };
            assert!(cap.validate().is_ok());
            assert!(cap.is_mutating());
        }

        assert!(!Capability::ServiceInspect {
            service_name: "nginx".to_string()
        }
        .is_mutating());
    }

    #[test]
    fn test_service_display_preview_is_derived_from_the_typed_capability() {
        // The preview must be a pure function of the capability, never a
        // caller-supplied command string.
        let inspect = Capability::ServiceInspect {
            service_name: "nginx".to_string(),
        };
        assert_eq!(inspect.display_preview(), "systemctl is-active nginx");

        let control = Capability::ServiceControl {
            service_name: "nginx".to_string(),
            action: ServiceAction::Restart,
        };
        assert_eq!(control.display_preview(), "sudo systemctl restart nginx");
    }

    #[test]
    fn test_process_terminate_validation() {
        let cap_zero = Capability::ProcessTerminate { pid: 0 };
        assert!(cap_zero.validate().is_err());

        let cap_one = Capability::ProcessTerminate { pid: 1 };
        assert!(cap_one.validate().is_err());

        let cap_valid = Capability::ProcessTerminate { pid: 1450 };
        assert!(cap_valid.validate().is_ok());
        assert_eq!(cap_valid.display_preview(), "kill -15 1450");
        assert_eq!(cap_valid.display_name(), "process:terminate");
        assert_eq!(cap_valid.canonical_tag(), 5);

        let cap_max = Capability::ProcessTerminate { pid: 4_194_304 };
        assert!(cap_max.validate().is_ok());

        let cap_over = Capability::ProcessTerminate { pid: 4_194_305 };
        assert!(cap_over.validate().is_err());
    }

    #[test]
    fn test_docker_restart_validation() {
        let cap_short = Capability::DockerRestart {
            container_id: "1a2b3c".to_string(),
        };
        assert!(cap_short.validate().is_err());

        let cap_non_hex = Capability::DockerRestart {
            container_id: "c-app-01-web-server".to_string(),
        };
        assert!(cap_non_hex.validate().is_err());

        let cap_injection = Capability::DockerRestart {
            container_id: "1234567890ab; rm -rf /".to_string(),
        };
        assert!(cap_injection.validate().is_err());

        let cap_valid_12 = Capability::DockerRestart {
            container_id: "1a2b3c4d5e6f".to_string(),
        };
        assert!(cap_valid_12.validate().is_ok());
        assert_eq!(
            cap_valid_12.display_preview(),
            "docker restart 1a2b3c4d5e6f"
        );
        assert_eq!(cap_valid_12.display_name(), "docker:restart");
        assert_eq!(cap_valid_12.canonical_tag(), 6);

        let cap_valid_64 = Capability::DockerRestart {
            container_id: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                .to_string(),
        };
        assert!(cap_valid_64.validate().is_ok());

        let cap_over_64 = Capability::DockerRestart {
            container_id: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855aa"
                .to_string(),
        };
        assert!(cap_over_64.validate().is_err());
    }

    #[test]
    fn test_canonical_bytes_deterministic_and_unique() {
        let cap1 = Capability::ProcessTerminate { pid: 1450 };
        let cap2 = Capability::ProcessTerminate { pid: 1450 };
        let cap3 = Capability::ProcessTerminate { pid: 1451 };

        assert_eq!(cap1.canonical_bytes(), cap2.canonical_bytes());
        assert_ne!(cap1.canonical_bytes(), cap3.canonical_bytes());

        let d1 = Capability::DockerRestart {
            container_id: "1a2b3c4d5e6f".to_string(),
        };
        let d2 = Capability::DockerRestart {
            container_id: "1a2b3c4d5e6f".to_string(),
        };
        let d3 = Capability::DockerRestart {
            container_id: "1a2b3c4d5e60".to_string(),
        };
        assert_eq!(d1.canonical_bytes(), d2.canonical_bytes());
        assert_ne!(d1.canonical_bytes(), d3.canonical_bytes());
    }

    #[test]
    fn test_sftp_create_file_and_dir_validation() {
        let f_ok = Capability::SftpCreateFile {
            path: "/var/www/app/index.js".to_string(),
        };
        assert!(f_ok.validate().is_ok());
        assert_eq!(f_ok.display_preview(), "sftp touch /var/www/app/index.js");
        assert_eq!(f_ok.canonical_tag(), 10);
        assert!(f_ok.is_production_executable());
        assert!(f_ok.is_mutating());

        let f_root = Capability::SftpCreateFile {
            path: "/".to_string(),
        };
        assert!(f_root.validate().is_err());

        let d_ok = Capability::SftpCreateDir {
            path: "/var/www/app/logs".to_string(),
        };
        assert!(d_ok.validate().is_ok());
        assert_eq!(d_ok.display_preview(), "sftp mkdir /var/www/app/logs");
        assert_eq!(d_ok.canonical_tag(), 11);
        assert!(d_ok.is_production_executable());
        assert!(d_ok.is_mutating());

        let d_root = Capability::SftpCreateDir {
            path: "/".to_string(),
        };
        assert!(d_root.validate().is_err());

        // Traversal and invalid characters
        let f_trav = Capability::SftpCreateFile {
            path: "/var/www/../etc/passwd".to_string(),
        };
        assert!(f_trav.validate().is_err());
        let f_bslash = Capability::SftpCreateFile {
            path: "/var\\www".to_string(),
        };
        assert!(f_bslash.validate().is_err());
        let f_nul = Capability::SftpCreateFile {
            path: "/var/www\0/app".to_string(),
        };
        assert!(f_nul.validate().is_err());
    }

    #[test]
    fn test_sftp_rename_validation() {
        let ren_ok = Capability::SftpRename {
            source_path: "/var/www/old.txt".to_string(),
            destination_path: "/var/www/new.txt".to_string(),
        };
        assert!(ren_ok.validate().is_ok());
        assert_eq!(
            ren_ok.display_preview(),
            "sftp mv /var/www/old.txt -> /var/www/new.txt"
        );
        assert_eq!(ren_ok.canonical_tag(), 12);
        assert!(ren_ok.is_production_executable());

        // Identical source and dest
        let ren_same = Capability::SftpRename {
            source_path: "/var/www/file.txt".to_string(),
            destination_path: "/var/www/file.txt".to_string(),
        };
        assert!(ren_same.validate().is_err());

        // Root path source or dest
        let ren_root_src = Capability::SftpRename {
            source_path: "/".to_string(),
            destination_path: "/var/www".to_string(),
        };
        assert!(ren_root_src.validate().is_err());
        let ren_root_dst = Capability::SftpRename {
            source_path: "/var/www".to_string(),
            destination_path: "/".to_string(),
        };
        assert!(ren_root_dst.validate().is_err());
    }

    #[test]
    fn test_sftp_delete_validation() {
        let del_file = Capability::SftpDelete {
            path: "/var/www/temp.log".to_string(),
            is_dir: false,
        };
        assert!(del_file.validate().is_ok());
        assert_eq!(del_file.display_preview(), "sftp rm /var/www/temp.log");
        assert_eq!(del_file.canonical_tag(), 13);
        assert!(del_file.is_production_executable());

        let del_dir = Capability::SftpDelete {
            path: "/var/www/old_logs".to_string(),
            is_dir: true,
        };
        assert!(del_dir.validate().is_ok());
        assert_eq!(del_dir.display_preview(), "sftp rmdir /var/www/old_logs");

        // Root path deletion rejected
        let del_root = Capability::SftpDelete {
            path: "/".to_string(),
            is_dir: true,
        };
        assert!(del_root.validate().is_err());
    }

    #[test]
    fn test_sftp_write_text_validation() {
        let hash_64 =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string();
        let wt_ok = Capability::SftpWriteText {
            path: "/var/www/config.json".to_string(),
            size_bytes: 1024,
            content_hash: hash_64.clone(),
        };
        assert!(wt_ok.validate().is_ok());
        assert_eq!(wt_ok.canonical_tag(), 14);
        assert!(wt_ok.is_production_executable());
        assert!(wt_ok
            .display_preview()
            .contains("sftp save_text /var/www/config.json"));

        // Over 512 KiB rejected
        let wt_too_large = Capability::SftpWriteText {
            path: "/var/www/huge.txt".to_string(),
            size_bytes: 512 * 1024 + 1,
            content_hash: hash_64.clone(),
        };
        assert!(wt_too_large.validate().is_err());

        // Invalid hash rejected
        let wt_bad_hash = Capability::SftpWriteText {
            path: "/var/www/bad.txt".to_string(),
            size_bytes: 10,
            content_hash: "not-a-valid-hex-hash".to_string(),
        };
        assert!(wt_bad_hash.validate().is_err());

        // Root path rejected
        let wt_root = Capability::SftpWriteText {
            path: "/".to_string(),
            size_bytes: 10,
            content_hash: hash_64,
        };
        assert!(wt_root.validate().is_err());
    }

    #[test]
    fn test_sftp_upload_validation() {
        let hash_64 =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string();
        let up_ok = Capability::SftpUpload {
            remote_path: "/var/www/app/archive.tar.gz".to_string(),
            size_bytes: 10 * 1024 * 1024,
            file_hash: hash_64.clone(),
            display_filename: "archive.tar.gz".to_string(),
        };
        assert!(up_ok.validate().is_ok());
        assert_eq!(up_ok.canonical_tag(), 15);
        assert!(up_ok.is_production_executable());
        assert!(up_ok
            .display_preview()
            .contains("sftp upload archive.tar.gz -> /var/www/app/archive.tar.gz"));

        // Over 512 MiB rejected
        let up_too_large = Capability::SftpUpload {
            remote_path: "/var/www/huge.bin".to_string(),
            size_bytes: 512 * 1024 * 1024 + 1,
            file_hash: hash_64.clone(),
            display_filename: "huge.bin".to_string(),
        };
        assert!(up_too_large.validate().is_err());

        // Display filename with path separators or control chars rejected
        let up_bad_fname = Capability::SftpUpload {
            remote_path: "/var/www/safe.bin".to_string(),
            size_bytes: 100,
            file_hash: hash_64.clone(),
            display_filename: "sub/dir/file.bin".to_string(),
        };
        assert!(up_bad_fname.validate().is_err());
        let up_bslash_fname = Capability::SftpUpload {
            remote_path: "/var/www/safe.bin".to_string(),
            size_bytes: 100,
            file_hash: hash_64.clone(),
            display_filename: "dir\\file.bin".to_string(),
        };
        assert!(up_bslash_fname.validate().is_err());
        let up_ctrl_fname = Capability::SftpUpload {
            remote_path: "/var/www/safe.bin".to_string(),
            size_bytes: 100,
            file_hash: hash_64,
            display_filename: "file\nname.bin".to_string(),
        };
        assert!(up_ctrl_fname.validate().is_err());
    }

    #[test]
    fn test_sftp_canonical_bytes_deterministic_and_unique() {
        let hash_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
        let hash_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string();

        let cap1 = Capability::SftpWriteText {
            path: "/var/www/a.txt".to_string(),
            size_bytes: 100,
            content_hash: hash_a.clone(),
        };
        let cap2 = Capability::SftpWriteText {
            path: "/var/www/a.txt".to_string(),
            size_bytes: 100,
            content_hash: hash_a.clone(),
        };
        let cap3 = Capability::SftpWriteText {
            path: "/var/www/b.txt".to_string(),
            size_bytes: 100,
            content_hash: hash_a.clone(),
        };
        let cap4 = Capability::SftpWriteText {
            path: "/var/www/a.txt".to_string(),
            size_bytes: 101,
            content_hash: hash_a,
        };
        let cap5 = Capability::SftpWriteText {
            path: "/var/www/a.txt".to_string(),
            size_bytes: 100,
            content_hash: hash_b,
        };

        assert_eq!(cap1.canonical_bytes(), cap2.canonical_bytes());
        assert_ne!(cap1.canonical_bytes(), cap3.canonical_bytes());
        assert_ne!(cap1.canonical_bytes(), cap4.canonical_bytes());
        assert_ne!(cap1.canonical_bytes(), cap5.canonical_bytes());

        let up1 = Capability::SftpUpload {
            remote_path: "/a".to_string(),
            size_bytes: 10,
            file_hash: "1111111111111111111111111111111111111111111111111111111111111111"
                .to_string(),
            display_filename: "a.dat".to_string(),
        };
        let up2 = Capability::SftpUpload {
            remote_path: "/a".to_string(),
            size_bytes: 10,
            file_hash: "1111111111111111111111111111111111111111111111111111111111111111"
                .to_string(),
            display_filename: "a.dat".to_string(),
        };
        let up3 = Capability::SftpUpload {
            remote_path: "/a".to_string(),
            size_bytes: 10,
            file_hash: "1111111111111111111111111111111111111111111111111111111111111111"
                .to_string(),
            display_filename: "different.dat".to_string(),
        };
        assert_eq!(up1.canonical_bytes(), up2.canonical_bytes());
        assert_ne!(up1.canonical_bytes(), up3.canonical_bytes());
    }
}
