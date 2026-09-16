//! Process and Docker host inspection tools.
//!
//! Separates real typed native host inspection operations from explicit demo adapters.
//! Mutating operations (kill process, restart container) must pass through the security broker.

use crate::security::broker::generate_os_random_id;
use crate::security::broker::SecurityBroker;
use crate::security::capability::Capability;
use crate::security::ids::{HostId, ProposalId, SessionId};
use crate::security::proposal::{OperationProposal, ProposalOrigin};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostProcessItem {
    pub pid: u32,
    pub user: String,
    pub cpu: String,
    pub mem: String,
    pub status: String,
    pub command: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerContainerItem {
    pub id: String,
    pub name: String,
    pub image: String,
    pub status: String,
    pub ports: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronTaskItem {
    pub schedule: String,
    pub command: String,
    pub source: String,
}

/// Explicit demo adapter for demo-profile hosts.
pub struct DemoToolsAdapter;

impl DemoToolsAdapter {
    pub fn get_processes() -> Vec<HostProcessItem> {
        vec![
            HostProcessItem {
                pid: 1,
                user: "root".to_string(),
                cpu: "0.0".to_string(),
                mem: "0.2".to_string(),
                status: "S".to_string(),
                command: "/sbin/init".to_string(),
            },
            HostProcessItem {
                pid: 1204,
                user: "www-data".to_string(),
                cpu: "0.4".to_string(),
                mem: "2.8".to_string(),
                status: "S".to_string(),
                command: "nginx: worker process".to_string(),
            },
            HostProcessItem {
                pid: 1450,
                user: "node".to_string(),
                cpu: "1.2".to_string(),
                mem: "8.4".to_string(),
                status: "S".to_string(),
                command: "node /var/www/app/server.js".to_string(),
            },
            HostProcessItem {
                pid: 1890,
                user: "mysql".to_string(),
                cpu: "0.6".to_string(),
                mem: "12.1".to_string(),
                status: "S".to_string(),
                command: "/usr/sbin/mysqld".to_string(),
            },
            HostProcessItem {
                pid: 2105,
                user: "root".to_string(),
                cpu: "0.0".to_string(),
                mem: "0.5".to_string(),
                status: "S".to_string(),
                command: "/usr/sbin/sshd -D".to_string(),
            },
            HostProcessItem {
                pid: 2841,
                user: "ops".to_string(),
                cpu: "0.0".to_string(),
                mem: "0.4".to_string(),
                status: "R".to_string(),
                command: "top -b -n 1".to_string(),
            },
        ]
    }

    pub fn get_docker_containers() -> Vec<DockerContainerItem> {
        vec![
            DockerContainerItem {
                id: "1a2b3c4d5e01".to_string(),
                name: "web-frontend".to_string(),
                image: "nginx:alpine".to_string(),
                status: "Up 4 days".to_string(),
                ports: "0.0.0.0:80->80/tcp".to_string(),
            },
            DockerContainerItem {
                id: "1a2b3c4d5e02".to_string(),
                name: "api-backend".to_string(),
                image: "node:20-alpine".to_string(),
                status: "Up 12 hours".to_string(),
                ports: "127.0.0.1:3000->3000/tcp".to_string(),
            },
            DockerContainerItem {
                id: "1a2b3c4d5e03".to_string(),
                name: "postgres-db".to_string(),
                image: "postgres:15".to_string(),
                status: "Up 10 days".to_string(),
                ports: "127.0.0.1:5432->5432/tcp".to_string(),
            },
            DockerContainerItem {
                id: "1a2b3c4d5e04".to_string(),
                name: "cache-redis".to_string(),
                image: "redis:7-alpine".to_string(),
                status: "Up 10 days".to_string(),
                ports: "127.0.0.1:6379->6379/tcp".to_string(),
            },
        ]
    }

    pub fn get_cron_tasks() -> Vec<CronTaskItem> {
        vec![
            CronTaskItem {
                schedule: "0 2 * * *".to_string(),
                command: "/opt/scripts/backup_db.sh".to_string(),
                source: "Demo 样本".to_string(),
            },
            CronTaskItem {
                schedule: "*/15 * * * *".to_string(),
                command: "curl -fsS http://127.0.0.1:3000/health".to_string(),
                source: "Demo 样本".to_string(),
            },
        ]
    }
}

#[derive(Deserialize)]
struct DockerJsonItem {
    #[serde(alias = "ID", alias = "id")]
    id: Option<String>,
    #[serde(alias = "Names", alias = "names")]
    names: Option<String>,
    #[serde(alias = "Image", alias = "image")]
    image: Option<String>,
    #[serde(alias = "Status", alias = "status")]
    status: Option<String>,
    #[serde(alias = "Ports", alias = "ports")]
    ports: Option<String>,
}

pub struct HostToolsService;

impl HostToolsService {
    pub const PROCESS_COMMAND: &'static str = "ps -eo pid,user,%cpu,%mem,stat,args";
    pub const DOCKER_LIST_COMMAND: &'static str = "docker ps -a --no-trunc --format '{{json .}}'";
    pub const CRON_LIST_COMMAND: &'static str = "crontab -l";
    pub const MAX_PROCESS_ROWS: usize = 500;
    pub const MAX_DOCKER_ROWS: usize = 200;
    pub const MAX_FIELD_LEN: usize = 256;
    pub const MAX_CRON_ROWS: usize = 200;

    /// Robust parser for standard Linux ps output preserving spaces in arguments.
    pub fn parse_process_list(raw_stdout: &str) -> Result<Vec<HostProcessItem>, String> {
        let mut items = Vec::new();
        for line in raw_stdout.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.is_empty() {
                continue;
            }
            if parts[0].eq_ignore_ascii_case("pid") {
                continue;
            }
            if parts.len() < 5 {
                continue;
            }
            let pid: u32 = match parts[0].parse() {
                Ok(p) => p,
                Err(_) => continue,
            };
            let user = parts[1].chars().take(64).collect::<String>();
            let cpu = parts[2].chars().take(16).collect::<String>();
            let mem = parts[3].chars().take(16).collect::<String>();
            let status = parts[4].chars().take(16).collect::<String>();

            // The remaining command text preserves internal whitespace
            let mut command = "";
            let mut token_count = 0;
            let mut in_token = false;
            for (idx, ch) in trimmed.char_indices() {
                if ch.is_whitespace() {
                    if in_token {
                        in_token = false;
                        token_count += 1;
                        if token_count == 5 {
                            command = trimmed[idx..].trim_start();
                            break;
                        }
                    }
                } else if !in_token {
                    in_token = true;
                }
            }

            let bounded_command = command.chars().take(512).collect::<String>();
            items.push(HostProcessItem {
                pid,
                user,
                cpu,
                mem,
                status,
                command: bounded_command,
            });
            if items.len() >= Self::MAX_PROCESS_ROWS {
                break;
            }
        }
        Ok(items)
    }

    /// Robust parser for Docker JSON-per-line format (--no-trunc).
    pub fn parse_docker_containers(raw_stdout: &str) -> Result<Vec<DockerContainerItem>, String> {
        let trimmed = raw_stdout.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        let mut containers = Vec::new();
        for line in trimmed.lines() {
            let line_trimmed = line.trim();
            if line_trimmed.is_empty() {
                continue;
            }
            let item: DockerJsonItem = serde_json::from_str(line_trimmed).map_err(|e| {
                format!("Docker JSON 解析失败 (无效行:「{}」): {}", line_trimmed, e)
            })?;
            let raw_id = item.id.unwrap_or_default().trim().to_string();
            if let Err(e) = Capability::validate_docker_id(&raw_id) {
                return Err(format!("Docker 容器响应包含非法容器 ID: {}", e));
            }
            let id = raw_id;
            let name = item
                .names
                .unwrap_or_default()
                .trim()
                .chars()
                .take(Self::MAX_FIELD_LEN)
                .collect::<String>();
            let image = item
                .image
                .unwrap_or_default()
                .trim()
                .chars()
                .take(Self::MAX_FIELD_LEN)
                .collect::<String>();
            let status = item
                .status
                .unwrap_or_default()
                .trim()
                .chars()
                .take(Self::MAX_FIELD_LEN)
                .collect::<String>();
            let ports = item
                .ports
                .unwrap_or_default()
                .trim()
                .chars()
                .take(Self::MAX_FIELD_LEN)
                .collect::<String>();

            containers.push(DockerContainerItem {
                id,
                name,
                image,
                status,
                ports,
            });
            if containers.len() >= Self::MAX_DOCKER_ROWS {
                break;
            }
        }
        Ok(containers)
    }

    /// Parses the current user's crontab as hostile text. Environment assignments,
    /// comments and blank lines are excluded; fields are bounded before IPC return.
    pub fn parse_cron_tasks(raw_stdout: &str) -> Vec<CronTaskItem> {
        let mut tasks = Vec::new();
        for raw_line in raw_stdout.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.contains('\0') {
                continue;
            }

            let (schedule, command) = if line.starts_with('@') {
                match line.split_once(char::is_whitespace) {
                    Some((schedule, command)) => (schedule.to_string(), command.trim().to_string()),
                    None => continue,
                }
            } else {
                let fields: Vec<&str> = line.split_whitespace().collect();
                if fields.len() < 6 {
                    continue;
                }
                (fields[..5].join(" "), fields[5..].join(" "))
            };

            if command.is_empty() {
                continue;
            }
            tasks.push(CronTaskItem {
                schedule: schedule.chars().take(96).collect(),
                command: command.chars().take(512).collect(),
                source: "用户 crontab".to_string(),
            });
            if tasks.len() >= Self::MAX_CRON_ROWS {
                break;
            }
        }
        tasks
    }

    /// Proposes a safe process termination through the security broker.
    pub fn propose_kill_process(
        broker: &mut SecurityBroker,
        host_id: &str,
        session_id: &str,
        session_generation: u64,
        pid: u32,
        command: &str,
        now_utc: i64,
    ) -> Result<OperationProposal, String> {
        let prop_id_str = generate_os_random_id("prop-kill").map_err(|e| e.to_string())?;

        let proposal = OperationProposal::new(
            ProposalId::new(prop_id_str),
            ProposalOrigin::UserManual,
            HostId::new(host_id),
            SessionId::new(session_id),
            session_generation,
            broker.policy().revision,
            Capability::ProcessTerminate { pid },
            format!(
                "终止进程 PID {} ({})",
                pid,
                command.chars().take(128).collect::<String>()
            ),
            now_utc,
            now_utc + broker.policy().max_proposal_validity_secs,
        )
        .map_err(|e| e.to_string())?;

        broker
            .store_pending_proposal(proposal.clone())
            .map_err(|e| e.to_string())?;
        Ok(proposal)
    }

    /// Proposes a safe Docker container restart through the security broker.
    pub fn propose_restart_container(
        broker: &mut SecurityBroker,
        host_id: &str,
        session_id: &str,
        session_generation: u64,
        container_id: &str,
        now_utc: i64,
    ) -> Result<OperationProposal, String> {
        let trimmed_id = container_id.trim();
        Capability::validate_docker_id(trimmed_id).map_err(|e| e.to_string())?;

        let prop_id_str = generate_os_random_id("prop-docker").map_err(|e| e.to_string())?;

        let proposal = OperationProposal::new(
            ProposalId::new(prop_id_str),
            ProposalOrigin::UserManual,
            HostId::new(host_id),
            SessionId::new(session_id),
            session_generation,
            broker.policy().revision,
            Capability::DockerRestart {
                container_id: trimmed_id.to_string(),
            },
            format!("安全审查：重启容器 {}", trimmed_id),
            now_utc,
            now_utc + broker.policy().max_proposal_validity_secs,
        )
        .map_err(|e| e.to_string())?;

        broker
            .store_pending_proposal(proposal.clone())
            .map_err(|e| e.to_string())?;
        Ok(proposal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::broker::MockClock;
    use crate::security::policy::SecurityPolicy;
    use std::sync::Arc;

    #[test]
    fn test_demo_tools_adapter_returns_typed_data() {
        let procs = DemoToolsAdapter::get_processes();
        assert_eq!(procs.len(), 6);
        assert!(procs.iter().any(|p| p.command.contains("nginx")));

        let containers = DemoToolsAdapter::get_docker_containers();
        assert_eq!(containers.len(), 4);
        assert!(containers.iter().any(|c| c.name == "web-frontend"));
        for c in &containers {
            assert!(Capability::validate_docker_id(&c.id).is_ok());
        }
    }

    #[test]
    fn test_parse_process_list_robustness() {
        let raw = r#"
  PID USER     %CPU %MEM STAT ARGS
    1 root      0.0  0.1 Ss   /sbin/init splash
  1450 node      1.5  4.2 Sl   node /var/www/app/server.js --port 3000 --prod
  1890 mysql     0.6 12.1 S    /usr/sbin/mysqld --daemonize --pid-file=/run/mysqld.pid
  99999 malformed
"#;
        let procs = HostToolsService::parse_process_list(raw).unwrap();
        assert_eq!(procs.len(), 3);

        let init_proc = &procs[0];
        assert_eq!(init_proc.pid, 1);
        assert_eq!(init_proc.user, "root");
        assert_eq!(init_proc.cpu, "0.0");
        assert_eq!(init_proc.mem, "0.1");
        assert_eq!(init_proc.status, "Ss");
        assert_eq!(init_proc.command, "/sbin/init splash");

        let node_proc = &procs[1];
        assert_eq!(node_proc.pid, 1450);
        assert_eq!(
            node_proc.command,
            "node /var/www/app/server.js --port 3000 --prod"
        );

        let empty = HostToolsService::parse_process_list("").unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn test_parse_docker_containers_robustness() {
        let raw_json = r#"{"ID":"1a2b3c4d5e6f","Names":"web-frontend","Image":"nginx:alpine","Status":"Up 4 days","Ports":"0.0.0.0:80->80/tcp"}
{"ID":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","Names":"api-backend","Image":"node:20-alpine","Status":"Up 12 hours","Ports":"127.0.0.1:3000->3000/tcp"}
"#;
        let containers = HostToolsService::parse_docker_containers(raw_json).unwrap();
        assert_eq!(containers.len(), 2);
        assert_eq!(containers[0].id, "1a2b3c4d5e6f");
        assert_eq!(containers[0].name, "web-frontend");
        assert_eq!(containers[0].image, "nginx:alpine");
        assert_eq!(containers[0].ports, "0.0.0.0:80->80/tcp");
        assert_eq!(
            containers[1].id,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        // Empty response
        let empty = HostToolsService::parse_docker_containers("").unwrap();
        assert!(empty.is_empty());

        // Malformed non-JSON returns error
        let malformed =
            HostToolsService::parse_docker_containers("Cannot connect to the Docker daemon");
        assert!(malformed.is_err());

        // Invalid container ID containing shell metachars
        let invalid_id =
            r#"{"ID":"invalid;rm","Names":"bad","Image":"bad","Status":"Up","Ports":""}"#;
        assert!(HostToolsService::parse_docker_containers(invalid_id).is_err());

        // Overlong container ID (>64 hex chars) must be REJECTED, not silently truncated
        let overlong_id = format!(
            r#"{{"ID":"{}","Names":"overlong","Image":"nginx","Status":"Up","Ports":""}}"#,
            "a".repeat(65)
        );
        assert!(HostToolsService::parse_docker_containers(&overlong_id).is_err());

        // Under-length container ID (<12 hex chars) must be REJECTED
        let short_id =
            r#"{"ID":"1a2b3c4d5e0","Names":"short","Image":"nginx","Status":"Up","Ports":""}"#;
        assert!(HostToolsService::parse_docker_containers(short_id).is_err());
    }

    #[test]
    fn test_mutating_actions_create_proposals_in_broker() {
        let clock = Arc::new(MockClock::new(1700000000));
        let mut broker = SecurityBroker::new(SecurityPolicy::default(), clock);

        let prop = HostToolsService::propose_kill_process(
            &mut broker,
            "web-prod-01",
            "sess-demo-01",
            1,
            1450,
            "node server.js",
            1700000000,
        )
        .expect("propose kill");

        assert_eq!(broker.pending_proposals_count(), 1);
        assert_eq!(prop.exact_command, "kill -15 1450");
        assert_eq!(prop.capability.display_name(), "process:terminate");
        assert_eq!(prop.session_generation, 1);
        assert!(prop.display_summary.contains("PID 1450"));

        let docker_prop = HostToolsService::propose_restart_container(
            &mut broker,
            "web-prod-01",
            "sess-demo-01",
            1,
            "1a2b3c4d5e01",
            1700000000,
        )
        .expect("propose docker restart");

        assert_eq!(broker.pending_proposals_count(), 2);
        assert_eq!(docker_prop.exact_command, "docker restart 1a2b3c4d5e01");
        assert_eq!(docker_prop.capability.display_name(), "docker:restart");
        assert_eq!(docker_prop.session_generation, 1);
        assert!(docker_prop.display_summary.contains("1a2b3c4d5e01"));

        // Reject invalid PID 0 and 1
        assert!(HostToolsService::propose_kill_process(
            &mut broker,
            "web-prod-01",
            "sess-demo-01",
            1,
            0,
            "kernel",
            1700000000
        )
        .is_err());
        assert!(HostToolsService::propose_kill_process(
            &mut broker,
            "web-prod-01",
            "sess-demo-01",
            1,
            1,
            "init",
            1700000000
        )
        .is_err());

        // Reject session generation 0
        assert!(HostToolsService::propose_kill_process(
            &mut broker,
            "web-prod-01",
            "sess-demo-01",
            0,
            1450,
            "node server.js",
            1700000000
        )
        .is_err());
        assert!(HostToolsService::propose_restart_container(
            &mut broker,
            "web-prod-01",
            "sess-demo-01",
            0,
            "1a2b3c4d5e01",
            1700000000
        )
        .is_err());

        // Reject invalid Docker IDs: non-hex, metachars, short, overlong
        assert!(HostToolsService::propose_restart_container(
            &mut broker,
            "web-prod-01",
            "sess-demo-01",
            1,
            "not-hex-id-invalid!",
            1700000000
        )
        .is_err());
        assert!(HostToolsService::propose_restart_container(
            &mut broker,
            "web-prod-01",
            "sess-demo-01",
            1,
            "1a2b3c4d5e0", // 11 chars
            1700000000
        )
        .is_err());
        assert!(HostToolsService::propose_restart_container(
            &mut broker,
            "web-prod-01",
            "sess-demo-01",
            1,
            &"a".repeat(65), // 65 chars
            1700000000
        )
        .is_err());
        assert!(HostToolsService::propose_restart_container(
            &mut broker,
            "web-prod-01",
            "sess-demo-01",
            1,
            "1a2b3c4d5e01; reboot",
            1700000000
        )
        .is_err());
    }

    #[test]
    fn test_parse_process_list_row_caps_and_field_truncation() {
        let mut raw = String::from("PID USER %CPU %MEM STAT ARGS\n");
        for i in 2..700 {
            raw.push_str(&format!("{} user{} 0.1 0.2 S {}\n", i, i, "x".repeat(600)));
        }
        let procs = HostToolsService::parse_process_list(&raw).unwrap();
        assert_eq!(procs.len(), HostToolsService::MAX_PROCESS_ROWS);
        assert!(procs[0].command.len() <= 512);
    }

    #[test]
    fn test_parse_docker_containers_row_caps_and_name_metachars() {
        let mut raw = String::new();
        for i in 0..300 {
            raw.push_str(&format!(
                r#"{{"ID":"{:012x}","Names":"container;rm -rf /{}","Image":"nginx","Status":"Up","Ports":""}}"#,
                i + 1000,
                i
            ));
            raw.push('\n');
        }
        let containers = HostToolsService::parse_docker_containers(&raw).unwrap();
        assert_eq!(containers.len(), HostToolsService::MAX_DOCKER_ROWS);
        assert!(containers[0].id.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(containers[0].name.contains("rm -rf"));
    }

    #[test]
    fn test_parse_cron_tasks_filters_metadata_and_bounds_rows() {
        let raw = "# managed by ops\nMAILTO=ops@example.com\n0 2 * * * /opt/backup.sh --daily\n@reboot /usr/local/bin/start-app\ninvalid\n";
        let tasks = HostToolsService::parse_cron_tasks(raw);
        assert_eq!(tasks.len(), 2);
        assert_eq!(tasks[0].schedule, "0 2 * * *");
        assert_eq!(tasks[0].command, "/opt/backup.sh --daily");
        assert_eq!(tasks[1].schedule, "@reboot");
        assert_eq!(tasks[1].command, "/usr/local/bin/start-app");

        let many = (0..300)
            .map(|idx| format!("* * * * * /bin/echo {}", idx))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            HostToolsService::parse_cron_tasks(&many).len(),
            HostToolsService::MAX_CRON_ROWS
        );
    }
}
