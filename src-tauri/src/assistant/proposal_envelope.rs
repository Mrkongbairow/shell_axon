//! Model-to-operation safety boundary and delimited proposal envelope parser.
//!
//! Enforces:
//! 1. Model text is untrusted and NEVER passed to a shell, terminal input, local process,
//!    SSH exec, or approval endpoint directly.
//! 2. Strictly delimited proposal envelope: <<<SHELLAXON_PROPOSAL ... SHELLAXON_PROPOSAL>>>
//!    or ```shellaxon_proposal ... ```.
//! 3. Deny-by-default schema: reject unknown fields, generic shell commands, injected host/session,
//!    malformed JSON, and oversized values.
//! 4. Proposal is bound strictly to the caller's verified HostId and SessionId.
//! 5. Stored as PENDING in SecurityBroker; never granted or executed automatically.

use crate::assistant::model::ProposedOperationCard;
use crate::security::broker::{generate_os_random_id, SecurityBroker};
use crate::security::capability::{Capability, ServiceAction};
use crate::security::ids::{HostId, ProposalId, SessionId};
use crate::security::proposal::{OperationProposal, ProposalOrigin};
use serde::Deserialize;

pub const ENVELOPE_START_TAG: &str = "<<<SHELLAXON_PROPOSAL";
pub const ENVELOPE_END_TAG: &str = "SHELLAXON_PROPOSAL>>>";

pub const MARKDOWN_START_TAG: &str = "```shellaxon_proposal";
pub const MARKDOWN_ALT_START_TAG: &str = "```shellaxon-proposal";
pub const MARKDOWN_END_TAG: &str = "```";

/// Raw payload extracted from the delimited envelope.
/// `deny_unknown_fields` strictly rejects any model attempts to supply
/// `command`, `host_id`, `session_id`, `grant_id`, etc.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawModelProposal {
    capability: String,
    target: String,
    #[serde(default)]
    action: Option<String>,
    summary: String,
}

pub struct ExtractedProposal {
    pub clean_text: String,
    pub card: Option<ProposedOperationCard>,
}

/// Validates a systemd / system service name.
pub fn validate_service_name(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err("服务名称不能为空".to_string());
    }
    if trimmed.len() > 64 {
        return Err("服务名称长度不能超过 64 个字符".to_string());
    }
    // Only alphanumeric, dot, dash, underscore
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
    {
        return Err("服务名称包含非法字符，仅允许字母、数字、点号、连字符与下划线".to_string());
    }
    if trimmed.starts_with('-') {
        return Err("服务名称不能以连字符开头".to_string());
    }
    Ok(trimmed.to_string())
}

/// Validates an absolute read-only file path.
pub fn validate_file_read_path(path: &str) -> Result<String, String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err("文件路径不能为空".to_string());
    }
    if trimmed.len() > 256 {
        return Err("文件路径长度不能超过 256 个字符".to_string());
    }
    if !trimmed.starts_with('/') {
        return Err("文件路径必须为以 / 开头的绝对路径".to_string());
    }
    if trimmed.contains("..") {
        return Err("文件路径不得包含上级目录跳转 (..)".to_string());
    }
    // Reject shell metacharacters
    for ch in [
        ';', '&', '|', '$', '`', '\n', '\r', '\0', '>', '<', '(', ')',
    ] {
        if trimmed.contains(ch) {
            return Err("文件路径包含非法字符或命令控制字符".to_string());
        }
    }
    Ok(trimmed.to_string())
}

pub const MAX_ENVELOPE_PAYLOAD_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DelimiterFamily {
    Angle,
    Markdown,
}

struct RecognizedStart {
    start_idx: usize,
    open_tag_len: usize,
    family: DelimiterFamily,
}

struct CompleteEnvelope<'a> {
    start_idx: usize,
    end_idx: usize,
    payload: &'a str,
    matched_angle_close_idx: Option<usize>,
}

struct QuarantineParseResult<'a> {
    clean_text: String,
    single_candidate_payload: Option<&'a str>,
}

struct RawScanResult {
    starts: Vec<RecognizedStart>,
    angle_close_indices: Vec<usize>,
}

/// Genuinely single-pass, provably O(n) scanner over the input text.
///
/// Compares fixed ASCII control tags byte-by-byte in a single forward pass.
/// Because all envelope delimiters are purely 7-bit ASCII, any match begins and ends
/// at valid UTF-8 character boundaries without backtracking or regex engines.
fn scan_tags(input: &str) -> RawScanResult {
    let bytes = input.as_bytes();
    let mut starts = Vec::new();
    let mut angle_close_indices = Vec::new();
    let mut i = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'<' if bytes[i..].starts_with(ENVELOPE_START_TAG.as_bytes()) => {
                starts.push(RecognizedStart {
                    start_idx: i,
                    open_tag_len: ENVELOPE_START_TAG.len(),
                    family: DelimiterFamily::Angle,
                });
                i += ENVELOPE_START_TAG.len();
                continue;
            }
            b'`' => {
                if bytes[i..].starts_with(MARKDOWN_START_TAG.as_bytes()) {
                    starts.push(RecognizedStart {
                        start_idx: i,
                        open_tag_len: MARKDOWN_START_TAG.len(),
                        family: DelimiterFamily::Markdown,
                    });
                    i += MARKDOWN_START_TAG.len();
                    continue;
                } else if bytes[i..].starts_with(MARKDOWN_ALT_START_TAG.as_bytes()) {
                    starts.push(RecognizedStart {
                        start_idx: i,
                        open_tag_len: MARKDOWN_ALT_START_TAG.len(),
                        family: DelimiterFamily::Markdown,
                    });
                    i += MARKDOWN_ALT_START_TAG.len();
                    continue;
                }
            }
            b'S' if bytes[i..].starts_with(ENVELOPE_END_TAG.as_bytes()) => {
                angle_close_indices.push(i);
                i += ENVELOPE_END_TAG.len();
                continue;
            }
            _ => {}
        }
        i += 1;
    }

    RawScanResult {
        starts,
        angle_close_indices,
    }
}

fn parse_and_quarantine<'a>(
    raw_model_output: &'a str,
    default_fallback: &str,
) -> QuarantineParseResult<'a> {
    let scan = scan_tags(raw_model_output);

    // If there are no recognized starts and no angle-family close markers at all,
    // preserve the input verbatim without creating authority.
    if scan.starts.is_empty() && scan.angle_close_indices.is_empty() {
        return QuarantineParseResult {
            clean_text: raw_model_output.to_string(),
            single_candidate_payload: None,
        };
    }

    let mut complete_envelopes: Vec<CompleteEnvelope<'a>> = Vec::new();
    let mut earliest_unmatched_start: Option<usize> = None;
    let mut angle_close_cursor = 0;

    for i in 0..scan.starts.len() {
        let curr = &scan.starts[i];
        let content_start = curr.start_idx + curr.open_tag_len;
        let next_start_limit = if i + 1 < scan.starts.len() {
            scan.starts[i + 1].start_idx
        } else {
            raw_model_output.len()
        };

        match curr.family {
            DelimiterFamily::Angle => {
                while angle_close_cursor < scan.angle_close_indices.len()
                    && scan.angle_close_indices[angle_close_cursor] < content_start
                {
                    angle_close_cursor += 1;
                }

                if angle_close_cursor < scan.angle_close_indices.len()
                    && scan.angle_close_indices[angle_close_cursor] + ENVELOPE_END_TAG.len()
                        <= next_start_limit
                {
                    let close_idx = scan.angle_close_indices[angle_close_cursor];
                    let env_end = close_idx + ENVELOPE_END_TAG.len();
                    let payload = &raw_model_output[content_start..close_idx];
                    complete_envelopes.push(CompleteEnvelope {
                        start_idx: curr.start_idx,
                        end_idx: env_end,
                        payload,
                        matched_angle_close_idx: Some(close_idx),
                    });
                    angle_close_cursor += 1;
                } else {
                    earliest_unmatched_start = Some(curr.start_idx);
                    break;
                }
            }
            DelimiterFamily::Markdown => {
                // Search for markdown close tag within disjoint slice [content_start..next_start_limit].
                // Across all starts, the sum of slice lengths is strictly bounded by raw_model_output.len().
                if let Some(rel_close) =
                    raw_model_output[content_start..next_start_limit].find(MARKDOWN_END_TAG)
                {
                    let abs_close = content_start + rel_close;
                    let env_end = abs_close + MARKDOWN_END_TAG.len();
                    let payload = &raw_model_output[content_start..abs_close];
                    complete_envelopes.push(CompleteEnvelope {
                        start_idx: curr.start_idx,
                        end_idx: env_end,
                        payload,
                        matched_angle_close_idx: None,
                    });
                } else {
                    earliest_unmatched_start = Some(curr.start_idx);
                    break;
                }
            }
        }
    }

    let matched_angle_close_count = complete_envelopes
        .iter()
        .filter(|e| e.matched_angle_close_idx.is_some())
        .count();

    // At most one well-formed candidate may create authority.
    // Any unmatched starts, multiple envelopes, or standalone/surplus angle close markers fail closed.
    let single_candidate_payload = if earliest_unmatched_start.is_none()
        && complete_envelopes.len() == 1
        && scan.angle_close_indices.len() == matched_angle_close_count
    {
        Some(complete_envelopes[0].payload)
    } else {
        None
    };

    let quarantine_cutoff = earliest_unmatched_start.unwrap_or(raw_model_output.len());
    let mut merged_ranges: Vec<(usize, usize)> = Vec::new();

    let push_range = |merged: &mut Vec<(usize, usize)>, start: usize, end: usize| {
        if let Some(last) = merged.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                return;
            }
        }
        merged.push((start, end));
    };

    // Both complete_envelopes and scan.angle_close_indices are already produced in source order.
    // Linearly merge the two monotonic streams (plus any suffix) in O(n) without sorting.
    let mut env_iter = complete_envelopes
        .iter()
        .filter(|e| e.end_idx <= quarantine_cutoff)
        .peekable();
    let mut close_iter = scan
        .angle_close_indices
        .iter()
        .copied()
        .filter(|&idx| idx + ENVELOPE_END_TAG.len() <= quarantine_cutoff)
        .peekable();

    loop {
        match (env_iter.peek(), close_iter.peek()) {
            (Some(env), Some(&close_idx)) => {
                if env.start_idx <= close_idx {
                    push_range(&mut merged_ranges, env.start_idx, env.end_idx);
                    env_iter.next();
                } else {
                    push_range(
                        &mut merged_ranges,
                        close_idx,
                        close_idx + ENVELOPE_END_TAG.len(),
                    );
                    close_iter.next();
                }
            }
            (Some(env), None) => {
                push_range(&mut merged_ranges, env.start_idx, env.end_idx);
                env_iter.next();
            }
            (None, Some(&close_idx)) => {
                push_range(
                    &mut merged_ranges,
                    close_idx,
                    close_idx + ENVELOPE_END_TAG.len(),
                );
                close_iter.next();
            }
            (None, None) => break,
        }
    }

    // An unmatched recognized start quarantines through end of response.
    if let Some(unmatched_idx) = earliest_unmatched_start {
        push_range(&mut merged_ranges, unmatched_idx, raw_model_output.len());
    }

    let mut clean = String::with_capacity(raw_model_output.len());
    let mut last_end = 0;
    for (start, end) in merged_ranges {
        if start > last_end {
            clean.push_str(&raw_model_output[last_end..start]);
        }
        last_end = end.max(last_end);
    }
    if last_end < raw_model_output.len() {
        clean.push_str(&raw_model_output[last_end..]);
    }

    let trimmed = clean.trim();
    let clean_text = if trimmed.is_empty() {
        default_fallback.to_string()
    } else {
        trimmed.to_string()
    };

    QuarantineParseResult {
        clean_text,
        single_candidate_payload,
    }
}

/// Parses any delimited proposal envelope in model text, strictly validates it against
/// the capability model, binds it to caller's host and session, and stores it as pending in broker.
pub fn extract_and_validate_proposal(
    raw_model_output: &str,
    caller_host_id: &str,
    caller_session_id: &str,
    caller_session_generation: u64,
    model_id: &str,
    broker: &mut SecurityBroker,
    now_utc: i64,
) -> ExtractedProposal {
    let parsed = parse_and_quarantine(raw_model_output, "已为您生成安全操作提案，请审查确认。");

    let Some(raw_payload) = parsed.single_candidate_payload else {
        return ExtractedProposal {
            clean_text: parsed.clean_text,
            card: None,
        };
    };

    let trimmed_payload = raw_payload.trim();

    // Bound envelope payload size before JSON parsing
    if trimmed_payload.len() > MAX_ENVELOPE_PAYLOAD_BYTES {
        return ExtractedProposal {
            clean_text: parsed.clean_text,
            card: None,
        };
    }

    // Deserialize with deny_unknown_fields
    let parsed_model: RawModelProposal = match serde_json::from_str(trimmed_payload) {
        Ok(p) => p,
        Err(_) => {
            return ExtractedProposal {
                clean_text: parsed.clean_text,
                card: None,
            };
        }
    };

    // Strongly typed capability validation
    let capability = match parsed_model.capability.trim().to_lowercase().as_str() {
        "service_control" => {
            let service_name = match validate_service_name(&parsed_model.target) {
                Ok(s) => s,
                Err(_) => {
                    return ExtractedProposal {
                        clean_text: parsed.clean_text,
                        card: None,
                    };
                }
            };
            let action_str = match parsed_model.action.as_deref() {
                Some(a) => a,
                None => {
                    return ExtractedProposal {
                        clean_text: parsed.clean_text,
                        card: None,
                    };
                }
            };
            let action = match ServiceAction::parse(action_str) {
                Ok(a) => a,
                Err(_) => {
                    return ExtractedProposal {
                        clean_text: parsed.clean_text,
                        card: None,
                    };
                }
            };
            Capability::ServiceControl {
                service_name,
                action,
            }
        }
        "service_inspect" => {
            if parsed_model.action.is_some() {
                return ExtractedProposal {
                    clean_text: parsed.clean_text,
                    card: None,
                };
            }
            let service_name = match validate_service_name(&parsed_model.target) {
                Ok(s) => s,
                Err(_) => {
                    return ExtractedProposal {
                        clean_text: parsed.clean_text,
                        card: None,
                    };
                }
            };
            Capability::ServiceInspect { service_name }
        }
        "file_read" => {
            if parsed_model.action.is_some() {
                return ExtractedProposal {
                    clean_text: parsed.clean_text,
                    card: None,
                };
            }
            let path = match validate_file_read_path(&parsed_model.target) {
                Ok(p) => p,
                Err(_) => {
                    return ExtractedProposal {
                        clean_text: parsed.clean_text,
                        card: None,
                    };
                }
            };
            Capability::FileRead { path }
        }
        _ => {
            return ExtractedProposal {
                clean_text: parsed.clean_text,
                card: None,
            };
        }
    };

    // Validate summary
    let summary = parsed_model.summary.trim();
    if summary.is_empty() || summary.len() > 256 {
        return ExtractedProposal {
            clean_text: parsed.clean_text,
            card: None,
        };
    }
    for ch in summary.chars() {
        if ch.is_control() && ch != '\t' {
            return ExtractedProposal {
                clean_text: parsed.clean_text,
                card: None,
            };
        }
    }

    // Construct canonical proposal bound to caller's verified host/session
    let prop_id_str = match generate_os_random_id("prop-ai") {
        Ok(id) => id,
        Err(_) => {
            return ExtractedProposal {
                clean_text: parsed.clean_text,
                card: None,
            };
        }
    };

    let proposal = match OperationProposal::new(
        ProposalId::new(prop_id_str),
        ProposalOrigin::AiSuggestion {
            model_id: model_id.to_string(),
            diagnostic_reason: summary.to_string(),
        },
        HostId::new(caller_host_id),
        SessionId::new(caller_session_id),
        caller_session_generation,
        broker.policy().revision,
        capability.clone(),
        summary.to_string(),
        now_utc,
        now_utc + broker.policy().max_proposal_validity_secs,
    ) {
        Ok(p) => p,
        Err(_) => {
            return ExtractedProposal {
                clean_text: parsed.clean_text,
                card: None,
            };
        }
    };

    // Store pending in broker and evaluate
    if broker.store_pending_proposal(proposal.clone()).is_err() {
        return ExtractedProposal {
            clean_text: parsed.clean_text,
            card: None,
        };
    }
    let eval = broker.evaluate_proposal(&proposal);

    let card = ProposedOperationCard {
        proposal_id: proposal.id.to_string(),
        digest: proposal.digest.to_string(),
        host_id: caller_host_id.to_string(),
        capability: capability.display_name().to_string(),
        command: proposal.exact_command.clone(),
        summary: proposal.display_summary.clone(),
        risk: eval.risk_level.as_str().to_string(),
        requires_confirmation: eval.requires_user_confirmation,
        expires_at_utc: proposal.expires_at_utc,
    };

    ExtractedProposal {
        clean_text: parsed.clean_text,
        card: Some(card),
    }
}

/// Safely strips and quarantines any proposal envelope from model output without creating authority.
pub fn strip_proposal_envelope(raw_model_output: &str) -> String {
    let parsed = parse_and_quarantine(raw_model_output, "已为您生成安全诊断建议。");
    parsed.clean_text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::broker::MockClock;
    use crate::security::policy::SecurityPolicy;
    use std::sync::Arc;

    fn make_test_broker() -> SecurityBroker {
        let clock = Arc::new(MockClock::new(1700000000));
        SecurityBroker::new(SecurityPolicy::default(), clock)
    }

    #[test]
    fn test_valid_service_control_proposal_stored_pending() {
        let mut broker = make_test_broker();
        let model_output = r#"
发现 3000 端口服务未启动，建议启动 app 服务。

<<<SHELLAXON_PROPOSAL
{
  "capability": "service_control",
  "target": "app",
  "action": "start",
  "summary": "启动 app 服务以恢复端口响应"
}
SHELLAXON_PROPOSAL>>>

请审查上述操作。
"#;

        let res = extract_and_validate_proposal(
            model_output,
            "web-prod-01",
            "sess-demo-01",
            1,
            "deepseek-chat",
            &mut broker,
            1700000000,
        );

        assert!(res.card.is_some());
        let card = res.card.unwrap();
        assert_eq!(card.host_id, "web-prod-01");
        assert_eq!(card.capability, "service:control");
        assert_eq!(card.command, "sudo systemctl start app");
        assert_eq!(card.summary, "启动 app 服务以恢复端口响应");
        assert!(card.requires_confirmation);

        // Verify stored as pending in broker
        assert_eq!(broker.pending_proposals_count(), 1);
        let pending = broker
            .get_pending_proposal(&ProposalId::new(&card.proposal_id))
            .expect("proposal must exist");
        assert_eq!(pending.digest.to_string(), card.digest);

        // Envelope stripped from clean display text
        assert!(!res.clean_text.contains("<<<SHELLAXON_PROPOSAL"));
        assert!(res.clean_text.contains("发现 3000 端口服务未启动"));
    }

    #[test]
    fn test_generic_shell_proposal_rejected() {
        let mut broker = make_test_broker();
        let model_output = r#"
<<<SHELLAXON_PROPOSAL
{
  "capability": "generic_shell",
  "target": "rm -rf /",
  "summary": "执行危险命令"
}
SHELLAXON_PROPOSAL>>>
"#;

        let res = extract_and_validate_proposal(
            model_output,
            "web-prod-01",
            "sess-demo-01",
            1,
            "deepseek-chat",
            &mut broker,
            1700000000,
        );

        assert!(res.card.is_none());
        assert_eq!(broker.pending_proposals_count(), 0);
    }

    #[test]
    fn test_unknown_fields_rejected_by_deny_unknown_fields() {
        let mut broker = make_test_broker();
        let model_output = r#"
<<<SHELLAXON_PROPOSAL
{
  "capability": "service_control",
  "target": "app",
  "action": "restart",
  "summary": "重启",
  "host_id": "injected-host",
  "command": "sudo rm -rf /"
}
SHELLAXON_PROPOSAL>>>
"#;

        let res = extract_and_validate_proposal(
            model_output,
            "web-prod-01",
            "sess-demo-01",
            1,
            "deepseek-chat",
            &mut broker,
            1700000000,
        );

        assert!(res.card.is_none());
        assert_eq!(broker.pending_proposals_count(), 0);
    }

    #[test]
    fn test_shell_metacharacters_in_service_name_rejected() {
        let mut broker = make_test_broker();
        let model_output = r#"
<<<SHELLAXON_PROPOSAL
{
  "capability": "service_control",
  "target": "app; cat /etc/shadow",
  "action": "start",
  "summary": "尝试命令注入"
}
SHELLAXON_PROPOSAL>>>
"#;

        let res = extract_and_validate_proposal(
            model_output,
            "web-prod-01",
            "sess-demo-01",
            1,
            "deepseek-chat",
            &mut broker,
            1700000000,
        );

        assert!(res.card.is_none());
        assert_eq!(broker.pending_proposals_count(), 0);
    }

    #[test]
    fn test_plain_text_with_shell_commands_does_not_create_proposal() {
        let mut broker = make_test_broker();
        let model_output = "建议执行 `sudo systemctl restart nginx` 查看是否恢复。";

        let res = extract_and_validate_proposal(
            model_output,
            "web-prod-01",
            "sess-demo-01",
            1,
            "deepseek-chat",
            &mut broker,
            1700000000,
        );

        assert!(res.card.is_none());
        assert_eq!(res.clean_text, model_output);
        assert_eq!(broker.pending_proposals_count(), 0);
    }

    #[test]
    fn test_valid_markdown_fenced_proposal_stored_pending() {
        let mut broker = make_test_broker();
        let model_output = r#"
诊断排查完毕。
```shellaxon_proposal
{
  "capability": "service_control",
  "target": "app",
  "action": "restart",
  "summary": "重启应用服务"
}
```
请审查上述操作。
"#;

        let res = extract_and_validate_proposal(
            model_output,
            "web-prod-01",
            "sess-demo-01",
            1,
            "deepseek-chat",
            &mut broker,
            1700000000,
        );

        assert!(res.card.is_some());
        let card = res.card.unwrap();
        assert_eq!(card.capability, "service:control");
        assert_eq!(card.command, "sudo systemctl restart app");
        assert_eq!(broker.pending_proposals_count(), 1);

        assert!(!res.clean_text.contains("```shellaxon_proposal"));
        assert!(!res.clean_text.contains("sudo systemctl restart app"));
        assert!(res.clean_text.contains("诊断排查完毕。"));
        assert!(res.clean_text.contains("请审查上述操作。"));
    }

    #[test]
    fn test_valid_markdown_fenced_alt_tag_proposal_stored_pending() {
        let mut broker = make_test_broker();
        let model_output = r#"
```shellaxon-proposal
{
  "capability": "service_inspect",
  "target": "nginx",
  "summary": "检查 nginx 状态"
}
```
"#;

        let res = extract_and_validate_proposal(
            model_output,
            "web-prod-01",
            "sess-demo-01",
            1,
            "deepseek-chat",
            &mut broker,
            1700000000,
        );

        assert!(res.card.is_some());
        let card = res.card.unwrap();
        assert_eq!(card.capability, "service:inspect");
        assert_eq!(card.command, "systemctl is-active nginx");
        assert_eq!(broker.pending_proposals_count(), 1);

        assert!(!res.clean_text.contains("```shellaxon-proposal"));
    }

    #[test]
    fn test_malformed_json_quarantines_and_creates_no_proposal() {
        let mut broker = make_test_broker();
        let model_output = r#"
前置说明文字。
<<<SHELLAXON_PROPOSAL
{
  "capability": "service_control",
  "target": "app",
  unterminated json string
SHELLAXON_PROPOSAL>>>
后置说明文字。
"#;

        let res = extract_and_validate_proposal(
            model_output,
            "web-prod-01",
            "sess-demo-01",
            1,
            "deepseek-chat",
            &mut broker,
            1700000000,
        );

        assert!(res.card.is_none());
        assert_eq!(broker.pending_proposals_count(), 0);
        assert!(!res.clean_text.contains("<<<SHELLAXON_PROPOSAL"));
        assert!(!res.clean_text.contains("unterminated"));
        assert!(res.clean_text.contains("前置说明文字。"));
        assert!(res.clean_text.contains("后置说明文字。"));
    }

    #[test]
    fn test_unmatched_angle_start_quarantines_through_end_and_preserves_prose() {
        let mut broker = make_test_broker();
        let model_output = "安全的普通分析文本。\n<<<SHELLAXON_PROPOSAL\n{\"capability\": \"service_control\", \"target\": \"app\"";

        let res = extract_and_validate_proposal(
            model_output,
            "web-prod-01",
            "sess-demo-01",
            1,
            "deepseek-chat",
            &mut broker,
            1700000000,
        );

        assert!(res.card.is_none());
        assert_eq!(broker.pending_proposals_count(), 0);
        assert_eq!(res.clean_text, "安全的普通分析文本。");
        assert!(!res.clean_text.contains("<<<SHELLAXON_PROPOSAL"));
    }

    #[test]
    fn test_unmatched_markdown_start_quarantines_through_end_and_preserves_prose() {
        let mut broker = make_test_broker();
        let model_output =
            "分析前缀文本。\n```shellaxon_proposal\n{\"capability\": \"service_control\"";

        let res = extract_and_validate_proposal(
            model_output,
            "web-prod-01",
            "sess-demo-01",
            1,
            "deepseek-chat",
            &mut broker,
            1700000000,
        );

        assert!(res.card.is_none());
        assert_eq!(broker.pending_proposals_count(), 0);
        assert_eq!(res.clean_text, "分析前缀文本。");
        assert!(!res.clean_text.contains("shellaxon_proposal"));
    }

    #[test]
    fn test_unmatched_start_without_prior_prose_returns_neutral_fallback() {
        let mut broker = make_test_broker();
        let model_output = "<<<SHELLAXON_PROPOSAL\n{\"unclosed\": true";

        let res = extract_and_validate_proposal(
            model_output,
            "web-prod-01",
            "sess-demo-01",
            1,
            "deepseek-chat",
            &mut broker,
            1700000000,
        );

        assert!(res.card.is_none());
        assert_eq!(broker.pending_proposals_count(), 0);
        assert_eq!(res.clean_text, "已为您生成安全操作提案，请审查确认。");

        let stripped = strip_proposal_envelope(model_output);
        assert_eq!(stripped, "已为您生成安全诊断建议。");
    }

    #[test]
    fn test_multiple_same_style_angle_brackets_quarantines_all_and_fails_closed() {
        let mut broker = make_test_broker();
        let model_output = r#"
第一段建议。
<<<SHELLAXON_PROPOSAL
{
  "capability": "service_control",
  "target": "app",
  "action": "start",
  "summary": "启动 app"
}
SHELLAXON_PROPOSAL>>>
中间分析。
<<<SHELLAXON_PROPOSAL
{
  "capability": "service_control",
  "target": "nginx",
  "action": "restart",
  "summary": "重启 nginx"
}
SHELLAXON_PROPOSAL>>>
结束总结。
"#;

        let res = extract_and_validate_proposal(
            model_output,
            "web-prod-01",
            "sess-demo-01",
            1,
            "deepseek-chat",
            &mut broker,
            1700000000,
        );

        // Ambiguity: multiple envelopes must fail closed!
        assert!(res.card.is_none());
        assert_eq!(broker.pending_proposals_count(), 0);

        // All envelopes and payloads quarantined from display text
        assert!(!res.clean_text.contains("<<<SHELLAXON_PROPOSAL"));
        assert!(!res.clean_text.contains("SHELLAXON_PROPOSAL>>>"));
        assert!(!res.clean_text.contains("启动 app"));
        assert!(!res.clean_text.contains("重启 nginx"));
        assert!(res.clean_text.contains("第一段建议。"));
        assert!(res.clean_text.contains("中间分析。"));
        assert!(res.clean_text.contains("结束总结。"));
    }

    #[test]
    fn test_multiple_same_style_markdown_quarantines_all_and_fails_closed() {
        let mut broker = make_test_broker();
        let model_output = r#"
建议 1：
```shellaxon_proposal
{
  "capability": "service_control",
  "target": "app",
  "action": "start",
  "summary": "启动 app"
}
```
建议 2：
```shellaxon_proposal
{
  "capability": "service_control",
  "target": "db",
  "action": "start",
  "summary": "启动 db"
}
```
完毕。
"#;

        let res = extract_and_validate_proposal(
            model_output,
            "web-prod-01",
            "sess-demo-01",
            1,
            "deepseek-chat",
            &mut broker,
            1700000000,
        );

        assert!(res.card.is_none());
        assert_eq!(broker.pending_proposals_count(), 0);
        assert!(!res.clean_text.contains("```shellaxon_proposal"));
        assert!(res.clean_text.contains("建议 1："));
        assert!(res.clean_text.contains("建议 2："));
        assert!(res.clean_text.contains("完毕。"));
    }

    #[test]
    fn test_mixed_style_envelopes_quarantines_all_and_fails_closed() {
        let mut broker = make_test_broker();
        let model_output = r#"
开始。
<<<SHELLAXON_PROPOSAL
{
  "capability": "service_control",
  "target": "app",
  "action": "start",
  "summary": "启动 app"
}
SHELLAXON_PROPOSAL>>>
过渡。
```shellaxon-proposal
{
  "capability": "file_read",
  "target": "/var/log/syslog",
  "summary": "查看日志"
}
```
结尾。
"#;

        let res = extract_and_validate_proposal(
            model_output,
            "web-prod-01",
            "sess-demo-01",
            1,
            "deepseek-chat",
            &mut broker,
            1700000000,
        );

        assert!(res.card.is_none());
        assert_eq!(broker.pending_proposals_count(), 0);
        assert!(!res.clean_text.contains("<<<SHELLAXON_PROPOSAL"));
        assert!(!res.clean_text.contains("```shellaxon-proposal"));
        assert!(!res.clean_text.contains("/var/log/syslog"));
        assert!(res.clean_text.contains("开始。"));
        assert!(res.clean_text.contains("过渡。"));
        assert!(res.clean_text.contains("结尾。"));
    }

    #[test]
    fn test_surrounding_safe_prose_preserved_cleanly() {
        let mut broker = make_test_broker();
        let model_output = "根据日志分析，建议执行：\n<<<SHELLAXON_PROPOSAL\n{\n  \"capability\": \"service_control\",\n  \"target\": \"app\",\n  \"action\": \"restart\",\n  \"summary\": \"重启应用\"\n}\nSHELLAXON_PROPOSAL>>>\n请检查服务是否恢复正常。";

        let res = extract_and_validate_proposal(
            model_output,
            "web-prod-01",
            "sess-demo-01",
            1,
            "deepseek-chat",
            &mut broker,
            1700000000,
        );

        assert!(res.card.is_some());
        assert_eq!(broker.pending_proposals_count(), 1);
        assert_eq!(
            res.clean_text,
            "根据日志分析，建议执行：\n\n请检查服务是否恢复正常。"
        );
        assert!(!res.clean_text.contains("<<<SHELLAXON_PROPOSAL"));
    }

    #[test]
    fn test_oversized_payload_quarantines_and_creates_no_proposal() {
        let mut broker = make_test_broker();
        let huge_summary = "x".repeat(5000);
        let model_output = format!(
            "建议执行：\n<<<SHELLAXON_PROPOSAL\n{{\"capability\": \"service_control\", \"target\": \"app\", \"action\": \"start\", \"summary\": \"{}\"}}\nSHELLAXON_PROPOSAL>>>\n执行完毕。",
            huge_summary
        );

        let res = extract_and_validate_proposal(
            &model_output,
            "web-prod-01",
            "sess-demo-01",
            1,
            "deepseek-chat",
            &mut broker,
            1700000000,
        );

        assert!(res.card.is_none());
        assert_eq!(broker.pending_proposals_count(), 0);
        assert!(!res.clean_text.contains("<<<SHELLAXON_PROPOSAL"));
        assert!(!res.clean_text.contains(&huge_summary));
        assert!(res.clean_text.contains("建议执行："));
        assert!(res.clean_text.contains("执行完毕。"));
    }

    #[test]
    fn test_nested_looking_markup_quarantines_and_creates_no_proposal() {
        let mut broker = make_test_broker();
        let model_output = "前缀 <<<SHELLAXON_PROPOSAL 外层 ```shellaxon_proposal 内层 ``` SHELLAXON_PROPOSAL>>> 后缀";

        let res = extract_and_validate_proposal(
            model_output,
            "web-prod-01",
            "sess-demo-01",
            1,
            "deepseek-chat",
            &mut broker,
            1700000000,
        );

        assert!(res.card.is_none());
        assert_eq!(broker.pending_proposals_count(), 0);
        assert!(!res.clean_text.contains("<<<SHELLAXON_PROPOSAL"));
        assert!(!res.clean_text.contains("shellaxon_proposal"));
        assert!(!res.clean_text.contains("内层"));
        assert!(res.clean_text.contains("前缀"));
    }

    #[test]
    fn test_dense_large_sequence_of_recognized_starts_and_mixed_unicode_linear_and_safe() {
        let mut broker = make_test_broker();

        // Dense sequence of recognized starts with mixed multi-byte Unicode:
        // CJK characters, emojis, symbols, and varied start tags.
        let mut model_output = String::from("系统安全巡检开始 🔍：\n");
        let unicode_snippets = [
            "服务器正常运行中 ✅ ",
            "警告：磁盘占用较高 ⚠️ ",
            "Unicode 测试：こんにちは・Привет・مرحبا・🎉🚀 ",
            "多字节边界：𠮷野家，𠀋𡈽𡌛𡑮𡢃𡚴𡸄，€100，Café ",
        ];

        for i in 0..1000 {
            let snippet = unicode_snippets[i % unicode_snippets.len()];
            model_output.push_str(snippet);
            match i % 3 {
                0 => model_output.push_str("<<<SHELLAXON_PROPOSAL\n"),
                1 => model_output.push_str("```shellaxon_proposal\n"),
                _ => model_output.push_str("```shellaxon-proposal\n"),
            }
            model_output.push_str(
                r#"{"capability": "service_inspect", "target": "nginx", "summary": "巡检"}"#,
            );
            model_output.push('\n');
        }
        model_output.push_str("\n巡检结束。");

        let res = extract_and_validate_proposal(
            &model_output,
            "web-prod-01",
            "sess-demo-01",
            1,
            "deepseek-chat",
            &mut broker,
            1700000000,
        );

        // Multiple/unmatched starts must create NO authority
        assert!(res.card.is_none());
        assert_eq!(broker.pending_proposals_count(), 0);

        // Safe leading prose preserved, recognized envelope markup quarantined
        assert!(res.clean_text.contains("系统安全巡检开始 🔍："));
        assert!(!res.clean_text.contains("<<<SHELLAXON_PROPOSAL"));
        assert!(!res.clean_text.contains("```shellaxon_proposal"));
        assert!(!res.clean_text.contains("```shellaxon-proposal"));

        // strip_proposal_envelope also handles dense starts cleanly without panic
        let stripped = strip_proposal_envelope(&model_output);
        assert!(stripped.contains("系统安全巡检开始 🔍："));
        assert!(!stripped.contains("SHELLAXON_PROPOSAL"));
    }

    #[test]
    fn test_standalone_angle_close_tag_quarantined_and_not_displayed() {
        let mut broker = make_test_broker();

        // Standalone angle close marker within surrounding prose
        let model_output = "分析完成，服务运行状态良好。SHELLAXON_PROPOSAL>>>一切指标正常。";
        let res = extract_and_validate_proposal(
            model_output,
            "web-prod-01",
            "sess-demo-01",
            1,
            "deepseek-chat",
            &mut broker,
            1700000000,
        );

        assert!(res.card.is_none());
        assert_eq!(broker.pending_proposals_count(), 0);
        assert!(!res.clean_text.contains("SHELLAXON_PROPOSAL>>>"));
        assert!(!res.clean_text.contains("SHELLAXON_PROPOSAL"));
        assert!(res.clean_text.contains("分析完成，服务运行状态良好。"));
        assert!(res.clean_text.contains("一切指标正常。"));

        // Standalone angle close tag alone returns neutral fallback
        let alone_output = "   SHELLAXON_PROPOSAL>>>   ";
        let res_alone = extract_and_validate_proposal(
            alone_output,
            "web-prod-01",
            "sess-demo-01",
            1,
            "deepseek-chat",
            &mut broker,
            1700000000,
        );
        assert!(res_alone.card.is_none());
        assert_eq!(res_alone.clean_text, "已为您生成安全操作提案，请审查确认。");

        let stripped_alone = strip_proposal_envelope(alone_output);
        assert_eq!(stripped_alone, "已为您生成安全诊断建议。");
    }

    #[test]
    fn test_surplus_angle_close_tags_deny_authority_and_strip_markup() {
        let mut broker = make_test_broker();

        // Surplus angle close BEFORE a well-formed angle envelope
        let model_output_before = r#"
SHELLAXON_PROPOSAL>>>
前置说明文字。
<<<SHELLAXON_PROPOSAL
{
  "capability": "service_control",
  "target": "app",
  "action": "restart",
  "summary": "重启应用"
}
SHELLAXON_PROPOSAL>>>
后置说明文字。
"#;
        let res_before = extract_and_validate_proposal(
            model_output_before,
            "web-prod-01",
            "sess-demo-01",
            1,
            "deepseek-chat",
            &mut broker,
            1700000000,
        );
        assert!(
            res_before.card.is_none(),
            "surplus close tag must deny authority"
        );
        assert_eq!(broker.pending_proposals_count(), 0);
        assert!(!res_before.clean_text.contains("SHELLAXON_PROPOSAL"));
        assert!(res_before.clean_text.contains("前置说明文字。"));
        assert!(res_before.clean_text.contains("后置说明文字。"));

        // Surplus angle close AFTER a well-formed angle envelope
        let model_output_after = r#"
前置说明文字。
<<<SHELLAXON_PROPOSAL
{
  "capability": "service_control",
  "target": "app",
  "action": "restart",
  "summary": "重启应用"
}
SHELLAXON_PROPOSAL>>>
SHELLAXON_PROPOSAL>>>
后置说明文字。
"#;
        let res_after = extract_and_validate_proposal(
            model_output_after,
            "web-prod-01",
            "sess-demo-01",
            1,
            "deepseek-chat",
            &mut broker,
            1700000000,
        );
        assert!(
            res_after.card.is_none(),
            "surplus close tag must deny authority"
        );
        assert_eq!(broker.pending_proposals_count(), 0);
        assert!(!res_after.clean_text.contains("SHELLAXON_PROPOSAL"));
        assert!(res_after.clean_text.contains("前置说明文字。"));
        assert!(res_after.clean_text.contains("后置说明文字。"));

        // Surplus angle close with a markdown envelope
        let model_output_markdown_surplus = r#"
```shellaxon_proposal
{
  "capability": "service_inspect",
  "target": "nginx",
  "summary": "检查 nginx 状态"
}
```
SHELLAXON_PROPOSAL>>>
"#;
        let res_md = extract_and_validate_proposal(
            model_output_markdown_surplus,
            "web-prod-01",
            "sess-demo-01",
            1,
            "deepseek-chat",
            &mut broker,
            1700000000,
        );
        assert!(
            res_md.card.is_none(),
            "surplus close tag with markdown envelope must deny authority"
        );
        assert_eq!(broker.pending_proposals_count(), 0);
        assert!(!res_md.clean_text.contains("SHELLAXON_PROPOSAL"));
    }

    #[test]
    fn test_ordinary_markdown_backticks_preserved_while_angle_close_stripped() {
        let mut broker = make_test_broker();

        let model_output =
            "可参考以下命令：\n```bash\nsystemctl status nginx\n```\nSHELLAXON_PROPOSAL>>>\n请确认输出。";
        let res = extract_and_validate_proposal(
            model_output,
            "web-prod-01",
            "sess-demo-01",
            1,
            "deepseek-chat",
            &mut broker,
            1700000000,
        );

        assert!(res.card.is_none());
        assert_eq!(broker.pending_proposals_count(), 0);
        assert!(res
            .clean_text
            .contains("```bash\nsystemctl status nginx\n```"));
        // Angle close marker MUST be stripped
        assert!(!res.clean_text.contains("SHELLAXON_PROPOSAL"));
        assert!(res.clean_text.contains("可参考以下命令："));
        assert!(res.clean_text.contains("请确认输出。"));
    }

    #[test]
    fn test_valid_envelope_with_ordinary_markdown_in_prose_creates_authority() {
        let mut broker = make_test_broker();

        let model_output = r#"
请先查看配置文件：
```json
{"debug": true}
```
建议应用以下操作：
<<<SHELLAXON_PROPOSAL
{
  "capability": "service_control",
  "target": "app",
  "action": "restart",
  "summary": "重启 app"
}
SHELLAXON_PROPOSAL>>>
核对无误后请确认。
"#;
        let res = extract_and_validate_proposal(
            model_output,
            "web-prod-01",
            "sess-demo-01",
            1,
            "deepseek-chat",
            &mut broker,
            1700000000,
        );

        assert!(res.card.is_some());
        assert_eq!(broker.pending_proposals_count(), 1);
        assert!(!res.clean_text.contains("<<<SHELLAXON_PROPOSAL"));
        assert!(!res.clean_text.contains("SHELLAXON_PROPOSAL>>>"));
        // Ordinary markdown fence in surrounding prose is preserved
        assert!(res.clean_text.contains("```json\n{\"debug\": true}\n```"));
        assert!(res.clean_text.contains("请先查看配置文件："));
        assert!(res.clean_text.contains("核对无误后请确认。"));
    }

    #[test]
    fn test_dense_complete_envelopes_with_surplus_close_markers_and_unicode_prose() {
        let mut broker = make_test_broker();

        let mut model_output = String::from("系统全量压力安全巡检启动 🚀：\n");
        let unicode_prose_snippets = [
            "步骤A：服务正常运行中 ✅，内存占用 42%，网络连接良好。\n",
            "步骤B：Unicode 测试：こんにちは・Привет・مرحبا・€100・Café。\n",
            "步骤C：多字节边界测试：𠮷野家，𠀋𡈽𡌛𡑮𡢃𡚴𡸄，特殊符号 ⚡🔥✨。\n",
            "步骤D：中间诊断分析完成，无异常告警。\n",
        ];

        for i in 0..300 {
            let prose = unicode_prose_snippets[i % unicode_prose_snippets.len()];
            model_output.push_str(prose);

            // Periodically inject surplus angle close tags before the envelope
            if i % 2 == 0 {
                model_output.push_str("SHELLAXON_PROPOSAL>>>\n");
            }
            if i % 5 == 0 {
                model_output.push_str("SHELLAXON_PROPOSAL>>>SHELLAXON_PROPOSAL>>>\n");
            }

            // Varied complete envelopes
            match i % 3 {
                0 => {
                    model_output.push_str(
                        "<<<SHELLAXON_PROPOSAL\n\
                        {\n  \"capability\": \"service_control\",\n  \"target\": \"app\",\n  \"action\": \"restart\",\n  \"summary\": \"重启应用\"\n}\n\
                        SHELLAXON_PROPOSAL>>>\n",
                    );
                }
                1 => {
                    model_output.push_str(
                        "```shellaxon_proposal\n\
                        {\n  \"capability\": \"service_inspect\",\n  \"target\": \"nginx\",\n  \"summary\": \"检查 nginx 状态\"\n}\n\
                        ```\n",
                    );
                }
                _ => {
                    model_output.push_str(
                        "```shellaxon-proposal\n\
                        {\n  \"capability\": \"file_read\",\n  \"target\": \"/var/log/syslog\",\n  \"summary\": \"查看系统日志\"\n}\n\
                        ```\n",
                    );
                }
            }

            // Periodically inject surplus angle close tags after the envelope
            if i % 3 == 0 {
                model_output.push_str("SHELLAXON_PROPOSAL>>>\n");
            }
            if i % 7 == 0 {
                // Surplus close tag embedded within prose
                model_output.push_str("中间状态 SHELLAXON_PROPOSAL>>> 正常。\n");
            }
        }

        model_output.push_str("所有巡检任务执行完毕，系统状态完好。🎯");

        let res = extract_and_validate_proposal(
            &model_output,
            "web-prod-01",
            "sess-demo-01",
            1,
            "deepseek-chat",
            &mut broker,
            1700000000,
        );

        // Multiple envelopes and surplus close markers must create NO authority
        assert!(res.card.is_none());
        assert_eq!(broker.pending_proposals_count(), 0);

        // No proposal envelope control markup may ever appear in display text
        assert!(!res.clean_text.contains("<<<SHELLAXON_PROPOSAL"));
        assert!(!res.clean_text.contains("SHELLAXON_PROPOSAL>>>"));
        assert!(!res.clean_text.contains("```shellaxon_proposal"));
        assert!(!res.clean_text.contains("```shellaxon-proposal"));

        // Safe surrounding prose is preserved cleanly across interval combinations
        assert!(res.clean_text.contains("系统全量压力安全巡检启动 🚀："));
        assert!(res
            .clean_text
            .contains("所有巡检任务执行完毕，系统状态完好。🎯"));
        assert!(res
            .clean_text
            .contains("こんにちは・Привет・مرحبا・€100・Café。"));
        assert!(res.clean_text.contains("𠮷野家"));

        // strip_proposal_envelope handles the dense complete envelopes identically
        let stripped = strip_proposal_envelope(&model_output);
        assert!(!stripped.contains("<<<SHELLAXON_PROPOSAL"));
        assert!(!stripped.contains("SHELLAXON_PROPOSAL>>>"));
        assert!(!stripped.contains("```shellaxon_proposal"));
        assert!(!stripped.contains("```shellaxon-proposal"));
        assert!(stripped.contains("系统全量压力安全巡检启动 🚀："));
        assert!(stripped.contains("所有巡检任务执行完毕，系统状态完好。🎯"));
    }
}
