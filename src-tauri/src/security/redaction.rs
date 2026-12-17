//! Context filter and secret redactor for diagnostic AI context.
//!
//! Invariants:
//! 1. Exclude sensitive files by default (.env, private keys, credential files).
//! 2. Redact passwords, private keys, authorization tokens, session cookies, and API keys.
//! 3. Truncated private key BEGIN markers without END markers must be redacted to the end.
//! 4. Apply a final UTF-8-safe output byte cap after replacements so clean_text stays within hard limit.
//! 5. Structured redaction output records pattern names only, NEVER the secret value.
//! 6. Error messages and audit logs must never contain original secret material.

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

pub const DEFAULT_MAX_CHUNK_BYTES: usize = 32 * 1024; // 32 KB
pub const DEFAULT_MAX_TOTAL_BYTES: usize = 128 * 1024; // 128 KB
pub const DEFAULT_MAX_LINES: usize = 500;

static RE_PRIVATE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)-----BEGIN (?:[A-Z0-9_-]+ )*(?:PRIVATE KEY|SECRET KEY|CERTIFICATE)(?: [A-Z0-9_-]+)*-----.*?-----END (?:[A-Z0-9_-]+ )*(?:PRIVATE KEY|SECRET KEY|CERTIFICATE)(?: [A-Z0-9_-]+)*-----")
        .expect("valid regex")
});

static RE_UNCLOSED_PRIVATE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)-----BEGIN (?:[A-Z0-9_-]+ )*(?:PRIVATE KEY|SECRET KEY|CERTIFICATE)(?: [A-Z0-9_-]+)*-----.*$")
        .expect("valid regex")
});

static RE_PRIVATE_KEY_START: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"-----BEGIN (?:[A-Z0-9_-]+ )*(?:PRIVATE KEY|SECRET KEY|CERTIFICATE)(?: [A-Z0-9_-]+)*-----",
    )
    .expect("valid regex")
});

static RE_PRIVATE_KEY_END: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"-----END (?:[A-Z0-9_-]+ )*(?:PRIVATE KEY|SECRET KEY|CERTIFICATE)(?: [A-Z0-9_-]+)*-----",
    )
    .expect("valid regex")
});

pub(crate) const PRIVATE_MATERIAL_REDACTION: &str = "[REDACTED_PRIVATE_KEY]";

/// Identifies sensitive lines before a terminal excerpt discards earlier lines.
pub(crate) fn private_material_line(line: &str, open: &mut bool) -> bool {
    let start = RE_PRIVATE_KEY_START.find_iter(line).last();
    let end = RE_PRIVATE_KEY_END.find_iter(line).last();
    let sensitive = *open || start.is_some() || end.is_some();
    match (start, end) {
        (Some(start), Some(end)) => *open = start.start() > end.start(),
        (Some(_), None) => *open = true,
        (None, Some(_)) => *open = false,
        (None, None) => {}
    }
    sensitive
}

static RE_API_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:sk-(?:proj-)?[a-zA-Z0-9_-]{20,}|gh[pousr]_[a-zA-Z0-9_]{36,}|github_pat_[a-zA-Z0-9_]{22,}|glpat-[a-zA-Z0-9_-]{20,}|xox[baprs]-[0-9]{9,}-[0-9a-zA-Z]{9,}|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{32,})\b")
        .expect("valid regex")
});

static RE_AUTH_HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bauthorization\s*:\s*(?:Bearer|Basic|[A-Za-z]+)\s+[^\r\n,;]+")
        .expect("valid regex")
});

static RE_AUTH_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:Bearer|Basic)\s+[a-zA-Z0-9_\-\./+=]{10,}\b").expect("valid regex")
});

static RE_URL_CREDENTIAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(https?://)([^:\s/@]+):([^@\s/]+)@").expect("valid regex"));

static RE_COOKIE_SESSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(cookie|set-cookie|session(?:id)?|connect\.sid|phpsessid|jsessionid)\s*[:=]\s*(['"][^'"]*['"]|[^\s,;]+)"#)
        .expect("valid regex")
});

static RE_CREDENTIAL_FIELD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b([a-zA-Z0-9_-]*(?:password|passwd|pwd|passphrase|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|aws_secret_access_key|token))\s*[:=]\s*(['"][^'"]*['"]|[^\s,;]+)"#)
        .expect("valid regex")
});

// Match JSON strings with their escapes intact, including keys in log text.
// Decode the field name before testing it so equivalent escaped names agree.
static RE_JSON_SCALAR_FIELD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"("(?:[^"\\\x00-\x1f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*")(\s*:\s*)("(?:[^"\\\x00-\x1f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"|true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)"#)
        .expect("valid regex")
});

static RE_SENSITIVE_FIELD_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\A(?:[a-z0-9_-]*(?:password|passwd|pwd|passphrase|secret|api[_-]?key|private[_-]?key|token)|authorization|cookie|set-cookie|session(?:id)?|connect\.sid|phpsessid|jsessionid)\z")
        .expect("valid regex")
});

fn redact_json_fields(input: &str, count: &mut usize) -> String {
    RE_JSON_SCALAR_FIELD
        .replace_all(input, |field: &regex::Captures<'_>| {
            let sensitive = serde_json::from_str::<String>(&field[1])
                .is_ok_and(|name| RE_SENSITIVE_FIELD_NAME.is_match(&name));
            if sensitive && &field[3] != "\"[REDACTED_SECRET]\"" {
                *count += 1;
                format!("{}{}\"[REDACTED_SECRET]\"", &field[1], &field[2])
            } else {
                field[0].to_string()
            }
        })
        .into_owned()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionResult {
    pub clean_text: String,
    pub redaction_count: usize,
    pub redacted_pattern_types: Vec<String>,
    pub truncated: bool,
    pub original_byte_size: usize,
    pub clean_byte_size: usize,
    pub file_excluded: bool,
    pub exclusion_reason: Option<String>,
}

/// Checks whether a filename or relative path is excluded by default.
pub fn is_excluded_file(path: &str) -> Option<&'static str> {
    let lower = path.to_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    let file_name = file_name.rsplit('\\').next().unwrap_or(file_name);

    if file_name == ".env" || file_name.starts_with(".env.") {
        return Some("Excluded: environment / secret variable file (.env)");
    }
    if file_name.ends_with(".pem")
        || file_name.ends_with(".key")
        || file_name.ends_with(".pfx")
        || file_name.ends_with(".p12")
        || file_name.starts_with("id_rsa")
        || file_name.starts_with("id_ed25519")
        || file_name.starts_with("id_ecdsa")
        || file_name.starts_with("id_dsa")
    {
        return Some("Excluded: private key or certificate file");
    }
    if file_name.contains("credential") || file_name.contains("shadow") || file_name == "passwd" {
        return Some("Excluded: system or application credential store");
    }
    None
}

/// Redacts sensitive patterns and enforces hard limits on raw text.
pub fn redact_and_limit_context(
    filename: Option<&str>,
    raw_text: &str,
    max_bytes: usize,
    max_lines: usize,
) -> RedactionResult {
    let original_byte_size = raw_text.len();

    // 1. Check file exclusion
    if let Some(name) = filename {
        if let Some(reason) = is_excluded_file(name) {
            let clean_text = format!("[EXCLUDED FILE: {}]", reason);
            let clean_byte_size = clean_text.len();
            return RedactionResult {
                clean_text,
                redaction_count: 1,
                redacted_pattern_types: vec!["file_exclusion".to_string()],
                truncated: false,
                original_byte_size,
                clean_byte_size,
                file_excluded: true,
                exclusion_reason: Some(reason.to_string()),
            };
        }
    }

    // 2. Fail closed immediately if raw_text exceeds DEFAULT_MAX_TOTAL_BYTES (128 KB)
    if original_byte_size > DEFAULT_MAX_TOTAL_BYTES {
        return RedactionResult {
            clean_text: String::new(),
            redaction_count: 0,
            redacted_pattern_types: Vec::new(),
            truncated: true,
            original_byte_size,
            clean_byte_size: 0,
            file_excluded: false,
            exclusion_reason: None,
        };
    }

    let mut truncated = false;
    let effective_max_bytes = max_bytes.min(DEFAULT_MAX_CHUNK_BYTES);
    let effective_max_lines = max_lines.min(DEFAULT_MAX_LINES);
    let (mut current, redacted_count, pattern_types) = redact_sensitive_text(raw_text);

    // Limit output only after inspecting the complete input.
    let lines: Vec<&str> = current.lines().collect();
    if lines.len() > effective_max_lines {
        truncated = true;
        let kept_lines = &lines[..effective_max_lines];
        let mut bounded_string = kept_lines.join("\n");
        bounded_string.push_str("\n[TRUNCATED: max line limit exceeded]");
        current = bounded_string;
    }

    if current.len() > effective_max_bytes {
        truncated = true;
        let marker = "\n[TRUNCATED: max byte limit exceeded]";
        if effective_max_bytes > marker.len()
            && !current.ends_with("[TRUNCATED: max line limit exceeded]")
        {
            let target = effective_max_bytes - marker.len();
            let mut cut = target;
            while cut > 0 && !current.is_char_boundary(cut) {
                cut -= 1;
            }
            current.truncate(cut);
            current.push_str(marker);
        } else {
            let mut cut = effective_max_bytes;
            while cut > 0 && !current.is_char_boundary(cut) {
                cut -= 1;
            }
            current.truncate(cut);
        }
    }

    RedactionResult {
        clean_byte_size: current.len(),
        clean_text: current,
        redaction_count: redacted_count,
        redacted_pattern_types: pattern_types,
        truncated,
        original_byte_size,
        file_excluded: false,
        exclusion_reason: None,
    }
}

fn redact_sensitive_text(raw_text: &str) -> (String, usize, Vec<String>) {
    let mut redacted_count = 0;
    let mut pattern_types = Vec::new();

    // Redact complete Private Key blocks
    let mut current = RE_PRIVATE_KEY
        .replace_all(raw_text, |_: &regex::Captures| {
            redacted_count += 1;
            if !pattern_types.contains(&"private_key".to_string()) {
                pattern_types.push("private_key".to_string());
            }
            "[REDACTED_PRIVATE_KEY]"
        })
        .into_owned();

    // Redact unclosed Private Key BEGIN marker through end of chunk
    // Prevents truncation from ever revealing a partial private key body
    current = RE_UNCLOSED_PRIVATE_KEY
        .replace_all(&current, |_: &regex::Captures| {
            redacted_count += 1;
            if !pattern_types.contains(&"private_key".to_string()) {
                pattern_types.push("private_key".to_string());
            }
            "[REDACTED_PRIVATE_KEY]"
        })
        .into_owned();

    // A fragment can end within the window even if its beginning was omitted.
    if let Some(end) = RE_PRIVATE_KEY_END.find_iter(&current).last() {
        current.replace_range(..end.end(), PRIVATE_MATERIAL_REDACTION);
        redacted_count += 1;
        if !pattern_types.iter().any(|kind| kind == "private_key") {
            pattern_types.push("private_key".to_string());
        }
    }

    let count_before_json = redacted_count;
    current = redact_json_fields(&current, &mut redacted_count);
    if redacted_count != count_before_json {
        pattern_types.push("credential_field".to_string());
    }

    // Redact API keys (OpenAI sk-, sk-proj-, GitHub ghp-, GitLab glpat-, Slack xox-, AWS AKIA/ASIA, Google AIza)
    current = RE_API_KEY
        .replace_all(&current, |_: &regex::Captures| {
            redacted_count += 1;
            if !pattern_types.contains(&"api_key".to_string()) {
                pattern_types.push("api_key".to_string());
            }
            "[REDACTED_API_KEY]"
        })
        .into_owned();

    // Redact Authorization headers
    current = RE_AUTH_HEADER
        .replace_all(&current, |_: &regex::Captures| {
            redacted_count += 1;
            if !pattern_types.contains(&"auth_header".to_string()) {
                pattern_types.push("auth_header".to_string());
            }
            "Authorization: [REDACTED_AUTH_HEADER]"
        })
        .into_owned();

    // Redact standalone Bearer / Basic tokens
    current = RE_AUTH_TOKEN
        .replace_all(&current, |_: &regex::Captures| {
            redacted_count += 1;
            if !pattern_types.contains(&"bearer_token".to_string()) {
                pattern_types.push("bearer_token".to_string());
            }
            "Bearer [REDACTED_TOKEN]"
        })
        .into_owned();

    // Redact URL credentials (https://user:password@host)
    current = RE_URL_CREDENTIAL
        .replace_all(&current, |caps: &regex::Captures| {
            redacted_count += 1;
            if !pattern_types.contains(&"url_credential".to_string()) {
                pattern_types.push("url_credential".to_string());
            }
            format!("{}[REDACTED_URL_CREDENTIAL]@", &caps[1])
        })
        .into_owned();

    // Redact Cookie / Session values
    current = RE_COOKIE_SESSION
        .replace_all(&current, |caps: &regex::Captures| {
            redacted_count += 1;
            if !pattern_types.contains(&"cookie_session".to_string()) {
                pattern_types.push("cookie_session".to_string());
            }
            format!("{}=[REDACTED_SESSION_COOKIE]", &caps[1])
        })
        .into_owned();

    // Redact key/value credential fields (password=..., secret=..., aws_secret_access_key=...)
    current = RE_CREDENTIAL_FIELD
        .replace_all(&current, |caps: &regex::Captures| {
            redacted_count += 1;
            if !pattern_types.contains(&"credential_field".to_string()) {
                pattern_types.push("credential_field".to_string());
            }
            let key = &caps[1];
            format!("{}=[REDACTED_SECRET]", key)
        })
        .into_owned();

    (current, redacted_count, pattern_types)
}

/// Filters a bounded model reply before displaying it or retaining it.
pub(crate) fn redact_model_text(text: &str, credential: Option<&str>) -> String {
    const REDACTED: &str = "[REDACTED_API_KEY]";
    let without_credential = match credential.map(str::trim).filter(|value| !value.is_empty()) {
        Some(value) if REDACTED.contains(value) => text.replace(value, ""),
        Some(value) => text.replace(value, REDACTED),
        None => text.to_string(),
    };
    let clean = redact_sensitive_text(&without_credential).0;
    // A replacement can itself contain an unusually short configured value.
    match credential.map(str::trim).filter(|value| !value.is_empty()) {
        Some(value) if clean.contains(value) => String::new(),
        _ => clean,
    }
}

// ---------------------------------------------------------------------------
// Error / log sanitization
// ---------------------------------------------------------------------------

/// Redacts credential material from an arbitrary error or log string, and bounds its
/// length.
///
/// Any string that originates outside the application — a third-party library error, a
/// provider response body, an OS error — is untrusted and may echo a credential. Callers
/// that put such a string in front of the user must run it through here first.
///
/// The length cap matters independently of secrecy: these strings can be pushed into
/// terminal content, which must stay bounded.
/// Upper bound applied to a sanitized error string.
///
/// An error string can come from a peer or a library and be arbitrarily long; these
/// strings are pushed into terminal content, which must stay bounded.
pub const MAX_ERROR_MESSAGE_BYTES: usize = 1024;

/// Redacts credential material from an arbitrary error or log string, and bounds its
/// length.
///
/// Any string originating outside the application — a third-party library error, an OS
/// error, a provider response body — is untrusted and may echo a credential. Callers that
/// put such a string in front of the user must run it through here first.
///
/// The patterns are the same ones the AI-context redactor uses. Sharing them is the point:
/// two separate pattern sets would drift, and a credential shape recognised in context but
/// not in an error string (or the reverse) is a leak waiting for a refactor.
pub fn sanitize_error_message(raw_error: &str) -> String {
    // Terminated keys first: the unterminated pattern is greedy to end-of-string, so it
    // must only see what the precise pattern left behind.
    let structured = redact_json_fields(raw_error, &mut 0);
    let mut cleaned = RE_PRIVATE_KEY
        .replace_all(&structured, "[REDACTED_PRIVATE_KEY]")
        .into_owned();
    cleaned = RE_UNCLOSED_PRIVATE_KEY
        .replace_all(&cleaned, "[REDACTED_PRIVATE_KEY]")
        .into_owned();
    // Field-shaped credentials — `password=...`, `secret: ...`, `api_key=...` — run before
    // the shape-specific passes, not after. The field pattern matches any value that
    // follows a credential-ish name, so if it ran last it would swallow the marker an
    // earlier pass had just written and relabel it, e.g. `secret: sk-abc` becoming
    // `secret=[REDACTED_SECRET]` on top of `[REDACTED_API_KEY]`.
    cleaned = RE_CREDENTIAL_FIELD
        .replace_all(&cleaned, "${1}=[REDACTED_SECRET]")
        .into_owned();
    cleaned = RE_API_KEY
        .replace_all(&cleaned, "[REDACTED_API_KEY]")
        .into_owned();
    cleaned = RE_AUTH_TOKEN
        .replace_all(&cleaned, "Bearer [REDACTED_TOKEN]")
        .into_owned();
    cleaned = RE_AUTH_HEADER
        .replace_all(&cleaned, "authorization: [REDACTED_AUTH_HEADER]")
        .into_owned();
    // Keep the scheme so the message still says which endpoint was involved.
    cleaned = RE_URL_CREDENTIAL
        .replace_all(&cleaned, "${1}[REDACTED_URL_CREDENTIAL]@")
        .into_owned();
    cleaned = RE_COOKIE_SESSION
        .replace_all(&cleaned, "${1}=[REDACTED_SESSION_COOKIE]")
        .into_owned();

    if cleaned.len() > MAX_ERROR_MESSAGE_BYTES {
        // Back off to a char boundary so multi-byte text is not split mid-character.
        let mut truncate_at = MAX_ERROR_MESSAGE_BYTES;
        while !cleaned.is_char_boundary(truncate_at) {
            truncate_at -= 1;
        }
        format!("{}... [error truncated]", &cleaned[..truncate_at])
    } else {
        cleaned
    }
}

#[cfg(test)]
mod regression_tests {
    use super::*;

    #[test]
    fn quoted_fields_are_filtered_even_with_json_escapes() {
        let input = r#"line {"Password":"placeholder\"value","pass\u0077ord":"placeholder2","event":"ready"}"#;
        let filtered = redact_and_limit_context(None, input, 4096, 20);
        assert!(!filtered.clean_text.contains("placeholder"));
        assert!(filtered.clean_text.contains(r#""event":"ready""#));
        assert_eq!(filtered.redaction_count, 2);
        assert!(!sanitize_error_message(input).contains("placeholder"));
    }

    #[test]
    fn model_text_masks_the_configured_value_and_structured_fields() {
        let input = r#"reply { "password": "fixture-only" } model-fixture"#;
        let filtered = redact_model_text(input, Some("model-fixture"));
        assert!(!filtered.contains("fixture"));
        assert!(filtered.contains("reply"));
    }
}
