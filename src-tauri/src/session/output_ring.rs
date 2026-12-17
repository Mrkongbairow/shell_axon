//! Bounded, generation-scoped ring buffer of normalised terminal output.
//!
//! Why this exists
//! ---------------
//! Raw PTY bytes are streamed to the renderer as events and are owned by xterm.
//! They are *not* a usable source for AI context export:
//!
//! * they are unbounded (a `tail -f` or a build log can emit hundreds of MB),
//! * they contain ANSI/OSC control sequences that must never reach a prompt, and
//! * they may contain invalid UTF-8 from a hostile or misconfigured remote end.
//!
//! This ring keeps a bounded, already-normalised tail per session so that an AI
//! request can be assembled from text the user can actually see and approve.
//!
//! Security invariants:
//! 1. Every bound is explicit and enforced on write, never on read.
//! 2. The buffer is generation-scoped: a reconnect starts a fresh buffer, so
//!    output from a superseded connection can never be exported.
//! 3. Normalisation happens on write, so ANSI escapes cannot be smuggled through
//!    by writing a partial sequence across two chunks.
//! 4. A single over-long line is truncated on a character boundary.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, LazyLock, RwLock};

use regex::Regex;

/// Maximum normalised bytes retained per session for AI context purposes.
pub const MAX_CONTEXT_BYTES: usize = 256 * 1024;
/// Maximum number of normalised lines retained per session.
pub const MAX_CONTEXT_LINES: usize = 2000;
/// Maximum characters retained for a single line before it is truncated.
pub const MAX_CONTEXT_LINE_CHARS: usize = 4096;

static RE_ANSI_ESCAPE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])").expect("valid regex"));

/// Strips ANSI escapes and unsafe control characters from a raw terminal chunk.
///
/// Keeps `\n` and `\t`. Converts `\r\n` and bare `\r` to `\n` so that carriage
/// returns (progress bars, spinners) cannot collapse or overwrite text in a way
/// that hides what was actually printed. A NUL byte suppresses the rest of the
/// line, matching terminal semantics.
pub fn normalize_terminal_chunk(raw: &str) -> String {
    let stripped = RE_ANSI_ESCAPE.replace_all(raw, "");
    let mut result = String::with_capacity(stripped.len());
    let mut skip_until_newline = false;

    for c in stripped.chars() {
        if c == '\0' {
            skip_until_newline = true;
            continue;
        }
        match c {
            '\n' => {
                skip_until_newline = false;
                result.push('\n');
            }
            '\r' => {
                skip_until_newline = false;
                result.push('\n');
            }
            '\t' => {
                if !skip_until_newline {
                    result.push('\t');
                }
            }
            _ => {
                if !skip_until_newline && !c.is_control() {
                    result.push(c);
                }
            }
        }
    }

    result
}

/// Truncates `line` to at most `max_chars` characters, on a character boundary.
fn truncate_line(line: &str, max_chars: usize) -> String {
    if line.chars().count() <= max_chars {
        return line.to_string();
    }
    let mut out: String = line.chars().take(max_chars).collect();
    out.push_str("… [本行已截断]");
    out
}

/// A bounded, generation-scoped tail of normalised terminal output.
#[derive(Debug, Clone)]
pub struct TerminalOutputRing {
    generation: u64,
    lines: VecDeque<(String, bool)>,
    bytes: usize,
    /// Text received since the last newline; not yet a complete line.
    partial: String,
    partial_overflow: bool,
    private_material_open: bool,
}

impl TerminalOutputRing {
    pub fn new(generation: u64) -> Self {
        Self {
            generation,
            lines: VecDeque::new(),
            bytes: 0,
            partial: String::new(),
            partial_overflow: false,
            private_material_open: false,
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Discards all retained output and adopts a new generation.
    pub fn reset(&mut self, generation: u64) {
        self.generation = generation;
        self.lines.clear();
        self.partial.clear();
        self.partial_overflow = false;
        self.private_material_open = false;
        self.bytes = 0;
    }

    /// Resets the ring if `generation` differs from the retained one.
    ///
    /// Returns true when a reset happened, i.e. the caller is writing the first
    /// output of a new connection attempt.
    pub fn reset_if_stale(&mut self, generation: u64) -> bool {
        if self.generation != generation {
            self.reset(generation);
            true
        } else {
            false
        }
    }

    pub fn is_empty(&self) -> bool {
        self.lines.is_empty() && self.partial.is_empty()
    }

    /// Appends raw PTY bytes, normalising and bounding as it goes.
    pub fn append_bytes(&mut self, chunk: &[u8]) {
        let text = String::from_utf8_lossy(chunk);
        self.append_normalized(&normalize_terminal_chunk(&text));
    }

    /// Appends already-normalised text.
    pub fn append_normalized(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }

        for piece in text.split_inclusive('\n') {
            let line_end = piece.ends_with('\n');
            if !self.partial_overflow {
                self.partial
                    .push_str(piece.strip_suffix('\n').unwrap_or(piece));
                if self.partial.chars().count() > MAX_CONTEXT_LINE_CHARS {
                    self.partial = truncate_line(&self.partial, MAX_CONTEXT_LINE_CHARS);
                    self.partial_overflow = true;
                }
            }
            if line_end {
                let line = std::mem::take(&mut self.partial);
                let overflow = std::mem::take(&mut self.partial_overflow);
                self.push_line(line, overflow);
            }
        }
    }

    fn push_line(&mut self, line: String, overflow: bool) {
        let mut sensitive = crate::security::redaction::private_material_line(
            &line,
            &mut self.private_material_open,
        );
        if overflow {
            // The omitted suffix could contain an opening marker.
            sensitive = true;
            self.private_material_open = true;
        }
        let line_bytes = line.len() + 1;
        self.bytes += line_bytes;
        self.lines.push_back((line, sensitive));

        while self.lines.len() > MAX_CONTEXT_LINES || self.bytes > MAX_CONTEXT_BYTES {
            match self.lines.pop_front() {
                Some((evicted, _)) => {
                    self.bytes = self.bytes.saturating_sub(evicted.len() + 1);
                }
                None => break,
            }
        }
    }

    /// Returns the retained text and whether anything was dropped to fit.
    ///
    /// `max_lines` further narrows the window to what the user chose to send.
    pub fn excerpt(&self, max_lines: usize) -> (String, bool) {
        self.excerpt_with_filter(max_lines, false)
    }

    fn excerpt_with_filter(
        &self,
        max_lines: usize,
        redact_private_material: bool,
    ) -> (String, bool) {
        use crate::security::redaction::{private_material_line, PRIVATE_MATERIAL_REDACTION};
        let mut all: Vec<&str> = self
            .lines
            .iter()
            .map(|(line, sensitive)| {
                if redact_private_material && *sensitive {
                    PRIVATE_MATERIAL_REDACTION
                } else {
                    line.as_str()
                }
            })
            .collect();
        if !self.partial.is_empty() {
            let mut open = self.private_material_open;
            if redact_private_material
                && (self.partial_overflow || private_material_line(&self.partial, &mut open))
            {
                all.push(PRIVATE_MATERIAL_REDACTION);
            } else {
                all.push(self.partial.as_str());
            }
        }

        let truncated = all.len() > max_lines;
        let start = all.len().saturating_sub(max_lines);
        let mut text = all[start..].join("\n");
        if !text.is_empty() {
            text.push('\n');
        }
        (text, truncated)
    }

    /// Number of retained lines, including an in-progress one.
    pub fn line_count(&self) -> usize {
        self.lines.len() + usize::from(!self.partial.is_empty())
    }
}

/// Maximum number of sessions whose output may be retained at once.
///
/// Bounds total memory: 64 sessions × 256 KiB worst case is well under 16 MiB.
pub const MAX_RETAINED_SESSIONS: usize = 64;

/// Thread-safe, session-keyed store of bounded output rings.
///
/// Shared between the session manager (which reads it to assemble AI context)
/// and each PTY actor (which writes raw output into it).
#[derive(Clone, Default)]
pub struct TerminalOutputStore {
    rings: Arc<RwLock<HashMap<String, TerminalOutputRing>>>,
}

impl TerminalOutputStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends raw PTY bytes for a session, resetting the ring when the
    /// generation advances so superseded output can never be exported.
    pub fn append(&self, session_id: &str, generation: u64, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        let Ok(mut rings) = self.rings.write() else {
            return;
        };

        if !rings.contains_key(session_id) && rings.len() >= MAX_RETAINED_SESSIONS {
            // Evict an arbitrary entry rather than growing without bound. The
            // evicted session simply has no AI context until it prints again.
            if let Some(victim) = rings.keys().next().cloned() {
                rings.remove(&victim);
            }
        }

        let ring = rings
            .entry(session_id.to_string())
            .or_insert_with(|| TerminalOutputRing::new(generation));
        ring.reset_if_stale(generation);
        ring.append_bytes(chunk);
    }

    /// Returns the normalised tail for a session, plus whether it was truncated.
    pub fn excerpt(&self, session_id: &str, max_lines: usize) -> Option<(String, bool, u64)> {
        let rings = self.rings.read().ok()?;
        let ring = rings.get(session_id)?;
        let (text, truncated) = ring.excerpt(max_lines);
        Some((text, truncated, ring.generation()))
    }

    pub fn ai_excerpt(&self, session_id: &str, max_lines: usize) -> Option<(String, bool, u64)> {
        let rings = self.rings.read().ok()?;
        let ring = rings.get(session_id)?;
        let (text, truncated) = ring.excerpt_with_filter(max_lines, true);
        Some((text, truncated, ring.generation()))
    }

    /// Drops all retained output for a session.
    pub fn forget(&self, session_id: &str) {
        if let Ok(mut rings) = self.rings.write() {
            rings.remove(session_id);
        }
    }

    /// Number of sessions currently retaining output.
    pub fn retained_session_count(&self) -> usize {
        self.rings.read().map(|r| r.len()).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalisation_strips_ansi_and_control_characters() {
        let raw = "\x1b[31mred\x1b[0m\x1b[2J\x1b]0;title\x07plain\x00hidden\nnext\tcol";
        let out = normalize_terminal_chunk(raw);
        assert!(!out.contains('\x1b'));
        assert!(!out.contains('\x07'));
        assert!(!out.contains("hidden"));
        assert!(out.contains("red"));
        assert!(out.contains("plain"));
        assert!(out.contains("next"));
    }

    #[test]
    fn carriage_returns_do_not_collapse_printed_text() {
        // A progress bar that rewrites the same line must not hide what it printed.
        let out = normalize_terminal_chunk("progress 10%\rprogress 20%\rdone");
        assert!(out.contains("progress 10%"));
        assert!(out.contains("progress 20%"));
        assert!(out.contains("done"));
    }

    #[test]
    fn invalid_utf8_is_replaced_not_dropped() {
        let mut ring = TerminalOutputRing::new(1);
        ring.append_bytes(&[0x41, 0xff, 0xfe, 0x42, b'\n']);
        let (text, _) = ring.excerpt(10);
        assert!(text.starts_with('A'));
        assert!(text.contains('B'));
    }

    #[test]
    fn ring_is_bounded_by_line_count() {
        let mut ring = TerminalOutputRing::new(1);
        for i in 0..(MAX_CONTEXT_LINES * 2) {
            ring.append_normalized(&format!("line-{i}\n"));
        }
        assert!(ring.line_count() <= MAX_CONTEXT_LINES);

        let (text, _) = ring.excerpt(MAX_CONTEXT_LINES);
        // Oldest output is gone, newest is retained.
        assert!(!text.contains("line-0\n"));
        assert!(text.contains(&format!("line-{}\n", MAX_CONTEXT_LINES * 2 - 1)));
    }

    #[test]
    fn ring_is_bounded_by_bytes() {
        let mut ring = TerminalOutputRing::new(1);
        let line = "x".repeat(1024);
        for _ in 0..(MAX_CONTEXT_BYTES / 1024 + 64) {
            ring.append_normalized(&format!("{line}\n"));
        }
        let (text, _) = ring.excerpt(MAX_CONTEXT_LINES);
        assert!(text.len() <= MAX_CONTEXT_BYTES + MAX_CONTEXT_LINE_CHARS);
    }

    #[test]
    fn a_single_oversized_line_is_truncated_on_a_char_boundary() {
        let mut ring = TerminalOutputRing::new(1);
        ring.append_normalized(&"中".repeat(MAX_CONTEXT_LINE_CHARS * 2));
        let (text, _) = ring.excerpt(10);
        assert!(!text.contains('\u{FFFD}'));
        assert!(text.contains("[本行已截断]"));
    }

    #[test]
    fn an_unterminated_line_cannot_grow_without_bound() {
        let mut ring = TerminalOutputRing::new(1);
        for _ in 0..64 {
            ring.append_normalized(&"y".repeat(4096));
        }
        assert!(ring.line_count() <= MAX_CONTEXT_LINES);
        let (text, _) = ring.excerpt(MAX_CONTEXT_LINES);
        assert!(text.len() <= MAX_CONTEXT_BYTES + MAX_CONTEXT_LINE_CHARS);
    }

    #[test]
    fn excerpt_reports_truncation_and_keeps_the_tail() {
        let mut ring = TerminalOutputRing::new(1);
        for i in 0..50 {
            ring.append_normalized(&format!("l{i}\n"));
        }
        let (text, truncated) = ring.excerpt(10);
        assert!(truncated);
        assert!(text.contains("l49"));
        assert!(!text.contains("l39\n"));
    }

    #[test]
    fn generation_change_discards_superseded_output() {
        let mut ring = TerminalOutputRing::new(1);
        ring.append_normalized("first-generation\n");

        assert!(ring.reset_if_stale(2));
        let (text, _) = ring.excerpt(10);
        assert!(text.is_empty());

        ring.append_normalized("second-generation\n");
        let (text, _) = ring.excerpt(10);
        assert!(text.contains("second-generation"));
        assert!(!text.contains("first-generation"));
    }

    #[test]
    fn a_sequence_split_across_chunks_is_not_reassembled_into_a_control_sequence() {
        // The ESC arrives in one chunk and the introducer in the next. Because
        // normalisation is per-chunk, neither half survives as a usable escape.
        let mut ring = TerminalOutputRing::new(1);
        ring.append_bytes(b"safe\x1b");
        ring.append_bytes(b"[2Jstill safe\n");
        let (text, _) = ring.excerpt(10);
        assert!(!text.contains('\x1b'));
        assert!(text.contains("safe"));
        assert!(text.contains("still safe"));
    }
}
#[test]
fn ai_excerpt_keeps_multiline_redaction_across_chunks_and_line_eviction() {
    let mut ring = TerminalOutputRing::new(1);
    ring.append_normalized("-----BEGIN OPENSSH PRI");
    ring.append_normalized("VATE KEY-----\nplaceholder body\n");
    for _ in 0..MAX_CONTEXT_LINES {
        ring.append_normalized("placeholder body\n");
    }
    assert_eq!(
        ring.excerpt_with_filter(1, true).0.trim(),
        crate::security::redaction::PRIVATE_MATERIAL_REDACTION
    );
    ring.append_normalized("-----END OPENSSH PRIVATE KEY-----\npublic prompt\n");
    let text = ring.excerpt_with_filter(3, true).0;
    assert!(!text.contains("placeholder body"));
    assert!(text.contains("public prompt"));
}
