//! Host-scoped conversation history for the AI assistant.
//!
//! Data model
//! ----------
//! ```text
//! workspace
//!   └── host            (host_id; "" means the host-less "pure conversation" mode)
//!         └── conversation
//!               └── message
//! ```
//!
//! Why a store rather than a flat list
//! -----------------------------------
//! A single shared array makes it impossible to keep two hosts apart: switching
//! hosts would show the other host's diagnosis, and a change proposed for host A
//! could be reviewed while looking at host B. Conversations are therefore keyed
//! by the host they belong to, and every read is scoped.
//!
//! Bounds and retention
//! --------------------
//! History is user data that grows forever if left alone, so every dimension is
//! capped and the eviction order is deterministic (oldest-updated first):
//!
//! * [`MAX_CONVERSATIONS`] total, oldest-updated evicted first,
//! * [`MAX_MESSAGES_PER_CONVERSATION`] per conversation,
//! * [`MAX_MESSAGE_CHARS`] per message,
//! * [`MAX_TITLE_CHARS`] for the derived title.
//!
//! Deleting a conversation or clearing its messages is **not** recoverable; the
//! UI must say so before doing it.

use serde::{Deserialize, Serialize};

use crate::assistant::model::AiChatMessage;
use crate::storage::{PersistedEnvelope, StorageManager};

/// Maximum conversations retained across all hosts.
pub const MAX_CONVERSATIONS: usize = 100;
/// Maximum messages retained in a single conversation.
pub const MAX_MESSAGES_PER_CONVERSATION: usize = 200;
/// Maximum characters retained for a single message body.
pub const MAX_MESSAGE_CHARS: usize = 32_768;
/// Maximum characters retained for a conversation title.
pub const MAX_TITLE_CHARS: usize = 80;
/// Filename for the v2 conversation store.
///
/// Deliberately not `conversations.json`: the v1 file holds a flat message array
/// whose shape is incompatible. Reusing the name would make the v1 file fail to
/// deserialize and be treated as empty, silently discarding the user's history.
pub const CONVERSATIONS_FILE: &str = "conversations_v2.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Conversation {
    pub id: String,
    /// Owning host id, or an empty string for the host-less conversation mode.
    pub host_id: String,
    pub title: String,
    pub created_at_utc: i64,
    pub updated_at_utc: i64,
    pub messages: Vec<AiChatMessage>,
}

/// Listing projection: no message bodies, so listing stays cheap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationSummary {
    pub id: String,
    pub host_id: String,
    pub title: String,
    pub created_at_utc: i64,
    pub updated_at_utc: i64,
    pub message_count: usize,
}

impl Conversation {
    fn summary(&self) -> ConversationSummary {
        ConversationSummary {
            id: self.id.clone(),
            host_id: self.host_id.clone(),
            title: self.title.clone(),
            created_at_utc: self.created_at_utc,
            updated_at_utc: self.updated_at_utc,
            message_count: self.messages.len(),
        }
    }
}

/// Derives a short, display-safe title from the first user prompt.
///
/// Collapses whitespace and truncates on a character boundary so a multi-line
/// prompt cannot blow up the conversation list.
pub fn derive_title(prompt: &str) -> String {
    let collapsed: String = prompt
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");

    if collapsed.chars().count() <= MAX_TITLE_CHARS {
        return collapsed;
    }
    let mut out: String = collapsed.chars().take(MAX_TITLE_CHARS).collect();
    out.push('…');
    out
}

fn truncate_message(content: &str) -> String {
    if content.chars().count() <= MAX_MESSAGE_CHARS {
        return content.to_string();
    }
    let mut out: String = content.chars().take(MAX_MESSAGE_CHARS).collect();
    out.push_str("… [消息过长已截断]");
    out
}

#[derive(Debug, Default)]
pub struct ConversationStore {
    conversations: Vec<Conversation>,
    storage: Option<StorageManager>,
}

impl ConversationStore {
    /// Creates a store, loading the user's own persisted history if present.
    pub fn new(storage: Option<StorageManager>) -> Self {
        let mut store = Self {
            conversations: Vec::new(),
            storage,
        };
        store.load_from_storage();
        store
    }

    fn load_from_storage(&mut self) {
        let Some(ref storage) = self.storage else {
            return;
        };
        // A malformed or future-version file must not be treated as "no history":
        // leave it on disk untouched so a newer build can still read it.
        if let Ok(Some(envelope)) = storage.load_envelope::<Vec<Conversation>>(CONVERSATIONS_FILE) {
            self.conversations = envelope.payload;
            self.enforce_conversation_cap();
        }
    }

    fn persist(&self, now_utc: i64) {
        let Some(ref storage) = self.storage else {
            return;
        };
        let envelope = PersistedEnvelope::new(self.conversations.clone(), now_utc);
        let _ = storage.save_envelope(CONVERSATIONS_FILE, &envelope);
    }

    /// Conversations for a host, newest-updated first. `None` lists every host.
    pub fn list(&self, host_id: Option<&str>) -> Vec<ConversationSummary> {
        let mut list: Vec<ConversationSummary> = self
            .conversations
            .iter()
            .filter(|c| host_id.is_none_or(|h| c.host_id == h))
            .map(|c| c.summary())
            .collect();
        list.sort_by_key(|c| std::cmp::Reverse(c.updated_at_utc));
        list
    }

    pub fn get(&self, conversation_id: &str) -> Option<&Conversation> {
        self.conversations.iter().find(|c| c.id == conversation_id)
    }

    /// Creates an empty conversation for a host.
    pub fn create(&mut self, host_id: &str, now_utc: i64) -> ConversationSummary {
        let conversation = Conversation {
            id: format!("conv-{}", uuid::Uuid::new_v4()),
            host_id: host_id.to_string(),
            title: "新会话".to_string(),
            created_at_utc: now_utc,
            updated_at_utc: now_utc,
            messages: Vec::new(),
        };
        let summary = conversation.summary();
        self.conversations.push(conversation);
        self.enforce_conversation_cap();
        self.persist(now_utc);
        summary
    }

    /// Deletes a conversation. Not recoverable.
    pub fn delete(&mut self, conversation_id: &str, now_utc: i64) -> bool {
        let before = self.conversations.len();
        self.conversations.retain(|c| c.id != conversation_id);
        let removed = self.conversations.len() != before;
        if removed {
            self.persist(now_utc);
        }
        removed
    }

    /// Clears a conversation's messages but keeps the conversation itself.
    pub fn clear(&mut self, conversation_id: &str, now_utc: i64) -> bool {
        let Some(conversation) = self
            .conversations
            .iter_mut()
            .find(|c| c.id == conversation_id)
        else {
            return false;
        };
        conversation.messages.clear();
        conversation.title = "新会话".to_string();
        conversation.updated_at_utc = now_utc;
        self.persist(now_utc);
        true
    }

    /// Appends a completed user/assistant exchange to a conversation.
    ///
    /// Creates the conversation on demand when `conversation_id` is None.
    /// If an explicit conversation id is provided but does not exist, returns
    /// an explicit error without mutating history.
    #[allow(clippy::too_many_arguments)]
    pub fn record_exchange(
        &mut self,
        conversation_id: Option<&str>,
        host_id: &str,
        user_prompt: &str,
        assistant_content: &str,
        checklist: Option<Vec<crate::assistant::model::ChecklistItem>>,
        evidence: Option<Vec<String>>,
        proposed_operation: Option<crate::assistant::model::ProposedOperationCard>,
        now_utc: i64,
    ) -> Result<AiChatMessage, String> {
        let target_id = match conversation_id {
            Some(id) => {
                if let Some(existing) = self.conversations.iter().find(|c| c.id == id) {
                    if existing.host_id != host_id {
                        return Err(format!(
                            "对话所属主机 ({}) 与目标主机 ({}) 不匹配",
                            existing.host_id, host_id
                        ));
                    }
                    id.to_string()
                } else {
                    return Err(format!("未找到指定会话: {}", id));
                }
            }
            None => self.create(host_id, now_utc).id,
        };

        let user_msg = AiChatMessage {
            id: format!("msg-user-{}", uuid::Uuid::new_v4()),
            role: "user".to_string(),
            content: truncate_message(user_prompt),
            checklist: None,
            evidence: None,
            proposed_operation: None,
            created_at_utc: now_utc,
        };
        let assistant_msg = AiChatMessage {
            id: format!("msg-ai-{}", uuid::Uuid::new_v4()),
            role: "assistant".to_string(),
            content: truncate_message(assistant_content),
            checklist,
            evidence,
            proposed_operation,
            created_at_utc: now_utc,
        };

        if let Some(conversation) = self.conversations.iter_mut().find(|c| c.id == target_id) {
            if conversation.messages.is_empty() {
                let title = derive_title(user_prompt);
                conversation.title = if title.is_empty() {
                    "新会话".to_string()
                } else {
                    title
                };
            }
            conversation.messages.push(user_msg);
            conversation.messages.push(assistant_msg.clone());
            // Keep only the most recent messages.
            if conversation.messages.len() > MAX_MESSAGES_PER_CONVERSATION {
                let excess = conversation.messages.len() - MAX_MESSAGES_PER_CONVERSATION;
                conversation.messages.drain(0..excess);
            }
            conversation.updated_at_utc = now_utc;
        }

        self.enforce_conversation_cap();
        self.persist(now_utc);
        Ok(assistant_msg)
    }

    /// Drops the oldest-updated conversations once the cap is exceeded.
    fn enforce_conversation_cap(&mut self) {
        if self.conversations.len() <= MAX_CONVERSATIONS {
            return;
        }
        self.conversations
            .sort_by_key(|c| std::cmp::Reverse(c.updated_at_utc));
        self.conversations.truncate(MAX_CONVERSATIONS);
    }

    pub fn conversation_count(&self) -> usize {
        self.conversations.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(
        store: &mut ConversationStore,
        conv: Option<&str>,
        host: &str,
        text: &str,
        now: i64,
    ) -> AiChatMessage {
        store
            .record_exchange(conv, host, text, "ok", None, None, None, now)
            .expect("record_exchange succeeded")
    }

    #[test]
    fn test_record_exchange_refuses_foreign_host() {
        let mut store = ConversationStore::new(None);
        let a = store.create("host-a", 100).id;
        let res = store.record_exchange(
            Some(&a),
            "host-b",
            "cross-host message",
            "cross-host reply",
            None,
            None,
            None,
            101,
        );
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("不匹配"));
        // Foreign host conversation must remain unmutated
        assert_eq!(store.get(&a).unwrap().messages.len(), 0);
        // And target host must not have had any conversation created or mutated
        assert_eq!(store.list(Some("host-b")).len(), 0);
    }

    #[test]
    fn conversations_are_scoped_to_their_host() {
        let mut store = ConversationStore::new(None);

        let a1 = store.create("host-a", 100).id;
        let a2 = store.create("host-a", 101).id;
        let b1 = store.create("host-b", 102).id;

        record(&mut store, Some(&a1), "host-a", "alpha", 110);
        record(&mut store, Some(&a2), "host-a", "beta", 111);
        record(&mut store, Some(&b1), "host-b", "gamma", 112);

        let host_a = store.list(Some("host-a"));
        assert_eq!(host_a.len(), 2);
        assert!(host_a.iter().all(|c| c.host_id == "host-a"));

        let host_b = store.list(Some("host-b"));
        assert_eq!(host_b.len(), 1);
        assert_eq!(host_b[0].id, b1);

        // No cross-host bleed in the message bodies.
        let a1_body = &store.get(&a1).unwrap().messages[0].content;
        assert_eq!(a1_body, "alpha");
        let b1_body = &store.get(&b1).unwrap().messages[0].content;
        assert_eq!(b1_body, "gamma");
    }

    #[test]
    fn recording_without_a_known_conversation_creates_one_for_that_host() {
        let mut store = ConversationStore::new(None);
        // None creates a conversation on demand for the target host
        record(&mut store, None, "host-a", "first", 100);

        let list = store.list(Some("host-a"));
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].title, "first");

        // An unknown explicit conversation ID must return an explicit error and NOT create or mutate history.
        let res = store.record_exchange(
            Some("conv-does-not-exist"),
            "host-a",
            "second",
            "ok",
            None,
            None,
            None,
            101,
        );
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("未找到指定会话"));
        assert_eq!(store.list(Some("host-a")).len(), 1);
        assert_eq!(store.list(Some("host-b")).len(), 0);
    }

    #[test]
    fn test_record_exchange_rejects_deleted_conversation_during_inflight() {
        let mut store = ConversationStore::new(None);
        let conv = store.create("host-a", 100).id;
        assert_eq!(store.list(Some("host-a")).len(), 1);

        // Simulate conversation deletion or eviction while provider await was in flight
        assert!(store.delete(&conv, 101));
        assert_eq!(store.list(Some("host-a")).len(), 0);

        // Recording to the deleted conversation must fail explicitly without creating a phantom conversation
        let res = store.record_exchange(
            Some(&conv),
            "host-a",
            "prompt sent before deletion",
            "response arrived after deletion",
            None,
            None,
            None,
            102,
        );
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("未找到指定会话"));
        // History remains clean: no new conversation created
        assert_eq!(store.list(Some("host-a")).len(), 0);
    }

    #[test]
    fn title_is_derived_from_the_first_prompt_and_bounded() {
        let long = "x".repeat(MAX_TITLE_CHARS * 2);
        let title = derive_title(&long);
        assert!(title.chars().count() <= MAX_TITLE_CHARS + 1);

        let multiline = derive_title("  line one\n\nline two\t ");
        assert_eq!(multiline, "line one line two");
    }

    #[test]
    fn messages_per_conversation_are_capped_and_keep_the_newest() {
        let mut store = ConversationStore::new(None);
        let conv = store.create("host-a", 0).id;
        for i in 0..(MAX_MESSAGES_PER_CONVERSATION + 20) {
            record(
                &mut store,
                Some(&conv),
                "host-a",
                &format!("m{i}"),
                i as i64,
            );
        }
        let conversation = store.get(&conv).unwrap();
        assert_eq!(conversation.messages.len(), MAX_MESSAGES_PER_CONVERSATION);
        let last = conversation.messages.last().unwrap();
        assert_eq!(last.role, "assistant");
    }

    #[test]
    fn oversized_messages_are_truncated() {
        let mut store = ConversationStore::new(None);
        let conv = store.create("host-a", 0).id;
        let huge = "y".repeat(MAX_MESSAGE_CHARS * 2);
        record(&mut store, Some(&conv), "host-a", &huge, 1);
        let conversation = store.get(&conv).unwrap();
        assert!(conversation.messages[0].content.chars().count() <= MAX_MESSAGE_CHARS + 20);
        assert!(conversation.messages[0].content.contains("已截断"));
    }

    #[test]
    fn conversation_cap_evicts_the_least_recently_updated() {
        let mut store = ConversationStore::new(None);
        for i in 0..(MAX_CONVERSATIONS + 5) {
            let conv = store.create("host-a", i as i64).id;
            record(
                &mut store,
                Some(&conv),
                "host-a",
                &format!("c{i}"),
                i as i64,
            );
        }
        assert_eq!(store.conversation_count(), MAX_CONVERSATIONS);
        let list = store.list(Some("host-a"));
        // The most recent survive; the oldest are gone.
        assert!(list
            .iter()
            .any(|c| c.title == format!("c{}", MAX_CONVERSATIONS + 4)));
        assert!(!list.iter().any(|c| c.title == "c0"));
    }

    #[test]
    fn delete_and_clear_behave_as_documented() {
        let mut store = ConversationStore::new(None);
        let conv = store.create("host-a", 0).id;
        record(&mut store, Some(&conv), "host-a", "hello", 1);

        assert!(store.clear(&conv, 2));
        assert_eq!(store.get(&conv).unwrap().messages.len(), 0);
        assert_eq!(store.get(&conv).unwrap().title, "新会话");

        assert!(store.delete(&conv, 3));
        assert!(store.get(&conv).is_none());
        assert!(!store.delete(&conv, 4));
    }

    #[test]
    fn history_survives_a_store_restart_without_secrets() {
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_conv_store_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);

        let conv_id = {
            let mut store = ConversationStore::new(Some(storage.clone()));
            let conv = store.create("host-a", 10).id;
            // The caller is responsible for redacting before this point; assert the
            // store persists what it is given, verbatim.
            record(&mut store, Some(&conv), "host-a", "重启 nginx", 11);
            conv
        };

        let reopened = ConversationStore::new(Some(storage));
        let conversation = reopened.get(&conv_id).expect("conversation restored");
        assert_eq!(conversation.host_id, "host-a");
        assert_eq!(conversation.messages.len(), 2);
        assert_eq!(conversation.messages[0].content, "重启 nginx");

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn listing_every_host_returns_all_conversations() {
        let mut store = ConversationStore::new(None);
        store.create("host-a", 1);
        store.create("host-b", 2);
        store.create("", 3);
        assert_eq!(store.list(None).len(), 3);
        assert_eq!(store.list(Some("")).len(), 1);
    }
}
