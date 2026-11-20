//! AI assistant module with diagnostic engine, provider adapters, and security boundary.

pub mod client;
pub mod context;
pub mod conversations;
pub mod engine;
pub mod log_context;
pub mod model;
pub mod policy;
pub mod proposal_envelope;
pub mod providers;
pub mod streaming;

pub use client::{create_ai_http_client, read_bounded_body, sanitize_error_message};
pub use context::{
    assemble_and_redact_context, assemble_and_redact_context_with_log_path, AssembledContext,
    SafeContextMetadata,
};
pub use conversations::{Conversation, ConversationStore, ConversationSummary};
pub use engine::DiagnosticEngine;
pub use log_context::{
    compute_provider_config_fingerprint, LogApproval, LogContextStore, LogSnapshot,
};
pub use model::{
    AiChatMessage, AiChatRequest, ChecklistItem, ContextSnippet, ProposedOperationCard,
};
pub use policy::{
    is_explicit_loopback, is_operation_endpoint_path, validate_and_canonicalize_endpoint,
    validate_api_key, validate_model_id, validate_provider_endpoint, validate_provider_id,
    AuthoritativeProvider, CanonicalProviderIdentity,
};
pub use proposal_envelope::{
    extract_and_validate_proposal, strip_proposal_envelope, ExtractedProposal,
};
pub use providers::{
    AiProviderAdapter, ConnectionTestOutcome, ProviderDispatcher, ProviderRequest, ProviderResponse,
};
pub use streaming::{
    AiCancellationRegistry, AiEventSink, AiStateEvent, AiTokenEvent, MockAiEventSink,
    TauriAiEventSink, TerminalStateGuard, EVENT_AI_STATE, EVENT_AI_TOKEN,
};
