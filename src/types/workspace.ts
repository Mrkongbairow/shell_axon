//! Workspace, session, terminal, and AI assistant presentation types.

export type HostProtocol = 'SSH' | 'RDP' | 'Serial' | 'TIL';
export type AuthMethod = 'password' | 'key_file' | 'agent';

export interface HostItem {
  id: string;
  name: string;
  host: string;
  port: number;
  protocol: HostProtocol;
  os: string;
  latencyMs: number;
  group: string;
  isFavorite: boolean;
  status?: 'online' | 'offline';
  username?: string;
  authMethod?: AuthMethod;
  keyPath?: string | null;
  /** Serial console baud rate; ignored for non-Serial protocols. */
  serialBaudRate?: number;
  isDemo?: boolean;
  notes?: string;
  lastConnectedAtUtc?: number | null;
}

export interface HostRecencyEntry {
  hostId: string;
  connectedAtUtc: number;
  isDemo: boolean;
}

export interface RecentHostsResponse {
  entries: HostRecencyEntry[];
  lastError: string | null;
}

export interface HostCredentialStatus {
  hostId: string;
  hasPassword: boolean;
  hasPrivateKey: boolean;
  hasPassphrase: boolean;
  keyPath?: string | null;
}

export interface SetHostCredentialPayload {
  hostId: string;
  password?: string | null;
  privateKey?: string | null;
  passphrase?: string | null;
  keyPath?: string | null;
  clearPassword?: boolean;
  clearPrivateKey?: boolean;
  clearPassphrase?: boolean;
}

export type SessionStatus = 'disconnected' | 'connecting' | 'connected' | 'disconnecting' | 'error';

export interface HostKeyChallengeSummary {
  challengeId: string;
  hostId: string;
  host: string;
  port: number;
  fingerprint: string;
  keyType: string;
  expiresAtUtc: number;
}

export interface SessionInfo {
  sessionId: string;
  hostId: string;
  hostName: string;
  status: SessionStatus;
  connectedAtUtc?: number | null;
  lastActivityUtc: number;
  errorMessage?: string | null;
  isDemo: boolean;
  pendingHostKeyChallenge?: HostKeyChallengeSummary | null;
  /**
   * Authoritative session generation reported by the Rust session manager.
   *
   * Advanced on every disconnect/reconnect. Treat the highest generation seen for
   * a session id as the only live one: discard events, terminal output, transfer
   * progress and approvals bound to a lower generation.
   */
  generation: number;
}

export type TerminalLineType = 'input' | 'output' | 'error' | 'system';

export interface TerminalLine {
  lineType: TerminalLineType;
  content: string;
  timestampUtc: number;
}

export interface TerminalOutputChunk {
  sessionId: string;
  lines: TerminalLine[];
  activePrompt: string;
}

export type TerminalOutputKind = 'stdout' | 'stderr' | 'system' | 'error';

export interface TerminalOutputEvent {
  sessionId: string;
  generation: number;
  sequence: number;
  kind: TerminalOutputKind;
  dataBase64: string;
  text: string;
  timestampUtc: number;
}

export type TerminalLifecycleState =
  | 'connecting'
  | 'connected'
  | 'first_trust_required'
  | 'host_key_changed'
  | 'disconnected'
  | 'eof'
  | 'exit'
  | 'error';

export interface TerminalStateEvent {
  sessionId: string;
  generation: number;
  sequence: number;
  state: TerminalLifecycleState;
  exitStatus?: number | null;
  errorMessage?: string | null;
  timestampUtc: number;
}

export type HostLifecycleKind =
  | 'connecting'
  | 'connected'
  | 'first_trust_required'
  | 'host_key_changed'
  | 'clean_exit'
  | 'nonzero_exit'
  | 'eof'
  | 'abnormal_disconnect'
  | 'disconnected'
  | 'error';

export interface HostLifecycleSummary {
  hostId: string;
  sessionId: string;
  generation: number;
  sequence: number;
  state: TerminalLifecycleState;
  exitStatus: number | null;
  errorMessage: string | null;
  kind: HostLifecycleKind;
  label: string;
  tooltip: string;
  isBenign: boolean;
  timestampUtc: number;
}

export interface SftpFileItem {
  name: string;
  isDirectory: boolean;
  isSymlink?: boolean;
  size: string;
  permissions: string;
  modifiedAt: string;
}

export interface TransferQueueItem {
  id: string;
  filename: string;
  progressPercent: number;
  speed: string;
  status: 'transferring' | 'paused' | 'completed';
}

export interface PortForwardRule {
  id: string;
  name: string;
  localPort: number;
  remoteHost: string;
  remotePort: number;
  status: 'active' | 'paused' | string;
  bytesTransferred?: number;
  type?: string;
  remoteTarget?: string;
  desc?: string;
  /**
   * True when this rule carries real traffic over SSH.
   *
   * False means the port is bound but nothing is forwarded. Such a rule must be
   * labelled as a port reservation, never presented as an active tunnel.
   */
  isTunnel?: boolean;
  /** Owning SSH session. Without it the native side can only reserve the port. */
  sessionId?: string;
  activeConnections?: number;
  totalConnections?: number;
  bytesSent?: number;
  bytesReceived?: number;
  errorMessage?: string;
}

/**
 * Strict tagged ownership discriminant for a persisted port forward definition.
 */
export type SavedPortForwardOwner =
  | { kind: 'host'; hostId: string }
  | { kind: 'reservation' };

/**
 * Static persistent configuration definition for a saved port forward rule.
 * Runtime and session/credential fields are strictly excluded.
 */
export interface SavedPortForwardDefinition {
  id: string;
  owner: SavedPortForwardOwner;
  /**
   * `local` forwards to `remoteTarget`; `dynamic` runs a loopback SOCKS5 proxy
   * whose clients choose the target per connection, so its `remoteTarget` is
   * empty; `remote` asks the SSH server to listen on its loopback and forwards
   * back to the local target in `remoteTarget`. Dynamic and remote rules are
   * only valid on a host owner.
   */
  forwardType: 'local' | 'dynamic' | 'remote';
  localPort: number;
  remoteTarget: string;
  description: string;
}

/**
 * Live runtime state of an active or paused port forward rule.
 */
export interface SavedPortForwardRuntime {
  id: string;
  forwardType: 'local' | 'dynamic' | 'remote';
  localPort: number;
  remoteTarget: string;
  description: string;
  status: 'starting' | 'active' | 'paused' | 'error';
  errorMessage?: string | null;
  sessionId: string;
  sessionGeneration: number;
  isTunnel: boolean;
  activeConnections: number;
  totalConnections: number;
  bytesSent: number;
  bytesReceived: number;
}

/**
 * Individual saved port forward row combining persisted definition and optional runtime state.
 */
export interface SavedPortForwardRuleItem {
  definition: SavedPortForwardDefinition;
  runtime: SavedPortForwardRuntime | null;
  ownerAvailable: boolean;
  hostName: string | null;
}

/**
 * Snapshot of persisted port forward rules, readiness, and storage status.
 */
export interface SavedPortForwardsSnapshot {
  rules: SavedPortForwardRuleItem[];
  isReady: boolean;
  loadError: string | null;
  lastUpdatedAtUtc: number | null;
}

/**
 * Request payload for explicitly starting a saved port forward rule.
 */
export interface StartSavedPortForwardRequest {
  ruleId: string;
  sessionId?: string | null;
  sessionGeneration?: number | null;
}

export interface HostProcessItem {
  pid: number;
  user: string;
  cpu: string;
  mem: string;
  status?: string;
  command: string;
}

export interface DockerContainerItem {
  id: string;
  name: string;
  image: string;
  status: string;
  ports: string;
}

export interface CronTaskItem {
  schedule: string;
  command: string;
  source: string;
}

export interface KnownHostRecord {
  host: string;
  port: number;
  keyType: string;
  fingerprint: string;
  trustedAtUtc: number;
}

/** Pinned RDP server certificate (SHA-256 of the DER certificate). */
export interface RdpCertificateEntry {
  host: string;
  port: number;
  fingerprintSha256: string;
  subject: string | null;
  notAfterUtc: number | null;
  firstSeenUtc: number;
  lastVerifiedUtc: number;
}

export type RdpPointerButton = 'left' | 'middle' | 'right' | 'x1' | 'x2';

/** Input events accepted by the native RDP session. */
export type RdpInputEvent =
  | { kind: 'key'; code: string; pressed: boolean }
  | { kind: 'pointerMove'; x: number; y: number }
  | { kind: 'pointerButton'; button: RdpPointerButton; pressed: boolean }
  | { kind: 'wheel'; vertical: boolean; units: number };


export interface HostKeyVerificationResult {
  status: 'trusted' | 'first_trust_required' | 'host_key_changed';
  host: string;
  port: number;
  keyType?: string;
  fingerprint?: string;
  expectedFingerprint?: string;
  presentedFingerprint?: string;
}

export interface ProposedOperation {
  proposalId?: string;
  digest?: string;
  hostId: string;
  sessionId?: string;
  capability?: string;
  capabilityType?: 'service_control' | 'service_inspect' | 'file_read';
  target?: string;
  action?: 'start' | 'stop' | 'restart' | 'reload';
  command: string;
  summary: string;
  risk: 'low' | 'medium' | 'high' | 'critical';
  requiresConfirmation?: boolean;
  expiresAtUtc?: number;
}

export interface AiChatMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  checklist?: Array<{ text: string; completed: boolean }>;
  evidence?: string[];
  proposedOperation?: ProposedOperation;
  createdAtUtc?: number;
}

export interface AiTokenEvent {
  requestId: string;
  conversationId?: string;
  sequence: number;
  providerId?: string;
  modelId?: string;
  delta: string;
  timestamp: number;
}

export interface AiStateEvent {
  requestId: string;
  conversationId: string;
  state: 'started' | 'streaming' | 'completed' | 'cancelled' | 'error';
  providerId: string;
  modelId: string;
  finishReason?: string | null;
  error?: string | null;
  proposal?: ProposedOperation | null;
  timestamp: number;
}

export type ProviderStatus = 'unconfigured' | 'ready' | 'testing' | 'error' | 'connected' | 'pending';

/**
 * How a request to a provider is shaped.
 *
 * The bounds are enforced in Rust; the form only mirrors them so the user is not
 * offered a value that would be rejected on save.
 */
export interface GenerationParams {
  temperature: number;
  maxTokens: number;
  /** Request a streaming response. */
  stream: boolean;
  /** Retries after a transport failure. Zero means a single attempt. */
  maxRetries: number;
}

export const GENERATION_BOUNDS = {
  temperatureMin: 0,
  temperatureMax: 2,
  maxTokensMin: 1,
  maxTokensMax: 128000,
  maxRetriesMax: 5,
} as const;

export const DEFAULT_GENERATION_PARAMS: GenerationParams = {
  temperature: 0.3,
  maxTokens: 2048,
  stream: true,
  maxRetries: 0,
};

export interface AiProviderConfig {
  id: string;
  name: string;
  protocol: string;
  baseUrl: string;
  model?: string;
  hasApiKey?: boolean;
  keyMasked: string;
  status: ProviderStatus;
  timeoutSecs?: number;
  isDefault: boolean;
  generation?: GenerationParams;
}

export interface AppSettings {
  /**
   * @deprecated Non-authoritative legacy setting kept for persistence compatibility.
   * Security policy and execution mode are governed authoritatively by the native SecurityBroker
   * (via SecurityPolicySummary) and must NOT be used for security decisions, UI mode displays,
   * or mode toggling.
   */
  executionMode: string;
  defaultAiProviderId: string | null;
  terminalFontSize: number;
  terminalScrollbackLines: number;
  autoRedactContext: boolean;
  maxContextBytes: number;
}

export interface AuditEventItem {
  sequence: number;
  timestampUtc: number;
  eventType: string;
  hostId: string;
  sessionId: string;
  proposalDigest?: string | null;
  decision: string;
  detailCode: string;
  detailSummary: string;
  previousEventHash: string;
  eventHash: string;
}

export interface RemoteLogTailRequest {
  hostId: string;
  sessionId: string;
  generation: number;
  path: string;
  maxBytes?: number;
  sinceOffset?: number;
}

export interface RemoteLogTailResponse {
  hostId: string;
  sessionId: string;
  generation: number;
  path: string;
  content: string;
  totalBytes: number;
  readBytes: number;
  truncated: boolean;
  isEmpty: boolean;
  lineCount: number;
  timestampUtc: number;
  snapshotId?: string | null;
  snapshotStatus?: string | null;
  expiresAtUtc?: number | null;
  redactionCount?: number;
  sourceTimestampUtc?: number;
  sanitizedExcerptBytes?: number;
  sanitizedExcerptLines?: number;
  excerptTruncated?: boolean;
  follow?: string | null;
  endOffset?: number | null;
}

export interface RemoteLogContextAttachment {
  snapshotId: string;
  hostId: string;
  sessionId: string;
  generation: number;
  path: string;
  truncated: boolean;
  stagedAt: number;
  expiresAtUtc?: number | null;
  redactionCount?: number;
  lineCount?: number;
  readBytes?: number;
  totalBytes?: number;
  sourceTimestampUtc?: number;
  sanitizedExcerptBytes?: number;
  sanitizedExcerptLines?: number;
  excerptTruncated?: boolean;
}

export type HostToolTab = 'sftp' | 'ports' | 'processes' | 'docker' | 'snippets' | 'tasks';

export const VALID_HOST_TOOL_TABS: readonly HostToolTab[] = [
  'sftp',
  'ports',
  'processes',
  'docker',
  'snippets',
  'tasks',
] as const;

export const DEFAULT_HOST_TOOL_TAB: HostToolTab = 'sftp';

export function normalizeHostToolTab(raw: unknown): HostToolTab {
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (
      trimmed === 'sftp' ||
      trimmed === 'ports' ||
      trimmed === 'processes' ||
      trimmed === 'docker' ||
      trimmed === 'snippets' ||
      trimmed === 'tasks'
    ) {
      return trimmed as HostToolTab;
    }
  }
  return DEFAULT_HOST_TOOL_TAB;
}

export interface RuntimeProfileStatus {
  isIsolatedTrial: boolean;
  profileDir?: string | null;
  dataDir?: string | null;
  stagingDir?: string | null;
  webview2Dir?: string | null;
  memoryOnlyCredentials: boolean;
  sshAgentSupported: boolean;
}

export interface LocalDataFile {
  filename: string;
  description: string;
  exists: boolean;
  sizeBytes: number;
}

export interface LocalDataInventory {
  dataDirectory: string;
  files: LocalDataFile[];
  hostsWithCredentials: string[];
  credentialQueryFailed: boolean;
}
