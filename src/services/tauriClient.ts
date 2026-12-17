//! Client service for interacting with Tauri 2 IPC or deterministic demo simulation.

import type {
  HostItem,
  SessionInfo,
  TerminalOutputChunk,
  AiProviderConfig,
  AppSettings,
  AiChatMessage,
  AuditEventItem,
  SftpFileItem,
  PortForwardRule,
  HostProcessItem,
  DockerContainerItem,
  CronTaskItem,
  KnownHostRecord,
  RdpCertificateEntry,
  RdpInputEvent,
  HostCredentialStatus,
  SetHostCredentialPayload,
  TerminalOutputEvent,
  TerminalStateEvent,
  TerminalLifecycleState,
  HostLifecycleKind,
  HostLifecycleSummary,
  AiTokenEvent,
  AiStateEvent,
  RemoteLogTailRequest,
  RemoteLogTailResponse,
  HostToolTab,
  HostRecencyEntry,
  RecentHostsResponse,
  RuntimeProfileStatus,
  LocalDataFile,
  LocalDataInventory,
} from '../types/workspace';
import { describeDisconnectReason } from './connectionPresentation';
import {
  DEFAULT_HOST_TOOL_TAB,
  VALID_HOST_TOOL_TABS,
  normalizeHostToolTab,
} from '../types/workspace';

export type { TerminalLifecycleState, HostLifecycleKind, HostLifecycleSummary, HostToolTab };
export { DEFAULT_HOST_TOOL_TAB, VALID_HOST_TOOL_TABS, normalizeHostToolTab };
import type {
  DemoEvaluationResult,
  SftpTextSaveResult,
  ProposalReviewResult,
  DemoApprovalResult,
  SecurityPolicySummary,
  RedactionResult,
  RiskLevel,
} from '../types/security';
import {
  DEMO_HOSTS,
  DEMO_AI_PROVIDERS,
  DEMO_AI_MESSAGES,
  DEMO_SFTP_FILES,
} from '../data/demoWorkspace';

interface WindowTauri {
  __TAURI_INTERNALS__?: unknown;
}

export function isTauriEnvironment(): boolean {
  return typeof window !== 'undefined' && Boolean((window as unknown as WindowTauri).__TAURI_INTERNALS__);
}

export const VALID_POLICY_MODES = [
  'SuggestOnly',
  'ConfirmPerOperation',
  'AutoExecuteReadOnly',
] as const;

export type ValidPolicyMode = (typeof VALID_POLICY_MODES)[number];

export type DemoOperationId = 'start_app_service';

export interface GeneralProposalRequest {
  hostId: string;
  sessionId: string;
  capabilityType: 'service_control' | 'service_inspect' | 'file_read';
  target: string;
  action?: 'start' | 'stop' | 'restart' | 'reload';
  summary: string;
}

export function isValidServiceName(name: string): boolean {
  const trimmed = name.trim();
  return (
    trimmed.length > 0 &&
    trimmed.length <= 64 &&
    /^[a-zA-Z0-9_.-]+$/.test(trimmed)
  );
}

export function isValidFilePath(path: string): boolean {
  const trimmed = path.trim();
  return trimmed.length > 0 && trimmed.length <= 1024 && !trimmed.includes('\0');
}

export function isValidDockerId(id: string): boolean {
  const trimmed = id.trim();
  return (
    trimmed.length >= 12 &&
    trimmed.length <= 64 &&
    /^[0-9a-fA-F]+$/.test(trimmed)
  );
}

export function isValidPid(pid: number): boolean {
  return typeof pid === 'number' && Number.isInteger(pid) && pid >= 2 && pid <= 4194304;
}

// Helper to normalize Rust snake_case to camelCase
function normalizeEvaluation(raw: any): DemoEvaluationResult {
  return {
    proposalId: raw.proposalId ?? raw.proposal_id ?? '',
    digest: raw.digest ?? '',
    hostId: raw.hostId ?? raw.host_id ?? '',
    sessionId: raw.sessionId ?? raw.session_id ?? '',
    capability: raw.capability ?? '',
    command: raw.command ?? '',
    riskLevel: raw.riskLevel ?? raw.risk_level ?? 'high',
    permitted: Boolean(raw.permitted ?? false),
    reason: raw.reason ?? '',
    policyMode: raw.policyMode ?? raw.policy_mode ?? 'SuggestOnly',
    expiresAtUtc: raw.expiresAtUtc ?? raw.expires_at_utc ?? Math.floor(Date.now() / 1000) + 300,
    previewOnly: Boolean(raw.previewOnly ?? raw.preview_only ?? false),
    nativeBrokerVerified: Boolean(raw.nativeBrokerVerified ?? raw.native_broker_verified ?? true),
  };
}

function normalizeApproval(raw: any): DemoApprovalResult {
  const save = raw.sftpSaveResult ?? raw.sftp_save_result;
  const sftpSaveResult = save == null ? undefined : validateSftpTextSaveResult(save);
  if (sftpSaveResult && (typeof raw.success !== 'boolean'
    || (raw.demoOnly ?? raw.demo_only) !== false
    || (raw.nativeBrokerVerified ?? raw.native_broker_verified) !== true
    || raw.success !== (sftpSaveResult.status === 'confirmed'))) {
    throw new Error('原生保存结果不一致，请重新连接并核对文件');
  }
  return {
    success: raw.success ?? false,
    message: raw.message ?? '',
    demoOnly: raw.demoOnly ?? raw.demo_only ?? true,
    auditRecorded: raw.auditRecorded ?? raw.audit_recorded ?? false,
    nativeBrokerVerified: raw.nativeBrokerVerified ?? raw.native_broker_verified ?? false,
    ...(sftpSaveResult ? { sftpSaveResult } : {}),
  };
}

export function validateSftpTextSaveResult(raw: unknown): SftpTextSaveResult {
  const d = raw as Partial<SftpTextSaveResult> | null;
  const validId = (s: unknown): s is string => typeof s === 'string' && s.trim().length > 0 && s.length <= 512 && !s.includes('\0');
  if (!d || !['confirmed', 'conflict', 'refused', 'failed', 'uncertain'].includes(d.status ?? '')
    || !validId(d.hostId) || !validId(d.sessionId) || !Number.isSafeInteger(d.generation) || (d.generation ?? 0) < 1
    || typeof d.path !== 'string' || typeof d.reconnectRequired !== 'boolean' || d.rereadRequired !== true
    || (d.temporaryPath !== null && typeof d.temporaryPath !== 'string')
    || (d.status === 'confirmed' && d.reconnectRequired) || (d.status === 'uncertain' && !d.reconnectRequired)) {
    throw new Error('原生保存结果无效，请重新连接并核对文件');
  }
  try {
    if (canonicalizeRemotePath(d.path) !== d.path
      || (d.temporaryPath !== null && canonicalizeRemotePath(d.temporaryPath!) !== d.temporaryPath)) throw new Error();
  } catch { throw new Error('原生保存结果路径无效，请重新读取文件'); }
  return { status: d.status!, hostId: d.hostId, sessionId: d.sessionId, generation: d.generation!, path: d.path,
    reconnectRequired: d.reconnectRequired, rereadRequired: true, temporaryPath: d.temporaryPath! };
}

// ---------------------------------------------------------------------------
// Security Broker & Proposals
// ---------------------------------------------------------------------------

export async function evaluateDemoProposal(
  operation: DemoOperationId = 'start_app_service'
): Promise<DemoEvaluationResult> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('evaluate_demo_proposal', { operation });
    return normalizeEvaluation(raw);
  }

  // Fallback demo simulation for browser visual preview
  const now = Math.floor(Date.now() / 1000);
  return {
    proposalId: `prop-demo-preview-${now}`,
    digest: 'c64a75369fc8adbbd2b380dbd4c4f69931fc4884976451ec651b539c8eb0100d',
    hostId: 'web-prod-01',
    sessionId: 'sess-demo-01',
    capability: 'service:control',
    command: 'sudo systemctl start app',
    riskLevel: 'high',
    permitted: false,
    reason: 'Browser visual preview only: non-native simulated environment; execution requires native security broker',
    policyMode: 'SuggestOnly',
    expiresAtUtc: now + 300,
    previewOnly: true,
    nativeBrokerVerified: false,
  };
}

export async function evaluateOperationProposal(
  req: GeneralProposalRequest
): Promise<DemoEvaluationResult> {
  if (!req.hostId || !req.hostId.trim()) {
    throw new Error('主机 ID 不能为空');
  }
  if (!req.sessionId || !req.sessionId.trim()) {
    throw new Error('会话 ID 不能为空');
  }
  if (!req.target || !req.target.trim()) {
    throw new Error('目标不能为空');
  }

  const hostId = req.hostId.trim();
  const sessionId = req.sessionId.trim();
  const target = req.target.trim();

  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('evaluate_operation_proposal', {
      req: {
        host_id: hostId,
        session_id: sessionId,
        capability_type: req.capabilityType,
        target,
        action: req.action,
        summary: req.summary,
      },
    });
    return normalizeEvaluation(raw);
  }

  // Non-Tauri browser preview fallback: strictly validate local grammar and mark non-executable
  const now = Math.floor(Date.now() / 1000);
  let cmd = '';
  let cap = '';
  let risk: RiskLevel = 'high';

  if (req.capabilityType === 'service_control') {
    if (!isValidServiceName(target)) {
      throw new Error('无效的服务名称 (不符合安全语法规范)');
    }
    const act = req.action?.trim();
    if (!act || !['start', 'stop', 'restart', 'reload'].includes(act)) {
      throw new Error('服务控制提议缺少有效动作 (action)，必须显式指定 start|stop|restart|reload');
    }
    cmd = `sudo systemctl ${act} ${target}`;
    cap = 'service:control';
    risk = 'high';
  } else if (req.capabilityType === 'service_inspect') {
    if (!isValidServiceName(target)) {
      throw new Error('无效的服务名称 (不符合安全语法规范)');
    }
    if (req.action && req.action.trim()) {
      throw new Error('服务状态检查能力 (service_inspect) 不支持 action 参数');
    }
    cmd = `systemctl is-active ${target}`;
    cap = 'service:inspect';
    risk = 'low';
  } else if (req.capabilityType === 'file_read') {
    if (!isValidFilePath(target)) {
      throw new Error('无效的文件路径 (不符合安全语法规范)');
    }
    if (req.action && req.action.trim()) {
      throw new Error('文件读取能力 (file_read) 不支持 action 参数');
    }
    cmd = `cat ${target}`;
    cap = 'file:read';
    risk = 'low';
  } else {
    throw new Error('不支持的能力类型');
  }

  return {
    proposalId: `prop-op-preview-${now}`,
    digest: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    hostId,
    sessionId,
    capability: cap,
    command: cmd,
    riskLevel: risk,
    permitted: false,
    reason: 'Browser visual preview only: non-native simulated environment; execution requires native security broker',
    policyMode: 'SuggestOnly',
    expiresAtUtc: now + 300,
    previewOnly: true,
    nativeBrokerVerified: false,
  };
}

export async function approveDemoProposal(params: {
  proposalId: string;
  digest: string;
  userConfirmed: boolean;
}): Promise<DemoApprovalResult> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('approve_demo_proposal', {
      req: {
        proposalId: params.proposalId,
        digest: params.digest,
        userConfirmed: params.userConfirmed,
      },
    });
    return normalizeApproval(raw);
  }

  if (!params.userConfirmed) {
    throw new Error('User confirmation was not provided');
  }

  return {
    success: false,
    message: 'browser visual preview only / no native broker verification / no grant created',
    demoOnly: true,
    auditRecorded: false,
    nativeBrokerVerified: false,
  };
}

export async function approveOperationProposal(params: {
  proposalId: string;
  digest: string;
}): Promise<DemoApprovalResult> {
  const proposalId = params.proposalId.trim();
  const digest = params.digest.trim();
  if (!proposalId || !digest) {
    throw new Error('提议 ID 或摘要不能为空');
  }

  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('approve_operation_proposal', {
      req: {
        proposal_id: proposalId,
        digest,
      },
    });
    return normalizeApproval(raw);
  }

  return {
    success: false,
    message: 'browser visual preview only / no native broker verification / no grant created',
    demoOnly: true,
    auditRecorded: false,
    nativeBrokerVerified: false,
  };
}

export function validateProposalReviewResult(
  raw: any,
  expectedProposalId: string,
  expectedDigest: string
): ProposalReviewResult {
  if (!raw || typeof raw !== 'object') {
    throw new Error('Invalid proposal review response: expected an object');
  }

  const proposalId = raw.proposalId ?? raw.proposal_id;
  if (typeof proposalId !== 'string' || !proposalId.trim()) {
    throw new Error('Invalid proposal review: proposalId is missing or empty');
  }
  if (proposalId !== expectedProposalId) {
    throw new Error(`Proposal ID mismatch: expected ${expectedProposalId}, got ${proposalId}`);
  }

  const digest = raw.digest;
  if (typeof digest !== 'string' || digest.length !== 64 || !/^[0-9a-fA-F]{64}$/.test(digest)) {
    throw new Error('Invalid proposal review: digest must be a 64-character hex string');
  }
  if (digest.toLowerCase() !== expectedDigest.toLowerCase()) {
    throw new Error(`Proposal digest mismatch: expected ${expectedDigest}, got ${digest}`);
  }

  const hostId = raw.hostId ?? raw.host_id;
  if (typeof hostId !== 'string' || !hostId.trim()) {
    throw new Error('Invalid proposal review: hostId is missing or empty');
  }

  const sessionId = raw.sessionId ?? raw.session_id;
  if (typeof sessionId !== 'string' || !sessionId.trim()) {
    throw new Error('Invalid proposal review: sessionId is missing or empty');
  }

  const rawGen = raw.sessionGeneration ?? raw.session_generation;
  if (typeof rawGen !== 'number' || !Number.isInteger(rawGen) || rawGen <= 0) {
    throw new Error('Invalid proposal review: sessionGeneration must be a positive integer');
  }
  const sessionGeneration = rawGen;

  const capability = raw.capability;
  if (typeof capability !== 'string' || !capability.trim()) {
    throw new Error('Invalid proposal review: capability is missing or empty');
  }

  const command = raw.command;
  if (typeof command !== 'string' || !command.trim()) {
    throw new Error('Invalid proposal review: command is missing or empty');
  }

  const displaySummary = raw.displaySummary ?? raw.display_summary;
  if (typeof displaySummary !== 'string' || !displaySummary.trim()) {
    throw new Error('Invalid proposal review: displaySummary is missing or empty');
  }

  const riskLevel = raw.riskLevel ?? raw.risk_level;
  const validRisks = ['low', 'medium', 'high', 'critical'];
  if (typeof riskLevel !== 'string' || !validRisks.includes(riskLevel.toLowerCase())) {
    throw new Error(`Invalid proposal review: invalid risk level '${riskLevel}'`);
  }

  const permitted = raw.permitted;
  if (typeof permitted !== 'boolean') {
    throw new Error('Invalid proposal review: permitted must be a boolean');
  }

  const reason = raw.reason;
  if (typeof reason !== 'string') {
    throw new Error('Invalid proposal review: reason must be a string');
  }

  const rawPolicyMode = raw.policyMode ?? raw.policy_mode;
  if (typeof rawPolicyMode !== 'string' || !VALID_POLICY_MODES.includes(rawPolicyMode as any)) {
    throw new Error(`Invalid proposal review: invalid policyMode '${rawPolicyMode}'`);
  }
  const policyMode = rawPolicyMode;

  const isDemo = raw.isDemo ?? raw.is_demo;
  if (typeof isDemo !== 'boolean') {
    throw new Error('Invalid proposal review: isDemo must be a boolean');
  }

  const rawExp = raw.expiresAtUtc ?? raw.expires_at_utc;
  if (typeof rawExp !== 'number' || !Number.isFinite(rawExp) || rawExp <= 0) {
    throw new Error('Invalid proposal review: expiresAtUtc must be a positive number');
  }
  const expiresAtUtc = rawExp;

  const isExpired = raw.isExpired ?? raw.is_expired;
  if (typeof isExpired !== 'boolean') {
    throw new Error('Invalid proposal review: isExpired must be a boolean');
  }

  return {
    proposalId,
    digest: digest.toLowerCase(),
    hostId,
    sessionId,
    sessionGeneration,
    capability,
    command,
    displaySummary,
    riskLevel: riskLevel.toLowerCase() as RiskLevel,
    permitted,
    reason,
    policyMode,
    isDemo,
    expiresAtUtc,
    isExpired,
  };
}

export async function getPendingProposalReview(
  proposalId: string,
  digest: string
): Promise<ProposalReviewResult> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('get_pending_proposal_review', {
      proposalId,
      digest,
    });
    return validateProposalReviewResult(raw, proposalId, digest);
  }

  // Deterministic simulation fallback for browser preview
  // In browser preview, proposals are always treated as demo, non-executable, requiring native broker.
  const now = Math.floor(Date.now() / 1000);
  const simulated = {
    proposalId,
    digest,
    hostId: 'web-prod-01',
    sessionId: 'sess-demo-01',
    sessionGeneration: 1,
    capability: 'service:control',
    command: 'sudo systemctl start app',
    displaySummary: 'Start upstream application service',
    riskLevel: 'high' as RiskLevel,
    permitted: false,
    reason: 'Browser visual preview only: execution requires native security broker',
    policyMode: 'ConfirmPerOperation',
    isDemo: true,
    expiresAtUtc: now + 300,
    isExpired: false,
  };
  return validateProposalReviewResult(simulated, proposalId, digest);
}

export function validateSecurityPolicySummary(raw: any): SecurityPolicySummary {
  if (!raw || typeof raw !== 'object') {
    throw new Error('Invalid security policy summary: expected an object');
  }

  const rawRev = raw.revision;
  if (typeof rawRev !== 'number' || !Number.isInteger(rawRev) || rawRev <= 0) {
    throw new Error('Invalid security policy summary: revision must be a positive integer');
  }
  const revision = rawRev;

  const mode = raw.mode;
  if (typeof mode !== 'string' || !VALID_POLICY_MODES.includes(mode as any)) {
    throw new Error(`Invalid security policy summary: invalid policy mode '${mode}'`);
  }

  const modeDesc = raw.modeDescription ?? raw.mode_description;
  if (typeof modeDesc !== 'string' || !modeDesc.trim()) {
    throw new Error('Invalid security policy summary: modeDescription is missing or empty');
  }
  const modeDescription = modeDesc.trim();

  const allowGenericShellAutoExec =
    raw.allowGenericShellAutoExec ?? raw.allow_generic_shell_auto_exec;
  if (typeof allowGenericShellAutoExec !== 'boolean') {
    throw new Error(
      'Invalid security policy summary: allowGenericShellAutoExec must be a boolean'
    );
  }

  const rawCaps = raw.allowedCapabilities ?? raw.allowed_capabilities;
  if (
    !Array.isArray(rawCaps) ||
    !rawCaps.every((c) => typeof c === 'string' && c.trim().length > 0)
  ) {
    throw new Error(
      'Invalid security policy summary: allowedCapabilities must be an array of non-empty strings'
    );
  }
  const allowedCapabilities = [...rawCaps];

  const rawMaxSecs = raw.maxProposalValiditySecs ?? raw.max_proposal_validity_secs;
  if (
    typeof rawMaxSecs !== 'number' ||
    !Number.isInteger(rawMaxSecs) ||
    rawMaxSecs <= 0 ||
    rawMaxSecs > 86400
  ) {
    throw new Error(
      'Invalid security policy summary: maxProposalValiditySecs must be an integer between 1 and 86400'
    );
  }
  const maxProposalValiditySecs = rawMaxSecs;

  const requireHumanConfirmation =
    raw.requireHumanConfirmation ?? raw.require_human_confirmation;
  if (typeof requireHumanConfirmation !== 'boolean') {
    throw new Error(
      'Invalid security policy summary: requireHumanConfirmation must be a boolean'
    );
  }

  const allowCrossHostOperations =
    raw.allowCrossHostOperations ?? raw.allow_cross_host_operations;
  if (typeof allowCrossHostOperations !== 'boolean') {
    throw new Error(
      'Invalid security policy summary: allowCrossHostOperations must be a boolean'
    );
  }

  return {
    revision,
    mode,
    modeDescription,
    allowGenericShellAutoExec,
    allowedCapabilities,
    maxProposalValiditySecs,
    requireHumanConfirmation,
    allowCrossHostOperations,
  };
}

export async function getSecurityPolicySummary(): Promise<SecurityPolicySummary> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('get_security_policy_summary');
    return validateSecurityPolicySummary(raw);
  }

  throw new Error('native policy unavailable in browser preview');
}

export interface AiContextPreview {
  hostId: string;
  sessionId: string;
  sessionGeneration: number;
  /** The literal redacted body that would be dispatched to the provider. */
  redactedText: string;
  includedTerminal: boolean;
  terminalLineCount: number;
  terminalTruncated: boolean;
  totalCleanBytes: number;
  redactedSecretCount: number;
  /** Context kinds the user has not selected, so the UI can name them. */
  excludedContext: string[];
  logSnapshotId?: string | null;
  logApprovalToken?: string | null;
  logPath?: string | null;
  expiresAtUtc?: number | null;
  providerConfigFingerprint?: string | null;
}

/**
 * Fetches the exact context a request would send, already redacted.
 *
 * The preview must come from the native side so it is assembled by the same
 * bounded output ring and redaction pipeline that a real dispatch uses. A
 * frontend-side sample could not show the user's own terminal output.
 */
export async function previewAiContext(params: {
  hostId: string;
  sessionId: string;
  prompt?: string;
  includeTerminalBuffer: boolean;
  logSnapshotId?: string | null;
  conversationId?: string | null;
  providerId?: string | null;
}): Promise<AiContextPreview> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('preview_ai_context', {
      req: {
        hostId: params.hostId,
        sessionId: params.sessionId,
        prompt: params.prompt ?? '',
        includeTerminalBuffer: params.includeTerminalBuffer,
        logSnapshotId: params.logSnapshotId ?? null,
        conversationId: params.conversationId ?? null,
        providerId: params.providerId ?? null,
      },
    });
    return {
      hostId: raw.hostId ?? raw.host_id ?? '',
      sessionId: raw.sessionId ?? raw.session_id ?? '',
      sessionGeneration: Number(raw.sessionGeneration ?? raw.session_generation ?? 0),
      redactedText: raw.redactedText ?? raw.redacted_text ?? '',
      includedTerminal: Boolean(raw.includedTerminal ?? raw.included_terminal),
      terminalLineCount: Number(raw.terminalLineCount ?? raw.terminal_line_count ?? 0),
      terminalTruncated: Boolean(raw.terminalTruncated ?? raw.terminal_truncated),
      totalCleanBytes: Number(raw.totalCleanBytes ?? raw.total_clean_bytes ?? 0),
      redactedSecretCount: Number(raw.redactedSecretCount ?? raw.redacted_secret_count ?? 0),
      excludedContext: raw.excludedContext ?? raw.excluded_context ?? [],
      logSnapshotId: raw.logSnapshotId ?? raw.log_snapshot_id ?? null,
      logApprovalToken: raw.logApprovalToken ?? raw.log_approval_token ?? null,
      logPath: raw.logPath ?? raw.log_path ?? null,
      expiresAtUtc: raw.expiresAtUtc ?? raw.expires_at_utc ?? null,
      providerConfigFingerprint:
        raw.providerConfigFingerprint ?? raw.provider_config_fingerprint ?? null,
    };
  }

  // Browser preview has no native session to read, so it must not pretend to.
  throw new Error('上下文预览需要在原生应用中运行：浏览器预览无法读取真实终端输出');
}

export async function previewContextRedaction(params: {
  filename?: string;
  text: string;
}): Promise<RedactionResult> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const res = await invoke<{ result: RedactionResult }>('preview_context_redaction', {
      req: {
        filename: params.filename,
        text: params.text,
      },
    });
    return res.result;
  }

  // Client-side preview fallback
  const isExcluded = Boolean(params.filename && (params.filename.includes('.env') || params.filename.endsWith('.key') || params.filename.endsWith('.pem')));
  return {
    cleanText: isExcluded ? '[EXCLUDED FILE: environment or private key file]' : params.text.replace(/password\s*=\s*['"][^'"]*['"]/i, 'password = [REDACTED_SECRET]'),
    redactionCount: isExcluded ? 1 : (params.text.includes('password') ? 1 : 0),
    redactedPatternTypes: isExcluded ? ['file_exclusion'] : (params.text.includes('password') ? ['credential_field'] : []),
    truncated: false,
    originalByteSize: params.text.length,
    cleanByteSize: params.text.length,
    fileExcluded: isExcluded,
    exclusionReason: isExcluded ? 'Excluded: secret variable file' : undefined,
  };
}

/**
 * How the audit chain compared against its checkpoint on load.
 *
 * `intact` and `unanchored` mean the log is usable. `truncated` and `replaced` mean
 * entries may have been removed — the internal chain check cannot see either,
 * because a shortened chain still verifies against itself.
 */
export type AuditIntegrity =
  | { unanchored: Record<string, never> }
  | { intact: Record<string, never> }
  | { chainBroken: { detail: string } }
  | { truncated: { expectedSequence: number; foundSequence: number } }
  | { replaced: { expectedHead: string; foundHead: string } }
  /** The file outgrew its read limit. Not evidence of tampering, but unverifiable. */
  | { tooLarge: { sizeBytes: number; limitBytes: number } };

export interface AuditVerification {
  isValid: boolean;
  totalEvents: number;
  errorMessage?: string | null;
  integrity?: AuditIntegrity | null;
  integritySummary?: string | null;
  /** True when the log can be trusted as a complete record. */
  integrityTrustworthy: boolean;
}

export async function verifyAuditLog(): Promise<AuditVerification> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('verify_audit_log');
    return {
      isValid: raw.isValid ?? raw.is_valid ?? false,
      totalEvents: raw.totalEvents ?? raw.total_events ?? 0,
      errorMessage: raw.errorMessage ?? raw.error_message ?? null,
      integrity: raw.integrity ?? null,
      integritySummary: raw.integritySummary ?? raw.integrity_summary ?? null,
      integrityTrustworthy: Boolean(
        raw.integrityTrustworthy ?? raw.integrity_trustworthy
      ),
    };
  }

  return {
    isValid: true,
    totalEvents: 4,
    errorMessage: null,
    integrity: null,
    integritySummary: '浏览器预览无法校验原生审计链',
    integrityTrustworthy: false,
  };
}

export async function getAuditEvents(): Promise<AuditEventItem[]> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const rawList = await invoke<any[]>('get_audit_events');
    return rawList.map((e) => ({
      sequence: e.sequence,
      timestampUtc: e.timestampUtc ?? e.timestamp_utc,
      eventType: e.eventType ?? e.event_type,
      hostId: e.hostId ?? e.host_id,
      sessionId: e.sessionId ?? e.session_id,
      proposalDigest: e.proposalDigest ?? e.proposal_digest,
      decision: e.decision,
      detailCode: e.detailCode ?? e.detail_code,
      detailSummary: e.detailSummary ?? e.detail_summary,
      previousEventHash: e.previousEventHash ?? e.previous_event_hash,
      eventHash: e.eventHash ?? e.event_hash,
    }));
  }

  const now = Math.floor(Date.now() / 1000);
  return [
    {
      sequence: 1,
      timestampUtc: now - 300,
      eventType: 'PROPOSAL_EVALUATED',
      hostId: 'web-prod-01',
      sessionId: 'sess-demo-01',
      proposalDigest: 'c64a75369fc8adbbd2b380dbd4c4f69931fc4884976451ec651b539c8eb0100d',
      decision: 'ALLOWED',
      detailCode: 'proposal_evaluation_allowed',
      detailSummary: 'proposal_evaluation_allowed',
      previousEventHash: '0000000000000000000000000000000000000000000000000000000000000000',
      eventHash: '5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8',
    },
    {
      sequence: 2,
      timestampUtc: now - 200,
      eventType: 'APPROVAL_GRANTED',
      hostId: 'web-prod-01',
      sessionId: 'sess-demo-01',
      proposalDigest: 'c64a75369fc8adbbd2b380dbd4c4f69931fc4884976451ec651b539c8eb0100d',
      decision: 'ALLOWED',
      detailCode: 'approval_grant_issued',
      detailSummary: 'approval_grant_issued',
      previousEventHash: '5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8',
      eventHash: '4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a',
    },
  ];
}

// ---------------------------------------------------------------------------
// Host Management
// ---------------------------------------------------------------------------

let browserHostsCache: HostItem[] = [...DEMO_HOSTS];
const browserHostCredentials: Record<string, {
  passwordEndpoint?: string;
  hasPrivateKey?: boolean;
  hasPassphrase?: boolean;
  keyPath?: string | null;
}> = {};

// Mirrors the endpoint fields of the native binding for the same host ID.
// The form and the preview compare metadata only. Rust owns the actual password.
export function passwordEndpoint(protocol: HostItem['protocol'], host: string, port: number, username: string) {
  const address = host.trim().replace(/[A-Z]/g, (letter) => letter.toLowerCase());
  return JSON.stringify([protocol, address, port, username]);
}

export async function listHosts(): Promise<HostItem[]> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const rawList = await invoke<any[]>('list_hosts');
    return rawList.map((h) => ({
      id: h.id,
      name: h.name,
      host: h.host,
      port: h.port,
      protocol: h.protocol,
      os: h.os,
      latencyMs: h.latencyMs ?? h.latency_ms ?? 0,
      group: h.group,
      isFavorite: h.isFavorite ?? h.is_favorite ?? false,
      status: 'online',
      username: h.username,
      authMethod: h.authMethod ?? h.auth_method,
      keyPath: h.keyPath ?? h.key_path ?? null,
      serialBaudRate: h.serialBaudRate ?? h.serial_baud_rate ?? 115200,
      isDemo: Boolean(h.isDemo ?? h.is_demo),
      notes: h.notes,
    }));
  }

  return [...browserHostsCache];
}

let browserRecentHostsCache: HostRecencyEntry[] = [];

export async function listRecentHosts(): Promise<RecentHostsResponse> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('list_recent_hosts');
    return {
      entries: Array.isArray(raw?.entries)
        ? raw.entries.map((e: any) => ({
            hostId: e.hostId ?? e.host_id ?? '',
            connectedAtUtc: Number(e.connectedAtUtc ?? e.connected_at_utc ?? 0),
            isDemo: Boolean(e.isDemo ?? e.is_demo),
          }))
        : [],
      lastError: raw?.lastError ?? raw?.last_error ?? null,
    };
  }

  return {
    entries: [...browserRecentHostsCache],
    lastError: null,
  };
}

/**
 * What saving a host changed beyond the record itself.
 *
 * An endpoint change closes the host's live sessions, which is reported so the UI can
 * explain a terminal that went away instead of leaving the user to guess.
 */
export interface HostSaveOutcome {
  host: HostItem;
  endpointChanged: boolean;
  sessionsClosed: number;
}

export interface JumpLinkEntry {
  hostId: string;
  jumpHostId: string;
}

export async function getJumpLinks(): Promise<JumpLinkEntry[]> {
  if (!isTauriEnvironment()) return [];
  const { invoke } = await import('@tauri-apps/api/core');
  const raw = await invoke<any[]>('get_jump_links');
  return (raw ?? [])
    .map((row) => ({
      hostId: String(row?.hostId ?? row?.host_id ?? ''),
      jumpHostId: String(row?.jumpHostId ?? row?.jump_host_id ?? ''),
    }))
    .filter((row) => row.hostId && row.jumpHostId);
}

export async function setJumpLink(hostId: string, jumpHostId: string | null): Promise<void> {
  if (!isTauriEnvironment()) return;
  const { invoke } = await import('@tauri-apps/api/core');
  await invoke('set_jump_link', {
    req: { host_id: hostId, jump_host_id: jumpHostId },
  });
}

export async function saveHost(
  host: Partial<HostItem> & { name: string; host: string }
): Promise<HostSaveOutcome> {
  const protocol = host.protocol ?? 'SSH';
  const port = protocol === 'TIL' || protocol === 'Serial' ? 0 : (host.port ?? 22);

  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('save_host', {
      host: {
        id: host.id ?? '',
        name: host.name.trim(),
        host: host.host.trim(),
        port,
        protocol,
        username: host.username ?? 'root',
        auth_method: host.authMethod ?? 'key_file',
        key_path: host.keyPath ?? null,
        serial_baud_rate: host.serialBaudRate ?? 115200,
        is_demo: Boolean(host.isDemo),
        group: host.group ?? '未分组',
        os: host.os ?? 'Linux',
        notes: host.notes ?? '',
        is_favorite: Boolean(host.isFavorite),
        latency_ms: host.latencyMs ?? 0,
        created_at_utc: 0,
        updated_at_utc: 0,
      },
    });

    const saved = raw.host ?? raw;
    return {
      host: {
        id: saved.id,
        name: saved.name,
        host: saved.host,
        port: saved.port,
        protocol: saved.protocol,
        os: saved.os,
        latencyMs: saved.latencyMs ?? saved.latency_ms ?? 0,
        group: saved.group,
        isFavorite: saved.isFavorite ?? saved.is_favorite ?? false,
        status: 'online',
        username: saved.username,
        authMethod: saved.authMethod ?? saved.auth_method,
        keyPath: saved.keyPath ?? saved.key_path ?? null,
        serialBaudRate: saved.serialBaudRate ?? saved.serial_baud_rate ?? 115200,
        isDemo: Boolean(saved.isDemo ?? saved.is_demo),
        notes: saved.notes,
      },
      endpointChanged: Boolean(raw.endpointChanged ?? raw.endpoint_changed),
      sessionsClosed: Number(raw.sessionsClosed ?? raw.sessions_closed ?? 0),
    };
  }

  // Browser fallback
  const id = host.id && host.id.trim() !== '' ? host.id : `host-${Date.now()}`;
  const saved: HostItem = {
    id,
    name: host.name.trim(),
    host: host.host.trim(),
    port,
    protocol,
    os: host.os ?? 'Linux',
    latencyMs: host.latencyMs ?? 15,
    group: host.group ?? '未分组',
    isFavorite: Boolean(host.isFavorite),
    status: 'online',
    username: host.username ?? 'root',
    authMethod: host.authMethod ?? 'key_file',
    keyPath: host.keyPath ?? null,
    serialBaudRate: host.serialBaudRate ?? 115200,
    isDemo: Boolean(host.isDemo),
    notes: host.notes ?? '',
  };

  const idx = browserHostsCache.findIndex((h) => h.id === id);
  const previous = idx >= 0 ? browserHostsCache[idx] : undefined;
  // The browser preview mirrors the native rule: an endpoint change means anything
  // authorised against the old endpoint no longer applies.
  const endpointChanged = Boolean(
    previous && (previous.host !== saved.host || previous.port !== saved.port)
  );

  if (idx >= 0) {
    browserHostsCache[idx] = saved;
  } else {
    browserHostsCache.push(saved);
  }

  return { host: saved, endpointChanged, sessionsClosed: 0 };
}

export async function deleteHost(hostId: string): Promise<boolean> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    return await invoke<boolean>('delete_host', { hostId });
  }

  const prevLen = browserHostsCache.length;
  browserHostsCache = browserHostsCache.filter((h) => h.id !== hostId);
  browserRecentHostsCache = browserRecentHostsCache.filter((e) => e.hostId !== hostId);
  delete browserHostCredentials[hostId];
  return browserHostsCache.length < prevLen;
}

export async function toggleFavoriteHost(hostId: string): Promise<boolean> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    return await invoke<boolean>('toggle_favorite_host', { hostId });
  }

  const found = browserHostsCache.find((h) => h.id === hostId);
  if (found) {
    found.isFavorite = !found.isFavorite;
    return found.isFavorite;
  }
  return false;
}

/**
 * What actually happened when a host was deleted.
 *
 * Deleting a host is several independent operations; any can fail on its own. The
 * UI must be able to say which parts succeeded, because a half-deletion reported as
 * a clean success is the failure mode this report exists to prevent.
 */
export interface HostDeletionReport {
  hostId: string;
  sessionStopped: boolean;
  sessionStopError?: string;
  /** AI requests cancelled because they belonged to this host. */
  cancelledAiRequests: number;
  /** Pending operation proposals invalidated because they targeted this host. */
  cancelledProposals: number;
  /** Host-key challenges rejected because they belonged to this host. */
  cancelledHostKeyChallenges: number;
  /** True when a re-read confirmed no session or challenge survives. */
  resourcesReleased: boolean;
  credentialsRemoved: string[];
  credentialsFailed: Array<{ kind: string; message: string }>;
  hostRecordRemoved: boolean;
  knownHostPinRetained: boolean;
  knownHostPinRemoved: boolean;
  /** True when the deletion was written to the audit chain. */
  auditRecorded: boolean;
}

/**
 * Deletes a host, tearing down resources and reporting each step.
 *
 * The pinned host key is kept unless `removeKnownHostPin` is explicitly true.
 */
export async function deleteHostWithReport(
  hostId: string,
  removeKnownHostPin = false
): Promise<HostDeletionReport> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('delete_host_with_report', {
      hostId,
      removeKnownHostPin,
    });
    return {
      hostId: raw?.hostId ?? hostId,
      sessionStopped: Boolean(raw?.sessionStopped),
      sessionStopError: raw?.sessionStopError ?? undefined,
      cancelledAiRequests: Number(raw?.cancelledAiRequests ?? 0),
      cancelledProposals: Number(raw?.cancelledProposals ?? 0),
      cancelledHostKeyChallenges: Number(raw?.cancelledHostKeyChallenges ?? 0),
      resourcesReleased: Boolean(raw?.resourcesReleased),
      credentialsRemoved: raw?.credentialsRemoved ?? [],
      credentialsFailed: raw?.credentialsFailed ?? [],
      hostRecordRemoved: Boolean(raw?.hostRecordRemoved),
      knownHostPinRetained: Boolean(raw?.knownHostPinRetained),
      knownHostPinRemoved: Boolean(raw?.knownHostPinRemoved),
      auditRecorded: Boolean(raw?.auditRecorded),
    };
  }

  // Browser preview has no credentials or sessions to tear down.
  browserHostsCache = browserHostsCache.filter((h) => h.id !== hostId);
  return {
    hostId,
    sessionStopped: true,
    cancelledAiRequests: 0,
    cancelledProposals: 0,
    cancelledHostKeyChallenges: 0,
    resourcesReleased: true,
    credentialsRemoved: [],
    credentialsFailed: [],
    hostRecordRemoved: true,
    knownHostPinRetained: true,
    knownHostPinRemoved: false,
    auditRecorded: false,
  };
}

// ---------------------------------------------------------------------------
// Configuration export / import
// ---------------------------------------------------------------------------

/** A secret-free configuration bundle produced by an export. */
export interface PortableExport {
  filenameSuggestion: string;
  json: string;
  sizeBytes: number;
}

/**
 * How an import applies to the existing configuration.
 *
 * `merge` cannot destroy data the file does not mention; `replace` removes anything
 * the file omits, including host credentials.
 */
export type ImportMode = 'merge' | 'replace';

export interface ImportOutcome {
  mode: ImportMode;
  hostsAdded: number;
  hostsUpdated: number;
  hostsRemoved: number;
  groupsAdded: number;
  groupsUpdated: number;
  groupsRemoved: number;
  providersAdded: number;
  providersUpdated: number;
  providersRemoved: number;
  settingsApplied: boolean;
  layoutApplied: boolean;
  /** Providers whose credential must be re-entered: the export never carried it. */
  credentialsRequired: string[];
}

/** Exports the configuration. Contains no credentials. */
export async function exportConfiguration(): Promise<PortableExport> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('export_configuration');
    return {
      filenameSuggestion: raw.filenameSuggestion ?? raw.filename_suggestion ?? 'config.json',
      json: raw.json ?? '',
      sizeBytes: Number(raw.sizeBytes ?? raw.size_bytes ?? 0),
    };
  }

  throw new Error('浏览器预览无法导出真实配置');
}

/**
 * Imports a configuration bundle.
 *
 * The payload is validated natively before anything is applied, and it can never
 * supply a credential.
 */
export async function importConfiguration(
  json: string,
  mode: ImportMode = 'merge'
): Promise<ImportOutcome> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('import_configuration', { json, mode });
    return {
      mode: (raw.mode ?? mode) as ImportMode,
      hostsAdded: Number(raw.hostsAdded ?? 0),
      hostsUpdated: Number(raw.hostsUpdated ?? 0),
      hostsRemoved: Number(raw.hostsRemoved ?? 0),
      groupsAdded: Number(raw.groupsAdded ?? 0),
      groupsUpdated: Number(raw.groupsUpdated ?? 0),
      groupsRemoved: Number(raw.groupsRemoved ?? 0),
      providersAdded: Number(raw.providersAdded ?? 0),
      providersUpdated: Number(raw.providersUpdated ?? 0),
      providersRemoved: Number(raw.providersRemoved ?? 0),
      settingsApplied: Boolean(raw.settingsApplied),
      layoutApplied: Boolean(raw.layoutApplied),
      credentialsRequired: raw.credentialsRequired ?? [],
    };
  }

  throw new Error('浏览器预览无法导入配置');
}

// ---------------------------------------------------------------------------
// Known Hosts (pinned SSH host keys)
// ---------------------------------------------------------------------------

/** A pinned SSH host key, for the audit list. */
export interface KnownHostEntry {
  host: string;
  port: number;
  fingerprintSha256: string;
  keyType: string;
  firstSeenUtc: number;
  lastVerifiedUtc: number;
}

/** Browser-preview store: the preview has no SSH, so nothing is ever pinned. */
let browserKnownHosts: KnownHostEntry[] = [];

function normalizeKnownHost(raw: any): KnownHostEntry {
  return {
    host: raw?.host ?? '',
    port: Number(raw?.port ?? 0),
    fingerprintSha256: raw?.fingerprintSha256 ?? raw?.fingerprint_sha256 ?? '',
    keyType: raw?.keyType ?? raw?.key_type ?? '',
    firstSeenUtc: Number(raw?.firstSeenUtc ?? raw?.first_seen_utc ?? 0),
    lastVerifiedUtc: Number(raw?.lastVerifiedUtc ?? raw?.last_verified_utc ?? 0),
  };
}

/** Lists every pinned host key. Read-only. */
export async function listKnownHosts(): Promise<KnownHostEntry[]> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any[]>('list_known_hosts');
    return (raw ?? []).map(normalizeKnownHost);
  }
  return [...browserKnownHosts];
}

/**
 * Removes a pinned host key.
 *
 * The native side shows a confirmation naming the endpoint and fingerprint before
 * removing anything, so this call can legitimately fail with a cancellation.
 */
export async function removeKnownHost(host: string, port: number): Promise<boolean> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    return Boolean(await invoke<boolean>('remove_known_host', { host, port }));
  }

  const before = browserKnownHosts.length;
  browserKnownHosts = browserKnownHosts.filter(
    (e) => !(e.host === host && e.port === port)
  );
  return browserKnownHosts.length !== before;
}

// ---------------------------------------------------------------------------
// Host Groups
// ---------------------------------------------------------------------------

/**
 * A persisted host group.
 *
 * Groups are their own entity, so an empty one survives a restart and can be
 * renamed, reordered or deleted without touching its members.
 */
export interface HostGroup {
  id: string;
  name: string;
  order: number;
  createdAtUtc: number;
  updatedAtUtc: number;
}

/** Browser-preview group store. */
let browserGroups: HostGroup[] = [];
let browserGroupSeq = 0;

function normalizeHostGroup(raw: any): HostGroup {
  return {
    id: raw.id ?? '',
    name: raw.name ?? '',
    order: Number(raw.order ?? 0),
    createdAtUtc: Number(raw.createdAtUtc ?? raw.created_at_utc ?? 0),
    updatedAtUtc: Number(raw.updatedAtUtc ?? raw.updated_at_utc ?? 0),
  };
}

export async function listHostGroups(): Promise<HostGroup[]> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any[]>('list_host_groups');
    return (raw ?? []).map(normalizeHostGroup);
  }
  return [...browserGroups].sort((a, b) => a.order - b.order);
}

export async function createHostGroup(name: string): Promise<HostGroup> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('create_host_group', { name });
    return normalizeHostGroup(raw);
  }

  browserGroupSeq += 1;
  const now = Math.floor(Date.now() / 1000);
  const group: HostGroup = {
    id: `grp-browser-${browserGroupSeq}`,
    name: name.trim().replace(/\s+/g, ' '),
    order: browserGroups.length + 1,
    createdAtUtc: now,
    updatedAtUtc: now,
  };
  browserGroups = [...browserGroups, group];
  return group;
}

export async function renameHostGroup(groupId: string, newName: string): Promise<HostGroup> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('rename_host_group', { groupId, newName });
    return normalizeHostGroup(raw);
  }

  const found = browserGroups.find((g) => g.id === groupId);
  if (!found) throw new Error('未找到指定分组');
  found.name = newName.trim().replace(/\s+/g, ' ');
  return found;
}

/**
 * Deletes a group.
 *
 * `moveHostsTo` must name where its hosts go; omitting it while the group still
 * has hosts is refused by the native side rather than silently orphaning them.
 */
export async function deleteHostGroup(
  groupId: string,
  moveHostsTo?: string
): Promise<boolean> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    return Boolean(
      await invoke<boolean>('delete_host_group', { groupId, moveHostsTo: moveHostsTo ?? null })
    );
  }

  const before = browserGroups.length;
  browserGroups = browserGroups.filter((g) => g.id !== groupId);
  return browserGroups.length !== before;
}

export async function reorderHostGroups(groupIds: string[]): Promise<HostGroup[]> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any[]>('reorder_host_groups', { groupIds });
    return (raw ?? []).map(normalizeHostGroup);
  }

  const ordered: HostGroup[] = [];
  groupIds.forEach((id, index) => {
    const found = browserGroups.find((g) => g.id === id);
    if (found) {
      found.order = index + 1;
      ordered.push(found);
    }
  });
  return ordered;
}

export async function getHostCredentialStatus(hostId: string): Promise<HostCredentialStatus> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('get_host_credential_status', { hostId });
    return {
      hostId: raw.hostId ?? raw.host_id ?? hostId,
      hasPassword: Boolean(raw.hasPassword ?? raw.has_password),
      hasPrivateKey: Boolean(raw.hasPrivateKey ?? raw.has_private_key),
      hasPassphrase: Boolean(raw.hasPassphrase ?? raw.has_passphrase),
      keyPath: raw.keyPath ?? raw.key_path ?? null,
    };
  }

  const cred = browserHostCredentials[hostId] || {};
  const host = browserHostsCache.find((h) => h.id === hostId);
  return {
    hostId,
    hasPassword: Boolean(host && cred.passwordEndpoint ===
      passwordEndpoint(host.protocol, host.host, host.port, host.username ?? 'root')),
    hasPrivateKey: Boolean(cred.hasPrivateKey),
    hasPassphrase: Boolean(cred.hasPassphrase),
    keyPath: cred.keyPath ?? host?.keyPath ?? null,
  };
}

export async function setHostCredentials(
  payload: SetHostCredentialPayload
): Promise<HostCredentialStatus> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('set_host_credentials', { req: payload });
    return {
      hostId: raw.hostId ?? raw.host_id ?? payload.hostId,
      hasPassword: Boolean(raw.hasPassword ?? raw.has_password),
      hasPrivateKey: Boolean(raw.hasPrivateKey ?? raw.has_private_key),
      hasPassphrase: Boolean(raw.hasPassphrase ?? raw.has_passphrase),
      keyPath: raw.keyPath ?? raw.key_path ?? null,
    };
  }

  const current = { ...(browserHostCredentials[payload.hostId] || {}) };
  if (payload.clearPassword) {
    delete current.passwordEndpoint;
  } else if (payload.password) {
    const host = browserHostsCache.find((h) => h.id === payload.hostId);
    if (host && (host.protocol === 'SSH' || host.protocol === 'RDP')) {
      current.passwordEndpoint = passwordEndpoint(host.protocol, host.host, host.port, host.username ?? 'root');
    }
  }
  if (payload.clearPrivateKey) {
    current.hasPrivateKey = false;
  } else if (payload.privateKey) {
    current.hasPrivateKey = true;
  }
  if (payload.clearPassphrase) {
    current.hasPassphrase = false;
  } else if (payload.passphrase) {
    current.hasPassphrase = true;
  }
  if (payload.keyPath !== undefined) {
    current.keyPath = payload.keyPath;
  }
  browserHostCredentials[payload.hostId] = current;
  return getHostCredentialStatus(payload.hostId);
}

export async function deleteHostCredentials(hostId: string): Promise<boolean> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    return await invoke<boolean>('delete_host_credentials', { hostId });
  }

  delete browserHostCredentials[hostId];
  return true;
}

// ---------------------------------------------------------------------------
// Sessions & Terminal
// ---------------------------------------------------------------------------

// Multiple tabs can open in the same clock tick. The per-preview sequence
// also keeps a reopened tab from inheriting a closed tab's buffer.
let browserSessionSequence = 0;
let browserSessions: SessionInfo[] = [
  {
    sessionId: 'sess-demo-01',
    hostId: 'web-prod-01',
    hostName: 'web-prod-01',
    status: 'connected',
    connectedAtUtc: Math.floor(Date.now() / 1000) - 300,
    lastActivityUtc: Math.floor(Date.now() / 1000),
    errorMessage: null,
    isDemo: true,
    generation: 1,
  },
];

let browserTerminalLines: Record<string, any[]> = {
  'sess-demo-01': [
    { lineType: 'system', content: 'Welcome to Ubuntu 22.04.4 LTS (演示模拟环境)', timestampUtc: Date.now() },
    { lineType: 'input', content: 'ops@web-prod-01:~$ systemctl is-active nginx', timestampUtc: Date.now() },
    { lineType: 'output', content: 'active', timestampUtc: Date.now() },
    { lineType: 'input', content: 'ops@web-prod-01:~$ systemctl is-active app', timestampUtc: Date.now() },
    { lineType: 'error', content: 'inactive', timestampUtc: Date.now() },
    { lineType: 'input', content: 'ops@web-prod-01:~$ curl -I 127.0.0.1:3000', timestampUtc: Date.now() },
    { lineType: 'error', content: 'curl: (7) Failed to connect to 127.0.0.1 port 3000', timestampUtc: Date.now() },
  ],
};

export function normalizeSessionInfo(raw: any): SessionInfo {
  const challengeRaw = raw.pendingHostKeyChallenge ?? raw.pending_host_key_challenge;
  return {
    sessionId: raw.sessionId ?? raw.session_id ?? '',
    hostId: raw.hostId ?? raw.host_id ?? '',
    hostName: raw.hostName ?? raw.host_name ?? '',
    status: raw.status ?? 'disconnected',
    connectedAtUtc: raw.connectedAtUtc ?? raw.connected_at_utc ?? null,
    lastActivityUtc: raw.lastActivityUtc ?? raw.last_activity_utc ?? 0,
    errorMessage: raw.errorMessage ?? raw.error_message ?? null,
    isDemo: Boolean(raw.isDemo ?? raw.is_demo ?? false),
    pendingHostKeyChallenge: challengeRaw
      ? {
          challengeId: challengeRaw.challengeId ?? challengeRaw.challenge_id ?? '',
          hostId: challengeRaw.hostId ?? challengeRaw.host_id ?? '',
          host: challengeRaw.host ?? '',
          port: challengeRaw.port ?? 22,
          fingerprint: challengeRaw.fingerprint ?? '',
          keyType: challengeRaw.keyType ?? challengeRaw.key_type ?? '',
          expiresAtUtc: challengeRaw.expiresAtUtc ?? challengeRaw.expires_at_utc ?? 0,
        }
      : null,
    generation: Number(raw.generation ?? 0),
  };
}

export async function connectSession(hostId: string, localTerminal = false): Promise<SessionInfo> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const command = localTerminal ? 'open_local_terminal' : 'connect_session';
    const raw = await invoke<any>(command, { hostId });
    return normalizeSessionInfo(raw);
  }

  const host = browserHostsCache.find((h) => h.id === hostId);
  const hostName = host ? host.name : hostId;
  const protocol = localTerminal ? 'TIL' : host?.protocol ?? 'SSH';
  const isDemo = protocol === 'SSH' && Boolean(host?.isDemo);
  const protocolName = { TIL: '本地终端', Serial: '串口', RDP: '远程桌面', SSH: '真实 SSH' }[protocol];

  // Mirror the native contract: at most one session per host, and every
  // connect/reconnect advances the generation so stale consumers can be dropped.
  const existing = browserSessions.find((item) => item.hostId === hostId);
  const generation = (existing?.generation ?? 0) + 1;

  const sess: SessionInfo = {
    sessionId: existing?.sessionId ?? `sess-preview-${++browserSessionSequence}`,
    hostId,
    hostName,
    status: isDemo ? 'connected' : 'error',
    connectedAtUtc: isDemo ? Math.floor(Date.now() / 1000) : null,
    lastActivityUtc: Math.floor(Date.now() / 1000),
    errorMessage: isDemo ? null : `浏览器预览仅支持 SSH 演示。请在桌面应用中打开${protocolName}连接。`,
    isDemo,
    generation,
  };

  browserSessions = [...browserSessions.filter((item) => item.hostId !== hostId), sess];
  if (isDemo) {
    const nowUtc = Math.floor(Date.now() / 1000);
    browserRecentHostsCache = [
      { hostId, connectedAtUtc: nowUtc, isDemo: true },
      ...browserRecentHostsCache.filter((e) => e.hostId !== hostId),
    ];
  }
  return sess;
}

// ---------------------------------------------------------------------------
// RDP desktop streaming
// ---------------------------------------------------------------------------

export interface RdpFrame {
  x: number;
  y: number;
  width: number;
  height: number;
  desktopWidth: number;
  desktopHeight: number;
  pixels: Uint8ClampedArray<ArrayBuffer>;
}

type RdpFrameListener = (frame: RdpFrame | null) => void;

const RDP_FRAME_HEADER_BYTES = 20;
const RDP_MAX_WIDTH = 1920;
const RDP_MAX_HEIGHT = 1200;
const RDP_MAX_FRAME_BYTES = RDP_FRAME_HEADER_BYTES + RDP_MAX_WIDTH * RDP_MAX_HEIGHT * 4;
const rdpFrameStreams = new Map<string, { snapshot: RdpFrame | null }>();
const rdpFrameListeners = new Map<string, Set<RdpFrameListener>>();

function normalizeRdpFrameMessage(message: unknown): ArrayBuffer | null {
  if (message instanceof ArrayBuffer) return message;
  if (message instanceof Uint8Array) {
    if (message.byteLength > RDP_MAX_FRAME_BYTES) return null;
    const copy = new ArrayBuffer(message.byteLength);
    new Uint8Array(copy).set(message);
    return copy;
  }
  if (Array.isArray(message)) {
    if (message.length > RDP_MAX_FRAME_BYTES) return null;
    return new Uint8Array(message).buffer;
  }
  return null;
}

function decodeRdpFrame(message: unknown): RdpFrame | null {
  const buffer = normalizeRdpFrameMessage(message);
  if (!buffer || buffer.byteLength < RDP_FRAME_HEADER_BYTES) return null;
  const view = new DataView(buffer);
  const x = view.getUint16(4, true);
  const y = view.getUint16(6, true);
  const width = view.getUint16(8, true);
  const height = view.getUint16(10, true);
  const desktopWidth = view.getUint16(12, true);
  const desktopHeight = view.getUint16(14, true);
  const bytes = width * height * 4;
  if (!width || !height || desktopWidth > RDP_MAX_WIDTH || desktopHeight > RDP_MAX_HEIGHT
      || x + width > desktopWidth || y + height > desktopHeight
      || buffer.byteLength !== RDP_FRAME_HEADER_BYTES + bytes) {
    return null;
  }
  return { x, y, width, height, desktopWidth, desktopHeight,
    pixels: new Uint8ClampedArray(buffer, RDP_FRAME_HEADER_BYTES, bytes) };
}

function updateRdpSnapshot(snapshot: RdpFrame | null, frame: RdpFrame): RdpFrame {
  const { x, y, width, height, desktopWidth, desktopHeight, pixels } = frame;
  const desktop = snapshot?.desktopWidth === desktopWidth && snapshot?.desktopHeight === desktopHeight
    ? snapshot
    : { x: 0, y: 0, width: desktopWidth, height: desktopHeight, desktopWidth, desktopHeight,
        pixels: new Uint8ClampedArray(desktopWidth * desktopHeight * 4) };
  const rowBytes = width * 4;
  for (let row = 0; row < height; row++) {
    const offset = row * rowBytes;
    desktop.pixels.set(pixels.subarray(offset, offset + rowBytes), ((y + row) * desktopWidth + x) * 4);
  }
  return desktop;
}

function deliverRdpFrame(listener: RdpFrameListener, frame: RdpFrame | null): void {
  try {
    listener(frame);
  } catch (error) {
    console.error('RDP frame listener failed', error);
  }
}

/** Registers the viewer independently of when the native frame stream starts. */
export function subscribeRdpFrames(hostId: string, listener: RdpFrameListener): () => void {
  const listeners = rdpFrameListeners.get(hostId) ?? new Set<RdpFrameListener>();
  rdpFrameListeners.set(hostId, listeners);
  listeners.add(listener);
  const snapshot = rdpFrameStreams.get(hostId)?.snapshot;
  if (snapshot) deliverRdpFrame(listener, snapshot);
  return () => {
    listeners.delete(listener);
    if (listeners.size === 0 && rdpFrameListeners.get(hostId) === listeners) {
      rdpFrameListeners.delete(hostId);
    }
  };
}

/** Drops the frame stream for a host (tab closed, host deleted, disconnect). */
export function releaseRdpFrames(hostId: string): void {
  const stream = rdpFrameStreams.get(hostId);
  if (!stream) return;
  rdpFrameStreams.delete(hostId);
  stream.snapshot = null;
  for (const listener of rdpFrameListeners.get(hostId) ?? []) {
    deliverRdpFrame(listener, null);
  }
}

/** Cancels an RDP handshake owned by `attempt` (or an older one). */
export async function cancelRdpConnect(hostId: string, attempt: number): Promise<void> {
  if (!isTauriEnvironment()) return;
  try {
    const { invoke } = await import('@tauri-apps/api/core');
    await invoke('cancel_rdp_connect', { hostId, attempt });
  } catch {
    // Closing a tab must never be blocked by a cancellation failure; the
    // attempt guard in App.svelte still ignores any late result.
  }
}

/** Connects an RDP host and registers its raw frame channel. */
export async function connectRdpSession(
  hostId: string,
  desktopWidth: number,
  desktopHeight: number,
  attempt: number
): Promise<SessionInfo> {
  if (!isTauriEnvironment()) {
    const host = browserHostsCache.find((h) => h.id === hostId);
    const hostName = host ? host.name : hostId;
    const existing = browserSessions.find((item) => item.hostId === hostId);
    const generation = (existing?.generation ?? 0) + 1;
    const sess: SessionInfo = {
      sessionId: existing?.sessionId ?? `sess-preview-${++browserSessionSequence}`,
      hostId,
      hostName,
      status: 'error',
      connectedAtUtc: null,
      lastActivityUtc: Math.floor(Date.now() / 1000),
      errorMessage: 'RDP 远程桌面需要桌面应用与真实网络连接，浏览器预览不提供模拟画面。',
      isDemo: false,
      generation,
    };
    browserSessions = [...browserSessions.filter((item) => item.hostId !== hostId), sess];
    return sess;
  }

  releaseRdpFrames(hostId);
  const stream: { snapshot: RdpFrame | null } = { snapshot: null };
  rdpFrameStreams.set(hostId, stream);

  try {
    const { invoke, Channel } = await import('@tauri-apps/api/core');
    if (rdpFrameStreams.get(hostId) !== stream) throw new Error('RDP 连接已取消');
    const channel = new Channel<ArrayBuffer>();
    channel.onmessage = (message) => {
      if (rdpFrameStreams.get(hostId) !== stream) return;
      const frame = decodeRdpFrame(message);
      if (!frame) return;
      stream.snapshot = updateRdpSnapshot(stream.snapshot, frame);
      for (const listener of rdpFrameListeners.get(hostId) ?? []) {
        deliverRdpFrame(listener, frame);
      }
    };
    const raw = await invoke<any>('connect_rdp_session', {
      hostId,
      frameChannel: channel,
      desktopWidth,
      desktopHeight,
      attempt,
    });
    const session = normalizeSessionInfo(raw);
    if (rdpFrameStreams.get(hostId) !== stream) {
      // The tab was closed while the native handshake was still running. If it
      // completed just before the close became visible, close that session
      // explicitly instead of discarding a live connection.
      if (session.status === 'connected' && session.sessionId) {
        await closeSession(session.sessionId).catch(() => {});
      }
      throw new Error('RDP 连接已取消');
    }
    if (session.status !== 'connected') {
      releaseRdpFrames(hostId);
    }
    return session;
  } catch (error) {
    if (rdpFrameStreams.get(hostId) === stream) releaseRdpFrames(hostId);
    throw error;
  }
}

/** Sends a generation-bound batch of keyboard/mouse events. */
export async function sendRdpInput(
  sessionId: string,
  generation: number,
  events: RdpInputEvent[],
  isStillWanted?: () => boolean
): Promise<boolean> {
  if (!isTauriEnvironment()) return false;
  const { invoke } = await import('@tauri-apps/api/core');
  // Re-check after the dynamic import: a viewer that retired while the module
  // was loading must not deliver its queued batch.
  if (isStillWanted && !isStillWanted()) return false;
  await invoke('send_rdp_input', { sessionId, generation, events });
  return true;
}

/** Lists pinned RDP server certificates (read-only). */
export async function listRdpCertificates(): Promise<RdpCertificateEntry[]> {
  if (!isTauriEnvironment()) return [];
  const { invoke } = await import('@tauri-apps/api/core');
  return await invoke<RdpCertificateEntry[]>('list_rdp_certificates');
}

/** Removes a pinned RDP certificate after native confirmation. */
export async function removeRdpCertificate(host: string, port: number): Promise<boolean> {
  if (!isTauriEnvironment()) return false;
  const { invoke } = await import('@tauri-apps/api/core');
  return await invoke<boolean>('remove_rdp_certificate', { host, port });
}

export async function disconnectSession(sessionId: string): Promise<boolean> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    return await invoke<boolean>('disconnect_session', { sessionId });  }

  const s = browserSessions.find((item) => item.sessionId === sessionId);
  if (s) {
    s.status = 'disconnected';
    s.generation = s.generation + 1;
    return true;
  }
  return false;
}

export interface SessionCloseReport {
  sessionId: string;
  closed: boolean;
  aiRequestsCancelled: number;
  proposalsInvalidated: number;
}

/**
 * Fully closes a session and releases every resource it owns.
 *
 * Use this (not `disconnectSession`) when a tab is closed or a host is deleted:
 * it aborts in-flight AI streams bound to the session, invalidates pending
 * operation proposals, and tears down PTY/SFTP/forward resources.
 */
export async function closeSession(sessionId: string): Promise<SessionCloseReport> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('close_session', { sessionId });
    return {
      sessionId: raw.sessionId ?? raw.session_id ?? sessionId,
      closed: Boolean(raw.closed),
      aiRequestsCancelled: Number(raw.aiRequestsCancelled ?? raw.ai_requests_cancelled ?? 0),
      proposalsInvalidated: Number(raw.proposalsInvalidated ?? raw.proposals_invalidated ?? 0),
    };
  }

  const existed = browserSessions.some((item) => item.sessionId === sessionId);
  browserSessions = browserSessions.filter((item) => item.sessionId !== sessionId);
  delete browserTerminalLines[sessionId];
  return {
    sessionId,
    closed: existed,
    aiRequestsCancelled: 0,
    proposalsInvalidated: 0,
  };
}

export async function listActiveSessions(): Promise<SessionInfo[]> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const list = await invoke<any[]>('list_active_sessions');
    return list.map(normalizeSessionInfo);
  }

  return [...browserSessions];
}

export async function sendTerminalInput(
  sessionId: string,
  input: string
): Promise<TerminalOutputChunk> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('send_terminal_input', { sessionId, input });
    return {
      sessionId: raw.sessionId ?? raw.session_id,
      lines: (raw.lines ?? []).map((l: any) => ({
        lineType: l.lineType ?? l.line_type,
        content: l.content,
        timestampUtc: l.timestampUtc ?? l.timestamp_utc,
      })),
      activePrompt: raw.activePrompt ?? raw.active_prompt ?? '$',
    };
  }

  // Browser fallback simulation
  const lines = browserTerminalLines[sessionId] ?? [];
  const prompt = 'ops@web-prod-01:~$';
  const now = Date.now();

  if (input === 'clear') {
    browserTerminalLines[sessionId] = [];
    return { sessionId, lines: [], activePrompt: prompt };
  }
  lines.push({ lineType: 'input', content: `${prompt} ${input}`, timestampUtc: now });

  if (input === 'help') {
    lines.push({
      lineType: 'output',
      content: 'Shellaxon 安全受控终端辅助命令:\n  help    - 显示帮助\n  status  - 状态检查\n  clear   - 清屏\n  uptime  - 运行时间\n  systemctl is-active [service] - 查询状态',
      timestampUtc: now,
    });
  } else if (input.startsWith('systemctl start') || input.startsWith('sudo systemctl')) {
    lines.push({
      lineType: 'error',
      content: '[Shellaxon 安全 Broker 拦截] 服务生命周期变更属于受控操作，在 SuggestOnly 模式下禁止终端直通执行。\n需通过 AI 助手或右侧面板发起安全审查与单次授权凭据。',
      timestampUtc: now,
    });
  } else {
    lines.push({
      lineType: 'output',
      content: `执行模拟: [${input}] (Phase 1 保护模式: 任意 Shell 命令受限于安全 Broker 隔离)`,
      timestampUtc: now,
    });
  }

  browserTerminalLines[sessionId] = lines;
  return {
    sessionId,
    lines,
    activePrompt: prompt,
  };
}

export async function getTerminalBuffer(sessionId: string): Promise<TerminalOutputChunk> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('get_terminal_buffer', { sessionId });
    return {
      sessionId: raw.sessionId ?? raw.session_id,
      lines: (raw.lines ?? []).map((l: any) => ({
        lineType: l.lineType ?? l.line_type,
        content: l.content,
        timestampUtc: l.timestampUtc ?? l.timestamp_utc,
      })),
      activePrompt: raw.activePrompt ?? raw.active_prompt ?? '$',
    };
  }

  return {
    sessionId,
    lines: browserTerminalLines[sessionId] ?? [],
    activePrompt: 'ops@web-prod-01:~$',
  };
}

export async function clearTerminal(sessionId: string): Promise<void> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    await invoke('clear_terminal', { sessionId });
    return;
  }
  browserTerminalLines[sessionId] = [];
}

export async function resizeTerminal(sessionId: string, cols: number, rows: number): Promise<void> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    await invoke('resize_terminal', { sessionId, cols, rows });
    return;
  }
}

export async function confirmHostKeyTrust(challengeId: string): Promise<boolean> {
  const cid = challengeId.trim();
  if (!cid) {
    throw new Error('challengeId 不能为空');
  }
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    return await invoke<boolean>('confirm_host_key_trust', {
      req: { challengeId: cid },
    });
  }
  return true;
}

// ---------------------------------------------------------------------------
// Terminal Event Streaming & Mock Bus
// ---------------------------------------------------------------------------

export const EVENT_TERMINAL_OUTPUT = 'shellaxon://terminal-output';
export const EVENT_TERMINAL_STATE = 'shellaxon://terminal-state';

export type TerminalOutputCallback = (event: TerminalOutputEvent) => void;
export type TerminalStateCallback = (event: TerminalStateEvent) => void;

const mockOutputListeners = new Set<TerminalOutputCallback>();
const mockStateListeners = new Set<TerminalStateCallback>();

export function emitMockTerminalOutput(event: TerminalOutputEvent): void {
  // Routed through the same validator the real listener uses, so a test cannot pass
  // on a payload the native path would have dropped.
  if (!validateTerminalOutputEvent(event)) return;
  for (const cb of mockOutputListeners) {
    try {
      cb(event);
    } catch (e) {
      console.error('Error in mock output listener', e);
    }
  }
}

export function emitMockTerminalState(event: TerminalStateEvent): void {
  if (!validateTerminalStateEvent(event)) return;
  for (const cb of mockStateListeners) {
    try {
      cb(event);
    } catch (e) {
      console.error('Error in mock state listener', e);
    }
  }
}

export function clearMockTerminalEventListeners(): void {
  mockOutputListeners.clear();
  mockStateListeners.clear();
}

export async function listenTerminalOutput(
  callback: TerminalOutputCallback
): Promise<() => void> {
  mockOutputListeners.add(callback);

  let unlistenTauri: (() => void) | null = null;
  if (isTauriEnvironment()) {
    try {
      const { listen } = await import('@tauri-apps/api/event');
      unlistenTauri = await listen<any>(EVENT_TERMINAL_OUTPUT, (e) => {
        const event = validateTerminalOutputEvent(e.payload);
        if (event) callback(event);
      });
    } catch {
      // Event subsystem initialization fallback
    }
  }

  return () => {
    mockOutputListeners.delete(callback);
    if (unlistenTauri) {
      unlistenTauri();
    }
  };
}

export async function listenTerminalState(
  callback: TerminalStateCallback
): Promise<() => void> {
  mockStateListeners.add(callback);

  let unlistenTauri: (() => void) | null = null;
  if (isTauriEnvironment()) {
    try {
      const { listen } = await import('@tauri-apps/api/event');
      unlistenTauri = await listen<any>(EVENT_TERMINAL_STATE, (e) => {
        const event = validateTerminalStateEvent(e.payload);
        if (event) callback(event);
      });
    } catch {
      // Event subsystem initialization fallback
    }
  }

  return () => {
    mockStateListeners.delete(callback);
    if (unlistenTauri) {
      unlistenTauri();
    }
  };
}

// ---------------------------------------------------------------------------
// SFTP File Operations
// ---------------------------------------------------------------------------

let browserSftpFiles: Record<string, SftpFileItem[]> = {
  '/var/www/app': [...DEMO_SFTP_FILES],
};

export async function listSftpFiles(sessionId: string, path: string): Promise<SftpFileItem[]> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const rawList = await invoke<any[]>('list_sftp_files', { req: { sessionId, path } });
    return rawList.map((e) => ({
      name: e.name,
      isDirectory: Boolean(e.is_directory ?? e.is_dir ?? e.isDirectory),
      isSymlink: Boolean(e.is_symlink ?? e.isSymlink),
      size: e.formatted_size ?? (typeof e.size_bytes === 'number' ? (e.size_bytes > 1024 ? `${(e.size_bytes / 1024).toFixed(1)} KB` : `${e.size_bytes} B`) : String(e.size ?? '0 B')),
      permissions: e.permissions ?? 'rw-r--r--',
      modifiedAt: e.modified_at ?? e.modifiedAt ?? '',
    }));
  }

  return browserSftpFiles[path] ?? [...DEMO_SFTP_FILES];
}

export async function readSftpFile(sessionId: string, path: string): Promise<string> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    return await invoke<string>('read_sftp_file', { req: { sessionId, path } });
  }

  // Browser preview has no remote filesystem. Say so plainly instead of
  // special-casing a fixture filename into something that looks like real content.
  return `# 浏览器预览：无法读取远程文件\n# 请求路径: ${path}\n`;
}

export interface SftpEditorDocument {
  hostId: string;
  sessionId: string;
  generation: number;
  path: string;
  content: string;
  revisionToken: string | null;
  isDemo: boolean;
  saveSupported: boolean;
}

export async function readSftpEditorText(sessionId: string, path: string): Promise<SftpEditorDocument> {
  if (!isTauriEnvironment()) throw new Error('完整文本读取只能在桌面应用中使用');
  const { invoke } = await import('@tauri-apps/api/core');
  const raw = await invoke<unknown>('read_sftp_editor_text', { req: { sessionId, path } });
  const d = raw as Partial<SftpEditorDocument> | null;
  if (!d || typeof d !== 'object' || typeof d.hostId !== 'string' || !d.hostId.trim()
    || d.sessionId !== sessionId || d.path !== canonicalizeRemotePath(path)
    || !Number.isSafeInteger(d.generation) || (d.generation ?? 0) < 1
    || typeof d.content !== 'string' || d.content.includes('\0')
    || new TextEncoder().encode(d.content).length > 512 * 1024
    || typeof d.isDemo !== 'boolean' || typeof d.saveSupported !== 'boolean'
    || (d.isDemo ? d.revisionToken !== null :
      typeof d.revisionToken !== 'string' || !d.revisionToken.trim() || d.revisionToken.length > 160)) {
    throw new Error('文本读取响应无效，请重新打开文件');
  }
  return {
    hostId: d.hostId, sessionId, generation: d.generation!, path: d.path,
    content: d.content, revisionToken: d.revisionToken!, isDemo: d.isDemo,
    // The native flag enables reviewed saving; it does not probe server extensions.
    // Existing native save operations still enforce required atomic capabilities.
    saveSupported: d.saveSupported,
  };
}

export async function releaseSftpEditorRevision(document: SftpEditorDocument): Promise<void> {
  if (!document.revisionToken || !isTauriEnvironment()) return;
  const { invoke } = await import('@tauri-apps/api/core');
  await invoke('release_sftp_editor_revision', { req: {
    hostId: document.hostId, sessionId: document.sessionId, generation: document.generation,
    path: document.path, revisionToken: document.revisionToken,
  } });
}

/**
 * Scoped in-flight coordinator for remote log tail reads.
 * Keyed by hostId:sessionId:generation to prevent duplicate unresolved reads
 * on the same host/session/generation (such as across panel close/reopen) before invoke,
 * while allowing independent hosts and sessions to proceed concurrently.
 */
const inFlightRemoteLogReads = new Set<string>();

export function isRemoteLogTailInFlight(hostId: string, sessionId: string, generation: number): boolean {
  return inFlightRemoteLogReads.has(`${hostId}::${sessionId}::${generation}`);
}

/**
 * Reads a bounded log tail snapshot from a remote file via SFTP read-only operations.
 *
 * Fails closed in browser preview or if host/session/generation is invalid.
 * Enforces scoped single-flight execution per host/session/generation, rejecting duplicates before invoke.
 */
export async function readRemoteLogTail(req: RemoteLogTailRequest): Promise<RemoteLogTailResponse> {
  if (!isTauriEnvironment()) {
    throw new Error('浏览器预览环境无法读取真实远端日志，请在 Tauri 桌面应用中连接真实主机使用');
  }

  const flightKey = `${req.hostId}::${req.sessionId}::${req.generation}`;
  if (inFlightRemoteLogReads.has(flightKey)) {
    throw new Error('当前会话已有正在进行的远端日志读取请求，请等待完成后重试');
  }

  inFlightRemoteLogReads.add(flightKey);
  try {
    const { invoke } = await import('@tauri-apps/api/core');
    return await invoke<RemoteLogTailResponse>('read_remote_log_tail', { req });
  } finally {
    inFlightRemoteLogReads.delete(flightKey);
  }
}

/**
 * Resolves the remote user's home directory.
 *
 * The browser must open wherever the server says the user lives. A hardcoded
 * default makes a healthy connection look broken.
 */
export async function resolveSftpHome(sessionId: string): Promise<string> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<string>('resolve_sftp_home', { sessionId });
    return typeof raw === 'string' && raw.startsWith('/') ? raw : '/';
  }

  return '/var/www/app';
}

// ---------------------------------------------------------------------------
// SFTP transfer progress
// ---------------------------------------------------------------------------

export const EVENT_SFTP_TRANSFER_PROGRESS = 'shellaxon://sftp-transfer-progress';

/**
 * A progress event for one transfer.
 *
 * Carries the host/session/generation it belongs to so a listener can discard
 * events from a superseded connection instead of showing a stale progress bar.
 */
export interface SftpTransferProgressEvent {
  transferId: string;
  sessionId: string;
  generation: number;
  direction: 'upload' | 'download';
  filename: string;
  bytesCompleted: number;
  bytesTotal: number;
  progressPercent: number;
  speedFormatted: string;
  status: 'in_progress' | 'completed' | 'failed' | 'cancelled';
  errorMessage?: string;
}

export type SftpTransferProgressCallback = (event: SftpTransferProgressEvent) => void;

const mockSftpProgressListeners = new Set<SftpTransferProgressCallback>();

function normalizeSftpProgress(raw: any): SftpTransferProgressEvent {
  const direction = raw.direction === 'download' ? 'download' : 'upload';
  const status = ['in_progress', 'completed', 'failed', 'cancelled'].includes(raw.status)
    ? raw.status
    : 'in_progress';
  return {
    transferId: raw.transferId ?? raw.transfer_id ?? '',
    sessionId: raw.sessionId ?? raw.session_id ?? '',
    generation: Number(raw.generation ?? 0),
    direction,
    filename: raw.filename ?? '',
    bytesCompleted: Number(raw.bytesCompleted ?? raw.bytes_completed ?? 0),
    bytesTotal: Number(raw.bytesTotal ?? raw.bytes_total ?? 0),
    progressPercent: Number(raw.progressPercent ?? raw.progress_percent ?? 0),
    speedFormatted: raw.speedFormatted ?? raw.speed_formatted ?? '',
    status,
    errorMessage: raw.errorMessage ?? raw.error_message ?? undefined,
  };
}

/**
 * Subscribes to SFTP transfer progress.
 *
 * The Rust side already emits these; without a subscriber the transfer queue has
 * no real data and can only show fixtures.
 */
export async function listenSftpTransferProgress(
  callback: SftpTransferProgressCallback
): Promise<() => void> {
  mockSftpProgressListeners.add(callback);
  let unlistenTauri: (() => void) | null = null;
  if (isTauriEnvironment()) {
    try {
      const { listen } = await import('@tauri-apps/api/event');
      unlistenTauri = await listen<any>(EVENT_SFTP_TRANSFER_PROGRESS, (e) => {
        callback(normalizeSftpProgress(e.payload));
      });
    } catch {
      // Event subsystem initialization fallback
    }
  }

  return () => {
    mockSftpProgressListeners.delete(callback);
    if (unlistenTauri) {
      unlistenTauri();
    }
  };
}

/** Emits a mock progress event, for browser preview and tests. */
export function emitMockSftpTransferProgress(event: SftpTransferProgressEvent): void {
  for (const listener of mockSftpProgressListeners) {
    listener(event);
  }
}

export function clearMockSftpProgressListeners(): void {
  mockSftpProgressListeners.clear();
}

export async function prepareSftpCreateFile(
  sessionId: string,
  path: string
): Promise<DemoEvaluationResult> {
  if (!isTauriEnvironment()) throw new Error('SFTP 修改只能在桌面应用中执行');
  const { invoke } = await import('@tauri-apps/api/core');
  return normalizeEvaluation(
    await invoke<any>('prepare_sftp_create_file', { req: { sessionId, path } })
  );
}

export async function prepareSftpCreateDir(
  sessionId: string,
  path: string
): Promise<DemoEvaluationResult> {
  if (!isTauriEnvironment()) throw new Error('SFTP 修改只能在桌面应用中执行');
  const { invoke } = await import('@tauri-apps/api/core');
  return normalizeEvaluation(
    await invoke<any>('prepare_sftp_create_dir', { req: { sessionId, path } })
  );
}

export async function prepareSftpRename(
  sessionId: string,
  oldPath: string,
  newPath: string
): Promise<DemoEvaluationResult> {
  if (!isTauriEnvironment()) throw new Error('SFTP 修改只能在桌面应用中执行');
  const { invoke } = await import('@tauri-apps/api/core');
  return normalizeEvaluation(
    await invoke<any>('prepare_sftp_rename', { req: { sessionId, oldPath, newPath } })
  );
}

export async function prepareSftpDelete(
  sessionId: string,
  path: string,
  isDir: boolean
): Promise<DemoEvaluationResult> {
  if (!isTauriEnvironment()) throw new Error('SFTP 修改只能在桌面应用中执行');
  const { invoke } = await import('@tauri-apps/api/core');
  return normalizeEvaluation(
    await invoke<any>('prepare_sftp_delete', { req: { sessionId, path, isDir } })
  );
}

export async function prepareSftpWriteText(
  sessionId: string,
  path: string,
  content: string,
  revisionToken?: string
): Promise<DemoEvaluationResult> {
  if (!isTauriEnvironment()) throw new Error('SFTP 修改只能在桌面应用中执行');
  const { invoke } = await import('@tauri-apps/api/core');
  return normalizeEvaluation(
    await invoke<any>('prepare_sftp_write_text', { req: { sessionId, path, content, ...(revisionToken ? { revisionToken } : {}) } })
  );
}

export async function prepareSftpUpload(
  sessionId: string,
  remoteDir: string
): Promise<DemoEvaluationResult> {
  if (!isTauriEnvironment()) throw new Error('SFTP 上传只能在桌面应用中执行');
  const { invoke } = await import('@tauri-apps/api/core');
  return normalizeEvaluation(
    await invoke<any>('prepare_sftp_upload', { req: { sessionId, remoteDir } })
  );
}

export async function downloadSftpFile(sessionId: string, remotePath: string): Promise<string> {
  if (!isTauriEnvironment()) throw new Error('SFTP 下载只能在桌面应用中执行');
  const { invoke } = await import('@tauri-apps/api/core');
  return await invoke<string>('download_sftp_file', { req: { sessionId, remotePath } });
}

export async function cancelSftpTransfer(sessionId: string, transferId: string): Promise<boolean> {
  if (!isTauriEnvironment()) return false;
  const { invoke } = await import('@tauri-apps/api/core');
  return await invoke<boolean>('cancel_sftp_transfer', { req: { sessionId, transferId } });
}

export async function createSftpFile(req: { sessionId: string; path: string; grantId?: string }): Promise<boolean> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    return await invoke<boolean>('create_sftp_file', {
      req: {
        session_id: req.sessionId,
        path: req.path,
        new_path: null,
        grant_id: req.grantId ?? null,
      },
    });
  }
  return true;
}

export async function deleteSftpFile(req: { sessionId: string; path: string; grantId?: string }): Promise<boolean> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    return await invoke<boolean>('delete_sftp_file', {
      req: {
        session_id: req.sessionId,
        path: req.path,
        new_path: null,
        grant_id: req.grantId ?? null,
      },
    });
  }
  return true;
}

export async function renameSftpFile(req: {
  sessionId: string;
  path: string;
  newPath: string;
  grantId?: string;
}): Promise<boolean> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    return await invoke<boolean>('rename_sftp_file', {
      req: {
        session_id: req.sessionId,
        path: req.path,
        new_path: req.newPath,
        grant_id: req.grantId ?? null,
      },
    });
  }
  return true;
}

// ---------------------------------------------------------------------------
// Port Forwarding
// ---------------------------------------------------------------------------

let browserPortForwards: PortForwardRule[] = [
  { id: 'pf-1', name: 'Web 前端服务代理', localPort: 8080, remoteHost: '127.0.0.1', remotePort: 80, status: 'active', bytesTransferred: 4096, type: 'Local (L)', remoteTarget: '127.0.0.1:80', desc: 'Web 前端服务代理', sessionId: '', isTunnel: false },
  { id: 'pf-2', name: 'MySQL 数据库隧道', localPort: 33060, remoteHost: '127.0.0.1', remotePort: 3306, status: 'active', bytesTransferred: 10240, type: 'Local (L)', remoteTarget: '127.0.0.1:3306', desc: 'MySQL 数据库隧道', sessionId: '', isTunnel: false },
  { id: 'pf-3', name: 'Webhook 回调反向代理', localPort: 9000, remoteHost: 'localhost', remotePort: 9000, status: 'paused', bytesTransferred: 0, type: 'Remote (R)', remoteTarget: 'localhost:9000', desc: 'Webhook 回调反向代理', sessionId: '', isTunnel: false },
];

export async function listPortForwards(): Promise<PortForwardRule[]> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const rawList = await invoke<any[]>('list_port_forwards');
    return rawList.map((r) => {
      const forwardType = r.forward_type ?? 'local';
      const typeStr = forwardType === 'local' ? 'Local (L)' : forwardType === 'remote' ? 'Remote (R)' : 'Dynamic (D)';
      const target = r.remote_target ?? `${r.remote_host ?? '127.0.0.1'}:${r.remote_port ?? 80}`;
      const name = r.description ?? r.name ?? 'Forward';
      const rawSessionId = r.session_id !== undefined ? r.session_id : r.sessionId;
      const sessionId = rawSessionId !== undefined && rawSessionId !== null ? String(rawSessionId) : undefined;
      const rawError = r.error_message ?? r.errorMessage;
      const errorMessage = rawError !== undefined && rawError !== null && String(rawError).trim().length > 0 ? String(rawError) : undefined;

      return {
        id: r.id,
        name,
        localPort: r.local_port ?? r.localPort,
        remoteHost: target.split(':')[0] || '127.0.0.1',
        remotePort: Number(target.split(':')[1] || 80),
        status: r.status ?? 'active',
        bytesTransferred: r.bytes_transferred ?? r.bytesTransferred ?? 0,
        type: typeStr,
        remoteTarget: target,
        desc: name,
        // Absent means the native side did not claim a tunnel; treat that as a
        // reservation rather than assuming traffic is flowing.
        isTunnel: Boolean(r.is_tunnel ?? r.isTunnel),
        sessionId,
        errorMessage,
        activeConnections: Number(r.active_connections ?? r.activeConnections ?? 0),
        totalConnections: Number(r.total_connections ?? r.totalConnections ?? 0),
        bytesSent: Number(r.bytes_sent ?? r.bytesSent ?? 0),
        bytesReceived: Number(r.bytes_received ?? r.bytesReceived ?? 0),
      };
    });
  }

  return [...browserPortForwards];
}

export async function startPortForward(rule: Partial<PortForwardRule> & { localPort: number }): Promise<PortForwardRule> {
  const id = rule.id ?? `pf-${Date.now()}`;
  const rawTarget = rule.remoteTarget?.trim();
  const targetHost = rawTarget ? rawTarget.split(':')[0]?.trim() : undefined;
  const targetPortStr = rawTarget ? rawTarget.split(':')[1]?.trim() : undefined;
  const targetPort = targetPortStr ? Number(targetPortStr) : undefined;
  const remoteHost: string = (rule.remoteHost && rule.remoteHost.trim().length > 0)
    ? rule.remoteHost.trim()
    : (targetHost && targetHost.length > 0)
      ? targetHost
      : '127.0.0.1';
  const remotePort: number = (rule.remotePort !== undefined && !isNaN(rule.remotePort) && rule.remotePort > 0)
    ? rule.remotePort
    : (targetPort !== undefined && !isNaN(targetPort) && targetPort > 0)
      ? targetPort
      : 80;
  const target = rule.remoteTarget ?? `${remoteHost}:${remotePort}`;
  const rawName = (rule.name ?? rule.desc)?.trim();
  const name: string = rawName && rawName.length > 0 ? rawName : 'Forward';

  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('start_port_forward', {
      rule: {
        id,
        forward_type: 'local',
        local_port: rule.localPort,
        remote_target: target,
        description: name,
        status: rule.status === 'paused' ? 'paused' : 'active',
        error_message: null,
        // Binding the rule to its session is what lets the native side open a real
        // SSH channel. Without it the port is only reserved.
        session_id: rule.sessionId ?? '',
      },
    });
    const rawSessionId = raw.session_id !== undefined ? raw.session_id : raw.sessionId;
    const sessionId = rawSessionId !== undefined && rawSessionId !== null ? String(rawSessionId) : (rule.sessionId ?? '');
    const rawError = raw.error_message ?? raw.errorMessage;
    const errorMessage = rawError !== undefined && rawError !== null && String(rawError).trim().length > 0 ? String(rawError) : undefined;

    return {
      id: raw.id,
      name: raw.description ?? raw.name ?? name,
      localPort: raw.local_port ?? rule.localPort,
      remoteHost,
      remotePort,
      status: raw.status ?? 'active',
      bytesTransferred: 0,
      type: 'Local (L)',
      remoteTarget: raw.remote_target ?? target,
      desc: raw.description ?? name,
      isTunnel: Boolean(raw.is_tunnel ?? raw.isTunnel),
      sessionId,
      errorMessage,
      activeConnections: Number(raw.active_connections ?? raw.activeConnections ?? 0),
      totalConnections: Number(raw.total_connections ?? raw.totalConnections ?? 0),
      bytesSent: Number(raw.bytes_sent ?? raw.bytesSent ?? 0),
      bytesReceived: Number(raw.bytes_received ?? raw.bytesReceived ?? 0),
    };
  }

  const sessionId = rule.sessionId !== undefined ? rule.sessionId : '';
  // In browser-only simulation no real SSH tunnel is established; keep real-traffic indicator false
  const isTunnel = false;
  const saved: PortForwardRule = {
    id,
    name,
    localPort: rule.localPort,
    remoteHost,
    remotePort,
    status: 'active',
    bytesTransferred: 0,
    type: rule.type ?? 'Local (L)',
    remoteTarget: `${remoteHost}:${remotePort}`,
    desc: name,
    sessionId,
    isTunnel,
    activeConnections: 0,
    totalConnections: 0,
    bytesSent: 0,
    bytesReceived: 0,
  };
  browserPortForwards.push(saved);
  return saved;
}

export async function pausePortForward(ruleId: string): Promise<boolean> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    return await invoke<boolean>('pause_port_forward', { ruleId });
  }

  const found = browserPortForwards.find((p) => p.id === ruleId);
  if (found) {
    found.status = 'paused';
    return true;
  }
  return false;
}

export async function deletePortForward(ruleId: string): Promise<boolean> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    return await invoke<boolean>('delete_port_forward', { ruleId });
  }

  const prevLen = browserPortForwards.length;
  browserPortForwards = browserPortForwards.filter((p) => p.id !== ruleId);
  return browserPortForwards.length < prevLen;
}

// ---------------------------------------------------------------------------
// Host Tools (Processes & Docker)
// ---------------------------------------------------------------------------

let browserProcesses: HostProcessItem[] = [
  { pid: 1, user: 'root', cpu: '0.0', mem: '0.2', status: 'S', command: '/sbin/init' },
  { pid: 1204, user: 'www-data', cpu: '0.4', mem: '2.8', status: 'S', command: 'nginx: worker process' },
  { pid: 1450, user: 'node', cpu: '1.2', mem: '8.4', status: 'S', command: 'node /var/www/app/server.js' },
  { pid: 1890, user: 'mysql', cpu: '0.6', mem: '12.1', status: 'S', command: '/usr/sbin/mysqld' },
  { pid: 2105, user: 'root', cpu: '0.0', mem: '0.5', status: 'S', command: '/usr/sbin/sshd -D' },
  { pid: 2841, user: 'ops', cpu: '0.0', mem: '0.4', status: 'R', command: 'top -b -n 1' },
];

let browserDockerContainers: DockerContainerItem[] = [
  { id: '1a2b3c4d5e01', name: 'web-frontend', image: 'nginx:alpine', status: 'Up 4 days', ports: '0.0.0.0:80->80/tcp' },
  { id: '1a2b3c4d5e02', name: 'api-backend', image: 'node:20-alpine', status: 'Up 12 hours', ports: '127.0.0.1:3000->3000/tcp' },
  { id: '1a2b3c4d5e03', name: 'postgres-db', image: 'postgres:15', status: 'Up 10 days', ports: '127.0.0.1:5432->5432/tcp' },
  { id: '1a2b3c4d5e04', name: 'cache-redis', image: 'redis:7-alpine', status: 'Up 10 days', ports: '127.0.0.1:6379->6379/tcp' },
];

export async function listHostProcesses(hostId: string, sessionId?: string): Promise<HostProcessItem[]> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const rawList = await invoke<any[]>('list_host_processes', {
      hostId,
      sessionId: sessionId ?? null,
    });
    return rawList.map((p) => ({
      pid: p.pid,
      user: p.user,
      cpu: p.cpu ?? p.cpu_percent ?? '0.0',
      mem: p.mem ?? p.memory_percent ?? '0.0',
      status: p.status ?? 'S',
      command: p.command,
    }));
  }

  // Browser simulation: only explicit demo session returns fixtures
  if (sessionId === 'sess-demo-01') {
    return [...browserProcesses];
  }
  if (!sessionId) {
    throw new Error('未提供活动会话 ID，无法获取远端主机进程列表');
  }
  return [];
}

export async function listDockerContainers(hostId: string, sessionId?: string): Promise<DockerContainerItem[]> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const rawList = await invoke<any[]>('list_docker_containers', {
      hostId,
      sessionId: sessionId ?? null,
    });
    return rawList.map((c) => ({
      id: c.id,
      name: c.name,
      image: c.image,
      status: c.status,
      ports: c.ports,
    }));
  }

  // Browser simulation: only explicit demo session returns fixtures
  if (sessionId === 'sess-demo-01') {
    return [...browserDockerContainers];
  }
  if (!sessionId) {
    throw new Error('未提供活动会话 ID，无法获取远端 Docker 容器列表');
  }
  return [];
}

export async function listCronTasks(hostId: string, sessionId: string): Promise<CronTaskItem[]> {
  if (!hostId.trim() || !sessionId.trim()) {
    throw new Error('Host ID 和 Session ID 不能为空');
  }
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const rawList = await invoke<any[]>('list_cron_tasks', { hostId, sessionId });
    return rawList.map((task) => ({
      schedule: task.schedule,
      command: task.command,
      source: task.source,
    }));
  }
  if (sessionId === 'sess-demo-01') {
    return [
      { schedule: '0 2 * * *', command: '/opt/scripts/backup_db.sh', source: 'Demo 样本' },
      { schedule: '*/15 * * * *', command: 'curl -fsS http://127.0.0.1:3000/health', source: 'Demo 样本' },
    ];
  }
  throw new Error('非演示会话需要真实后端连接');
}

export interface DockerLogsResult {
  containerId: string;
  logs: string;
  linesCount: number;
}

export async function getDockerLogs(
  hostId: string,
  sessionId: string,
  containerId: string,
  tail?: number
): Promise<DockerLogsResult> {
  if (!hostId || !sessionId) {
    throw new Error('Host ID 和 Session ID 不能为空');
  }

  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const res = await invoke<any>('get_docker_logs', {
      req: {
        host_id: hostId,
        session_id: sessionId,
        container_id: containerId,
        tail: tail ?? 50,
      },
    });
    return {
      containerId: res.container_id ?? res.containerId ?? containerId,
      logs: res.logs ?? '',
      linesCount: res.lines_count ?? res.linesCount ?? 0,
    };
  }

  if (sessionId !== 'sess-demo-01') {
    throw new Error('非演示会话需要真实后端连接');
  }

  const logs = `[demo] 容器 ${containerId} (最近 ${tail ?? 50} 行日志)\n2026-09-11 12:00:00 [info] Container started successfully\n2026-09-11 12:00:01 [info] Ready for connections on port 80\n2026-09-11 12:00:05 [info] Health check OK`;
  return {
    containerId,
    logs,
    linesCount: logs.split('\n').length,
  };
}

export async function proposeKillProcess(
  hostId: string,
  sessionId: string,
  pid: number,
  command: string
): Promise<DemoEvaluationResult> {
  if (!hostId || !hostId.trim() || !sessionId || !sessionId.trim()) {
    throw new Error('Host ID 和 Session ID 不能为空');
  }

  if (!isValidPid(pid)) {
    throw new Error(`无效的 PID: ${pid}，PID 必须在 2 到 4194304 之间`);
  }

  const hId = hostId.trim();
  const sId = sessionId.trim();

  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('propose_kill_process', { hostId: hId, sessionId: sId, pid, command });
    return normalizeEvaluation(raw);
  }

  const now = Math.floor(Date.now() / 1000);
  return {
    proposalId: `prop-kill-preview-${now}`,
    digest: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    hostId: hId,
    sessionId: sId,
    capability: 'process:terminate',
    command: `kill -15 ${pid}`,
    riskLevel: 'high',
    permitted: false,
    reason: 'Browser visual preview only: non-native simulated environment; execution requires native security broker',
    policyMode: 'SuggestOnly',
    expiresAtUtc: now + 300,
    previewOnly: true,
    nativeBrokerVerified: false,
  };
}

export async function proposeRestartContainer(
  hostId: string,
  sessionId: string,
  containerId: string
): Promise<DemoEvaluationResult> {
  if (!hostId || !hostId.trim() || !sessionId || !sessionId.trim()) {
    throw new Error('Host ID 和 Session ID 不能为空');
  }

  const trimmedContainerId = containerId.trim();
  if (!isValidDockerId(trimmedContainerId)) {
    throw new Error(`无效的 Docker 容器 ID: ${containerId}`);
  }

  const hId = hostId.trim();
  const sId = sessionId.trim();

  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('propose_restart_container', {
      hostId: hId,
      sessionId: sId,
      containerId: trimmedContainerId,
    });
    return normalizeEvaluation(raw);
  }

  const now = Math.floor(Date.now() / 1000);
  return {
    proposalId: `prop-docker-preview-${now}`,
    digest: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    hostId: hId,
    sessionId: sId,
    capability: 'docker:restart',
    command: `docker restart ${trimmedContainerId}`,
    riskLevel: 'high',
    permitted: false,
    reason: 'Browser visual preview only: non-native simulated environment; execution requires native security broker',
    policyMode: 'SuggestOnly',
    expiresAtUtc: now + 300,
    previewOnly: true,
    nativeBrokerVerified: false,
  };
}

// ---------------------------------------------------------------------------
// Settings & AI Providers
// ---------------------------------------------------------------------------

let browserProviders: AiProviderConfig[] = [...DEMO_AI_PROVIDERS];
let browserAppSettings: AppSettings = {
  executionMode: 'SuggestOnly',
  defaultAiProviderId: 'deepseek',
  terminalFontSize: 13,
  terminalScrollbackLines: 1000,
  autoRedactContext: true,
  maxContextBytes: 32768,
};

/**
 * Persisted workspace layout.
 *
 * Panel visibility and sizes are view state, not policy, so they are stored
 * separately from `AppSettings`. Sizes are clamped by the native side.
 */
export interface WorkspaceLayout {
  hostPanelVisible: boolean;
  sftpPanelVisible: boolean;
  aiPanelVisible: boolean;
  demoLogVisible: boolean;
  hostPanelWidth: number;
  aiPanelWidth: number;
  sftpPanelHeight: number;
  openHostIds: string[];
  activeHostId: string | null;
  sftpLastPaths: Record<string, string>;
  hostToolTab: HostToolTab;
}

/**
 * Frontend default layout.
 *
 * MUST match the native default in `src-tauri/src/settings/layout.rs`
 * (`impl Default for WorkspaceLayout`): the host list and terminal are visible,
 * the AI and SFTP panels start collapsed. This is the first-paint layout used
 * before the native store answers, so a mismatch would expand then collapse the
 * optional panels on startup. `layoutDefaultsParity.test.ts` guards the match.
 */
export const DEFAULT_WORKSPACE_LAYOUT: WorkspaceLayout = {
  hostPanelVisible: true,
  sftpPanelVisible: false,
  aiPanelVisible: false,
  demoLogVisible: true,
  hostPanelWidth: 260,
  aiPanelWidth: 380,
  sftpPanelHeight: 240,
  openHostIds: [],
  activeHostId: null,
  sftpLastPaths: {},
  hostToolTab: DEFAULT_HOST_TOOL_TAB,
};

/** Conservative maximum tab count kept in view state. */
export const MAX_OPEN_HOST_TABS = 50;
/** Strict per-ID maximum length in bytes/chars. */
export const MAX_HOST_ID_BYTES = 64;
/** Maximum length of a remote SFTP path in UTF-8 bytes. */
export const MAX_SFTP_PATH_BYTES = 4096;
/** Conservative maximum last SFTP directory entries kept in view state. */
export const MAX_SFTP_LAST_PATHS = 50;

const PROTOTYPE_POLLUTION_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function getUtf8ByteLength(text: string): number {
  if (typeof TextEncoder !== 'undefined') {
    return new TextEncoder().encode(text).length;
  }
  let bytes = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code < 0x80) {
      bytes += 1;
    } else if (code < 0x800) {
      bytes += 2;
    } else if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 < text.length) {
        const next = text.charCodeAt(i + 1);
        if (next >= 0xdc00 && next <= 0xdfff) {
          bytes += 4;
          i += 1;
          continue;
        }
      }
      bytes += 3;
    } else {
      bytes += 3;
    }
  }
  return bytes;
}

export function isValidHostId(id: unknown): id is string {
  if (typeof id !== 'string') return false;
  const trimmed = id.trim();
  if (trimmed.length === 0) return false;
  if (PROTOTYPE_POLLUTION_KEYS.has(trimmed)) return false;
  if (/\s|[\x00-\x1f\x7f-\x9f]/.test(trimmed)) return false;
  const byteLength = getUtf8ByteLength(trimmed);
  return byteLength <= MAX_HOST_ID_BYTES;
}

/**
 * Validates and canonicalizes a remote Unix SFTP path according to native rules:
 * - Must be a non-empty absolute Unix path starting with `/`.
 * - No leading or trailing whitespace.
 * - At most 4096 UTF-8 bytes.
 * - Rejects NUL and ASCII/Latin-1 control characters.
 * - Rejects backslashes (`\`).
 * - Rejects directory traversal components (`..`).
 * - Collapses repeated `/` and `.` components.
 */
export function canonicalizeRemotePath(path: unknown): string | null {
  if (typeof path !== 'string') return null;
  if (path.length === 0) return null;
  if (path !== path.trim()) return null;
  if (getUtf8ByteLength(path) > MAX_SFTP_PATH_BYTES) return null;
  if (path.includes('\0') || /[\x00-\x1f\x7f-\x9f]/.test(path)) return null;
  if (path.includes('\\')) return null;
  if (!path.startsWith('/')) return null;

  const rawSegments = path.split('/');
  const parts: string[] = [];
  for (const seg of rawSegments) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') return null;
    parts.push(seg);
  }

  return parts.length === 0 ? '/' : `/${parts.join('/')}`;
}

export function normalizeSftpLastPaths(raw: unknown): Record<string, string> {
  const result: Record<string, string> = Object.create(null);
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return {};
  }

  const keys = Object.keys(raw)
    .filter((k) => Object.prototype.hasOwnProperty.call(raw, k))
    .sort();
  let count = 0;
  for (const key of keys) {
    if (PROTOTYPE_POLLUTION_KEYS.has(key)) {
      continue;
    }
    const trimmedHostId = key.trim();
    if (PROTOTYPE_POLLUTION_KEYS.has(trimmedHostId)) {
      continue;
    }
    if (!isValidHostId(trimmedHostId)) {
      continue;
    }
    const val = (raw as Record<string, unknown>)[key];
    const canonicalPath = canonicalizeRemotePath(val);
    if (!canonicalPath) {
      continue;
    }
    if (Object.prototype.hasOwnProperty.call(result, trimmedHostId)) {
      result[trimmedHostId] = canonicalPath;
      continue;
    }
    if (count >= MAX_SFTP_LAST_PATHS) {
      break;
    }
    result[trimmedHostId] = canonicalPath;
    count += 1;
  }

  return { ...result };
}

/** Browser-preview layout, so the preview still remembers panel toggles and tabs. */
let browserLayout: WorkspaceLayout = { ...DEFAULT_WORKSPACE_LAYOUT };

interface BrowserWorkspaceRecord {
  id: string;
  name: string;
  layout: WorkspaceLayout;
}

let browserWorkspaces: BrowserWorkspaceRecord[] = [
  {
    id: 'personal',
    name: '个人工作区',
    layout: {
      ...DEFAULT_WORKSPACE_LAYOUT,
      openHostIds: [],
      sftpLastPaths: {},
    },
  },
];
let browserActiveWorkspaceId = 'personal';

function cloneLayout(layout: WorkspaceLayout): WorkspaceLayout {
  return {
    ...layout,
    openHostIds: [...layout.openHostIds],
    sftpLastPaths: { ...layout.sftpLastPaths },
  };
}

function browserCatalogView(): WorkspaceCatalogView {
  return {
    activeId: browserActiveWorkspaceId,
    workspaces: browserWorkspaces.map((workspace) => ({
      id: workspace.id,
      name: workspace.name,
    })),
  };
}

export interface WorkspaceEntry {
  id: string;
  name: string;
}

export interface WorkspaceCatalogView {
  activeId: string;
  workspaces: WorkspaceEntry[];
}

export interface WorkspaceSwitchOutcome {
  catalog: WorkspaceCatalogView;
  layout: WorkspaceLayout;
}

export function normalizeWorkspaceLayout(raw: any): WorkspaceLayout {
  const bool = (value: unknown, alt: unknown, fallback: boolean) => {
    if (typeof value === 'boolean') return value;
    if (typeof alt === 'boolean') return alt;
    return fallback;
  };
  const num = (value: unknown, alt: unknown, fallback: number) => {
    const parsed = Number(value !== undefined ? value : alt);
    return Number.isFinite(parsed) ? parsed : fallback;
  };

  const rawOpen = raw?.openHostIds !== undefined ? raw.openHostIds : raw?.open_host_ids;
  const cleanedOpenHostIds: string[] = [];
  if (Array.isArray(rawOpen)) {
    const seen = new Set<string>();
    for (const item of rawOpen) {
      if (typeof item !== 'string') continue;
      const trimmed = item.trim();
      if (isValidHostId(trimmed)) {
        if (!seen.has(trimmed)) {
          seen.add(trimmed);
          cleanedOpenHostIds.push(trimmed);
          if (cleanedOpenHostIds.length >= MAX_OPEN_HOST_TABS) {
            break;
          }
        }
      }
    }
  }

  const rawActive = raw?.activeHostId !== undefined ? raw.activeHostId : raw?.active_host_id;
  let activeHostId: string | null = null;
  if (typeof rawActive === 'string') {
    const trimmedActive = rawActive.trim();
    if (isValidHostId(trimmedActive) && cleanedOpenHostIds.includes(trimmedActive)) {
      activeHostId = trimmedActive;
    }
  }
  if (activeHostId === null) {
    activeHostId = cleanedOpenHostIds.length > 0 ? cleanedOpenHostIds[0]! : null;
  }

  const rawSftp =
    raw?.sftpLastPaths !== undefined
      ? raw.sftpLastPaths
      : raw?.sftp_last_paths;
  const sftpLastPaths = normalizeSftpLastPaths(rawSftp);

  const rawTab = raw?.hostToolTab !== undefined ? raw.hostToolTab : raw?.host_tool_tab;
  const hostToolTab = normalizeHostToolTab(rawTab);

  // A missing visibility field falls back to the same default as the native
  // serde fallback: hosts visible, AI and SFTP collapsed.
  return {
    hostPanelVisible: bool(raw?.hostPanelVisible, raw?.host_panel_visible, DEFAULT_WORKSPACE_LAYOUT.hostPanelVisible),
    sftpPanelVisible: bool(raw?.sftpPanelVisible, raw?.sftp_panel_visible, DEFAULT_WORKSPACE_LAYOUT.sftpPanelVisible),
    aiPanelVisible: bool(raw?.aiPanelVisible, raw?.ai_panel_visible, DEFAULT_WORKSPACE_LAYOUT.aiPanelVisible),
    demoLogVisible: bool(raw?.demoLogVisible, raw?.demo_log_visible, DEFAULT_WORKSPACE_LAYOUT.demoLogVisible),
    hostPanelWidth: num(raw?.hostPanelWidth, raw?.host_panel_width, DEFAULT_WORKSPACE_LAYOUT.hostPanelWidth),
    aiPanelWidth: num(raw?.aiPanelWidth, raw?.ai_panel_width, DEFAULT_WORKSPACE_LAYOUT.aiPanelWidth),
    sftpPanelHeight: num(raw?.sftpPanelHeight, raw?.sftp_panel_height, DEFAULT_WORKSPACE_LAYOUT.sftpPanelHeight),
    openHostIds: cleanedOpenHostIds,
    activeHostId,
    sftpLastPaths,
    hostToolTab,
  };
}

export async function getWorkspaceLayout(): Promise<WorkspaceLayout> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('get_workspace_layout');
    return normalizeWorkspaceLayout(raw);
  }
  return {
    ...browserLayout,
    openHostIds: [...browserLayout.openHostIds],
    sftpLastPaths: { ...browserLayout.sftpLastPaths },
    hostToolTab: browserLayout.hostToolTab,
  };
}

export async function saveWorkspaceLayout(
  layout: WorkspaceLayout
): Promise<WorkspaceLayout> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('save_workspace_layout', { layout });
    return normalizeWorkspaceLayout(raw);
  }
  browserLayout = normalizeWorkspaceLayout(layout);
  const active = browserWorkspaces.find((workspace) => workspace.id === browserActiveWorkspaceId);
  if (active) {
    active.layout = cloneLayout(browserLayout);
  }
  return cloneLayout(browserLayout);
}

function normalizeWorkspaceCatalog(raw: any): WorkspaceCatalogView {
  const rows = Array.isArray(raw?.workspaces) ? raw.workspaces : [];
  const workspaces: WorkspaceEntry[] = rows.flatMap((row: any) => {
    const id = String(row?.id ?? '').trim();
    const name = String(row?.name ?? '').trim();
    return id.length > 0 && name.length > 0 ? [{ id, name }] : [];
  });
  const activeId = String(raw?.activeId ?? raw?.active_id ?? '').trim();
  return {
    activeId: workspaces.some((workspace) => workspace.id === activeId)
      ? activeId
      : (workspaces[0]?.id ?? 'personal'),
    workspaces: workspaces.length > 0 ? workspaces : [{ id: 'personal', name: '个人工作区' }],
  };
}

export async function getWorkspaceCatalog(): Promise<WorkspaceCatalogView> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('get_workspace_catalog');
    return normalizeWorkspaceCatalog(raw);
  }
  return browserCatalogView();
}

export async function switchWorkspace(
  targetId: string,
  currentLayout: WorkspaceLayout,
): Promise<WorkspaceSwitchOutcome> {
  const id = targetId.trim();
  if (!id) throw new Error('工作区标识无效');
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('switch_workspace', {
      req: { target_id: id, current_layout: currentLayout },
    });
    const layout = normalizeWorkspaceLayout(raw?.layout ?? raw);
    return { catalog: normalizeWorkspaceCatalog(raw?.catalog ?? raw), layout };
  }
  const active = browserWorkspaces.find((workspace) => workspace.id === browserActiveWorkspaceId);
  if (active) active.layout = cloneLayout(normalizeWorkspaceLayout(currentLayout));
  const target = browserWorkspaces.find((workspace) => workspace.id === id);
  if (!target) throw new Error('工作区不存在');
  browserActiveWorkspaceId = id;
  browserLayout = cloneLayout(target.layout);
  return { catalog: browserCatalogView(), layout: cloneLayout(browserLayout) };
}

export async function createWorkspace(
  name: string,
  currentLayout: WorkspaceLayout,
): Promise<WorkspaceSwitchOutcome> {
  const trimmed = name.trim();
  if (!trimmed || [...trimmed].length > 32) throw new Error('工作区名称需要 1 到 32 个字符');
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('create_workspace', {
      req: { name: trimmed, current_layout: currentLayout },
    });
    const layout = normalizeWorkspaceLayout(raw?.layout ?? raw);
    return { catalog: normalizeWorkspaceCatalog(raw?.catalog ?? raw), layout };
  }
  if (browserWorkspaces.some((workspace) => workspace.name === trimmed)) {
    throw new Error('已有同名工作区');
  }
  if (browserWorkspaces.length >= 12) throw new Error('最多保留 12 个工作区');
  const active = browserWorkspaces.find((workspace) => workspace.id === browserActiveWorkspaceId);
  if (active) active.layout = cloneLayout(normalizeWorkspaceLayout(currentLayout));
  const id = `w${Math.random().toString(16).slice(2)}${Date.now().toString(16)}`.slice(0, 33);
  browserWorkspaces = [
    ...browserWorkspaces,
    { id, name: trimmed, layout: cloneLayout(DEFAULT_WORKSPACE_LAYOUT) },
  ];
  browserActiveWorkspaceId = id;
  browserLayout = cloneLayout(DEFAULT_WORKSPACE_LAYOUT);
  return { catalog: browserCatalogView(), layout: cloneLayout(browserLayout) };
}

export async function renameWorkspace(
  workspaceId: string,
  name: string,
): Promise<WorkspaceCatalogView> {
  const trimmed = name.trim();
  if (!trimmed || [...trimmed].length > 32) throw new Error('工作区名称需要 1 到 32 个字符');
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('rename_workspace', {
      req: { workspace_id: workspaceId, name: trimmed },
    });
    return normalizeWorkspaceCatalog(raw);
  }
  if (browserWorkspaces.some((workspace) => workspace.id !== workspaceId && workspace.name === trimmed)) {
    throw new Error('已有同名工作区');
  }
  const target = browserWorkspaces.find((workspace) => workspace.id === workspaceId);
  if (!target) throw new Error('工作区不存在');
  target.name = trimmed;
  return browserCatalogView();
}

export async function deleteWorkspace(workspaceId: string): Promise<WorkspaceCatalogView> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('delete_workspace', { req: { workspace_id: workspaceId } });
    return normalizeWorkspaceCatalog(raw);
  }
  if (browserWorkspaces.length <= 1) throw new Error('至少保留一个工作区');
  if (workspaceId === browserActiveWorkspaceId) {
    throw new Error('请先切换到其他工作区，再删除当前工作区');
  }
  const next = browserWorkspaces.filter((workspace) => workspace.id !== workspaceId);
  if (next.length === browserWorkspaces.length) throw new Error('工作区不存在');
  browserWorkspaces = next;
  return browserCatalogView();
}

export async function getAppSettings(): Promise<AppSettings> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('get_app_settings');
    return {
      executionMode: raw.executionMode ?? raw.execution_mode ?? 'SuggestOnly',
      defaultAiProviderId: raw.defaultAiProviderId ?? raw.default_ai_provider_id ?? 'deepseek',
      terminalFontSize: raw.terminalFontSize ?? raw.terminal_font_size ?? 13,
      terminalScrollbackLines: raw.terminalScrollbackLines ?? raw.terminal_scrollback_lines ?? 1000,
      autoRedactContext: raw.autoRedactContext ?? raw.auto_redact_context ?? true,
      maxContextBytes: raw.maxContextBytes ?? raw.max_context_bytes ?? 32768,
    };
  }

  return { ...browserAppSettings };
}

export async function saveAppSettings(settings: AppSettings): Promise<AppSettings> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('save_app_settings', {
      settings: {
        execution_mode: settings.executionMode,
        default_ai_provider_id: settings.defaultAiProviderId,
        terminal_font_size: settings.terminalFontSize,
        terminal_scrollback_lines: settings.terminalScrollbackLines,
        auto_redact_context: settings.autoRedactContext,
        max_context_bytes: settings.maxContextBytes,
      },
    });
    return {
      executionMode: raw.executionMode ?? raw.execution_mode,
      defaultAiProviderId: raw.defaultAiProviderId ?? raw.default_ai_provider_id,
      terminalFontSize: raw.terminalFontSize ?? raw.terminal_font_size,
      terminalScrollbackLines: raw.terminalScrollbackLines ?? raw.terminal_scrollback_lines,
      autoRedactContext: raw.autoRedactContext ?? raw.auto_redact_context,
      maxContextBytes: raw.maxContextBytes ?? raw.max_context_bytes,
    };
  }

  browserAppSettings = { ...settings };
  return browserAppSettings;
}

export async function listAiProviders(): Promise<AiProviderConfig[]> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const rawList = await invoke<any[]>('list_ai_providers');
    return rawList.map((p) => ({
      id: p.id,
      name: p.name,
      protocol: p.protocol,
      baseUrl: p.baseUrl ?? p.base_url,
      model: p.model,
      hasApiKey: p.hasApiKey ?? p.has_api_key ?? false,
      keyMasked: p.maskedKey ?? p.masked_key ?? '',
      status: p.status,
      timeoutSecs: p.timeoutSecs ?? p.timeout_secs ?? 30,
      isDefault: p.isDefault ?? p.is_default ?? false,
      generation: p.generation
        ? {
            temperature: Number(p.generation.temperature ?? 0.3),
            maxTokens: Number(p.generation.maxTokens ?? p.generation.max_tokens ?? 2048),
            stream: p.generation.stream !== false,
            maxRetries: Number(p.generation.maxRetries ?? p.generation.max_retries ?? 0),
          }
        : undefined,
    }));
  }

  return [...browserProviders];
}

export async function saveAiProvider(
  config: Partial<AiProviderConfig> & { name: string; baseUrl: string },
  newKey?: string
): Promise<AiProviderConfig> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('save_ai_provider', {
      config: {
        id: config.id ?? '',
        name: config.name.trim(),
        protocol: config.protocol ?? 'OpenAI 兼容',
        base_url: config.baseUrl.trim(),
        model: config.model ?? 'default',
        has_api_key: Boolean(config.hasApiKey || newKey),
        masked_key: '',
        status: (config.status ?? 'unconfigured') as any,
        timeout_secs: config.timeoutSecs ?? 30,
        is_default: Boolean(config.isDefault),
        // Sent explicitly: the native side defaults a missing block, so omitting it
        // would silently discard whatever the user configured.
        generation: {
          temperature: config.generation?.temperature ?? 0.3,
          maxTokens: config.generation?.maxTokens ?? 2048,
          stream: config.generation?.stream ?? true,
          maxRetries: config.generation?.maxRetries ?? 0,
        },
      },
      newKey: newKey || null,
    });

    return {
      id: raw.id,
      name: raw.name,
      protocol: raw.protocol,
      baseUrl: raw.baseUrl ?? raw.base_url,
      model: raw.model,
      hasApiKey: raw.hasApiKey ?? raw.has_api_key,
      keyMasked: raw.maskedKey ?? raw.masked_key,
      status: raw.status,
      timeoutSecs: raw.timeoutSecs ?? raw.timeout_secs,
      isDefault: raw.isDefault ?? raw.is_default,
      generation: raw.generation
        ? {
            temperature: Number(raw.generation.temperature ?? 0.3),
            maxTokens: Number(raw.generation.maxTokens ?? raw.generation.max_tokens ?? 2048),
            stream: raw.generation.stream !== false,
            maxRetries: Number(raw.generation.maxRetries ?? raw.generation.max_retries ?? 0),
          }
        : undefined,
    };
  }

  const id = config.id && config.id.trim() !== '' ? config.id : `provider-${Date.now()}`;
  const hasKey = Boolean(config.hasApiKey || (newKey && newKey.trim() !== ''));
  // A keyless local provider (Ollama) is usable without a key, so a saved config is
  // "configured, untested" — not "unconfigured". Only a real test may mark it connected.
  const isKeylessLocal = (config.protocol ?? '').includes('Ollama');
  const saved: AiProviderConfig = {
    id,
    name: config.name.trim(),
    protocol: config.protocol ?? 'OpenAI 兼容',
    baseUrl: config.baseUrl.trim(),
    model: config.model ?? 'default',
    hasApiKey: hasKey,
    keyMasked: hasKey ? 'sk-••••••••••••••••••••••••••••' : isKeylessLocal ? '本地无需密钥' : '',
    status: hasKey || isKeylessLocal ? 'ready' : 'unconfigured',
    timeoutSecs: config.timeoutSecs ?? 30,
    isDefault: Boolean(config.isDefault),
  };

  const idx = browserProviders.findIndex((p) => p.id === id);
  if (idx >= 0) {
    browserProviders[idx] = saved;
  } else {
    browserProviders.push(saved);
  }

  return saved;
}

export async function deleteAiProvider(providerId: string): Promise<boolean> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    return await invoke<boolean>('delete_ai_provider', { providerId });
  }

  const prev = browserProviders.length;
  browserProviders = browserProviders.filter((p) => p.id !== providerId);
  return browserProviders.length < prev;
}

export interface ProviderTestResult {
  success: boolean;
  message: string;
}

export async function testAiProvider(providerId: string): Promise<ProviderTestResult> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    try {
      const res = await invoke<string>('test_ai_provider', { providerId });
      return { success: true, message: res };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return { success: false, message: msg };
    }
  }

  const p = browserProviders.find((item) => item.id === providerId);
  if (!p) {
    if (providerId === 'provider-default-01') {
      return {
        success: false,
        message: '测试失败: 提供商「默认提供商」未配置 API 访问密钥。需要配置真实 API 密钥与外部网络。',
      };
    }
    return {
      success: false,
      message: '未找到指定 AI 提供商。需要配置真实 API 密钥与外部网络。',
    };
  }

  // The preview has no network path to a provider, so the test always fails here.
  // Record that verdict on the provider — `browserProviders` is this mode's durable
  // store — so the status persists exactly as the native store does it. A failed
  // test must never leave a provider looking connected.
  const message =
    !p.hasApiKey && !p.protocol.includes('Ollama')
      ? `测试失败: 提供商「${p.name}」未配置 API 访问密钥。需要配置真实 API 密钥与外部网络。`
      : `连接受限: 无法建立与「${p.name}」端点 (${p.baseUrl}) 的网络连接（未连接至外部网络）。需要配置真实 API 密钥与外部网络。本地排障规则引擎将继续提供建议。`;
  p.status = 'error';
  return { success: false, message };
}

/**
 * Fetches the provider's available model ids.
 *
 * The request is made by the native side under the same endpoint policy as a chat
 * request, so the renderer never contacts the provider and the API key stays in the
 * native credential store.
 */
export async function fetchAiProviderModels(providerId: string): Promise<string[]> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<string[]>('fetch_ai_provider_models', { providerId });
    return Array.isArray(raw) ? raw.filter((m) => typeof m === 'string') : [];
  }

  // The browser preview has no credentials and no network path to a provider.
  throw new Error('浏览器预览无法拉取真实模型列表，请在原生应用中操作');
}

// ---------------------------------------------------------------------------
// AI Assistant & Streaming Events
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Native event validation
// ---------------------------------------------------------------------------
//
// `listen<T>` is a TypeScript *assertion*, not a check: it tells the compiler what to
// assume, and nothing verifies it at run time. A malformed payload — from a version
// mismatch, a backend bug, or a confused native side — would otherwise be consumed as
// `undefined` fields and produce a silently broken UI.
//
// Each event is therefore checked before it reaches a consumer. A payload that fails
// is dropped with a diagnostic rather than passed on: a dropped event degrades one
// interaction, whereas a malformed one can corrupt ordering, generation checks, or
// stream state.

/** Drops a malformed event and says so, instead of passing `undefined` downstream. */
function rejectEvent(eventName: string, reason: string): null {
  console.warn(`[Shellaxon] 已丢弃格式非法的原生事件 ${eventName}：${reason}`);
  return null;
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0;
}

function isFiniteNumber(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value);
}

/**
 * Terminal output events drive ordering and stale-generation rejection, so
 * `sessionId`, `generation` and `sequence` are all required and must be numbers.
 */
function validateTerminalOutputEvent(payload: any): TerminalOutputEvent | null {
  if (!isNonEmptyString(payload?.sessionId)) return rejectEvent(EVENT_TERMINAL_OUTPUT, '缺少 sessionId');
  if (!isFiniteNumber(payload?.generation)) return rejectEvent(EVENT_TERMINAL_OUTPUT, 'generation 不是有限数值');
  if (!isFiniteNumber(payload?.sequence)) return rejectEvent(EVENT_TERMINAL_OUTPUT, 'sequence 不是有限数值');
  if (typeof payload?.dataBase64 !== 'string') return rejectEvent(EVENT_TERMINAL_OUTPUT, '缺少 dataBase64');
  if (payload?.kind !== 'stdout' && payload?.kind !== 'stderr') {
    return rejectEvent(EVENT_TERMINAL_OUTPUT, 'kind 不是已知取值');
  }
  return payload as TerminalOutputEvent;
}

export const MAX_SESSION_ID_LENGTH = 128;
export const MAX_TERMINAL_STATE_ERROR_LENGTH = 1024;
export const MAX_DISPLAYED_LIFECYCLE_REASON_LENGTH = 120;

export const TERMINAL_LIFECYCLE_STATES: readonly TerminalLifecycleState[] = [
  'connecting',
  'connected',
  'first_trust_required',
  'host_key_changed',
  'disconnected',
  'eof',
  'exit',
  'error',
];

export function validateTerminalStateEvent(payload: any): TerminalStateEvent | null {
  if (!payload || typeof payload !== 'object') {
    return rejectEvent(EVENT_TERMINAL_STATE, 'payload 不是对象');
  }

  // 1. Require a bounded non-empty session ID without whitespace or control characters
  if (
    typeof payload.sessionId !== 'string' ||
    payload.sessionId.length === 0 ||
    payload.sessionId.length > MAX_SESSION_ID_LENGTH
  ) {
    return rejectEvent(EVENT_TERMINAL_STATE, 'sessionId 缺失、为空或超出长度限制');
  }
  if (/\s/.test(payload.sessionId)) {
    return rejectEvent(EVENT_TERMINAL_STATE, 'sessionId 包含非法空白字符');
  }
  if (/[\x00-\x1F\x7F]/.test(payload.sessionId)) {
    return rejectEvent(EVENT_TERMINAL_STATE, 'sessionId 包含非法控制字符');
  }

  // 2. Require integer nonnegative generation
  if (
    typeof payload.generation !== 'number' ||
    !Number.isSafeInteger(payload.generation) ||
    payload.generation < 0
  ) {
    return rejectEvent(EVENT_TERMINAL_STATE, 'generation 不是非负整数');
  }

  // 3. Require sequence: must be present, non-null, and a nonnegative safe integer
  if (
    typeof payload.sequence !== 'number' ||
    !Number.isSafeInteger(payload.sequence) ||
    payload.sequence < 0
  ) {
    return rejectEvent(EVENT_TERMINAL_STATE, 'sequence 缺失或不是非负整数');
  }

  // 4. Require known lifecycle state consistent with TypeScript union
  if (!TERMINAL_LIFECYCLE_STATES.includes(payload.state)) {
    return rejectEvent(EVENT_TERMINAL_STATE, `state '${payload.state}' 不是已知取值`);
  }

  // 5. Require finite timestamp
  if (typeof payload.timestampUtc !== 'number' || !Number.isFinite(payload.timestampUtc)) {
    return rejectEvent(EVENT_TERMINAL_STATE, 'timestampUtc 不是有限数值');
  }

  // 6. Require exitStatus either null/absent or integer in native u32 range [0, 4294967295]
  if (payload.exitStatus !== undefined && payload.exitStatus !== null) {
    if (
      typeof payload.exitStatus !== 'number' ||
      !Number.isSafeInteger(payload.exitStatus) ||
      payload.exitStatus < 0 ||
      payload.exitStatus > 0xFFFFFFFF
    ) {
      return rejectEvent(EVENT_TERMINAL_STATE, 'exitStatus 超出 native u32 范围或不是整数');
    }
  }

  // 7. Require errorMessage either null/absent or bounded string without control characters
  if (payload.errorMessage !== undefined && payload.errorMessage !== null) {
    if (typeof payload.errorMessage !== 'string') {
      return rejectEvent(EVENT_TERMINAL_STATE, 'errorMessage 不是字符串');
    }
    if (payload.errorMessage.length > MAX_TERMINAL_STATE_ERROR_LENGTH) {
      return rejectEvent(EVENT_TERMINAL_STATE, 'errorMessage 超出长度限制');
    }
    if (/[\x00-\x1F\x7F]/.test(payload.errorMessage)) {
      return rejectEvent(EVENT_TERMINAL_STATE, 'errorMessage 包含非法控制字符');
    }
  }

  return {
    sessionId: payload.sessionId,
    generation: payload.generation,
    sequence: payload.sequence,
    state: payload.state,
    exitStatus: payload.exitStatus ?? null,
    errorMessage: payload.errorMessage ?? null,
    timestampUtc: payload.timestampUtc,
  };
}

/**
 * Strips control characters, angle brackets/HTML tags, normalizes whitespace, and caps length for UI display.
 * Never throws.
 */
export function sanitizeLifecycleReason(
  raw: string | null | undefined,
  maxLen = MAX_DISPLAYED_LIFECYCLE_REASON_LENGTH
): string {
  if (!raw || typeof raw !== 'string') return '';
  const stripped = raw
    .replace(/[\x00-\x1F\x7F]/g, ' ')
    .replace(/[<>]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
  if (stripped.length <= maxLen) return stripped;
  return `${stripped.slice(0, maxLen)}...`;
}


/**
 * Builds an honest, bounded lifecycle summary from a validated TerminalStateEvent.
 */
export function buildLifecycleSummary(
  event: TerminalStateEvent,
  hostId: string,
  prior?: HostLifecycleSummary | null
): HostLifecycleSummary {
  const sequence = event.sequence;
  const rawExitStatus = event.exitStatus ?? null;
  const isNewSessionOrGeneration =
    Boolean(prior && (event.sessionId !== prior.sessionId || event.generation > prior.generation));
  const isLiveState = event.state === 'connecting' || event.state === 'connected';

  const exitStatus =
    rawExitStatus !== null
      ? rawExitStatus
      : (isNewSessionOrGeneration || isLiveState)
        ? null
        : (prior?.exitStatus ?? null);
  const rawErrorMessage = event.errorMessage ?? null;
  const sanitizedReason = sanitizeLifecycleReason(rawErrorMessage);

  let kind: HostLifecycleKind;
  let label: string;
  let tooltip: string;
  let isBenign: boolean;

  switch (event.state) {
    case 'connecting': {
      kind = 'connecting';
      label = '连接中...';
      tooltip = '正在建立安全 SSH 连接...';
      isBenign = true;
      break;
    }
    case 'connected': {
      kind = 'connected';
      label = '已连接';
      tooltip = '会话已安全连接';
      isBenign = true;
      break;
    }
    case 'first_trust_required': {
      kind = 'first_trust_required';
      label = '待信任公钥';
      tooltip = '首次连接需要确认并信任远程主机公钥指纹';
      isBenign = false;
      break;
    }
    case 'host_key_changed': {
      kind = 'host_key_changed';
      label = '公钥已变更';
      tooltip = '警告: 远程主机公钥指纹与已保存记录不符';
      isBenign = false;
      break;
    }
    case 'error': {
      kind = 'error';
      label = sanitizedReason ? `连接失败: ${sanitizedReason.slice(0, 24)}` : '连接失败';
      tooltip = sanitizedReason ? `连接失败：${sanitizedReason}` : '连接失败';
      isBenign = false;
      break;
    }
    case 'exit': {
      if (exitStatus === 0) {
        kind = 'clean_exit';
        label = '正常退出 (0)';
        tooltip = '远程进程已正常退出 (退出码: 0)';
        isBenign = true;
      } else if (exitStatus !== null) {
        kind = 'nonzero_exit';
        label = `异常退出 (${exitStatus})`;
        tooltip = `远程进程异常退出 (退出码: ${exitStatus})`;
        isBenign = false;
      } else {
        kind = 'clean_exit';
        label = '已退出';
        tooltip = '远程进程已退出';
        isBenign = true;
      }
      break;
    }
    case 'eof': {
      kind = 'eof';
      if (exitStatus !== null) {
        label = `EOF (${exitStatus})`;
        tooltip = `远程通道已收到 EOF 结束符 (退出码: ${exitStatus})`;
        isBenign = exitStatus === 0;
      } else {
        label = 'EOF 结束';
        tooltip = '远程通道已收到 EOF 结束符 (无退出码)';
        isBenign = true;
      }
      break;
    }
    case 'disconnected': {
      if (sanitizedReason) {
        kind = 'abnormal_disconnect';
        const desc = describeDisconnectReason(sanitizedReason);
        label = `异常断开: ${desc.badgeLabel}`;
        tooltip = desc.tooltip;
        isBenign = false;
      } else if (exitStatus === 0) {
        kind = 'clean_exit';
        label = '正常退出 (0)';
        tooltip = '远程进程已正常退出 (退出码: 0)';
        isBenign = true;
      } else if (exitStatus !== null && exitStatus > 0) {
        kind = 'nonzero_exit';
        label = `异常退出 (${exitStatus})`;
        tooltip = `远程进程异常退出 (退出码: ${exitStatus})`;
        isBenign = false;
      } else if (prior?.kind === 'eof') {
        kind = 'eof';
        label = prior.label;
        tooltip = prior.tooltip;
        isBenign = prior.isBenign;
      } else if (prior?.kind === 'clean_exit' || prior?.kind === 'nonzero_exit') {
        kind = prior.kind;
        label = prior.label;
        tooltip = prior.tooltip;
        isBenign = prior.isBenign;
      } else {
        kind = 'disconnected';
        label = '已断开';
        tooltip = '终端连接已断开';
        isBenign = true;
      }
      break;
    }
    default: {
      kind = 'disconnected';
      label = '已断开';
      tooltip = '终端已断开';
      isBenign = true;
      break;
    }
  }

  return {
    hostId,
    sessionId: event.sessionId,
    generation: event.generation,
    sequence,
    state: event.state,
    exitStatus,
    errorMessage: sanitizedReason || null,
    kind,
    label,
    tooltip,
    isBenign,
    timestampUtc: event.timestampUtc,
  };
}

export interface ReduceTerminalLifecycleResult {
  accepted: boolean;
  hostId: string | null;
  summary: HostLifecycleSummary | null;
  nextLifecycles: Record<string, HostLifecycleSummary>;
  rejectionReason?:
    | 'untracked_session'
    | 'stale_generation'
    | 'stale_or_conflicting_session'
    | 'out_of_order_sequence';
}

/**
 * Pure reducer and guard function for applying a native TerminalStateEvent to the workspace lifecycle state.
 * Used by App.svelte to ensure exact host/session isolation, generation bounds, and monotonic sequencing.
 */
export function reduceTerminalLifecycleState(
  event: TerminalStateEvent,
  sessions: Record<string, SessionInfo>,
  currentLifecycles: Record<string, HostLifecycleSummary>
): ReduceTerminalLifecycleResult {
  // Exact session and host guard: find host associated with event.sessionId
  const hostEntry = Object.entries(sessions).find(([_, s]) => s.sessionId === event.sessionId);
  // Events for sessions this workspace does not track (e.g. a superseded
  // generation from a closed tab) must not drive another host!
  if (!hostEntry) {
    return {
      accepted: false,
      hostId: null,
      summary: null,
      nextLifecycles: currentLifecycles,
      rejectionReason: 'untracked_session',
    };
  }

  const [hostId, sessionInfo] = hostEntry;

  // Stale or old events cannot reactivate a disconnected or error session!
  if (
    (sessionInfo.status === 'disconnected' || sessionInfo.status === 'error') &&
    (event.state === 'connected' || event.state === 'connecting')
  ) {
    return {
      accepted: false,
      hostId,
      summary: null,
      nextLifecycles: currentLifecycles,
      rejectionReason: 'stale_or_conflicting_session',
    };
  }

  // If authoritative session is already in error status, non-error events cannot overwrite it
  if (
    sessionInfo.status === 'error' &&
    event.state !== 'error'
  ) {
    return {
      accepted: false,
      hostId,
      summary: null,
      nextLifecycles: currentLifecycles,
      rejectionReason: 'stale_or_conflicting_session',
    };
  }

  // Ignore anything bound to an older generation than the authoritative session.
  // Note: The native manager advances sessionInfo.generation to G + 1 upon actor exit / disconnect.
  // If the authoritative session is already disconnected, events from generation G (sessionInfo.generation - 1)
  // are the legitimate final lifecycle events of this session and must not be rejected.
  const minAcceptableGen = sessionInfo.status === 'disconnected'
    ? Math.max(0, sessionInfo.generation - 1)
    : sessionInfo.generation;
  if (event.generation < minAcceptableGen) {
    return {
      accepted: false,
      hostId,
      summary: null,
      nextLifecycles: currentLifecycles,
      rejectionReason: 'stale_generation',
    };
  }

  const existing = currentLifecycles[hostId];
  if (existing) {
    // If sessionId does not match and event generation is not newer, drop
    if (existing.sessionId !== event.sessionId && event.generation <= existing.generation) {
      return {
        accepted: false,
        hostId,
        summary: null,
        nextLifecycles: currentLifecycles,
        rejectionReason: 'stale_or_conflicting_session',
      };
    }
    // Older generations must not overwrite newer state
    if (event.generation < existing.generation) {
      return {
        accepted: false,
        hostId,
        summary: null,
        nextLifecycles: currentLifecycles,
        rejectionReason: 'stale_generation',
      };
    }
    // Same generation: monotonic sequence handling
    if (event.generation === existing.generation && event.sequence <= existing.sequence) {
      // Out-of-order or duplicate same-generation event: drop!
      return {
        accepted: false,
        hostId,
        summary: null,
        nextLifecycles: currentLifecycles,
        rejectionReason: 'out_of_order_sequence',
      };
    }
  }

  // Directly update lifecycle summary from validated native event
  const updatedSummary = buildLifecycleSummary(event, hostId, existing);
  return {
    accepted: true,
    hostId,
    summary: updatedSummary,
    nextLifecycles: { ...currentLifecycles, [hostId]: updatedSummary },
  };
}

/**
 * Pure helper to keep hostLifecycles aligned with authoritative SessionInfo state.
 * Used by App.svelte upon background/explicit session refresh.
 */
export function syncAuthoritativeSessionLifecycles(
  sessions: Record<string, SessionInfo>,
  currentLifecycles: Record<string, HostLifecycleSummary>
): Record<string, HostLifecycleSummary> {
  let updatedLifecycles = { ...currentLifecycles };
  let changed = false;
  for (const [hostId, session] of Object.entries(sessions)) {
    const lifecycle = updatedLifecycles[hostId];
    if (session.status === 'connected') {
      const isAlreadyMatchingConnected =
        lifecycle &&
        lifecycle.hostId === hostId &&
        lifecycle.sessionId === session.sessionId &&
        lifecycle.generation === session.generation &&
        lifecycle.state === 'connected' &&
        lifecycle.kind === 'connected' &&
        lifecycle.exitStatus === null &&
        lifecycle.errorMessage === null;

      if (!isAlreadyMatchingConnected) {
        updatedLifecycles[hostId] = {
          hostId,
          sessionId: session.sessionId,
          generation: session.generation,
          sequence:
            lifecycle &&
            lifecycle.hostId === hostId &&
            lifecycle.sessionId === session.sessionId &&
            lifecycle.generation === session.generation
              ? lifecycle.sequence
              : 0,
          state: 'connected',
          exitStatus: null,
          errorMessage: null,
          kind: 'connected',
          label: '已连接',
          tooltip: '会话已安全连接',
          isBenign: true,
          timestampUtc: Date.now(),
        };
        changed = true;
      }
    } else if (session.status === 'error') {
      const sanitizedErr = sanitizeLifecycleReason(session.errorMessage);
      const isAlreadyMatchingError =
        lifecycle &&
        lifecycle.hostId === hostId &&
        lifecycle.sessionId === session.sessionId &&
        lifecycle.generation === session.generation &&
        lifecycle.state === 'error' &&
        lifecycle.kind === 'error' &&
        lifecycle.errorMessage === (sanitizedErr || null) &&
        lifecycle.exitStatus === null;
      if (!isAlreadyMatchingError) {
        updatedLifecycles[hostId] = {
          hostId,
          sessionId: session.sessionId,
          generation: session.generation,
          sequence:
            lifecycle &&
            lifecycle.hostId === hostId &&
            lifecycle.sessionId === session.sessionId &&
            lifecycle.generation === session.generation
              ? lifecycle.sequence
              : 0,
          state: 'error',
          exitStatus: null,
          errorMessage: sanitizedErr || null,
          kind: 'error',
          label: sanitizedErr ? `连接失败: ${sanitizedErr.slice(0, 24)}` : '连接失败',
          tooltip: sanitizedErr ? `连接失败：${sanitizedErr}` : '连接失败',
          isBenign: false,
          timestampUtc: Date.now(),
        };
        changed = true;
      }
    } else if (session.status === 'disconnected') {
      const sanitizedErr = sanitizeLifecycleReason(session.errorMessage);

      // Preserve truthful Exit(0), nonzero Exit, EOF, or abnormal-disconnect details
      // from generation G only when the same session advances to G+1 after close;
      // allow matching same-generation final details if current native state already reflects close,
      // but never preserve G-2 or older, another sessionId, or a stale connected summary.
      const isCompatibleGeneration =
        lifecycle &&
        lifecycle.hostId === hostId &&
        lifecycle.sessionId === session.sessionId &&
        (lifecycle.generation === session.generation ||
          lifecycle.generation === session.generation - 1);

      const isFinalKindOrState =
        lifecycle &&
        (lifecycle.kind === 'clean_exit' ||
          lifecycle.kind === 'nonzero_exit' ||
          lifecycle.kind === 'eof' ||
          lifecycle.kind === 'abnormal_disconnect' ||
          lifecycle.state === 'exit' ||
          lifecycle.state === 'eof' ||
          (lifecycle.state === 'disconnected' && Boolean(lifecycle.errorMessage)));

      const isNotConnectedOrConnecting =
        lifecycle &&
        lifecycle.kind !== 'connected' &&
        lifecycle.kind !== 'connecting' &&
        lifecycle.state !== 'connected' &&
        lifecycle.state !== 'connecting';

      const hasTruthfulExitDetails = Boolean(
        isCompatibleGeneration &&
          isNotConnectedOrConnecting &&
          isFinalKindOrState
      );

      if (hasTruthfulExitDetails) {
        // Truthful final native exit/EOF/abnormal details already received for this session.
        // Preserve them across generation advance (G to G+1) or matching same-generation G.
      } else if (sanitizedErr) {
        const isAlreadyAbnormal =
          lifecycle &&
          lifecycle.hostId === hostId &&
          lifecycle.sessionId === session.sessionId &&
          lifecycle.generation === session.generation &&
          lifecycle.kind === 'abnormal_disconnect' &&
          lifecycle.errorMessage === sanitizedErr &&
          lifecycle.exitStatus === null;
        if (!isAlreadyAbnormal) {
          updatedLifecycles[hostId] = {
            hostId,
            sessionId: session.sessionId,
            generation: session.generation,
            sequence:
              lifecycle &&
              lifecycle.hostId === hostId &&
              lifecycle.sessionId === session.sessionId &&
              lifecycle.generation === session.generation
                ? lifecycle.sequence
                : 0,
            state: 'disconnected',
            exitStatus: null,
            errorMessage: sanitizedErr,
            kind: 'abnormal_disconnect',
            label: `异常断开: ${describeDisconnectReason(sanitizedErr).badgeLabel}`,
            tooltip: describeDisconnectReason(sanitizedErr).tooltip,
            isBenign: false,
            timestampUtc: Date.now(),
          };
          changed = true;
        }
      } else {
        const isAlreadyDisconnected =
          lifecycle &&
          lifecycle.hostId === hostId &&
          lifecycle.sessionId === session.sessionId &&
          lifecycle.generation === session.generation &&
          lifecycle.kind === 'disconnected' &&
          lifecycle.state === 'disconnected' &&
          !lifecycle.errorMessage &&
          lifecycle.exitStatus === null;
        if (!isAlreadyDisconnected) {
          updatedLifecycles[hostId] = {
            hostId,
            sessionId: session.sessionId,
            generation: session.generation,
            sequence:
              lifecycle &&
              lifecycle.hostId === hostId &&
              lifecycle.sessionId === session.sessionId &&
              lifecycle.generation === session.generation
                ? lifecycle.sequence
                : 0,
            state: 'disconnected',
            exitStatus: null,
            errorMessage: null,
            kind: 'disconnected',
            label: '已断开',
            tooltip: '终端连接已断开',
            isBenign: true,
            timestampUtc: Date.now(),
          };
          changed = true;
        }
      }
    }
  }
  return changed ? updatedLifecycles : currentLifecycles;
}

/** Token events are matched by `requestId`; an empty one would attach to nothing. */
function validateAiTokenEvent(payload: any): AiTokenEvent | null {
  if (!isNonEmptyString(payload?.requestId)) return rejectEvent(EVENT_AI_TOKEN, '缺少 requestId');
  if (!isFiniteNumber(payload?.sequence)) return rejectEvent(EVENT_AI_TOKEN, 'sequence 不是有限数值');
  if (typeof payload?.delta !== 'string') return rejectEvent(EVENT_AI_TOKEN, '缺少 delta');
  return payload as AiTokenEvent;
}

const AI_STREAM_STATES = ['started', 'streaming', 'completed', 'cancelled', 'error'];

function validateAiStateEvent(payload: any): AiStateEvent | null {
  if (!isNonEmptyString(payload?.requestId)) return rejectEvent(EVENT_AI_STATE, '缺少 requestId');
  if (!AI_STREAM_STATES.includes(payload?.state)) {
    return rejectEvent(EVENT_AI_STATE, 'state 不是已知取值');
  }
  return payload as AiStateEvent;
}

export const EVENT_AI_TOKEN = 'shellaxon://ai-token';
export const EVENT_AI_STATE = 'shellaxon://ai-state';

export type AiTokenCallback = (event: AiTokenEvent) => void;
export type AiStateCallback = (event: AiStateEvent) => void;

const mockAiTokenListeners = new Set<AiTokenCallback>();
const mockAiStateListeners = new Set<AiStateCallback>();

export function emitMockAiToken(event: AiTokenEvent): void {
  if (!validateAiTokenEvent(event)) return;
  for (const cb of mockAiTokenListeners) {
    try {
      cb(event);
    } catch (e) {
      console.error('Error in mock AI token listener', e);
    }
  }
}

export function emitMockAiState(event: AiStateEvent): void {
  if (!validateAiStateEvent(event)) return;
  for (const cb of mockAiStateListeners) {
    try {
      cb(event);
    } catch (e) {
      console.error('Error in mock AI state listener', e);
    }
  }
}

export function clearMockAiEventListeners(): void {
  mockAiTokenListeners.clear();
  mockAiStateListeners.clear();
}

export async function listenAiToken(callback: AiTokenCallback): Promise<() => void> {
  mockAiTokenListeners.add(callback);
  let unlistenTauri: (() => void) | null = null;
  if (isTauriEnvironment()) {
    try {
      const { listen } = await import('@tauri-apps/api/event');
      unlistenTauri = await listen<any>(EVENT_AI_TOKEN, (e) => {
        const event = validateAiTokenEvent(e.payload);
        if (event) callback(event);
      });
    } catch {
      // Event subsystem initialization fallback
    }
  }

  return () => {
    mockAiTokenListeners.delete(callback);
    if (unlistenTauri) {
      unlistenTauri();
    }
  };
}

export async function listenAiState(callback: AiStateCallback): Promise<() => void> {
  mockAiStateListeners.add(callback);
  let unlistenTauri: (() => void) | null = null;
  if (isTauriEnvironment()) {
    try {
      const { listen } = await import('@tauri-apps/api/event');
      unlistenTauri = await listen<any>(EVENT_AI_STATE, (e) => {
        const event = validateAiStateEvent(e.payload);
        if (event) callback(event);
      });
    } catch {
      // Event subsystem initialization fallback
    }
  }

  return () => {
    mockAiStateListeners.delete(callback);
    if (unlistenTauri) {
      unlistenTauri();
    }
  };
}

export async function cancelAiRequest(requestId: string): Promise<boolean> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    return await invoke<boolean>('cancel_ai_chat_request', { requestId });
  }

  // Browser preview fallback: emit mock cancelled event
  emitMockAiState({
    requestId,
    conversationId: 'browser-conv',
    state: 'cancelled',
    providerId: 'demo',
    modelId: 'demo',
    finishReason: 'cancelled',
    timestamp: Math.floor(Date.now() / 1000),
  });
  return true;
}

let browserAiMessages: AiChatMessage[] = [...DEMO_AI_MESSAGES];

export async function sendAiChatMessage(request: {
  prompt: string;
  hostId?: string;
  sessionId?: string;
  includeTerminalBuffer?: boolean;
  includeNginxLog?: boolean;
  customContext?: Array<{ title: string; content: string; filename?: string }>;
  isDemo?: boolean;
  providerId?: string;
  requestId?: string;
  conversationId?: string;
  logSnapshotId?: string | null;
  logApprovalToken?: string | null;
}): Promise<AiChatMessage> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('send_ai_chat_message', {
      request: {
        prompt: request.prompt,
        host_id: request.hostId,
        session_id: request.sessionId,
        include_terminal_buffer: Boolean(request.includeTerminalBuffer),
        include_nginx_log: Boolean(request.includeNginxLog),
        custom_context: (request.customContext ?? []).map((c) => ({
          title: c.title,
          content: c.content,
          filename: c.filename,
        })),
        is_demo: Boolean(request.isDemo),
        provider_id: request.providerId ?? null,
        request_id: request.requestId ?? null,
        conversation_id: request.conversationId ?? null,
        log_snapshot_id: request.logSnapshotId ?? null,
        log_approval_token: request.logApprovalToken ?? null,
      },
    });

    return {
      id: raw.id,
      role: raw.role,
      content: raw.content,
      checklist: raw.checklist,
      evidence: raw.evidence,
      proposedOperation: raw.proposed_operation ? {
        proposalId: raw.proposed_operation.proposal_id,
        digest: raw.proposed_operation.digest,
        hostId: raw.proposed_operation.host_id,
        capability: raw.proposed_operation.capability,
        command: raw.proposed_operation.command,
        summary: raw.proposed_operation.summary,
        risk: raw.proposed_operation.risk,
        requiresConfirmation: raw.proposed_operation.requires_confirmation,
        expiresAtUtc: raw.proposed_operation.expires_at_utc,
      } : undefined,
      createdAtUtc: raw.created_at_utc,
    };
  }

  // Browser preview fallback simulation
  const now = Math.floor(Date.now() / 1000);
  browserAiMessages.push({
    id: `msg-${Date.now()}`,
    role: 'user',
    content: request.prompt,
    createdAtUtc: now,
  });

  const lower = request.prompt.toLowerCase();
  let assistantMsg: AiChatMessage;

  if (lower.includes('502') || lower.includes('启动') || lower.includes('app')) {
    assistantMsg = {
      id: `msg-${Date.now() + 1}`,
      role: 'assistant',
      content: '排障分析: 根据上下文与端口探测结果，nginx 正常运行，但上游 3000 端口无法建立连接，app 服务处于停止状态。\n已为您生成受控操作建议，请点击「安全审查」人工核对命令。',
      checklist: [
        { text: '检测上游端口监听状态', completed: true },
        { text: '审查 systemctl start app 操作', completed: false },
        { text: '复检健康检查端点 /api/health', completed: false },
      ],
      evidence: [
        `目标主机: ${request.hostId ?? 'web-prod-01'}`,
        'nginx 错误: connect() failed to upstream: 127.0.0.1:3000',
        'app.service: inactive (dead)',
      ],
      proposedOperation: {
        proposalId: `prop-demo-${now}`,
        digest: 'c64a75369fc8adbbd2b380dbd4c4f69931fc4884976451ec651b539c8eb0100d',
        hostId: request.hostId ?? 'web-prod-01',
        capability: 'service:control',
        command: 'sudo systemctl start app',
        summary: '启动上游应用服务以恢复 3000 端口响应',
        risk: 'high',
        requiresConfirmation: true,
        expiresAtUtc: now + 300,
      },
      createdAtUtc: now,
    };
  } else {
    assistantMsg = {
      id: `msg-${Date.now() + 1}`,
      role: 'assistant',
      content: `已收到您的问题：「${request.prompt}」。\nShellaxon 处于安全隔离模式，AI 提议被视为不可信输入，所有操作须通过形式化能力建模和人工单次确认。\n若需排障，请输入具体故障现象 (如「排查 502 错误」、「重启 nginx」或「查看日志」)。`,
      checklist: [
        { text: '上下文脱敏检验', completed: true },
        { text: '匹配安全能力模板', completed: true },
      ],
      evidence: [`当前关联主机: ${request.hostId ?? 'web-prod-01'}`],
      createdAtUtc: now,
    };
  }

  browserAiMessages.push(assistantMsg);
  return assistantMsg;
}

/**
 * Listing projection for a conversation: no message bodies.
 *
 * History is scoped by host, so a listing never has to carry message content and
 * cannot leak one host's history into another's view.
 */
export interface ConversationSummary {
  id: string;
  hostId: string;
  title: string;
  createdAtUtc: number;
  updatedAtUtc: number;
  messageCount: number;
}

export interface Conversation extends ConversationSummary {
  messages: AiChatMessage[];
}

function normalizeConversationSummary(raw: any): ConversationSummary {
  return {
    id: raw.id ?? '',
    hostId: raw.hostId ?? raw.host_id ?? '',
    title: raw.title ?? '',
    createdAtUtc: Number(raw.createdAtUtc ?? raw.created_at_utc ?? 0),
    updatedAtUtc: Number(raw.updatedAtUtc ?? raw.updated_at_utc ?? 0),
    messageCount: Number(raw.messageCount ?? raw.message_count ?? 0),
  };
}

function normalizeConversationMessages(rawList: any[]): AiChatMessage[] {
  return (rawList ?? []).map((raw) => ({
    id: raw.id,
    role: raw.role,
    content: raw.content,
    checklist: raw.checklist,
    evidence: raw.evidence,
    proposedOperation: raw.proposed_operation
      ? {
          proposalId: raw.proposed_operation.proposal_id,
          digest: raw.proposed_operation.digest,
          hostId: raw.proposed_operation.host_id,
          capability: raw.proposed_operation.capability,
          command: raw.proposed_operation.command,
          summary: raw.proposed_operation.summary,
          risk: raw.proposed_operation.risk,
          requiresConfirmation: raw.proposed_operation.requires_confirmation,
          expiresAtUtc: raw.proposed_operation.expires_at_utc,
        }
      : undefined,
    createdAtUtc: raw.created_at_utc,
  }));
}

/** Browser-preview conversation store, keyed by host id. */
let browserConversations: Conversation[] = [];
let browserConversationSeq = 0;

/**
 * Lists conversations, optionally restricted to one host.
 *
 * Passing `undefined` lists every host; an empty string lists the host-less
 * conversation mode.
 */
export async function listAiConversations(hostId?: string): Promise<ConversationSummary[]> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const rawList = await invoke<any[]>('list_ai_conversations', { hostId: hostId ?? null });
    return (rawList ?? []).map(normalizeConversationSummary);
  }

  return browserConversations
    .filter((c) => hostId === undefined || c.hostId === hostId)
    .map((c) => ({ ...c, messages: undefined as unknown as AiChatMessage[] }))
    .map(({ messages: _messages, ...summary }) => summary)
    .sort((a, b) => b.updatedAtUtc - a.updatedAtUtc);
}

export async function createAiConversation(hostId?: string): Promise<ConversationSummary> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('create_ai_conversation', { hostId: hostId ?? null });
    return normalizeConversationSummary(raw);
  }

  browserConversationSeq += 1;
  const now = Math.floor(Date.now() / 1000);
  const conversation: Conversation = {
    id: `conv-browser-${browserConversationSeq}`,
    hostId: hostId ?? '',
    title: '新会话',
    createdAtUtc: now,
    updatedAtUtc: now,
    messageCount: 0,
    messages: [],
  };
  browserConversations = [...browserConversations, conversation];
  const { messages: _messages, ...summary } = conversation;
  return summary;
}

export async function getAiConversation(
  conversationId: string
): Promise<Conversation | null> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('get_ai_conversation', { conversationId });
    if (!raw) return null;
    return {
      ...normalizeConversationSummary(raw),
      messages: normalizeConversationMessages(raw.messages),
    };
  }

  return browserConversations.find((c) => c.id === conversationId) ?? null;
}

/** Deletes a conversation. **Not recoverable.** */
export async function deleteAiConversation(conversationId: string): Promise<boolean> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    return Boolean(await invoke<boolean>('delete_ai_conversation', { conversationId }));
  }
  const before = browserConversations.length;
  browserConversations = browserConversations.filter((c) => c.id !== conversationId);
  return browserConversations.length !== before;
}

/** Clears a conversation's messages but keeps the conversation. **Not recoverable.** */
export async function clearAiConversation(conversationId: string): Promise<boolean> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    return Boolean(await invoke<boolean>('clear_ai_conversation', { conversationId }));
  }
  const found = browserConversations.find((c) => c.id === conversationId);
  if (!found) return false;
  found.messages = [];
  found.title = '新会话';
  found.messageCount = 0;
  return true;
}

/** Queries active runtime profile status from Tauri backend or deterministic browser mock. */
export async function getRuntimeProfileStatus(): Promise<RuntimeProfileStatus> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<unknown>('get_runtime_profile_status');
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      throw new Error('Invalid runtime profile status: expected an object');
    }
    const record = raw as Record<string, unknown>;
    if (typeof record.isIsolatedTrial !== 'boolean') {
      throw new Error('Invalid runtime profile status: isIsolatedTrial must be a boolean');
    }
    if (typeof record.memoryOnlyCredentials !== 'boolean') {
      throw new Error('Invalid runtime profile status: memoryOnlyCredentials must be a boolean');
    }
    const sshAgentSupported = record.sshAgentSupported === true;

    return {
      isIsolatedTrial: record.isIsolatedTrial,
      profileDir: typeof record.profileDir === 'string' ? record.profileDir : (typeof record.profile_dir === 'string' ? record.profile_dir : null),
      dataDir: typeof record.dataDir === 'string' ? record.dataDir : (typeof record.data_dir === 'string' ? record.data_dir : null),
      stagingDir: typeof record.stagingDir === 'string' ? record.stagingDir : (typeof record.staging_dir === 'string' ? record.staging_dir : null),
      webview2Dir: typeof record.webview2Dir === 'string' ? record.webview2Dir : (typeof record.webview2_dir === 'string' ? record.webview2_dir : null),
      memoryOnlyCredentials: record.memoryOnlyCredentials,
      sshAgentSupported,
    };
  }
  return {
    isIsolatedTrial: false,
    profileDir: null,
    dataDir: null,
    stagingDir: null,
    webview2Dir: null,
    memoryOnlyCredentials: false,
    sshAgentSupported: false,
  };
}

export type { LocalDataFile, LocalDataInventory };

/**
 * Validates backend LocalDataInventory payload shape.
 * Rejects invalid directory, missing/malformed file lists, and invalid existence/size types.
 */
export function validateLocalDataInventory(raw: unknown): LocalDataInventory {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Invalid local data inventory: expected an object');
  }

  const record = raw as Record<string, unknown>;

  const rawDir = record.dataDirectory ?? record.data_directory;
  if (typeof rawDir !== 'string' || !rawDir.trim()) {
    throw new Error('Invalid local data inventory: dataDirectory must be a non-empty string');
  }
  const dataDirectory = rawDir;

  const rawFiles = record.files;
  if (!Array.isArray(rawFiles)) {
    throw new Error('Invalid local data inventory: files must be an array');
  }

  const files: LocalDataFile[] = rawFiles.map((item: unknown, idx: number) => {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw new Error(`Invalid local data file at index ${idx}: expected an object`);
    }

    const itemRecord = item as Record<string, unknown>;

    if (typeof itemRecord.filename !== 'string' || !itemRecord.filename.trim()) {
      throw new Error(`Invalid local data file at index ${idx}: filename must be a non-empty string`);
    }

    if (typeof itemRecord.description !== 'string') {
      throw new Error(`Invalid local data file at index ${idx}: description must be a string`);
    }

    if (typeof itemRecord.exists !== 'boolean') {
      throw new Error(`Invalid local data file at index ${idx}: exists must be a boolean`);
    }

    const rawSize = itemRecord.sizeBytes ?? itemRecord.size_bytes;
    if (
      typeof rawSize !== 'number' ||
      !Number.isFinite(rawSize) ||
      rawSize < 0 ||
      !Number.isInteger(rawSize)
    ) {
      throw new Error(`Invalid local data file at index ${idx}: sizeBytes must be a non-negative integer`);
    }

    return {
      filename: itemRecord.filename,
      description: itemRecord.description,
      exists: itemRecord.exists,
      sizeBytes: rawSize,
    };
  });

  const rawHosts = record.hostsWithCredentials ?? record.hosts_with_credentials;
  if (!Array.isArray(rawHosts) || !rawHosts.every((h: unknown) => typeof h === 'string')) {
    throw new Error('Invalid local data inventory: hostsWithCredentials must be an array of strings');
  }
  const hostsWithCredentials = [...(rawHosts as string[])];

  const rawCredFailed = record.credentialQueryFailed ?? record.credential_query_failed;
  if (typeof rawCredFailed !== 'boolean') {
    throw new Error('Invalid local data inventory: credentialQueryFailed must be a boolean');
  }
  const credentialQueryFailed = rawCredFailed;

  return {
    dataDirectory,
    files,
    hostsWithCredentials,
    credentialQueryFailed,
  };
}

/** Queries local data file snapshot from Tauri backend. Rejects with explicit unavailable wording in browser preview. */
export async function getLocalDataInventory(): Promise<LocalDataInventory> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<unknown>('get_local_data_inventory');
    return validateLocalDataInventory(raw);
  }
  throw new Error('浏览器预览环境无法直接访问本地存储目录');
}
