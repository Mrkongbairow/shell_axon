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
  HostCredentialStatus,
  SetHostCredentialPayload,
  TerminalOutputEvent,
  TerminalStateEvent,
  AiTokenEvent,
  AiStateEvent,
} from '../types/workspace';
import type {
  DemoEvaluationResult,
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
  return {
    success: raw.success ?? false,
    message: raw.message ?? '',
    demoOnly: raw.demoOnly ?? raw.demo_only ?? true,
    auditRecorded: raw.auditRecorded ?? raw.audit_recorded ?? false,
    nativeBrokerVerified: raw.nativeBrokerVerified ?? raw.native_broker_verified ?? false,
  };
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

export async function verifyAuditLog(): Promise<{
  isValid: boolean;
  totalEvents: number;
  errorMessage?: string | null;
}> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('verify_audit_log');
    return {
      isValid: raw.isValid ?? raw.is_valid ?? false,
      totalEvents: raw.totalEvents ?? raw.total_events ?? 0,
      errorMessage: raw.errorMessage ?? raw.error_message ?? null,
    };
  }

  return {
    isValid: true,
    totalEvents: 4,
    errorMessage: null,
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
let browserHostCredentials: Record<string, { hasPassword?: boolean; hasPrivateKey?: boolean; hasPassphrase?: boolean; keyPath?: string | null }> = {};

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
      isDemo: Boolean(h.isDemo ?? h.is_demo),
      notes: h.notes,
    }));
  }

  return [...browserHostsCache];
}

export async function saveHost(host: Partial<HostItem> & { name: string; host: string }): Promise<HostItem> {
  const protocol = host.protocol ?? 'SSH';
  const port = host.port ?? (protocol === 'TIL' ? 0 : 22);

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

    return {
      id: raw.id,
      name: raw.name,
      host: raw.host,
      port: raw.port,
      protocol: raw.protocol,
      os: raw.os,
      latencyMs: raw.latencyMs ?? raw.latency_ms ?? 0,
      group: raw.group,
      isFavorite: raw.isFavorite ?? raw.is_favorite ?? false,
      status: 'online',
      username: raw.username,
      authMethod: raw.authMethod ?? raw.auth_method,
      keyPath: raw.keyPath ?? raw.key_path ?? null,
      isDemo: Boolean(raw.isDemo ?? raw.is_demo),
      notes: raw.notes,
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
    isDemo: Boolean(host.isDemo),
    notes: host.notes ?? '',
  };

  const idx = browserHostsCache.findIndex((h) => h.id === id);
  if (idx >= 0) {
    browserHostsCache[idx] = saved;
  } else {
    browserHostsCache.push(saved);
  }

  return saved;
}

export async function deleteHost(hostId: string): Promise<boolean> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    return await invoke<boolean>('delete_host', { hostId });
  }

  const prevLen = browserHostsCache.length;
  browserHostsCache = browserHostsCache.filter((h) => h.id !== hostId);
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
    hasPassword: Boolean(cred.hasPassword),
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
    current.hasPassword = false;
  } else if (payload.password) {
    current.hasPassword = true;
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

  return {
    hostId: payload.hostId,
    hasPassword: Boolean(current.hasPassword),
    hasPrivateKey: Boolean(current.hasPrivateKey),
    hasPassphrase: Boolean(current.hasPassphrase),
    keyPath: current.keyPath ?? null,
  };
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
  };
}

export async function connectSession(hostId: string): Promise<SessionInfo> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const raw = await invoke<any>('connect_session', { hostId });
    return normalizeSessionInfo(raw);
  }

  const host = browserHostsCache.find((h) => h.id === hostId);
  const hostName = host ? host.name : hostId;
  const isDemo = Boolean(host?.isDemo);

  const sess: SessionInfo = {
    sessionId: `sess-${Date.now()}`,
    hostId,
    hostName,
    status: isDemo ? 'connected' : 'error',
    connectedAtUtc: isDemo ? Math.floor(Date.now() / 1000) : null,
    lastActivityUtc: Math.floor(Date.now() / 1000),
    errorMessage: isDemo ? null : `连接失败: 目标主机 ${hostName} 外部认证凭据未配置或网络不可达。请前往设置配置私钥。`,
    isDemo,
  };

  browserSessions.push(sess);
  return sess;
}

export async function disconnectSession(sessionId: string): Promise<boolean> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    return await invoke<boolean>('disconnect_session', { sessionId });
  }

  const s = browserSessions.find((item) => item.sessionId === sessionId);
  if (s) {
    s.status = 'disconnected';
    return true;
  }
  return false;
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

  lines.push({ lineType: 'input', content: `${prompt} ${input}`, timestampUtc: now });

  if (input === 'clear') {
    browserTerminalLines[sessionId] = [];
  } else if (input === 'help') {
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
  for (const cb of mockOutputListeners) {
    try {
      cb(event);
    } catch (e) {
      console.error('Error in mock output listener', e);
    }
  }
}

export function emitMockTerminalState(event: TerminalStateEvent): void {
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
      unlistenTauri = await listen<TerminalOutputEvent>(EVENT_TERMINAL_OUTPUT, (e) => {
        callback(e.payload);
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
      unlistenTauri = await listen<TerminalStateEvent>(EVENT_TERMINAL_STATE, (e) => {
        callback(e.payload);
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

  if (path.includes('nginx.conf')) {
    return 'server {\n    listen 80;\n    server_name localhost;\n    location / {\n        proxy_pass http://127.0.0.1:3000;\n    }\n}\n';
  }
  return `# Content of ${path}\n# Simulated demonstration file\n`;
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
  content: string
): Promise<DemoEvaluationResult> {
  if (!isTauriEnvironment()) throw new Error('SFTP 修改只能在桌面应用中执行');
  const { invoke } = await import('@tauri-apps/api/core');
  return normalizeEvaluation(
    await invoke<any>('prepare_sftp_write_text', { req: { sessionId, path, content } })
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
  { id: 'pf-1', name: 'Web 前端服务代理', localPort: 8080, remoteHost: '127.0.0.1', remotePort: 80, status: 'active', bytesTransferred: 4096, type: 'Local (L)', remoteTarget: '127.0.0.1:80', desc: 'Web 前端服务代理' },
  { id: 'pf-2', name: 'MySQL 数据库隧道', localPort: 33060, remoteHost: '127.0.0.1', remotePort: 3306, status: 'active', bytesTransferred: 10240, type: 'Local (L)', remoteTarget: '127.0.0.1:3306', desc: 'MySQL 数据库隧道' },
  { id: 'pf-3', name: 'Webhook 回调反向代理', localPort: 9000, remoteHost: 'localhost', remotePort: 9000, status: 'paused', bytesTransferred: 0, type: 'Remote (R)', remoteTarget: 'localhost:9000', desc: 'Webhook 回调反向代理' },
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
      },
    });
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
    };
  }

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
    found.status = found.status === 'active' ? 'paused' : 'active';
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
    };
  }

  const id = config.id && config.id.trim() !== '' ? config.id : `provider-${Date.now()}`;
  const hasKey = Boolean(config.hasApiKey || (newKey && newKey.trim() !== ''));
  const saved: AiProviderConfig = {
    id,
    name: config.name.trim(),
    protocol: config.protocol ?? 'OpenAI 兼容',
    baseUrl: config.baseUrl.trim(),
    model: config.model ?? 'default',
    hasApiKey: hasKey,
    keyMasked: hasKey ? 'sk-••••••••••••••••••••••••••••' : '',
    status: hasKey ? 'ready' : 'unconfigured',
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

  if (!p.hasApiKey && !p.protocol.includes('Ollama')) {
    return {
      success: false,
      message: `测试失败: 提供商「${p.name}」未配置 API 访问密钥。需要配置真实 API 密钥与外部网络。`,
    };
  }

  return {
    success: false,
    message: `连接受限: 无法建立与「${p.name}」端点 (${p.baseUrl}) 的网络连接（未连接至外部网络）。需要配置真实 API 密钥与外部网络。本地排障规则引擎将继续提供建议。`,
  };
}

// ---------------------------------------------------------------------------
// AI Assistant & Streaming Events
// ---------------------------------------------------------------------------

export const EVENT_AI_TOKEN = 'shellaxon://ai-token';
export const EVENT_AI_STATE = 'shellaxon://ai-state';

export type AiTokenCallback = (event: AiTokenEvent) => void;
export type AiStateCallback = (event: AiStateEvent) => void;

const mockAiTokenListeners = new Set<AiTokenCallback>();
const mockAiStateListeners = new Set<AiStateCallback>();

export function emitMockAiToken(event: AiTokenEvent): void {
  for (const cb of mockAiTokenListeners) {
    try {
      cb(event);
    } catch (e) {
      console.error('Error in mock AI token listener', e);
    }
  }
}

export function emitMockAiState(event: AiStateEvent): void {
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
      unlistenTauri = await listen<AiTokenEvent>(EVENT_AI_TOKEN, (e) => {
        callback(e.payload);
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
      unlistenTauri = await listen<AiStateEvent>(EVENT_AI_STATE, (e) => {
        callback(e.payload);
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

export async function getAiChatHistory(): Promise<AiChatMessage[]> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    const rawList = await invoke<any[]>('get_ai_chat_history');
    return rawList.map((raw) => ({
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
    }));
  }

  return [...browserAiMessages];
}

export async function clearAiChatHistory(): Promise<void> {
  if (isTauriEnvironment()) {
    const { invoke } = await import('@tauri-apps/api/core');
    await invoke('clear_ai_chat_history');
    return;
  }
  browserAiMessages = [];
}
