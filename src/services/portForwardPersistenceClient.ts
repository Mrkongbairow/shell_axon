/**
 * Client service for interacting with Tauri persistent port forward commands.
 *
 * Provides typed IPC communication with the native persistent port forward coordinator.
 * Translates between native snake_case DTOs and frontend camelCase models,
 * with strict validation ensuring desktop-only execution and truthful errors.
 */

import { isTauriEnvironment } from './tauriClient';
import type {
  SavedPortForwardOwner,
  SavedPortForwardDefinition,
  SavedPortForwardRuntime,
  SavedPortForwardRuleItem,
  SavedPortForwardsSnapshot,
  StartSavedPortForwardRequest,
} from '../types/workspace';

interface NativeOwnerHost {
  kind: 'host';
  host_id: string;
}

interface NativeOwnerReservation {
  kind: 'reservation';
}

type NativePortForwardOwner = NativeOwnerHost | NativeOwnerReservation;

interface NativePersistedPortForward {
  id: string;
  owner: NativePortForwardOwner;
  forward_type: string;
  local_port: number;
  remote_target: string;
  description: string;
}

interface NativePortForwardRule {
  id: string;
  forward_type: string;
  local_port: number;
  remote_target: string;
  description: string;
  status: string;
  error_message?: string | null;
  session_id: string;
  session_generation: number;
  is_tunnel: boolean;
  active_connections: number;
  total_connections: number;
  bytes_sent: number;
  bytes_received: number;
}

interface NativeSavedPortForwardRuleItem {
  definition: NativePersistedPortForward;
  runtime: NativePortForwardRule | null;
  owner_available: boolean;
  host_name: string | null;
}

interface NativeSavedPortForwardsSnapshot {
  rules: NativeSavedPortForwardRuleItem[];
  is_ready: boolean;
  load_error: string | null;
  last_updated_at_utc: number | null;
}

const REMOTE_LOOPBACK_PREFIX = '127.0.0.1:';
const REMOTE_LOOPBACK_PATTERN = /^127\.0\.0\.1:\d{1,5}$/;

function isRemoteLoopbackTarget(value: string): boolean {
  if (!REMOTE_LOOPBACK_PATTERN.test(value)) return false;
  const port = Number(value.slice(REMOTE_LOOPBACK_PREFIX.length));
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

function ensureTauri(): void {
  if (!isTauriEnvironment()) {
    throw new Error('已保存端口转发配置仅在桌面环境中受支持');
  }
}

export function parseNativeOwner(raw: any): SavedPortForwardOwner {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('已保存配置的所有者信息缺失或无效');
  }
  if (raw.kind === 'reservation') {
    if ('host_id' in raw || 'hostId' in raw) {
      throw new Error('端口保留配置不能包含主机标识');
    }
    return { kind: 'reservation' };
  }
  if (raw.kind === 'host') {
    if (typeof raw.host_id !== 'string' || raw.host_id.trim().length === 0) {
      throw new Error('主机端口转发配置必须包含非空 host_id');
    }
    if (raw.host_id.length > 128) {
      throw new Error('主机标识超出最大字符长度限制');
    }
    if (/[\s\x00-\x1f]/.test(raw.host_id)) {
      throw new Error('主机标识不能包含空白或控制字符');
    }
    return { kind: 'host', hostId: raw.host_id.trim() };
  }
  throw new Error(`未知的所有者类型: ${String(raw.kind)}`);
}

export function parseNativeDefinition(raw: any): SavedPortForwardDefinition {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('端口转发定义缺失或不是有效对象');
  }
  if (typeof raw.id !== 'string' || raw.id.trim().length === 0) {
    throw new Error('端口转发规则 ID 必须是非空字符串');
  }
  if (raw.id.length > 128 || /[\x00-\x1f]/.test(raw.id)) {
    throw new Error('端口转发规则 ID 超出长度限制或包含无效控制字符');
  }
  if (raw.forward_type !== 'local' && raw.forward_type !== 'dynamic' && raw.forward_type !== 'remote') {
    throw new Error(`不支持的转发类型: ${String(raw.forward_type)}，仅支持 'local'、'dynamic' 或 'remote'`);
  }
  const forwardType: SavedPortForwardDefinition['forwardType'] = raw.forward_type;
  if (!Number.isSafeInteger(raw.local_port) || raw.local_port < 1024 || raw.local_port > 65535) {
    throw new Error(`监听端口必须是 1024 到 65535 之间的整数，收到: ${String(raw.local_port)}`);
  }
  if (typeof raw.remote_target !== 'string') {
    throw new Error('远端目标必须是字符串');
  }
  if (forwardType === 'local') {
    if (raw.remote_target.trim().length === 0) {
      throw new Error('远端目标必须是非空字符串');
    }
    if (raw.remote_target.length > 256) {
      throw new Error('远端目标超出最大字符长度限制');
    }
  } else if (forwardType === 'dynamic') {
    if (raw.remote_target !== '') {
      throw new Error('动态 (SOCKS5) 转发的远端目标必须为空');
    }
  } else if (!isRemoteLoopbackTarget(raw.remote_target)) {
    throw new Error('远程 (Remote) 转发的本地目标必须是 127.0.0.1:<1..65535>');
  }
  if (typeof raw.description !== 'string') {
    throw new Error('描述必须是字符串');
  }
  if (raw.description.length > 512) {
    throw new Error('描述超出最大字符长度限制');
  }
  const owner = parseNativeOwner(raw.owner);
  if ((forwardType === 'dynamic' || forwardType === 'remote') && owner.kind !== 'host') {
    throw new Error('动态/远程转发必须绑定 SSH 主机');
  }
  return {
    id: raw.id,
    owner,
    forwardType,
    localPort: raw.local_port,
    remoteTarget: raw.remote_target,
    description: raw.description,
  };
}

export function parseNativeRuntime(
  raw: any,
  definition: SavedPortForwardDefinition
): SavedPortForwardRuntime | null {
  if (raw === null) {
    return null;
  }
  if (raw === undefined) {
    throw new Error('运行态信息缺失 (必须为有效运行态对象或 explicit null)');
  }
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('运行态信息必须为非数组对象');
  }
  if (typeof raw.id !== 'string' || raw.id !== definition.id) {
    throw new Error(`运行态规则 ID '${String(raw.id)}' 与配置定义 ID '${definition.id}' 不匹配`);
  }
  if (raw.forward_type !== 'local' && raw.forward_type !== 'dynamic' && raw.forward_type !== 'remote') {
    throw new Error(`不支持的运行态转发类型: ${String(raw.forward_type)}，仅支持 'local'、'dynamic' 或 'remote'`);
  }
  if (raw.forward_type !== definition.forwardType) {
    throw new Error(`运行态转发类型 '${String(raw.forward_type)}' 与配置定义 '${definition.forwardType}' 不匹配`);
  }
  if (!Number.isSafeInteger(raw.local_port) || raw.local_port < 1024 || raw.local_port > 65535 || raw.local_port !== definition.localPort) {
    throw new Error(`运行态本地端口 '${String(raw.local_port)}' 与配置定义 '${definition.localPort}' 不匹配或不在合法范围 (1024..65535)`);
  }
  if (typeof raw.remote_target !== 'string' || raw.remote_target !== definition.remoteTarget) {
    throw new Error(`运行态远端目标 '${String(raw.remote_target)}' 与配置定义 '${definition.remoteTarget}' 不匹配`);
  }
  if (typeof raw.description !== 'string' || raw.description !== definition.description) {
    throw new Error(`运行态描述 '${String(raw.description)}' 与配置定义 '${definition.description}' 不匹配`);
  }
  const isStarting = raw.status === 'starting';
  if (!isStarting && raw.status !== 'active' && raw.status !== 'paused' && raw.status !== 'error') {
    throw new Error(`不支持的运行态状态: ${String(raw.status)}`);
  }
  if (!('error_message' in raw) || (raw.error_message !== null && typeof raw.error_message !== 'string')) {
    throw new Error('运行态 error_message 字段必须为字符串或 null');
  }
  if (typeof raw.is_tunnel !== 'boolean') {
    throw new Error('运行态 is_tunnel 必须为布尔值');
  }
  if (typeof raw.session_id !== 'string') {
    throw new Error('运行态 session_id 必须为字符串');
  }
  if (!Number.isSafeInteger(raw.session_generation) || raw.session_generation < 0) {
    throw new Error('运行态 session_generation 必须为非负安全整数');
  }

  if (isStarting && (definition.owner.kind !== 'host' || definition.forwardType !== 'remote')) {
    throw new Error('只有主机的远程转发可以处于正在启动状态');
  }

  // Exact owner vs runtime invariants:
  // Reservation: empty session, 0 generation, no tunnel
  // Host: valid session and generation; the tunnel exists after SSH confirms it.
  if (definition.owner.kind === 'reservation') {
    if (raw.session_id !== '' || raw.session_generation !== 0 || raw.is_tunnel !== false) {
      throw new Error('端口保留的运行态必须具有空会话、0 代次且 is_tunnel 为 false');
    }
  } else if (definition.owner.kind === 'host') {
    if (raw.session_id.trim().length === 0 || raw.session_generation <= 0) {
      throw new Error('主机端口转发的运行态必须具有有效 session_id 和正数 generation');
    }
    if (raw.is_tunnel === isStarting) {
      throw new Error(isStarting ? '正在启动的远程转发要求 is_tunnel 为 false' : '主机端口转发要求 is_tunnel 为 true');
    }
  }

  const counterFields = ['active_connections', 'total_connections', 'bytes_sent', 'bytes_received'] as const;
  for (const field of counterFields) {
    if (!Number.isSafeInteger(raw[field]) || raw[field] < 0) {
      throw new Error(`运行态 ${field} 必须为非负安全整数`);
    }
  }

  return {
    id: raw.id,
    forwardType: raw.forward_type,
    localPort: raw.local_port,
    remoteTarget: raw.remote_target,
    description: raw.description,
    status: raw.status,
    errorMessage: raw.error_message ?? null,
    sessionId: raw.session_id,
    sessionGeneration: raw.session_generation,
    isTunnel: raw.is_tunnel,
    activeConnections: raw.active_connections,
    totalConnections: raw.total_connections,
    bytesSent: raw.bytes_sent,
    bytesReceived: raw.bytes_received,
  };
}

export function parseNativeSnapshot(raw: any): SavedPortForwardsSnapshot {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('快照数据无效');
  }
  if (typeof raw.is_ready !== 'boolean') {
    throw new Error('快照 is_ready 字段必须为布尔值');
  }
  if (!('load_error' in raw) || (raw.load_error !== null && typeof raw.load_error !== 'string')) {
    throw new Error('快照 load_error 字段必须为字符串或 null');
  }
  if (!('last_updated_at_utc' in raw) || (raw.last_updated_at_utc !== null && (!Number.isSafeInteger(raw.last_updated_at_utc) || raw.last_updated_at_utc < 0))) {
    throw new Error('快照 last_updated_at_utc 字段必须为非负安全整数或 null');
  }
  if (!Array.isArray(raw.rules)) {
    throw new Error('快照 rules 字段必须为数组');
  }
  if (raw.rules.length > 64) {
    throw new Error(`已保存规则数量超出限制 (最大 64 条，收到 ${raw.rules.length})`);
  }

  const seenIds = new Set<string>();
  const rules: SavedPortForwardRuleItem[] = raw.rules.map((item: any, idx: number) => {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw new Error(`规则项 [${idx}] 无效`);
    }
    if (typeof item.owner_available !== 'boolean') {
      throw new Error(`规则项 [${idx}] owner_available 必须为布尔值`);
    }
    if (!('host_name' in item) || (item.host_name !== null && typeof item.host_name !== 'string')) {
      throw new Error(`规则项 [${idx}] host_name 必须为字符串或 null`);
    }
    if (!('definition' in item)) {
      throw new Error(`规则项 [${idx}] definition 字段缺失`);
    }
    if (!('runtime' in item)) {
      throw new Error(`规则项 [${idx}] runtime 字段缺失`);
    }

    const definition = parseNativeDefinition(item.definition);
    if (seenIds.has(definition.id)) {
      throw new Error(`发现重复的规则 ID: '${definition.id}'`);
    }
    seenIds.add(definition.id);

    const runtime = parseNativeRuntime(item.runtime, definition);
    return {
      definition,
      runtime,
      ownerAvailable: item.owner_available,
      hostName: item.host_name ?? null,
    };
  });

  return {
    rules,
    isReady: raw.is_ready,
    loadError: raw.load_error ?? null,
    lastUpdatedAtUtc: raw.last_updated_at_utc ?? null,
  };
}

export async function listSavedPortForwards(): Promise<SavedPortForwardsSnapshot> {
  ensureTauri();
  const { invoke } = await import('@tauri-apps/api/core');
  const raw = await invoke<any>('list_saved_port_forwards');
  return parseNativeSnapshot(raw);
}

export async function reloadSavedPortForwards(): Promise<SavedPortForwardsSnapshot> {
  ensureTauri();
  const { invoke } = await import('@tauri-apps/api/core');
  const raw = await invoke<any>('reload_saved_port_forwards');
  return parseNativeSnapshot(raw);
}

export async function savePortForwardDefinition(
  definition: SavedPortForwardDefinition
): Promise<SavedPortForwardDefinition> {
  ensureTauri();
  if (!definition || typeof definition !== 'object' || Array.isArray(definition)) {
    throw new Error('保存配置参数无效');
  }
  if (definition.forwardType !== 'local' && definition.forwardType !== 'dynamic' && definition.forwardType !== 'remote') {
    throw new Error(`仅支持 local、dynamic 或 remote 转发类型，收到: ${String(definition.forwardType)}`);
  }
  if (!Number.isSafeInteger(definition.localPort) || definition.localPort < 1024 || definition.localPort > 65535) {
    throw new Error(`监听端口必须在 1024 到 65535 之间，收到: ${definition.localPort}`);
  }
  if (typeof definition.remoteTarget !== 'string') {
    throw new Error('远端目标必须是字符串');
  }
  if (definition.forwardType === 'local') {
    if (definition.remoteTarget.trim().length === 0) {
      throw new Error('远端目标不能为空');
    }
    if (definition.remoteTarget.length > 256) {
      throw new Error('远端目标超出最大字符长度限制');
    }
  } else if (definition.forwardType === 'dynamic') {
    if (definition.remoteTarget !== '') {
      throw new Error('动态 (SOCKS5) 转发的远端目标必须为空');
    }
  } else if (!isRemoteLoopbackTarget(definition.remoteTarget)) {
    throw new Error('远程 (Remote) 转发的本地目标必须是 127.0.0.1:<1..65535>');
  }
  if (typeof definition.description !== 'string') {
    throw new Error('描述必须是字符串');
  }
  if (definition.description.length > 512) {
    throw new Error('描述超出最大字符长度限制');
  }
  if (typeof definition.id !== 'string') {
    throw new Error('定义 ID 必须是字符串');
  }
  if (definition.id.length > 128) {
    throw new Error('定义 ID 超出长度限制');
  }
  if (!definition.owner || typeof definition.owner !== 'object' || Array.isArray(definition.owner)) {
    throw new Error('必须明确指定所有者');
  }

  let nativeOwner: NativePortForwardOwner;
  if (definition.owner.kind === 'reservation') {
    if ('hostId' in definition.owner || 'host_id' in (definition.owner as any)) {
      throw new Error('端口保留配置不能包含主机标识');
    }
    nativeOwner = { kind: 'reservation' };
  } else if (definition.owner.kind === 'host') {
    const rawHostId = definition.owner.hostId;
    if (typeof rawHostId !== 'string' || rawHostId.trim().length === 0) {
      throw new Error('主机端口转发必须提供非空 hostId');
    }
    if (rawHostId.length > 128) {
      throw new Error('主机标识超出最大字符长度限制');
    }
    if (/[\s\x00-\x1f]/.test(rawHostId)) {
      throw new Error('主机标识不能包含空白或控制字符');
    }
    nativeOwner = { kind: 'host', host_id: rawHostId.trim() };
  } else {
    throw new Error('无效的所有者类型');
  }

  if (
    (definition.forwardType === 'dynamic' || definition.forwardType === 'remote') &&
    nativeOwner.kind !== 'host'
  ) {
    throw new Error('动态/远程转发必须绑定 SSH 主机');
  }

  const normalizedRemoteTarget =
    definition.forwardType === 'dynamic' ? '' : definition.remoteTarget.trim();

  // Configuration fields ONLY; never spread runtime/session/credential fields!
  const nativePayload = {
    id: definition.id.trim(),
    owner: nativeOwner,
    forward_type: definition.forwardType,
    local_port: definition.localPort,
    remote_target: normalizedRemoteTarget,
    description: definition.description.trim(),
  };

  const { invoke } = await import('@tauri-apps/api/core');
  const savedRaw = await invoke<any>('save_port_forward_definition', {
    definition: nativePayload,
  });

  const savedDef = parseNativeDefinition(savedRaw);

  // Validate response matches requested configuration and owner
  if (!savedDef.id || savedDef.id.trim().length === 0) {
    throw new Error('保存响应未返回非空规则 ID');
  }
  if (definition.id.trim().length > 0 && savedDef.id !== definition.id.trim()) {
    throw new Error(`保存响应 ID '${savedDef.id}' 与请求 ID '${definition.id.trim()}' 不匹配`);
  }
  if (savedDef.localPort !== definition.localPort) {
    throw new Error(`保存响应本地端口 '${savedDef.localPort}' 与请求 '${definition.localPort}' 不匹配`);
  }
  if (savedDef.remoteTarget !== normalizedRemoteTarget) {
    throw new Error(`保存响应远端目标 '${savedDef.remoteTarget}' 与请求 '${normalizedRemoteTarget}' 不匹配`);
  }
  if (savedDef.description !== definition.description.trim()) {
    throw new Error(`保存响应描述 '${savedDef.description}' 与请求 '${definition.description.trim()}' 不匹配`);
  }
  if (savedDef.forwardType !== definition.forwardType) {
    throw new Error(`保存响应转发类型 '${savedDef.forwardType}' 与请求 '${definition.forwardType}' 不匹配`);
  }
  if (savedDef.owner.kind !== definition.owner.kind) {
    throw new Error('保存响应所有者类型与请求不匹配');
  }
  if (savedDef.owner.kind === 'host') {
    if (savedDef.owner.hostId !== (definition.owner as { hostId: string }).hostId.trim()) {
      throw new Error('保存响应主机 ID 与请求不匹配');
    }
  }

  return savedDef;
}

export async function startSavedPortForward(
  req: StartSavedPortForwardRequest,
  definition: SavedPortForwardDefinition
): Promise<SavedPortForwardRuntime> {
  ensureTauri();
  if (!req || typeof req !== 'object' || Array.isArray(req)) {
    throw new Error('启动请求参数无效');
  }
  const trimmedRuleId = (req.ruleId ?? '').trim();
  if (trimmedRuleId.length === 0 || trimmedRuleId !== definition.id) {
    throw new Error('启动请求必须包含与配置匹配的非空 ruleId');
  }

  let nativeReq: {
    rule_id: string;
    session_id: string | null;
    session_generation: number | null;
  };

  if (definition.owner.kind === 'reservation') {
    if (definition.forwardType !== 'local') {
      throw new Error('动态/远程转发必须绑定 SSH 主机，不能作为本地预留启动');
    }
    if (req.sessionId !== null && req.sessionId !== undefined) {
      throw new Error('端口保留启动不能指定 sessionId');
    }
    if (req.sessionGeneration !== null && req.sessionGeneration !== undefined) {
      throw new Error('端口保留启动不能指定 sessionGeneration');
    }
    nativeReq = {
      rule_id: trimmedRuleId,
      session_id: null,
      session_generation: null,
    };
  } else if (definition.owner.kind === 'host') {
    if (typeof req.sessionId !== 'string') {
      throw new Error('主机端口转发启动必须提供有效 sessionId 字符串');
    }
    const trimmedSid = req.sessionId.trim();
    if (trimmedSid.length === 0) {
      throw new Error('主机端口转发启动必须提供有效 sessionId');
    }
    if (
      typeof req.sessionGeneration !== 'number' ||
      !Number.isSafeInteger(req.sessionGeneration) ||
      req.sessionGeneration <= 0
    ) {
      throw new Error('主机端口转发启动必须提供大于 0 的 safe integer sessionGeneration');
    }
    nativeReq = {
      rule_id: trimmedRuleId,
      session_id: trimmedSid,
      session_generation: req.sessionGeneration,
    };
  } else {
    throw new Error('未知的所有者类型');
  }

  const { invoke } = await import('@tauri-apps/api/core');
  const rawRule = await invoke<any>('start_saved_port_forward', { req: nativeReq });
  const runtime = parseNativeRuntime(rawRule, definition);
  if (!runtime) {
    throw new Error('启动操作未返回有效的运行态数据');
  }

  // Validate start response against requested session and generation
  if (runtime.id !== definition.id) {
    throw new Error(`启动响应 ID '${runtime.id}' 与规则定义 ID '${definition.id}' 不匹配`);
  }
  if (runtime.localPort !== definition.localPort) {
    throw new Error(`启动响应本地端口 '${runtime.localPort}' 与规则定义 '${definition.localPort}' 不匹配`);
  }
  if (runtime.remoteTarget !== definition.remoteTarget) {
    throw new Error(`启动响应远端目标 '${runtime.remoteTarget}' 与规则定义 '${definition.remoteTarget}' 不匹配`);
  }
  if (runtime.description !== definition.description) {
    throw new Error(`启动响应描述 '${runtime.description}' 与规则定义 '${definition.description}' 不匹配`);
  }
  if (runtime.forwardType !== definition.forwardType) {
    throw new Error(`启动响应转发类型 '${runtime.forwardType}' 与规则定义不匹配`);
  }
  if (definition.owner.kind === 'host') {
    if (runtime.sessionId !== nativeReq.session_id || runtime.sessionGeneration !== nativeReq.session_generation) {
      throw new Error('启动响应会话或代次与请求不匹配');
    }
    if (!runtime.isTunnel) {
      throw new Error('主机端口转发启动响应必须为 tunnel 转发模式');
    }
  } else {
    if (runtime.sessionId !== '' || runtime.sessionGeneration !== 0 || runtime.isTunnel !== false) {
      throw new Error('端口保留启动响应必须为无会话非 tunnel 模式');
    }
  }

  return runtime;
}

export async function stopSavedPortForward(ruleId: string): Promise<boolean> {
  ensureTauri();
  if (typeof ruleId !== 'string') {
    throw new Error('停止规则必须提供非空 ruleId 字符串');
  }
  const trimmedId = ruleId.trim();
  if (trimmedId.length === 0 || trimmedId.length > 128) {
    throw new Error('停止规则必须提供非空且合法的 ruleId');
  }
  const { invoke } = await import('@tauri-apps/api/core');
  const res = await invoke<any>('stop_saved_port_forward', { ruleId: trimmedId });
  if (typeof res !== 'boolean') {
    throw new Error('停止规则响应必须为布尔值');
  }
  return res;
}

export async function deleteSavedPortForward(ruleId: string): Promise<boolean> {
  ensureTauri();
  if (typeof ruleId !== 'string') {
    throw new Error('删除规则必须提供非空 ruleId 字符串');
  }
  const trimmedId = ruleId.trim();
  if (trimmedId.length === 0 || trimmedId.length > 128) {
    throw new Error('删除规则必须提供非空且合法的 ruleId');
  }
  const { invoke } = await import('@tauri-apps/api/core');
  const res = await invoke<any>('delete_saved_port_forward', { ruleId: trimmedId });
  if (typeof res !== 'boolean') {
    throw new Error('删除规则响应必须为布尔值');
  }
  return res;
}
