import type { HostItem, SessionInfo, HostLifecycleSummary, HostLifecycleKind } from '../types/workspace';
import { sanitizeLifecycleReason } from './tauriClient';

interface ConnectionMode {
  isIsolatedTrial: boolean;
  isLoadingRuntimeProfile: boolean;
  profileLoadError: string | null;
  memoryOnlyCredentials: boolean;
  sshAgentSupported: boolean;
}

export function getAgentBlock(mode: ConnectionMode): string | null {
  if (mode.isLoadingRuntimeProfile) return 'SSH Agent 状态正在检测中，暂不可用';
  if (mode.profileLoadError) return `SSH Agent 运行时状态读取失败（${mode.profileLoadError}），暂不可用`;
  if (mode.isIsolatedTrial || mode.memoryOnlyCredentials) return '独立试验会话与内存凭据模式下不支持使用 SSH Agent';
  if (mode.sshAgentSupported !== true) return '当前系统构建不支持 SSH Agent 认证';
  return null;
}

/** The editor and restored tabs must agree before any existing session is closed. */
export function getConnectionBlock(
  host: Pick<HostItem, 'protocol' | 'authMethod' | 'isDemo'>,
  mode: ConnectionMode
): string | null {
  if (host.protocol === 'SSH' && !host.isDemo && host.authMethod === 'agent') return getAgentBlock(mode);
  if (host.protocol !== 'TIL' && host.protocol !== 'Serial') return null;
  if (mode.isIsolatedTrial) return '隔离试用模式下无法打开本地终端或串口设备。请切换到常规模式后再连接。';
  if (mode.isLoadingRuntimeProfile) return '正在确认运行模式，请稍候。';
  if (mode.profileLoadError) return '无法确认运行模式，请重试后再连接。';
  return null;
}

export interface ReasonPresentation {
  raw: string;
  sanitized: string;
  userMessage: string;
  badgeLabel: string;
  heading: string;
  technicalDetail: string | null;
  tooltip: string;
}

/**
 * Normalizes and formats abnormal disconnect reasons into short understandable Chinese text
 * with safe bounded technical-detail disclosure, avoiding raw internal code messages as the main text.
 */
export function describeDisconnectReason(rawReason: string | null | undefined): ReasonPresentation {
  const sanitized = sanitizeLifecycleReason(rawReason);
  if (!sanitized) {
    return {
      raw: rawReason ?? '',
      sanitized: '',
      userMessage: '终端连接已断开',
      badgeLabel: '已断开',
      heading: '终端连接已断开',
      technicalDetail: null,
      tooltip: '终端连接已断开',
    };
  }

  const lower = sanitized.toLowerCase();

  if (lower.includes('channel_stream_ended')) {
    return {
      raw: rawReason ?? '',
      sanitized,
      userMessage: '通道数据流中断',
      badgeLabel: '通道流中断',
      heading: '终端异常断开：通道数据流中断',
      technicalDetail: sanitized,
      tooltip: `终端异常断开：通道数据流中断 (${sanitized})`,
    };
  }

  if (lower.includes('connection reset by peer') || lower.includes('reset by peer') || lower.includes('econnreset')) {
    return {
      raw: rawReason ?? '',
      sanitized,
      userMessage: '连接被对端重置',
      badgeLabel: '连接重置',
      heading: '终端异常断开：连接被对端重置',
      technicalDetail: sanitized,
      tooltip: `终端异常断开：连接被对端重置 (${sanitized})`,
    };
  }

  if (lower.includes('broken pipe')) {
    return {
      raw: rawReason ?? '',
      sanitized,
      userMessage: '通信管道破裂',
      badgeLabel: '管道破裂',
      heading: '终端异常断开：通信管道破裂',
      technicalDetail: sanitized,
      tooltip: `终端异常断开：通信管道破裂 (${sanitized})`,
    };
  }

  if (lower.includes('connection refused') || lower.includes('econnrefused')) {
    return {
      raw: rawReason ?? '',
      sanitized,
      userMessage: '连接被远程主机拒绝',
      badgeLabel: '连接被拒',
      heading: '终端异常断开：连接被远程主机拒绝',
      technicalDetail: sanitized,
      tooltip: `终端异常断开：连接被拒绝 (${sanitized})`,
    };
  }

  if (lower === 'keepalive_timeout') {
    return {
      raw: rawReason ?? '',
      sanitized,
      userMessage: '服务器长时间未响应，连接已断开',
      badgeLabel: '响应超时',
      heading: '终端连接已断开：服务器未响应',
      technicalDetail: sanitized,
      tooltip: `终端连接已断开：服务器未响应 (${sanitized})`,
    };
  }

  if (lower.includes('timed out') || lower.includes('timeout') || lower.includes('etimedout')) {
    return {
      raw: rawReason ?? '',
      sanitized,
      userMessage: '网络连接超时',
      badgeLabel: '连接超时',
      heading: '终端异常断开：网络连接超时',
      technicalDetail: sanitized,
      tooltip: `终端异常断开：网络连接超时 (${sanitized})`,
    };
  }

  if (lower.includes('network unreachable') || lower.includes('network is unreachable')) {
    return {
      raw: rawReason ?? '',
      sanitized,
      userMessage: '网络不可达',
      badgeLabel: '网络不可达',
      heading: '终端异常断开：网络不可达',
      technicalDetail: sanitized,
      tooltip: `终端异常断开：网络不可达 (${sanitized})`,
    };
  }

  if (lower.includes('host unreachable') || lower.includes('no route to host')) {
    return {
      raw: rawReason ?? '',
      sanitized,
      userMessage: '主机不可达',
      badgeLabel: '主机不可达',
      heading: '终端异常断开：目标主机不可达',
      technicalDetail: sanitized,
      tooltip: `终端异常断开：目标主机不可达 (${sanitized})`,
    };
  }

  if (lower.includes('channel closed') || lower.includes('channel unexpectedly closed')) {
    return {
      raw: rawReason ?? '',
      sanitized,
      userMessage: '远程通道非预期关闭',
      badgeLabel: '通道关闭',
      heading: '终端异常断开：远程通道非预期关闭',
      technicalDetail: sanitized,
      tooltip: `终端异常断开：远程通道已关闭 (${sanitized})`,
    };
  }

  // Unknown or arbitrary reason
  return {
    raw: rawReason ?? '',
    sanitized,
    userMessage: '连接异常断开',
    badgeLabel: '异常断开',
    heading: '终端异常断开：连接异常断开',
    technicalDetail: sanitized,
    tooltip: `终端异常断开：连接异常断开 (${sanitized})`,
  };
}

/**
 * Format connection error reason for display.
 */
export function describeConnectErrorReason(rawReason: string | null | undefined): ReasonPresentation {
  const sanitized = sanitizeLifecycleReason(rawReason);
  if (!sanitized) {
    return {
      raw: rawReason ?? '',
      sanitized: '',
      userMessage: '连接失败',
      badgeLabel: '连接失败',
      heading: '连接失败',
      technicalDetail: null,
      tooltip: '连接失败',
    };
  }

  const shortMsg = sanitized.length <= 24 ? sanitized : `${sanitized.slice(0, 24)}...`;
  return {
    raw: rawReason ?? '',
    sanitized,
    userMessage: shortMsg,
    badgeLabel: `连接失败: ${shortMsg}`,
    heading: `连接失败: ${shortMsg}`,
    technicalDetail: sanitized,
    tooltip: `连接失败：${sanitized}`,
  };
}

export function getAuthoritativeSession(
  hostId: string,
  sessions: Record<string, SessionInfo> | undefined
): SessionInfo | undefined {
  if (!sessions || !hostId) return undefined;
  const s = sessions[hostId];
  if (!s) return undefined;
  if (!s.hostId || s.hostId !== hostId) return undefined;
  return s;
}

export function getSessionStatus(
  hostId: string,
  sessions: Record<string, SessionInfo> | undefined,
  pendingHosts: Record<string, 'connecting' | 'closing'> | undefined
): 'connected' | 'connecting' | 'error' | 'disconnected' | 'idle' {
  const s = getAuthoritativeSession(hostId, sessions);
  if (s) {
    if (pendingHosts?.[hostId] === 'closing' && s.status === 'connected') return 'connecting';
    if (s.status === 'disconnecting') return 'connecting';
    return s.status;
  }
  return pendingHosts?.[hostId] === 'connecting' ? 'connecting' : 'idle';
}

export function getSessionStatusLabel(status: string): string {
  switch (status) {
    case 'connected': return '已连接';
    case 'connecting': return '连接中...';
    case 'error': return '连接失败 (需要凭据)';
    case 'disconnected': return '已断开';
    case 'idle': return '未连接';
    default: return '本地仿真';
  }
}

export function getEffectiveLifecycleSummary(
  hostId: string,
  sessions: Record<string, SessionInfo> | undefined,
  lifecycles: Record<string, HostLifecycleSummary> | undefined,
  pendingHosts: Record<string, 'connecting' | 'closing'> | undefined
): HostLifecycleSummary | null {
  const raw = lifecycles?.[hostId];
  if (!raw) return null;
  if (raw.hostId && raw.hostId !== hostId) return null;

  const s = getAuthoritativeSession(hostId, sessions);
  const status = getSessionStatus(hostId, sessions, pendingHosts);

  if (!s) {
    if (
      raw.kind === 'connected' ||
      raw.kind === 'connecting' ||
      raw.state === 'connected' ||
      raw.state === 'connecting'
    ) {
      return null;
    }

    const isPreSessionError =
      Boolean(raw.hostId && raw.hostId === hostId) &&
      raw.sessionId === '' &&
      raw.generation === 0 &&
      raw.sequence === 0 &&
      raw.state === 'error' &&
      raw.kind === 'error';

    if (isPreSessionError) {
      return raw;
    }

    return null;
  }

  if (raw.sessionId && s.sessionId && raw.sessionId !== s.sessionId) {
    return null;
  }

  if (raw.generation > s.generation) {
    return null;
  }

  if (status === 'error') {
    const isErrorSummary = raw.kind === 'error' || raw.state === 'error';
    const isCurrentGen = !s || raw.generation === s.generation;
    if (!isErrorSummary || !isCurrentGen) {
      return null;
    }
    return raw;
  }

  if (status === 'connected' || status === 'connecting') {
    const isFinalOrError =
      raw.kind === 'clean_exit' ||
      raw.kind === 'nonzero_exit' ||
      raw.kind === 'eof' ||
      raw.kind === 'abnormal_disconnect' ||
      raw.kind === 'disconnected' ||
      raw.kind === 'error' ||
      raw.state === 'exit' ||
      raw.state === 'eof' ||
      raw.state === 'disconnected' ||
      raw.state === 'error';

    if (isFinalOrError) {
      return null;
    }

    if (s && raw.generation < s.generation) {
      return null;
    }

    return raw;
  }

  if (status === 'disconnected') {
    const isConnectedOrConnecting =
      raw.kind === 'connected' ||
      raw.kind === 'connecting' ||
      raw.state === 'connected' ||
      raw.state === 'connecting';

    if (isConnectedOrConnecting) {
      return null;
    }

    if (s && raw.generation < s.generation - 1) {
      return null;
    }

    return raw;
  }

  if (status === 'idle') {
    return null;
  }

  return raw;
}

export interface HostDisplayState {
  status: 'connected' | 'connecting' | 'error' | 'disconnected' | 'idle';
  summary: HostLifecycleSummary | null;
  kind: HostLifecycleKind | 'idle';
  isBenign: boolean;
  tooltip: string;
  tabBadgeLabel: string | null;
  subbarLabel: string;
  isConnected: boolean;
  isEof: boolean;
  isIdle: boolean;
  managerDotClass: string;
  managerDotTitle: string;
}

export function getHostDisplayState(
  hostId: string,
  sessions: Record<string, SessionInfo> | undefined,
  lifecycles: Record<string, HostLifecycleSummary> | undefined,
  pendingHosts: Record<string, 'connecting' | 'closing'> | undefined,
  hostItem?: HostItem | null
): HostDisplayState {
  const s = getAuthoritativeSession(hostId, sessions);
  const status = getSessionStatus(hostId, sessions, pendingHosts);
  const summary = getEffectiveLifecycleSummary(hostId, sessions, lifecycles, pendingHosts);
  const isPendingClosing = pendingHosts?.[hostId] === 'closing' || s?.status === 'disconnecting';
  const isPendingConnecting = !isPendingClosing && (pendingHosts?.[hostId] === 'connecting' || status === 'connecting');
  const sessionErr = s?.errorMessage;
  const sanitizedSessionErr = sanitizeLifecycleReason(sessionErr);
  const isDemoHost = Boolean(hostItem?.isDemo || s?.isDemo);

  const isConnecting = isPendingClosing || isPendingConnecting;

  const kind: HostLifecycleKind | 'idle' = isConnecting
    ? 'connecting'
    : summary && summary.kind !== 'connecting'
      ? summary.kind
      : status === 'disconnected' && sanitizedSessionErr
        ? 'abnormal_disconnect'
        : status;

  const isBenign = isConnecting
    ? true
    : summary && summary.kind !== 'connecting'
      ? summary.isBenign
      : status === 'disconnected' && sanitizedSessionErr
        ? false
        : (status === 'connected' || status === 'disconnected' || status === 'idle');

  const errReason = summary?.errorMessage || sanitizedSessionErr;
  const disconnectDesc = (kind === 'abnormal_disconnect' || (status === 'disconnected' && Boolean(errReason)))
    ? describeDisconnectReason(errReason)
    : null;
  const connectErrDesc = (kind === 'error' || status === 'error')
    ? describeConnectErrorReason(errReason)
    : null;

  const tooltip = isPendingClosing
    ? '正在断开连接...'
    : isPendingConnecting
      ? '连接中...'
      : disconnectDesc
        ? disconnectDesc.tooltip
        : connectErrDesc
          ? connectErrDesc.tooltip
          : summary && summary.kind !== 'connecting'
            ? summary.tooltip
            : status === 'idle'
              ? '状态: 未连接'
              : `状态: ${getSessionStatusLabel(status)}`;

  const effectiveLabel = isPendingClosing
    ? '断开中...'
    : isPendingConnecting
      ? '连接中...'
      : disconnectDesc
        ? `异常断开: ${disconnectDesc.badgeLabel}`
        : connectErrDesc
          ? connectErrDesc.badgeLabel
          : summary && summary.kind !== 'connecting'
            ? summary.label
            : null;

  const tabBadgeLabel = effectiveLabel;
  const subbarLabel = effectiveLabel ?? getSessionStatusLabel(status);

  const isConnected = kind === 'connected';
  const isEof = kind === 'eof';
  const isIdle = kind === 'idle';

  let managerDotClass = 'idle';
  let managerDotTitle = '未连接';

  if (isPendingClosing) {
    managerDotClass = 'connecting';
    managerDotTitle = '断开中...';
  } else if (isPendingConnecting) {
    managerDotClass = 'connecting';
    managerDotTitle = '连接中...';
  } else if (isConnected) {
    managerDotClass = 'connected';
    managerDotTitle = isDemoHost ? '已连接 (演示)' : '已连接';
  } else if (kind === 'clean_exit') {
    managerDotClass = 'clean-exit';
    managerDotTitle = summary?.label || '正常退出 (0)';
  } else if (kind === 'nonzero_exit') {
    managerDotClass = 'nonzero-exit';
    managerDotTitle = summary?.label || '异常退出';
  } else if (kind === 'eof') {
    managerDotClass = 'eof';
    managerDotTitle = summary?.label || 'EOF 结束';
  } else if (kind === 'abnormal_disconnect') {
    managerDotClass = 'abnormal-disconnect';
    managerDotTitle = disconnectDesc?.tooltip || '终端异常断开';
  } else if (kind === 'error') {
    managerDotClass = 'error';
    managerDotTitle = connectErrDesc?.tooltip || '连接失败';
  } else if (status === 'disconnected') {
    managerDotClass = 'idle';
    managerDotTitle = '已断开';
  } else {
    managerDotClass = 'idle';
    managerDotTitle = '未连接';
  }

  return {
    status,
    summary,
    kind,
    isBenign,
    tooltip,
    tabBadgeLabel,
    subbarLabel,
    isConnected,
    isEof,
    isIdle,
    managerDotClass,
    managerDotTitle,
  };
}
