import type { HostItem, SessionInfo } from '../types/workspace';
import { canonicalizeRemotePath } from './tauriClient';

export const AUTO_REFRESH_INTERVAL_MS = 5000;

export interface AutoRefreshOrigin {
  hostId: string;
  sessionId: string;
  generation: number;
  confirmedPath: string;
}

/**
 * Determines whether auto-refresh can be initiated.
 * Auto-refresh requires:
 * 1. Valid connected session on a non-demo host
 * 2. No pending read in flight
 * 3. A confirmed, non-empty previously loaded path with valid canonical format
 */
export function isAutoRefreshEligible(params: {
  isConnected: boolean;
  isReadPending: boolean;
  lastLoadedPath: string | null | undefined;
}): boolean {
  if (!params.isConnected || params.isReadPending || !params.lastLoadedPath) {
    return false;
  }
  const canonical = canonicalizeRemotePath(params.lastLoadedPath.trim());
  return Boolean(canonical);
}

/**
 * Checks whether the current view and binding still match the origin captured when
 * auto-refresh was enabled. Any host/session/generation change, disconnect, demo transition,
 * or path edit invalidates the origin.
 *
 * Path comparison uses existing canonical semantics: accepted repeated slashes and '.'
 * segments from manual load canonicalize to the confirmed path and remain valid, while
 * any actual path edit or directory traversal invalidates the origin.
 */
export function matchesAutoRefreshOrigin(
  origin: AutoRefreshOrigin | null,
  activeHost?: HostItem | null,
  activeSession?: SessionInfo | null,
  currentLoadedPath?: string | null,
  currentInputPath?: string | null
): boolean {
  if (!origin) return false;
  if (!activeHost || !activeSession) return false;
  if (activeHost.isDemo || activeSession.isDemo) return false;
  if (activeSession.status !== 'connected') return false;
  if (activeSession.hostId !== activeHost.id) return false;
  if (activeHost.id !== origin.hostId) return false;
  if (activeSession.sessionId !== origin.sessionId) return false;
  if (activeSession.generation !== origin.generation) return false;

  if (typeof currentLoadedPath !== 'string') return false;
  const canonicalLoaded = canonicalizeRemotePath(currentLoadedPath.trim());
  if (!canonicalLoaded || canonicalLoaded !== origin.confirmedPath) return false;

  if (currentInputPath !== undefined && currentInputPath !== null) {
    if (typeof currentInputPath !== 'string') return false;
    const canonicalInput = canonicalizeRemotePath(currentInputPath.trim());
    if (!canonicalInput || canonicalInput !== origin.confirmedPath) {
      return false;
    }
  }
  return true;
}

/**
 * Returns the human-readable snapshot mode tag label.
 */
export function formatAutoRefreshModeTag(params: {
  isAutoRefresh: boolean;
  isSuspendedByVisibility: boolean;
}): string {
  if (!params.isAutoRefresh) {
    return '快照模式 · 手动刷新';
  }
  if (params.isSuspendedByVisibility) {
    return '快照模式 · 自动刷新已挂起';
  }
  return '快照模式 · 自动刷新（5秒）';
}
