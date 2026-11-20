import type { WorkspaceLayout } from './tauriClient';

/**
 * Persisted workspace panel bounds and defaults.
 *
 * Must strictly mirror native constants in `src-tauri/src/settings/layout.rs`:
 * - HOST: 200..560 (default 260)
 * - AI: 280..720 (default 380)
 * - SFTP: 140..720 (default 240)
 */
export const HOST_PANEL_MIN_WIDTH = 200;
export const HOST_PANEL_MAX_WIDTH = 560;
export const DEFAULT_HOST_PANEL_WIDTH = 260;

export const AI_PANEL_MIN_WIDTH = 280;
export const AI_PANEL_MAX_WIDTH = 720;
export const DEFAULT_AI_PANEL_WIDTH = 380;

export const SFTP_PANEL_MIN_HEIGHT = 140;
export const SFTP_PANEL_MAX_HEIGHT = 720;
export const DEFAULT_SFTP_PANEL_HEIGHT = 240;

/** Minimum dimensions reserved for terminal content on constrained viewports. */
export const MIN_TERMINAL_WIDTH = 280;
export const MIN_TERMINAL_HEIGHT = 220;
export const SIDEBAR_NAV_WIDTH = 48;
export const RESIZE_HANDLE_THICKNESS = 5;

/**
 * Validates and clamps a size value to [min, max], falling back to fallback if non-finite/NaN.
 * Rounds fractional values to nearest integer.
 */
export function clampDimension(
  val: unknown,
  min: number,
  max: number,
  fallback: number
): number {
  if (val === null || val === undefined) return fallback;
  const num = typeof val === 'number' ? val : Number(val);
  if (!Number.isFinite(num) || Number.isNaN(num)) return fallback;
  const rounded = Math.round(num);
  return Math.max(min, Math.min(max, rounded));
}

export function validateHostWidth(val: unknown): number {
  return clampDimension(val, HOST_PANEL_MIN_WIDTH, HOST_PANEL_MAX_WIDTH, DEFAULT_HOST_PANEL_WIDTH);
}

export function validateAiWidth(val: unknown): number {
  return clampDimension(val, AI_PANEL_MIN_WIDTH, AI_PANEL_MAX_WIDTH, DEFAULT_AI_PANEL_WIDTH);
}

export function validateSftpHeight(val: unknown): number {
  return clampDimension(val, SFTP_PANEL_MIN_HEIGHT, SFTP_PANEL_MAX_HEIGHT, DEFAULT_SFTP_PANEL_HEIGHT);
}

/**
 * Compares two WorkspaceLayout snapshots for deep value equality to avoid
 * redundant IPC writes and circular effect loops.
 */
export function isLayoutEqual(
  a: WorkspaceLayout,
  b: WorkspaceLayout | null | undefined
): boolean {
  if (!b) return false;
  if (a.hostPanelVisible !== b.hostPanelVisible) return false;
  if (a.sftpPanelVisible !== b.sftpPanelVisible) return false;
  if (a.aiPanelVisible !== b.aiPanelVisible) return false;
  if (a.demoLogVisible !== b.demoLogVisible) return false;
  if (a.hostPanelWidth !== b.hostPanelWidth) return false;
  if (a.aiPanelWidth !== b.aiPanelWidth) return false;
  if (a.sftpPanelHeight !== b.sftpPanelHeight) return false;
  if (a.activeHostId !== b.activeHostId) return false;

  if (a.openHostIds.length !== b.openHostIds.length) return false;
  for (let i = 0; i < a.openHostIds.length; i += 1) {
    if (a.openHostIds[i] !== b.openHostIds[i]) return false;
  }

  const aKeys = Object.keys(a.sftpLastPaths);
  const bKeys = Object.keys(b.sftpLastPaths);
  if (aKeys.length !== bKeys.length) return false;
  for (const k of aKeys) {
    if (a.sftpLastPaths[k] !== b.sftpLastPaths[k]) return false;
  }

  return true;
}

export interface EffectiveSizeOptions {
  containerWidth: number;
  containerHeight: number;
  isHostVisible: boolean;
  isAiVisible: boolean;
  isSftpVisible: boolean;
  preferredHostWidth: number;
  preferredAiWidth: number;
  preferredSftpHeight: number;
}

export interface EffectiveSizes {
  effectiveHostWidth: number;
  effectiveAiWidth: number;
  effectiveSftpHeight: number;
}

export const TOPBAR_HEIGHT = 40;
export const TAB_STRIP_HEIGHT = 0;
export const TAB_SUBBAR_HEIGHT = 0;
export const BANNER_HEIGHT = 32;

/**
 * Calculates displayed panel dimensions on constrained viewports while preserving
 * user preferred dimensions intact in saved state.
 *
 * Ensures the center terminal retains required minimum space (280px width, 220px height)
 * without generating permanent overflow or clobbering stored preferences.
 */
export function computeEffectiveSizes(options: EffectiveSizeOptions): EffectiveSizes {
  const {
    containerWidth,
    containerHeight,
    isHostVisible,
    isAiVisible,
    isSftpVisible,
    preferredHostWidth,
    preferredAiWidth,
    preferredSftpHeight,
  } = options;

  let effectiveHostWidth = validateHostWidth(preferredHostWidth);
  let effectiveAiWidth = validateAiWidth(preferredAiWidth);
  let effectiveSftpHeight = validateSftpHeight(preferredSftpHeight);

  // If container geometry is unmeasured (e.g. 0 in jsdom without layout mocks),
  // preserve preferred dimensions.
  if (containerWidth > 0) {
    let handlesWidth = 0;
    if (isHostVisible) handlesWidth += RESIZE_HANDLE_THICKNESS;
    if (isAiVisible) handlesWidth += RESIZE_HANDLE_THICKNESS;

    const availableForPanels = Math.max(0, containerWidth - SIDEBAR_NAV_WIDTH - MIN_TERMINAL_WIDTH - handlesWidth);

    if (isHostVisible && isAiVisible) {
      const totalPreferred = effectiveHostWidth + effectiveAiWidth;
      if (totalPreferred > availableForPanels) {
        if (availableForPanels <= 0) {
          effectiveHostWidth = 0;
          effectiveAiWidth = 0;
        } else {
          const ratio = availableForPanels / totalPreferred;
          effectiveHostWidth = Math.max(0, Math.floor(effectiveHostWidth * ratio));
          effectiveAiWidth = Math.max(0, availableForPanels - effectiveHostWidth);
        }
      }
    } else if (isHostVisible) {
      if (effectiveHostWidth > availableForPanels) {
        effectiveHostWidth = Math.max(0, availableForPanels);
      }
    } else if (isAiVisible) {
      if (effectiveAiWidth > availableForPanels) {
        effectiveAiWidth = Math.max(0, availableForPanels);
      }
    }
  }

  if (containerHeight > 0 && isSftpVisible) {
    const availableForSftp = Math.max(0, containerHeight - MIN_TERMINAL_HEIGHT - RESIZE_HANDLE_THICKNESS);
    if (effectiveSftpHeight > availableForSftp) {
      effectiveSftpHeight = Math.max(0, availableForSftp);
    }
  }

  return {
    effectiveHostWidth,
    effectiveAiWidth,
    effectiveSftpHeight,
  };
}
