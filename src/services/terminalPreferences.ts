/**
 * Terminal Preferences Domain Helper.
 *
 * Provides bounded validation, normalization, and defaults for terminal font
 * size and scrollback history lines across workspace startup, settings modal,
 * and live terminal adapters.
 *
 * Bounds align strictly with native SettingsStore limits:
 * - font size: integer 10..32 (default 13)
 * - scrollback lines: integer 100..50000 (default 1000)
 */

export interface TerminalPreferences {
  fontSize: number;
  scrollback: number;
}

export const DEFAULT_TERMINAL_FONT_SIZE = 13;
export const DEFAULT_TERMINAL_SCROLLBACK = 1000;

export const TERMINAL_FONT_SIZE_BOUNDS = {
  min: 10,
  max: 32,
} as const;

export const TERMINAL_SCROLLBACK_BOUNDS = {
  min: 100,
  max: 50000,
} as const;

export const DEFAULT_TERMINAL_PREFERENCES: Readonly<TerminalPreferences> = Object.freeze({
  fontSize: DEFAULT_TERMINAL_FONT_SIZE,
  scrollback: DEFAULT_TERMINAL_SCROLLBACK,
});

/**
 * Validates a candidate font size value against native bounds (10..32).
 * Non-finite numbers or values outside bounds fall back to the safe fallback.
 */
export function validateTerminalFontSize(
  candidate: unknown,
  fallback: number = DEFAULT_TERMINAL_FONT_SIZE
): number {
  if (typeof candidate !== 'number' || !Number.isFinite(candidate)) {
    return fallback;
  }
  const rounded = Math.round(candidate);
  if (rounded < TERMINAL_FONT_SIZE_BOUNDS.min || rounded > TERMINAL_FONT_SIZE_BOUNDS.max) {
    return fallback;
  }
  return rounded;
}

/**
 * Validates a candidate scrollback lines value against native bounds (100..50000).
 * Non-finite numbers or values outside bounds fall back to the safe fallback.
 */
export function validateTerminalScrollback(
  candidate: unknown,
  fallback: number = DEFAULT_TERMINAL_SCROLLBACK
): number {
  if (typeof candidate !== 'number' || !Number.isFinite(candidate)) {
    return fallback;
  }
  const rounded = Math.round(candidate);
  if (rounded < TERMINAL_SCROLLBACK_BOUNDS.min || rounded > TERMINAL_SCROLLBACK_BOUNDS.max) {
    return fallback;
  }
  return rounded;
}

/**
 * Resolves acknowledged or candidate preferences from AppSettings or partial preferences,
 * ensuring all fields satisfy integer bounds and fall back to acknowledged/default state.
 */
export function resolveTerminalPreferences(
  raw?:
    | Partial<TerminalPreferences>
    | { terminalFontSize?: number; terminalScrollbackLines?: number }
    | null,
  fallback: TerminalPreferences = DEFAULT_TERMINAL_PREFERENCES
): TerminalPreferences {
  if (!raw || typeof raw !== 'object') {
    return { ...fallback };
  }

  const rawObj = raw as Record<string, unknown>;
  const fontCandidate =
    rawObj.fontSize !== undefined
      ? rawObj.fontSize
      : rawObj.terminalFontSize !== undefined
        ? rawObj.terminalFontSize
        : undefined;

  const scrollCandidate =
    rawObj.scrollback !== undefined
      ? rawObj.scrollback
      : rawObj.terminalScrollbackLines !== undefined
        ? rawObj.terminalScrollbackLines
        : undefined;

  return {
    fontSize: validateTerminalFontSize(fontCandidate, fallback.fontSize),
    scrollback: validateTerminalScrollback(scrollCandidate, fallback.scrollback),
  };
}
