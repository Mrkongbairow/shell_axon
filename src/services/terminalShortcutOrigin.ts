/** Surfaces whose keystrokes must reach the terminal, not the workspace chrome. */
export const TERMINAL_ORIGIN_SELECTOR =
  '.xterm-host-container, .xterm-session-layer, .xterm-helper-textarea, .xterm-mock-screen, .terminal-inline-input';

export function isTerminalElement(node: unknown): boolean {
  if (node instanceof Element) {
    return Boolean(node.closest(TERMINAL_ORIGIN_SELECTOR));
  }
  if (
    typeof node === 'object' &&
    node !== null &&
    'nodeType' in node &&
    (node as Node).nodeType === 1 &&
    typeof (node as Element).closest === 'function'
  ) {
    return Boolean((node as Element).closest(TERMINAL_ORIGIN_SELECTOR));
  }
  return false;
}

export function isTerminalOrigin(event: KeyboardEvent): boolean {
  if (typeof event.composedPath === 'function') {
    for (const node of event.composedPath()) {
      if (isTerminalElement(node)) {
        return true;
      }
    }
  }

  if (isTerminalElement(event.target)) {
    return true;
  }

  if (typeof document !== 'undefined' && isTerminalElement(document.activeElement)) {
    return true;
  }

  return false;
}

/** Ctrl/Cmd+Shift+P opens the local command palette. Ctrl+K stays the AI prompt. */
export function isCommandPaletteChord(event: KeyboardEvent): boolean {
  if (event.defaultPrevented) return false;
  if (event.isComposing || event.keyCode === 229 || event.key === 'Process') return false;
  if (event.altKey) return false;
  const key = event.key?.toLowerCase();
  return (event.ctrlKey || event.metaKey) && event.shiftKey && key === 'p';
}

export function shouldOpenCommandPalette(event: KeyboardEvent): boolean {
  return isCommandPaletteChord(event) && !isTerminalOrigin(event);
}
