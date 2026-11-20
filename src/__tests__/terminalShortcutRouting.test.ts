/**
 * D:\irain\shell_axon\src\__tests__\terminalShortcutRouting.test.ts
 *
 * Authoritative test suite for TopBar global shortcut routing and terminal origin guard.
 *
 * Scope and Synthetic Fidelity:
 * - These tests mount TopBar alongside realistic owned terminal DOM structures:
 *     1. Real-like xterm DOM hierarchy (.xterm-host-container > .xterm-session-layer > textarea.xterm-helper-textarea)
 *     2. Mock terminal screen (.xterm-mock-screen)
 *     3. Demo simulation inline input (.command-input-dock > input.terminal-inline-input)
 *     4. AI command prompt inside the terminal panel container (input[data-testid="input-ai-terminal-prompt"])
 * - Tests dispatch realistic, bubbling, cancelable KeyboardEvents from these focused surfaces to verify
 *   that unhandled terminal events do NOT bubble to the window level and falsely steal focus to the TopBar AI query input.
 * - HONEST DISCLAIMER: Synthetic DOM event dispatch verifies browser-level window shortcut routing and origin
 *   classification. It does NOT represent end-to-end PTY byte transmission or installed @xterm/xterm internal C0
 *   handling (in production, @xterm/xterm's Keyboard.ts/Terminal.ts cancel(event, true) stops normal Ctrl key bubbling).
 *   This test proves the application-level defense-in-depth guard for demo/mock/unhandled terminal events.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';
import TopBar from '../components/TopBar.svelte';

async function flushUi(rounds = 3) {
  for (let i = 0; i < rounds; i++) {
    await Promise.resolve();
    await tick();
  }
}

interface RealisticTerminalDom {
  container: HTMLDivElement;
  xtermHost: HTMLDivElement;
  xtermSessionLayer: HTMLDivElement;
  xtermHelperTextarea: HTMLTextAreaElement;
  xtermMockScreen: HTMLDivElement;
  demoInput: HTMLInputElement;
  aiPromptInsideTerminalPanel: HTMLInputElement;
}

function createRealisticTerminalDom(): RealisticTerminalDom {
  const container = document.createElement('div');
  container.className = 'terminal-panel';

  const pane = document.createElement('div');
  pane.className = 'terminal-pane';

  // 1. Real xterm container, session layer, helper textarea
  const xtermHost = document.createElement('div');
  xtermHost.className = 'xterm-host-container';

  const xtermSessionLayer = document.createElement('div');
  xtermSessionLayer.className = 'xterm-session-layer';

  const xtermHelperTextarea = document.createElement('textarea');
  xtermHelperTextarea.className = 'xterm-helper-textarea';
  xtermHelperTextarea.setAttribute('aria-label', 'Terminal input helper');
  xtermSessionLayer.appendChild(xtermHelperTextarea);
  xtermHost.appendChild(xtermSessionLayer);

  // 2. Mock screen (used in headless / test adapter)
  const xtermMockScreen = document.createElement('div');
  xtermMockScreen.className = 'xterm-mock-screen';
  xtermMockScreen.tabIndex = 0;
  xtermHost.appendChild(xtermMockScreen);

  pane.appendChild(xtermHost);

  // 3. Demo simulation inline input dock
  const commandInputDock = document.createElement('div');
  commandInputDock.className = 'command-input-dock';
  const demoForm = document.createElement('form');
  demoForm.className = 'cmd-line current-line';
  const demoInput = document.createElement('input');
  demoInput.type = 'text';
  demoInput.className = 'terminal-inline-input';
  demoInput.setAttribute('data-testid', 'input-terminal-cmd');
  demoForm.appendChild(demoInput);
  commandInputDock.appendChild(demoForm);
  pane.appendChild(commandInputDock);

  // 4. AI Prompt INSIDE terminal panel (outside .xterm-host-container and .command-input-dock)
  const aiBar = document.createElement('form');
  aiBar.className = 'terminal-ai-bar';
  const aiPromptInsideTerminalPanel = document.createElement('input');
  aiPromptInsideTerminalPanel.type = 'text';
  aiPromptInsideTerminalPanel.setAttribute('data-testid', 'input-ai-terminal-prompt');
  aiBar.appendChild(aiPromptInsideTerminalPanel);

  container.appendChild(pane);
  container.appendChild(aiBar);

  return {
    container,
    xtermHost,
    xtermSessionLayer,
    xtermHelperTextarea,
    xtermMockScreen,
    demoInput,
    aiPromptInsideTerminalPanel,
  };
}

describe('TopBar Global Shortcut Routing and Terminal Origin Guard', () => {
  let topBarTarget: HTMLElement;
  let terminalTarget: HTMLElement;
  let terminalDom: RealisticTerminalDom;
  const mountedComponents: unknown[] = [];
  const deferredSettleList: Array<() => Promise<void>> = [];

  function mountComponent<T extends Record<string, any>>(component: any, props: T) {
    const inst = mount(component, {
      target: topBarTarget,
      props,
    });
    mountedComponents.push(inst);
    return inst;
  }

  beforeEach(() => {
    topBarTarget = document.createElement('div');
    topBarTarget.id = 'test-topbar-root';
    document.body.appendChild(topBarTarget);

    terminalTarget = document.createElement('div');
    terminalTarget.id = 'test-terminal-root';
    document.body.appendChild(terminalTarget);

    terminalDom = createRealisticTerminalDom();
    terminalTarget.appendChild(terminalDom.container);
  });

  afterEach(async () => {
    let unmountErr: unknown = null;
    try {
      while (mountedComponents.length > 0) {
        const inst = mountedComponents.pop();
        if (inst) {
          await unmount(inst);
        }
      }
    } catch (err) {
      unmountErr = err;
    } finally {
      const settleResults = await Promise.allSettled(deferredSettleList.splice(0).map((fn) => fn()));
      if (terminalTarget.parentNode) terminalTarget.remove();
      if (topBarTarget.parentNode) topBarTarget.remove();
      document.body.innerHTML = '';
      vi.restoreAllMocks();
      await flushUi();

      if (unmountErr) throw unmountErr;
      for (const res of settleResults) {
        if (res.status === 'rejected') throw res.reason;
      }
    }
  });

  it('preserves xterm textarea focus and makes zero AI callback on Ctrl+K', async () => {
    const onSearch = vi.fn();
    mountComponent(TopBar, { onSearch });
    await flushUi();

    const topBarInput = topBarTarget.querySelector('.search-box input') as HTMLInputElement;
    expect(topBarInput).not.toBeNull();

    terminalDom.xtermHelperTextarea.focus();
    expect(document.activeElement).toBe(terminalDom.xtermHelperTextarea);

    const event = new KeyboardEvent('keydown', {
      key: 'k',
      code: 'KeyK',
      ctrlKey: true,
      bubbles: true,
      cancelable: true,
    });

    terminalDom.xtermHelperTextarea.dispatchEvent(event);
    await flushUi();

    // Verification: terminal focus is preserved, search input NOT focused, zero AI search callback
    expect(document.activeElement).toBe(terminalDom.xtermHelperTextarea);
    expect(document.activeElement).not.toBe(topBarInput);
    expect(onSearch).toHaveBeenCalledTimes(0);
    expect(event.defaultPrevented).toBe(false);
  });

  it('preserves mock screen focus and makes zero AI callback on Ctrl+K', async () => {
    const onSearch = vi.fn();
    mountComponent(TopBar, { onSearch });
    await flushUi();

    const topBarInput = topBarTarget.querySelector('.search-box input') as HTMLInputElement;
    expect(topBarInput).not.toBeNull();

    terminalDom.xtermMockScreen.focus();
    expect(document.activeElement).toBe(terminalDom.xtermMockScreen);

    const event = new KeyboardEvent('keydown', {
      key: 'k',
      code: 'KeyK',
      ctrlKey: true,
      bubbles: true,
      cancelable: true,
    });

    terminalDom.xtermMockScreen.dispatchEvent(event);
    await flushUi();

    expect(document.activeElement).toBe(terminalDom.xtermMockScreen);
    expect(document.activeElement).not.toBe(topBarInput);
    expect(onSearch).toHaveBeenCalledTimes(0);
    expect(event.defaultPrevented).toBe(false);
  });

  it('preserves demo simulation inline input focus and makes zero AI callback on Ctrl+K', async () => {
    const onSearch = vi.fn();
    mountComponent(TopBar, { onSearch });
    await flushUi();

    const topBarInput = topBarTarget.querySelector('.search-box input') as HTMLInputElement;
    expect(topBarInput).not.toBeNull();

    terminalDom.demoInput.focus();
    expect(document.activeElement).toBe(terminalDom.demoInput);

    const event = new KeyboardEvent('keydown', {
      key: 'k',
      code: 'KeyK',
      ctrlKey: true,
      bubbles: true,
      cancelable: true,
    });

    terminalDom.demoInput.dispatchEvent(event);
    await flushUi();

    expect(document.activeElement).toBe(terminalDom.demoInput);
    expect(document.activeElement).not.toBe(topBarInput);
    expect(onSearch).toHaveBeenCalledTimes(0);
    expect(event.defaultPrevented).toBe(false);
  });

  it('falls back to activeElement check when event target is non-Element (window/document dispatch)', async () => {
    const onSearch = vi.fn();
    mountComponent(TopBar, { onSearch });
    await flushUi();

    const topBarInput = topBarTarget.querySelector('.search-box input') as HTMLInputElement;
    expect(topBarInput).not.toBeNull();

    terminalDom.xtermHelperTextarea.focus();
    expect(document.activeElement).toBe(terminalDom.xtermHelperTextarea);

    // Synthetic window dispatch where event.target is Window (non-Element)
    const windowEvent = new KeyboardEvent('keydown', {
      key: 'k',
      code: 'KeyK',
      ctrlKey: true,
      bubbles: true,
      cancelable: true,
    });

    window.dispatchEvent(windowEvent);
    await flushUi();

    // Guard fallback inspects document.activeElement and ignores event
    expect(document.activeElement).toBe(terminalDom.xtermHelperTextarea);
    expect(document.activeElement).not.toBe(topBarInput);
    expect(onSearch).toHaveBeenCalledTimes(0);
  });

  it('ignores already defaultPrevented Ctrl+K events', async () => {
    const onSearch = vi.fn();
    mountComponent(TopBar, { onSearch });
    await flushUi();

    const topBarInput = topBarTarget.querySelector('.search-box input') as HTMLInputElement;

    const externalButton = document.createElement('button');
    externalButton.textContent = 'Action';
    document.body.appendChild(externalButton);

    externalButton.addEventListener('keydown', (e) => {
      e.preventDefault();
    });

    externalButton.focus();
    expect(document.activeElement).toBe(externalButton);

    const event = new KeyboardEvent('keydown', {
      key: 'k',
      code: 'KeyK',
      ctrlKey: true,
      bubbles: true,
      cancelable: true,
    });

    externalButton.dispatchEvent(event);
    await flushUi();

    expect(event.defaultPrevented).toBe(true);
    expect(document.activeElement).toBe(externalButton);
    expect(document.activeElement).not.toBe(topBarInput);
    expect(onSearch).toHaveBeenCalledTimes(0);

    externalButton.remove();
  });

  it('ignores composing and legacy IME events for Ctrl+K', async () => {
    const onSearch = vi.fn();
    mountComponent(TopBar, { onSearch });
    await flushUi();

    const topBarInput = topBarTarget.querySelector('.search-box input') as HTMLInputElement;

    const nonTerminalInput = document.createElement('input');
    document.body.appendChild(nonTerminalInput);
    nonTerminalInput.focus();

    // 1. Standard isComposing
    const imeEvent1 = new KeyboardEvent('keydown', {
      key: 'k',
      ctrlKey: true,
      bubbles: true,
      cancelable: true,
      isComposing: true,
    });
    nonTerminalInput.dispatchEvent(imeEvent1);
    await flushUi();
    expect(document.activeElement).toBe(nonTerminalInput);

    // 2. Legacy keyCode 229
    const imeEvent2 = new KeyboardEvent('keydown', {
      key: 'k',
      ctrlKey: true,
      bubbles: true,
      cancelable: true,
      keyCode: 229,
    });
    nonTerminalInput.dispatchEvent(imeEvent2);
    await flushUi();
    expect(document.activeElement).toBe(nonTerminalInput);

    // 3. Process key value
    const imeEvent3 = new KeyboardEvent('keydown', {
      key: 'Process',
      ctrlKey: true,
      bubbles: true,
      cancelable: true,
    });
    nonTerminalInput.dispatchEvent(imeEvent3);
    await flushUi();
    expect(document.activeElement).toBe(nonTerminalInput);

    expect(document.activeElement).not.toBe(topBarInput);
    expect(onSearch).toHaveBeenCalledTimes(0);

    nonTerminalInput.remove();
  });

  it('leaves Ctrl+J completely untouched with no preventDefault and no AI action', async () => {
    const onSearch = vi.fn();
    mountComponent(TopBar, { onSearch });
    await flushUi();

    const topBarInput = topBarTarget.querySelector('.search-box input') as HTMLInputElement;

    // Dispatched on body
    const eventBody = new KeyboardEvent('keydown', {
      key: 'j',
      code: 'KeyJ',
      ctrlKey: true,
      bubbles: true,
      cancelable: true,
    });
    document.body.dispatchEvent(eventBody);
    await flushUi();
    expect(eventBody.defaultPrevented).toBe(false);
    expect(document.activeElement).not.toBe(topBarInput);

    // Dispatched on terminal
    terminalDom.xtermHelperTextarea.focus();
    const eventTerminal = new KeyboardEvent('keydown', {
      key: 'j',
      code: 'KeyJ',
      ctrlKey: true,
      bubbles: true,
      cancelable: true,
    });
    terminalDom.xtermHelperTextarea.dispatchEvent(eventTerminal);
    await flushUi();
    expect(eventTerminal.defaultPrevented).toBe(false);
    expect(document.activeElement).toBe(terminalDom.xtermHelperTextarea);

    expect(onSearch).toHaveBeenCalledTimes(0);
  });

  it('allows body and nonterminal Ctrl+K and Meta+K to focus AI search without auto-submitting', async () => {
    const onSearch = vi.fn();
    mountComponent(TopBar, { onSearch });
    await flushUi();

    const topBarInput = topBarTarget.querySelector('.search-box input') as HTMLInputElement;
    expect(topBarInput).not.toBeNull();

    // 1. Ctrl+K from body
    document.body.focus();
    const ctrlKEvent = new KeyboardEvent('keydown', {
      key: 'k',
      code: 'KeyK',
      ctrlKey: true,
      bubbles: true,
      cancelable: true,
    });

    window.dispatchEvent(ctrlKEvent);
    await flushUi();

    expect(ctrlKEvent.defaultPrevented).toBe(true);
    expect(document.activeElement).toBe(topBarInput);
    expect(onSearch).toHaveBeenCalledTimes(0); // NEVER auto-submit

    // Blur search input back to body
    topBarInput.blur();
    expect(document.activeElement).not.toBe(topBarInput);

    // 2. Meta+K (Cmd+K on macOS) from body
    const metaKEvent = new KeyboardEvent('keydown', {
      key: 'K',
      code: 'KeyK',
      metaKey: true,
      bubbles: true,
      cancelable: true,
    });

    window.dispatchEvent(metaKEvent);
    await flushUi();

    expect(metaKEvent.defaultPrevented).toBe(true);
    expect(document.activeElement).toBe(topBarInput);
    expect(onSearch).toHaveBeenCalledTimes(0); // NEVER auto-submit
  });

  it('does NOT falsely classify explicit AI input inside terminal panel as terminal origin', async () => {
    const onSearch = vi.fn();
    mountComponent(TopBar, { onSearch });
    await flushUi();

    const topBarInput = topBarTarget.querySelector('.search-box input') as HTMLInputElement;
    expect(topBarInput).not.toBeNull();

    // Focus input[data-testid="input-ai-terminal-prompt"] which lives inside .terminal-panel > form.terminal-ai-bar
    terminalDom.aiPromptInsideTerminalPanel.focus();
    expect(document.activeElement).toBe(terminalDom.aiPromptInsideTerminalPanel);

    const event = new KeyboardEvent('keydown', {
      key: 'k',
      code: 'KeyK',
      ctrlKey: true,
      bubbles: true,
      cancelable: true,
    });

    terminalDom.aiPromptInsideTerminalPanel.dispatchEvent(event);
    await flushUi();

    // Because the selector specifically checks actual terminal markers and NOT blanket .terminal-panel,
    // the AI prompt inside the panel is NOT classified as terminal origin.
    // The global Ctrl+K correctly focuses TopBar search input.
    expect(event.defaultPrevented).toBe(true);
    expect(document.activeElement).toBe(topBarInput);
    expect(onSearch).toHaveBeenCalledTimes(0);
  });

  it('sends typed query exactly once upon explicit form submit and resets search input', async () => {
    const onSearch = vi.fn();
    mountComponent(TopBar, { onSearch });
    await flushUi();

    const topBarInput = topBarTarget.querySelector('.search-box input') as HTMLInputElement;
    const form = topBarTarget.querySelector('form.search-box') as HTMLFormElement;
    expect(topBarInput).not.toBeNull();
    expect(form).not.toBeNull();

    topBarInput.value = '排查应用 502 错误';
    topBarInput.dispatchEvent(new Event('input', { bubbles: true }));
    await flushUi();

    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    await flushUi();

    expect(onSearch).toHaveBeenCalledTimes(1);
    expect(onSearch).toHaveBeenCalledWith('排查应用 502 错误');
    expect(topBarInput.value).toBe('');
  });

  it('retains Escape key behavior to close layout menu', async () => {
    mountComponent(TopBar, {});
    await flushUi();

    const layoutBtn = topBarTarget.querySelector('[data-testid="btn-layout-menu"]') as HTMLButtonElement;
    expect(layoutBtn).not.toBeNull();
    expect(layoutBtn.getAttribute('aria-expanded')).toBe('false');

    // Open layout menu
    layoutBtn.click();
    await flushUi();
    expect(layoutBtn.getAttribute('aria-expanded')).toBe('true');
    expect(topBarTarget.querySelector('.layout-menu')).not.toBeNull();

    // Press Escape
    const escapeEvent = new KeyboardEvent('keydown', {
      key: 'Escape',
      code: 'Escape',
      bubbles: true,
      cancelable: true,
    });
    window.dispatchEvent(escapeEvent);
    await flushUi();

    expect(layoutBtn.getAttribute('aria-expanded')).toBe('false');
    expect(topBarTarget.querySelector('.layout-menu')).toBeNull();
  });

  it('demonstrates controlled failing-origin regression comparison (unhandled terminal bubbling)', async () => {
    const onSearch = vi.fn();
    mountComponent(TopBar, { onSearch });
    await flushUi();

    const topBarInput = topBarTarget.querySelector('.search-box input') as HTMLInputElement;

    // Simulate demo inline input with active user focus
    terminalDom.demoInput.focus();
    expect(document.activeElement).toBe(terminalDom.demoInput);

    // 1. Simulate what the pre-fix naive handler did:
    // Any Ctrl+K unconditionally executed event.preventDefault() and searchInput.focus(),
    // stealing focus away from demo terminal input.
    const simulateNaiveHandler = (e: KeyboardEvent) => {
      if (e.ctrlKey && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        topBarInput.focus();
      }
    };

    // If naive handler had run:
    const mockNaiveEvent = new KeyboardEvent('keydown', { key: 'k', ctrlKey: true });
    simulateNaiveHandler(mockNaiveEvent);
    expect(document.activeElement).toBe(topBarInput); // Focus stolen!

    // Reset focus back to demo terminal
    terminalDom.demoInput.focus();
    expect(document.activeElement).toBe(terminalDom.demoInput);

    // 2. Now verify the guarded TopBar handler under realistic event bubbling:
    const realBubblingEvent = new KeyboardEvent('keydown', {
      key: 'k',
      code: 'KeyK',
      ctrlKey: true,
      bubbles: true,
      cancelable: true,
    });

    terminalDom.demoInput.dispatchEvent(realBubblingEvent);
    await flushUi();

    // Guarded handler properly detected terminal origin:
    // Focus was NOT stolen, event was NOT cancelled by TopBar, zero AI callback executed.
    expect(document.activeElement).toBe(terminalDom.demoInput);
    expect(document.activeElement).not.toBe(topBarInput);
    expect(realBubblingEvent.defaultPrevented).toBe(false);
    expect(onSearch).toHaveBeenCalledTimes(0);
  });
});
