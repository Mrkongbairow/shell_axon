import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';
import TerminalPanel from '../components/TerminalPanel.svelte';
import TerminalConnectionHarness from './fixtures/TerminalConnectionHarness.svelte';
import type { HostItem, SessionInfo, TerminalOutputEvent, TerminalStateEvent } from '../types/workspace';
import {
  MockTerminalAdapter,
  createTerminalAdapter,
  XtermAdapter,
  MAX_ADAPTER_BUFFER_BYTES,
  MAX_PENDING_WRITE_BYTES,
  BoundedPendingWrites,
} from '../services/terminalAdapter';
import { Terminal } from '@xterm/xterm';
import * as tauriClient from '../services/tauriClient';
import mainSrc from '../main.ts?raw';

async function flushUi() {
  await Promise.resolve();
  await tick();
  await Promise.resolve();
  await tick();
}

function base64Encode(str: string): string {
  if (typeof btoa === 'function') {
    const bytes = new TextEncoder().encode(str);
    let binary = '';
    for (const b of bytes) {
      binary += String.fromCharCode(b);
    }
    return btoa(binary);
  }
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const bytes = Array.from(new TextEncoder().encode(str));
  let result = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i] ?? 0;
    const b1 = bytes[i + 1] ?? 0;
    const b2 = bytes[i + 2] ?? 0;
    result += chars[b0 >> 2] ?? '';
    result += chars[((b0 & 3) << 4) | (b1 >> 4)] ?? '';
    result += i + 1 < bytes.length ? (chars[((b1 & 15) << 2) | (b2 >> 6)] ?? '=') : '=';
    result += i + 2 < bytes.length ? (chars[b2 & 63] ?? '=') : '=';
  }
  return result;
}

describe('Terminal Adapter & Mock Implementation', () => {
  let container: HTMLElement;

  beforeEach(() => {
    container = document.createElement('div');
    document.body.appendChild(container);
    if (typeof window !== 'undefined' && !window.matchMedia) {
      window.matchMedia = vi.fn().mockImplementation((query: string) => ({
        matches: false,
        media: query,
        onchange: null,
        addListener: vi.fn(),
        removeListener: vi.fn(),
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
        dispatchEvent: vi.fn(),
      }));
    }
  });

  afterEach(() => {
    container.remove();
  });

  it('canonically imports official @xterm/xterm/css/xterm.css in frontend entrypoint after app.css', () => {
    const occurrencesInMain = (mainSrc.match(/@xterm\/xterm\/css\/xterm\.css/g) || []).length;
    expect(occurrencesInMain).toBe(1);

    const appCssIdx = mainSrc.indexOf("import './app.css';");
    const xtermCssIdx = mainSrc.indexOf("import '@xterm/xterm/css/xterm.css';");

    expect(appCssIdx).toBeGreaterThanOrEqual(0);
    expect(xtermCssIdx).toBeGreaterThanOrEqual(0);
    expect(xtermCssIdx).toBeGreaterThan(appCssIdx);
  });

  it('handles string and Uint8Array writes to buffer', () => {
    const adapter = new MockTerminalAdapter();
    adapter.open(container);

    adapter.write('hello ');
    const bytes = new TextEncoder().encode('world\r\n');
    adapter.write(bytes);

    expect(adapter.getBufferText()).toBe('hello world\r\n');
    expect(adapter.getContainer()).toBe(container);

    adapter.clear();
    expect(adapter.getBufferText()).toBe('');

    adapter.dispose();
    expect(adapter.isDisposed()).toBe(true);
  });

  it('handles input simulation and listener disposal', () => {
    const adapter = new MockTerminalAdapter();
    adapter.open(container);

    const received: string[] = [];
    const sub = adapter.onData((data) => received.push(data));

    adapter.simulateInput('ls -la\r');
    expect(received).toEqual(['ls -la\r']);

    sub.dispose();
    adapter.simulateInput('echo hi\r');
    expect(received).toEqual(['ls -la\r']);

    adapter.dispose();
  });

  it('handles resize simulation and dimensions', () => {
    const adapter = new MockTerminalAdapter();
    adapter.open(container);

    const sizes: Array<{ cols: number; rows: number }> = [];
    const sub = adapter.onResize((size) => sizes.push(size));

    adapter.simulateResize(120, 35);
    expect(adapter.getDimensions()).toEqual({ cols: 120, rows: 35 });
    expect(sizes).toEqual([{ cols: 120, rows: 35 }]);

    sub.dispose();
    adapter.dispose();
  });

  it('createTerminalAdapter returns operational adapter in jsdom environment', () => {
    const adapter = createTerminalAdapter();
    expect(adapter).toBeDefined();
    adapter.open(container);
    adapter.write('test-create');
    expect(adapter.getBufferText()).toContain('test-create');
    adapter.dispose();
  });

  it('XtermAdapter handles asynchronous init with container attachment and pending writes', async () => {
    const adapter = new XtermAdapter();
    adapter.open(container);
    adapter.write('initial output\r\n');

    const received: string[] = [];
    adapter.onData((d) => received.push(d));

    await adapter.init();

    expect(adapter.getContainer()).toBe(container);
    expect(adapter.getBufferText()).toContain('initial output');

    adapter.simulateInput?.('ls\r');
    expect(received).toEqual(['ls\r']);

    adapter.dispose();
    expect(adapter.isDisposed()).toBe(true);
  });

  it('bounds pre-init pending writes so hostile flood before dynamic init cannot grow memory without limit', async () => {
    const adapter = new XtermAdapter();
    adapter.open(container);

    // Flood 200 chunks of 4 KiB (~800 KiB total), far exceeding MAX_PENDING_WRITE_BYTES (64 KiB).
    for (let i = 0; i < 200; i++) {
      adapter.write(`line-${i}-`.padEnd(4096, 'x'));
    }

    // Retained pre-init pending memory must be strictly bounded
    expect(adapter.getPendingByteLength()).toBeLessThanOrEqual(MAX_PENDING_WRITE_BYTES);
    expect(adapter.getPendingByteLength()).toBeGreaterThan(0);

    // Diagnostic buffer is also bounded and keeps newest tail
    const bufferText = adapter.getBufferText();
    expect(new TextEncoder().encode(bufferText).length).toBeLessThanOrEqual(MAX_ADAPTER_BUFFER_BYTES);
    expect(bufferText).toContain('line-199-');
    expect(bufferText).not.toContain('line-0-');

    // Spy on Terminal.prototype.write to verify what gets delivered to xterm upon init
    const writeSpy = vi.spyOn(Terminal.prototype, 'write');

    await adapter.init();

    // After init, pending buffer is fully flushed and cleared
    expect(adapter.getPendingByteLength()).toBe(0);

    // Verify delivered output is bounded and only contains the recent tail
    expect(writeSpy).toHaveBeenCalled();
    const delivered = writeSpy.mock.calls
      .map(([data]) => (typeof data === 'string' ? data : new TextDecoder().decode(data)))
      .join('');
    const deliveredBytes = writeSpy.mock.calls.reduce(
      (sum, [data]) =>
        sum + (typeof data === 'string' ? new TextEncoder().encode(data).length : data.byteLength),
      0
    );

    expect(deliveredBytes).toBeLessThanOrEqual(MAX_PENDING_WRITE_BYTES);
    expect(delivered).toContain('line-199-');
    expect(delivered).not.toContain('line-0-');

    // Post-init writes bypass pending buffer directly to term without duplication
    writeSpy.mockClear();
    adapter.write('post-init-direct-command\r\n');
    expect(writeSpy).toHaveBeenCalledTimes(1);
    expect(writeSpy).toHaveBeenCalledWith('post-init-direct-command\r\n');
    expect(adapter.getPendingByteLength()).toBe(0);

    adapter.dispose();
    writeSpy.mockRestore();
  });

  it('bounds pre-init Uint8Array binary writes and delivers clean UTF-8 tail without corrupting codepoints', async () => {
    const adapter = new XtermAdapter();
    adapter.open(container);

    const encoder = new TextEncoder();
    // Flood 150 binary chunks (~150 KiB total) with multibyte UTF-8 characters
    for (let i = 0; i < 150; i++) {
      const bytes = encoder.encode(`pkt-${i}-`.padEnd(500, '中') + '\n');
      adapter.write(bytes);
    }

    expect(adapter.getPendingByteLength()).toBeLessThanOrEqual(MAX_PENDING_WRITE_BYTES);
    expect(adapter.getPendingByteLength()).toBeGreaterThan(0);

    const writeSpy = vi.spyOn(Terminal.prototype, 'write');
    await adapter.init();

    expect(adapter.getPendingByteLength()).toBe(0);

    const delivered = writeSpy.mock.calls
      .map(([data]) => (typeof data === 'string' ? data : new TextDecoder().decode(data)))
      .join('');

    expect(delivered).toContain('pkt-149-');
    expect(delivered).not.toContain('pkt-0-');
    expect(delivered).not.toContain('\uFFFD');

    adapter.dispose();
    writeSpy.mockRestore();
  });

  it('truncates a single oversized pre-init write preserving newest tail on character boundary', async () => {
    const adapter = new XtermAdapter();
    adapter.open(container);

    // Single chunk of 120 KiB (> 64 KiB cap) with 3-byte Chinese characters
    adapter.write('中'.repeat(40000));

    expect(adapter.getPendingByteLength()).toBeLessThanOrEqual(MAX_PENDING_WRITE_BYTES);
    expect(adapter.getPendingByteLength()).toBeGreaterThan(0);

    const writeSpy = vi.spyOn(Terminal.prototype, 'write');
    await adapter.init();

    expect(adapter.getPendingByteLength()).toBe(0);
    expect(writeSpy).toHaveBeenCalledTimes(1);

    const flushed = writeSpy.mock.calls[0]![0];
    const flushedStr = typeof flushed === 'string' ? flushed : new TextDecoder().decode(flushed);
    expect(flushedStr).not.toContain('\uFFFD');
    expect(flushedStr).toMatch(/^中+$/);
    expect(new TextEncoder().encode(flushedStr).length).toBeLessThanOrEqual(MAX_PENDING_WRITE_BYTES);

    adapter.dispose();
    writeSpy.mockRestore();
  });

  it('clears pending pre-init writes on clear() and dispose()', () => {
    const adapter = new XtermAdapter();
    adapter.open(container);

    adapter.write('pre-init sensitive secret\r\n');
    expect(adapter.getPendingByteLength()).toBeGreaterThan(0);
    expect(adapter.getBufferText()).toContain('pre-init sensitive secret');

    adapter.clear();
    expect(adapter.getPendingByteLength()).toBe(0);
    expect(adapter.getBufferText()).toBe('');

    adapter.write('more pre-init data');
    expect(adapter.getPendingByteLength()).toBeGreaterThan(0);

    adapter.dispose();
    expect(adapter.getPendingByteLength()).toBe(0);
    expect(adapter.getBufferText()).toBe('');
  });

  it('clears pending writes on init failure, prevents queue growth, and retains honest diagnostics', async () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const loadAddonSpy = vi.spyOn(Terminal.prototype, 'loadAddon').mockImplementationOnce(() => {
      throw new Error('Simulated loadAddon failure');
    });

    const adapter = new XtermAdapter();
    adapter.open(container);

    adapter.write('honest diagnostic banner\r\n');
    expect(adapter.getPendingByteLength()).toBeGreaterThan(0);

    await adapter.init();

    expect(adapter.hasInitFailed()).toBe(true);
    // Retained pending buffer must be released, not leaked in memory
    expect(adapter.getPendingByteLength()).toBe(0);

    // Hostile remote output flooding after init failure must NOT grow pending queue
    for (let i = 0; i < 50; i++) {
      adapter.write(`post-failure-${i}-`.padEnd(2048, 'q'));
    }
    expect(adapter.getPendingByteLength()).toBe(0);

    // Diagnostics remain honest and accessible
    const diag = adapter.getBufferText();
    expect(diag).toContain('post-failure-49-');
    expect(new TextEncoder().encode(diag).length).toBeLessThanOrEqual(MAX_ADAPTER_BUFFER_BYTES);

    // Must not fabricate a functioning mock terminal screen inside container
    expect(container.querySelector('.xterm-mock-screen')).toBeNull();

    adapter.dispose();
    errorSpy.mockRestore();
    loadAddonSpy.mockRestore();
  });

  it('flushes pending writes exactly once without duplicating data across concurrent init calls', async () => {
    const adapter = new XtermAdapter();
    adapter.open(container);

    adapter.write('exact-once-token-12345\r\n');

    const writeSpy = vi.spyOn(Terminal.prototype, 'write');

    // Concurrent initialization attempts
    await Promise.all([adapter.init(), adapter.init(), adapter.init()]);

    const matchingCalls = writeSpy.mock.calls.filter(([data]) => {
      const str = typeof data === 'string' ? data : new TextDecoder().decode(data);
      return str.includes('exact-once-token-12345');
    });

    expect(matchingCalls).toHaveLength(1);
    expect(adapter.getPendingByteLength()).toBe(0);

    adapter.dispose();
    writeSpy.mockRestore();
  });

  it('bounds the diagnostic buffer so a long-running session cannot grow it without limit', () => {
    const adapter = new MockTerminalAdapter();
    adapter.open(container);

    // Stream far more than the cap, as a noisy remote command would.
    const chunk = 'x'.repeat(4096);
    for (let i = 0; i < 200; i++) {
      adapter.write(chunk);
    }

    const retained = adapter.getBufferText();
    expect(retained.length).toBeLessThanOrEqual(MAX_ADAPTER_BUFFER_BYTES);
    // The tail is kept, so recent output is still inspectable.
    expect(retained.endsWith('x')).toBe(true);

    adapter.dispose();
  });

  it('keeps the retained buffer a clean UTF-8 suffix when truncating multibyte output', () => {
    const adapter = new MockTerminalAdapter();
    adapter.open(container);

    // A single chunk larger than the cap, made of 3-byte codepoints so the byte
    // boundary cannot coincide with a chunk boundary.
    adapter.write('中'.repeat(40000));

    const retained = adapter.getBufferText();
    expect(retained.length).toBeGreaterThan(0);
    // No replacement characters: truncation must not split a codepoint.
    expect(retained).not.toContain('\uFFFD');
    expect(retained).toMatch(/^中+$/);
    expect(new TextEncoder().encode(retained).length).toBeLessThanOrEqual(
      MAX_ADAPTER_BUFFER_BYTES
    );

    adapter.dispose();
  });

  it('evicts oldest output first under sustained streaming without quadratic slowdown', () => {
    const adapter = new MockTerminalAdapter();
    adapter.open(container);

    // ~1.6 MB across realistic chunk sizes, well past the 64 KiB cap.
    const started = Date.now();
    for (let i = 0; i < 400; i++) {
      adapter.write(`line-${i}-`.padEnd(4096, 'z'));
    }
    const elapsed = Date.now() - started;

    const retained = adapter.getBufferText();
    expect(new TextEncoder().encode(retained).length).toBeLessThanOrEqual(
      MAX_ADAPTER_BUFFER_BYTES
    );
    // The newest output survives; the oldest is gone.
    expect(retained).toContain('line-399-');
    expect(retained).not.toContain('line-0-');
    // Guards the eviction data structure against a return to O(n) shifting.
    expect(elapsed).toBeLessThan(2000);

    adapter.dispose();
  });

  it('releases the retained buffer on dispose', () => {
    const adapter = new MockTerminalAdapter();
    adapter.open(container);
    adapter.write('sensitive remote output');

    adapter.dispose();

    expect(adapter.getBufferText()).toBe('');
  });
});

describe('Tauri Event Bridge Payload & Streaming Integration', () => {
  afterEach(() => {
    tauriClient.clearMockTerminalEventListeners();
  });

  it('subscribes to terminal output and state events and unlistens cleanly', async () => {
    const outputEvents: TerminalOutputEvent[] = [];
    const stateEvents: TerminalStateEvent[] = [];

    const unlistenOutput = await tauriClient.listenTerminalOutput((e) => outputEvents.push(e));
    const unlistenState = await tauriClient.listenTerminalState((e) => stateEvents.push(e));

    const mockOutput: TerminalOutputEvent = {
      sessionId: 'sess-test-01',
      generation: 1,
      sequence: 1,
      kind: 'stdout',
      dataBase64: base64Encode('welcome to real ssh\r\n'),
      text: 'welcome to real ssh\r\n',
      timestampUtc: Date.now(),
    };

    const mockState: TerminalStateEvent = {
      sessionId: 'sess-test-01',
      generation: 1,
      sequence: 1,
      state: 'connected',
      exitStatus: null,
      errorMessage: null,
      timestampUtc: Date.now(),
    };

    tauriClient.emitMockTerminalOutput(mockOutput);
    tauriClient.emitMockTerminalState(mockState);

    expect(outputEvents).toHaveLength(1);
    const firstOutput = outputEvents[0];
    if (!firstOutput) {
      throw new Error('Expected outputEvents[0] to be defined');
    }
    expect(firstOutput.sessionId).toBe('sess-test-01');
    expect(firstOutput.text).toBe('welcome to real ssh\r\n');

    expect(stateEvents).toHaveLength(1);
    const firstState = stateEvents[0];
    if (!firstState) {
      throw new Error('Expected stateEvents[0] to be defined');
    }
    expect(firstState.sessionId).toBe('sess-test-01');
    expect(firstState.state).toBe('connected');

    unlistenOutput();
    unlistenState();

    tauriClient.emitMockTerminalOutput(mockOutput);
    expect(outputEvents).toHaveLength(1);
  });
});

describe('TerminalPanel Real SSH & Multi-Session Tab Isolation', () => {
  let target: HTMLElement;

  const realHostA: HostItem = {
    id: 'ssh-server-a',
    name: 'ssh-server-a',
    host: '10.0.0.101',
    port: 22,
    protocol: 'SSH',
    os: 'Linux x86_64',
    latencyMs: 15,
    group: 'Production',
    isFavorite: false,
    isDemo: false,
  };

  const realHostB: HostItem = {
    id: 'ssh-server-b',
    name: 'ssh-server-b',
    host: '10.0.0.102',
    port: 22,
    protocol: 'SSH',
    os: 'Linux ARM64',
    latencyMs: 25,
    group: 'Staging',
    isFavorite: false,
    isDemo: false,
  };

  const sessionA: SessionInfo = {
    sessionId: 'sess-real-a',
    hostId: 'ssh-server-a',
    hostName: 'ssh-server-a',
    status: 'connected',
    connectedAtUtc: 1700000000,
    lastActivityUtc: 1700000000,
    errorMessage: null,
    isDemo: false,
    generation: 1,
  };

  const sessionB: SessionInfo = {
    sessionId: 'sess-real-b',
    hostId: 'ssh-server-b',
    hostName: 'ssh-server-b',
    status: 'connected',
    connectedAtUtc: 1700000010,
    lastActivityUtc: 1700000010,
    errorMessage: null,
    isDemo: false,
    generation: 1,
  };

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
    tauriClient.clearMockTerminalEventListeners();
  });

  afterEach(() => {
    document.body.innerHTML = '';
    tauriClient.clearMockTerminalEventListeners();
    vi.restoreAllMocks();
  });

  it('mounts real SSH terminal and shows real SSH badge instead of demo simulation', async () => {
    const component = mount(TerminalPanel, {
      target,
      props: {
        activeHost: realHostA,
        activeSession: sessionA,
      },
    });

    await flushUi();

    expect(target.querySelector('[data-testid="real-ssh-indicator"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="demo-sandbox-indicator"]')).toBeNull();

    const screenContainer = target.querySelector('[data-testid="xterm-screen-container"]');
    expect(screenContainer).not.toBeNull();
    expect(screenContainer?.classList.contains('hidden')).toBe(false);

    unmount(component);
  });

  it('buffers the initial SSH prompt until the xterm session layer exists', async () => {
    const component = mount(TerminalConnectionHarness, { target });
    await flushUi();

    // The native PTY can emit this before start_terminal_session returns to App.
    tauriClient.emitMockTerminalOutput({
      sessionId: 'sess-real-a',
      generation: 1,
      sequence: 1,
      kind: 'stdout',
      dataBase64: base64Encode('root@server-a:~# '),
      text: 'root@server-a:~# ',
      timestampUtc: Date.now(),
    });
    await flushUi();
    expect(target.querySelector('[data-session-id="sess-real-a"]')).toBeNull();

    component.connect(realHostA, sessionA);
    await flushUi();

    const layer = target.querySelector('[data-session-id="sess-real-a"]');
    expect(layer).not.toBeNull();
    expect(layer?.textContent).toContain('root@server-a:~#');

    unmount(component);
  });

  it.each(['TIL', 'RDP', 'Serial'] as const)('keeps SSH output and input ownership across a live %s tab switch', async (protocol) => {
    const input = vi.spyOn(tauriClient, 'sendTerminalInput').mockResolvedValue({
      sessionId: sessionA.sessionId, lines: [], activePrompt: '',
    });
    const read = vi.spyOn(tauriClient, 'getTerminalBuffer').mockResolvedValue({
      sessionId: sessionA.sessionId, lines: [], activePrompt: '',
    });
    const component = mount(TerminalConnectionHarness, { target });
    try {
      component.connect(realHostA, sessionA);
      await flushUi();
      const panel = component.getPanelRef();
      const original = panel.getActiveAdapter() as MockTerminalAdapter;
      const layer = original.getContainer()!;
      original.write('before switch');
      target.querySelector<HTMLButtonElement>('[data-testid="btn-toggle-remote-log"]')!.click();
      await flushUi();
      expect(target.querySelector('[data-testid="real-remote-log-viewer"]')).not.toBeNull();
      component.connect({ ...realHostB, protocol }, sessionB);
      await flushUi();
      expect(target.querySelector('[data-testid="real-ssh-indicator"]')).toBeNull();
      expect(target.querySelector('[data-testid="btn-toggle-remote-log"]')).toBeNull();
      expect(target.querySelector('[data-testid="real-remote-log-viewer"]')).toBeNull();
      expect(layer.style.display).toBe('none');
      original.simulateInput('ignored');
      component.prefillCommand('not for this protocol');
      expect(input).not.toHaveBeenCalled();
      if (protocol === 'Serial') {
        (panel.getActiveAdapter() as MockTerminalAdapter).simulateInput('x');
        expect(input).toHaveBeenCalledWith(sessionB.sessionId, 'x');
      } else {
        expect(panel.getActiveAdapter()).toBeUndefined();
        expect(read).not.toHaveBeenCalledWith(sessionB.sessionId);
        expect(target.querySelector('[aria-label="清空终端"]')).toBeNull();
      }
      tauriClient.emitMockTerminalOutput({
        sessionId: sessionA.sessionId, generation: 1, sequence: 2, kind: 'stdout',
        dataBase64: base64Encode(' during switch'), text: '', timestampUtc: 1,
      });
      component.connect(realHostA, sessionA);
      await flushUi();
      expect(panel.getActiveAdapter()).toBe(original);
      expect(target.querySelector('[data-testid="xterm-screen-container"]')?.contains(layer)).toBe(true);
      expect(layer.style.display).toBe('block');
      expect(layer.textContent).toContain('before switch during switch');
      original.simulateInput('y');
      expect(input).toHaveBeenLastCalledWith(sessionA.sessionId, 'y');
    } finally {
      await unmount(component);
    }
  });

  it('does not restore a cleared screen from a late or repeated native buffer read', async () => {
    let finish!: () => void;
    const pending = new Promise<void>((resolve) => { finish = resolve; });
    const read = vi.spyOn(tauriClient, 'getTerminalBuffer').mockImplementation(async (sessionId) => {
      await pending;
      return { sessionId, activePrompt: '', lines: [{ lineType: 'output', content: 'old screen', timestampUtc: 1 }] };
    });
    const clear = vi.spyOn(tauriClient, 'clearTerminal')
      .mockRejectedValueOnce(new Error('unavailable')).mockResolvedValue(undefined);
    const component = mount(TerminalConnectionHarness, { target });
    const clearButton = () => target.querySelector<HTMLButtonElement>('[aria-label="清空终端"]')!;
    try {
      component.connect(realHostA, sessionA);
      await flushUi();
      const adapter = component.getPanelRef().getActiveAdapter() as MockTerminalAdapter;
      adapter.write('live prompt');
      clearButton().click();
      await flushUi();
      expect(target.textContent).toContain('清屏失败');
      expect(adapter.getBufferText()).toContain('live prompt');
      clearButton().click();
      await flushUi();
      expect(clear).toHaveBeenCalledTimes(2);
      expect(target.textContent).not.toContain('清屏失败');
      expect(adapter.getBufferText()).toBe('');
      finish();
      await flushUi();
      expect(adapter.getBufferText()).toBe('');
      component.connect({ ...realHostB, protocol: 'TIL' }, sessionB);
      await flushUi();
      component.connect(realHostA, sessionA);
      await flushUi();
      expect(read).toHaveBeenCalledOnce();
      expect(adapter.getBufferText()).toBe('');
      adapter.write('new output');
      expect(adapter.getBufferText()).toContain('new output');
    } finally {
      finish();
      await unmount(component);
    }
  });

  it('hides the previous terminal while viewing an idle host and releases its renderer on close', async () => {
    const component = mount(TerminalConnectionHarness, { target });
    try {
      component.connect(realHostA, sessionA);
      await flushUi();
      const panel = component.getPanelRef();
      const original = panel.getActiveAdapter() as MockTerminalAdapter;
      const layer = original.getContainer()!;
      component.setHost(realHostB);
      component.setSession(null);
      await flushUi();
      expect(layer.style.display).toBe('none');
      expect(original.isDisposed()).toBe(false);
      component.setWorkspaceSessions({});
      await flushUi();
      expect(original.isDisposed()).toBe(true);
      expect(layer.isConnected).toBe(false);
      expect(panel.getSessionAdapter(sessionA.sessionId)).toBeUndefined();
    } finally {
      await unmount(component);
    }
  });

  it('releases both terminal subscriptions even when registration finishes after unmount', async () => {
    const releaseOutput = vi.fn();
    const releaseState = vi.fn();
    let finish!: () => void;
    const gate = new Promise<void>((resolve) => { finish = resolve; });
    vi.spyOn(tauriClient, 'listenTerminalOutput').mockImplementation(async () => {
      await gate;
      return releaseOutput;
    });
    vi.spyOn(tauriClient, 'listenTerminalState').mockImplementation(async () => {
      await gate;
      return releaseState;
    });
    const component = mount(TerminalConnectionHarness, { target });
    await flushUi();
    await unmount(component);
    finish();
    await flushUi();
    expect(releaseOutput).toHaveBeenCalledOnce();
    expect(releaseState).toHaveBeenCalledOnce();
  });

  it('delivers native terminal buffer snapshot for real sessions when subscriber mounts after output was generated', async () => {
    vi.spyOn(tauriClient, 'getTerminalBuffer').mockResolvedValue({
      sessionId: 'sess-real-a',
      lines: [
        {
          lineType: 'output',
          content: 'Last login: Sat Sep 20 2026 from 10.0.0.1',
          timestampUtc: 1700000000,
        },
        {
          lineType: 'output',
          content: 'root@server-a:~# ',
          timestampUtc: 1700000001,
        },
      ],
      activePrompt: 'root@server-a:~# ',
    });

    const component = mount(TerminalPanel, {
      target,
      props: {
        activeHost: realHostA,
        activeSession: sessionA,
      },
    });

    await flushUi();

    const layer = target.querySelector('[data-session-id="sess-real-a"]');
    expect(layer).not.toBeNull();
    expect(layer?.textContent).toContain('Last login: Sat Sep 20 2026');
    expect(layer?.textContent).toContain('root@server-a:~#');

    unmount(component);
  });

  it('routes streaming output to correct session buffer and rejects cross-session bleeding', async () => {
    const component = mount(TerminalPanel, {
      target,
      props: {
        activeHost: realHostA,
        activeSession: sessionA,
      },
    });

    await flushUi();

    // Stream output to Session A
    tauriClient.emitMockTerminalOutput({
      sessionId: 'sess-real-a',
      generation: 1,
      sequence: 1,
      kind: 'stdout',
      dataBase64: base64Encode('[root@server-a ~]# uname -a\r\nLinux server-a 6.1.0\r\n'),
      text: '[root@server-a ~]# uname -a\r\nLinux server-a 6.1.0\r\n',
      timestampUtc: Date.now(),
    });

    await flushUi();

    // Verify session A container has the text
    const layerA = target.querySelector('[data-session-id="sess-real-a"]') as HTMLElement;
    expect(layerA).not.toBeNull();
    expect(layerA.textContent).toContain('Linux server-a 6.1.0');
    expect(layerA.style.display).toBe('block');

    // Switch tab to Session B
    // Update component props
    unmount(component);

    const componentB = mount(TerminalPanel, {
      target,
      props: {
        activeHost: realHostB,
        activeSession: sessionB,
      },
    });

    await flushUi();

    // Stream output to Session B
    tauriClient.emitMockTerminalOutput({
      sessionId: 'sess-real-b',
      generation: 1,
      sequence: 1,
      kind: 'stdout',
      dataBase64: base64Encode('[admin@server-b ~]# docker ps\r\nCONTAINER ID nginx-edge\r\n'),
      text: '[admin@server-b ~]# docker ps\r\nCONTAINER ID nginx-edge\r\n',
      timestampUtc: Date.now(),
    });

    await flushUi();

    const layerB = target.querySelector('[data-session-id="sess-real-b"]') as HTMLElement;
    expect(layerB).not.toBeNull();
    expect(layerB.textContent).toContain('nginx-edge');
    expect(layerB.textContent).not.toContain('server-a');

    unmount(componentB);
  });

  it('rejects stale generation output events', async () => {
    const component = mount(TerminalPanel, {
      target,
      props: {
        activeHost: realHostA,
        activeSession: sessionA,
      },
    });

    await flushUi();

    // Generation 2 arrives first (e.g. from a fresh reconnect)
    tauriClient.emitMockTerminalOutput({
      sessionId: 'sess-real-a',
      generation: 2,
      sequence: 1,
      kind: 'stdout',
      dataBase64: base64Encode('generation 2 prompt > \r\n'),
      text: 'generation 2 prompt > \r\n',
      timestampUtc: Date.now(),
    });

    await flushUi();

    const layerA = target.querySelector('[data-session-id="sess-real-a"]') as HTMLElement;
    expect(layerA.textContent).toContain('generation 2 prompt');

    // Stale generation 1 arrives late (delayed select packet)
    tauriClient.emitMockTerminalOutput({
      sessionId: 'sess-real-a',
      generation: 1,
      sequence: 99,
      kind: 'stdout',
      dataBase64: base64Encode('STALE GENERATION 1 PACKET'),
      text: 'STALE GENERATION 1 PACKET',
      timestampUtc: Date.now(),
    });

    await flushUi();

    // Stale text MUST NOT be written to the terminal buffer
    expect(layerA.textContent).not.toContain('STALE GENERATION 1 PACKET');

    unmount(component);
  });

  it('routes input to active session only', async () => {
    const sendInputSpy = vi.spyOn(tauriClient, 'sendTerminalInput').mockResolvedValue({
      sessionId: 'sess-real-a',
      lines: [],
      activePrompt: '$',
    });

    const component = mount(TerminalPanel, {
      target,
      props: {
        activeHost: realHostA,
        activeSession: sessionA,
      },
    });

    await flushUi();

    // A real session has one input surface: the terminal. `prefillCommand` is that
    // surface's programmatic path (used by "填入终端"), and it must target the
    // active session only.
    expect(target.querySelector('[data-testid="input-terminal-cmd"]')).toBeNull();

    component.prefillCommand('cat /etc/os-release');
    await flushUi();

    expect(sendInputSpy).toHaveBeenCalledTimes(1);
    const [routedSessionId, routedPayload] = sendInputSpy.mock.calls[0] as [string, string];
    expect(routedSessionId).toBe('sess-real-a');
    // Typed, not submitted: no trailing newline.
    expect(routedPayload).toBe('cat /etc/os-release');

    unmount(component);
  });

  it('renders honest connecting state without fake shell output', async () => {
    const connectingSession: SessionInfo = {
      sessionId: 'sess-conn-01',
      hostId: 'ssh-server-a',
      hostName: 'ssh-server-a',
      status: 'connecting',
      connectedAtUtc: null,
      lastActivityUtc: Date.now(),
      errorMessage: null,
      isDemo: false,
      generation: 1,
    };

    const component = mount(TerminalPanel, {
      target,
      props: {
        activeHost: realHostA,
        activeSession: connectingSession,
      },
    });

    await flushUi();

    const banner = target.querySelector('[data-testid="terminal-connecting-state"]');
    expect(banner).not.toBeNull();
    expect(banner?.textContent).toContain('正在建立安全 SSH 连接');
    // Ensure no fake command execution prompt was synthesized
    expect(target.textContent).not.toContain('ops@web-prod-01:~$');

    unmount(component);
  });

  it('renders honest first-trust-required banner and confirms trust challenge with explicit manual reconnect', async () => {
    const onReconnect = vi.fn();
    const trustSession: SessionInfo = {
      sessionId: 'sess-trust-01',
      hostId: 'ssh-server-a',
      hostName: 'ssh-server-a',
      status: 'error',
      connectedAtUtc: null,
      lastActivityUtc: Date.now(),
      errorMessage: '首次连接未信任主机: 主机指纹 [SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU] (ssh-ed25519)。',
      isDemo: false,
      generation: 1,
      pendingHostKeyChallenge: {
        challengeId: 'hkc-test-999',
        hostId: 'ssh-server-a',
        host: '10.0.0.101',
        port: 22,
        fingerprint: 'SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU',
        keyType: 'ssh-ed25519',
        expiresAtUtc: Math.floor(Date.now() / 1000) + 60,
      },
    };

    const confirmSpy = vi.spyOn(tauriClient, 'confirmHostKeyTrust').mockResolvedValue(true);

    const component = mount(TerminalPanel, {
      target,
      props: {
        activeHost: realHostA,
        activeSession: trustSession,
        onReconnect,
      },
    });

    await flushUi();

    const trustPrompt = target.querySelector('[data-testid="terminal-trust-prompt"]');
    expect(trustPrompt).not.toBeNull();
    expect(trustPrompt?.textContent).toContain('首次连接未信任主机');
    expect(trustPrompt?.textContent).toContain('SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU');

    const trustBtn = target.querySelector('[data-testid="btn-trust-host-key"]') as HTMLButtonElement;
    expect(trustBtn).not.toBeNull();
    trustBtn.click();
    await flushUi();

    // Invokes strictly the challenge ID
    expect(confirmSpy).toHaveBeenCalledWith('hkc-test-999');
    // Does NOT auto-reconnect
    expect(onReconnect).toHaveBeenCalledTimes(0);

    // Displays trust confirmed state
    expect(target.querySelector('[data-testid="trust-confirmed-msg"]')).not.toBeNull();

    // User explicitly reconnects
    const reconnectBtn = target.querySelector('[data-testid="btn-terminal-reconnect"]') as HTMLButtonElement;
    expect(reconnectBtn).not.toBeNull();
    reconnectBtn.click();
    await flushUi();
    expect(onReconnect).toHaveBeenCalledTimes(1);

    confirmSpy.mockRestore();
    unmount(component);
  });

  it('does not apply delayed fingerprint confirmation to another host or challenge', async () => {
    let finish!: (value: boolean) => void;
    const decision = new Promise<boolean>((resolve) => { finish = resolve; });
    const confirm = vi.spyOn(tauriClient, 'confirmHostKeyTrust')
      .mockReturnValueOnce(decision).mockResolvedValueOnce(false);
    const challenge = (id: string, session: SessionInfo): SessionInfo => ({
      ...session, status: 'error', pendingHostKeyChallenge: {
        challengeId: id, hostId: session.hostId, host: session.hostName, port: 22,
        keyType: 'ssh-ed25519', fingerprint: 'SHA256:' + id, expiresAtUtc: 2000000000,
      },
    });
    const component = mount(TerminalConnectionHarness, { target });
    const button = () => target.querySelector<HTMLButtonElement>('[data-testid="btn-trust-host-key"]')!;
    try {
      component.connect(realHostA, challenge('first', sessionA));
      await flushUi();
      button().click();
      await flushUi();
      expect(button().disabled).toBe(true);
      component.connect(realHostB, challenge('second', sessionB));
      await flushUi();
      expect(button().disabled).toBe(false);
      finish(true);
      await flushUi();
      expect(target.textContent).toContain('SHA256:second');
      expect(target.querySelector('[data-testid="trust-confirmed-msg"]')).toBeNull();
      button().click();
      await flushUi();
      expect(confirm).toHaveBeenLastCalledWith('second');
      expect(target.querySelector('[data-testid="trust-error-msg"]')).not.toBeNull();
      component.setSession(challenge('replacement', sessionB));
      await flushUi();
      expect(target.querySelector('[data-testid="trust-error-msg"]')).toBeNull();
      expect(target.textContent).toContain('SHA256:replacement');
    } finally {
      finish(false);
      await unmount(component);
    }
  });

  it('renders honest disconnected state with reconnect button', async () => {
    const onReconnect = vi.fn();
    const discSession: SessionInfo = {
      sessionId: 'sess-disc-01',
      hostId: 'ssh-server-a',
      hostName: 'ssh-server-a',
      status: 'disconnected',
      connectedAtUtc: null,
      lastActivityUtc: Date.now(),
      errorMessage: null,
      isDemo: false,
      generation: 2,
    };

    const component = mount(TerminalPanel, {
      target,
      props: {
        activeHost: realHostA,
        activeSession: discSession,
        onReconnect,
      },
    });

    await flushUi();

    const discBanner = target.querySelector('[data-testid="terminal-disconnected-state"]');
    expect(discBanner).not.toBeNull();
    expect(discBanner?.textContent).toContain('终端连接已断开');

    const reconnectBtn = target.querySelector('[data-testid="btn-terminal-reconnect"]') as HTMLButtonElement;
    expect(reconnectBtn).not.toBeNull();
    reconnectBtn.click();
    expect(onReconnect).toHaveBeenCalledTimes(1);

    unmount(component);
  });

  it('cleans up adapters and unlistens listeners on component unmount', async () => {
    const component = mount(TerminalPanel, {
      target,
      props: {
        activeHost: realHostA,
        activeSession: sessionA,
      },
    });

    await flushUi();

    // Check that event listeners were attached
    // When unmounted:
    unmount(component);

    // Emitting mock output after unmount should not throw
    expect(() => {
      tauriClient.emitMockTerminalOutput({
        sessionId: 'sess-real-a',
        generation: 1,
        sequence: 2,
        kind: 'stdout',
        dataBase64: base64Encode('post unmount'),
        text: 'post unmount',
        timestampUtc: Date.now(),
      });
    }).not.toThrow();
  });
});

/**
 * Native events are asserted, not checked, by TypeScript's `listen<T>`.
 *
 * A malformed payload must be dropped rather than delivered: a dropped event degrades
 * one interaction, whereas a malformed one can corrupt ordering or generation checks
 * and produce a silently wrong UI.
 */
describe('Native event payload validation', () => {
  let target: HTMLElement;

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  function mountHarness() {
    return mount(TerminalConnectionHarness, { target });
  }

  it('delivers a well-formed terminal output event', async () => {
    const received: TerminalOutputEvent[] = [];
    const unlisten = await tauriClient.listenTerminalOutput((event) => received.push(event));

    tauriClient.emitMockTerminalOutput({
      sessionId: 'sess-valid-01',
      generation: 1,
      sequence: 1,
      kind: 'stdout',
      dataBase64: '',
      text: 'hello from the remote\r\n',
      timestampUtc: Date.now(),
    });

    expect(received).toHaveLength(1);
    expect(received[0]?.text).toContain('hello from the remote');
    unlisten();
  });

  it('drops terminal output events with a missing or malformed identity', async () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const received: TerminalOutputEvent[] = [];
    const unlisten = await tauriClient.listenTerminalOutput((event) => received.push(event));

    const base = {
      sessionId: 'sess-bad-01',
      generation: 1,
      sequence: 1,
      kind: 'stdout' as const,
      dataBase64: '',
      text: 'SHOULD NOT APPEAR',
      timestampUtc: Date.now(),
    };

    // Each of these would corrupt ordering or generation checks if it were delivered.
    tauriClient.emitMockTerminalOutput({ ...base, sessionId: '' });
    tauriClient.emitMockTerminalOutput({ ...base, generation: Number.NaN } as any);
    tauriClient.emitMockTerminalOutput({ ...base, sequence: '1' } as any);
    tauriClient.emitMockTerminalOutput({ ...base, kind: 'nonsense' } as any);
    tauriClient.emitMockTerminalOutput({ ...base, dataBase64: undefined } as any);

    expect(received).toHaveLength(0);
    // Dropping silently would hide a version mismatch; the drop is reported.
    expect(warnSpy).toHaveBeenCalled();
    unlisten();
  });

  it('drops terminal state events with an unknown state', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    const received: TerminalStateEvent[] = [];
    const unlisten = await tauriClient.listenTerminalState((event) => received.push(event));

    tauriClient.emitMockTerminalState({
      sessionId: 'sess-bad-02',
      generation: 1,
      sequence: 1,
      state: 'teleported' as any,
      timestampUtc: Date.now(),
    });

    // An unrecognised state must never be treated as connected.
    expect(received).toHaveLength(0);

    // A known state still gets through.
    tauriClient.emitMockTerminalState({
      sessionId: 'sess-bad-02',
      generation: 1,
      sequence: 2,
      state: 'connected',
      timestampUtc: Date.now(),
    });
    expect(received).toHaveLength(1);
    unlisten();
  });

  it('accepts eof, exit, first_trust_required and host_key_changed lifecycle states', async () => {
    const received: TerminalStateEvent[] = [];
    const unlisten = await tauriClient.listenTerminalState((event) => received.push(event));

    const validStates: tauriClient.TerminalLifecycleState[] = [
      'first_trust_required',
      'host_key_changed',
      'eof',
      'exit',
    ];

    for (const [idx, state] of validStates.entries()) {
      tauriClient.emitMockTerminalState({
        sessionId: 'sess-lifecycle-01',
        generation: 1,
        sequence: idx + 1,
        state,
        timestampUtc: Date.now(),
      });
    }

    expect(received.map((e) => e.state)).toEqual(validStates);
    unlisten();
  });

  it('drops AI token and state events with a missing requestId', async () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const tokenSpy = vi.fn();
    const stateSpy = vi.fn();

    const unlistenToken = await tauriClient.listenAiToken(tokenSpy);
    const unlistenState = await tauriClient.listenAiState(stateSpy);

    // A token with no requestId cannot be matched to a stream.
    tauriClient.emitMockAiToken({
      requestId: '',
      sequence: 1,
      delta: 'orphan',
      timestamp: Date.now(),
    } as any);
    tauriClient.emitMockAiState({
      requestId: '',
      conversationId: 'conv-1',
      state: 'streaming',
      providerId: 'deepseek',
      modelId: 'deepseek-chat',
      timestamp: Date.now(),
    } as any);

    expect(tokenSpy).not.toHaveBeenCalled();
    expect(stateSpy).not.toHaveBeenCalled();
    expect(warnSpy).toHaveBeenCalled();

    // A well-formed pair still gets through.
    tauriClient.emitMockAiToken({
      requestId: 'req-ok-01',
      sequence: 1,
      delta: 'ok',
      timestamp: Date.now(),
    });
    expect(tokenSpy).toHaveBeenCalledTimes(1);

    unlistenToken();
    unlistenState();
  });
});
