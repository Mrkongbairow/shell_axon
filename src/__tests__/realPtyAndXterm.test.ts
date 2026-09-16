import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';
import TerminalPanel from '../components/TerminalPanel.svelte';
import TerminalConnectionHarness from './fixtures/TerminalConnectionHarness.svelte';
import type { HostItem, SessionInfo, TerminalOutputEvent, TerminalStateEvent } from '../types/workspace';
import {
  MockTerminalAdapter,
  createTerminalAdapter,
} from '../services/terminalAdapter';
import * as tauriClient from '../services/tauriClient';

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
  });

  afterEach(() => {
    container.remove();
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

    // Simulate input submission via command dock
    const inputEl = target.querySelector('[data-testid="input-terminal-cmd"]') as HTMLInputElement;
    inputEl.value = 'cat /etc/os-release';
    inputEl.dispatchEvent(new Event('input'));

    const form = inputEl.closest('form') as HTMLFormElement;
    form.dispatchEvent(new Event('submit'));
    await flushUi();

    expect(sendInputSpy).toHaveBeenCalledWith('sess-real-a', 'cat /etc/os-release\r');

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
