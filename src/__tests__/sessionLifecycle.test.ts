/**
 * Workspace session-lifecycle invariants (P0-01 / P0-08).
 *
 * These tests mount the real `App.svelte` and drive it through the real
 * `services/tauriClient` code path, by faking only the Tauri IPC boundary
 * (`window.__TAURI_INTERNALS__`). Nothing in the app under test is stubbed, so a
 * regression in either the workspace logic or the IPC normalisation fails here.
 *
 * The invariants: the Rust session manager stays the single source of truth. The
 * workspace must never invent a connection, never keep a phantom one alive, and
 * must always re-read authoritative state after connect/close/delete.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';

import App from '../App.svelte';
import { clearMockTerminalEventListeners, emitMockTerminalState } from '../services/tauriClient';

/**
 * Lets the workspace's async initialisation settle.
 *
 * `tauriClient` reaches the IPC layer through dynamic `import()`, which resolves
 * on a macrotask rather than a microtask. Yielding only microtasks would let
 * assertions run before the workspace has read authoritative session state.
 */
async function flushUi(rounds = 6) {
  for (let i = 0; i < rounds; i++) {
    await new Promise((resolve) => setTimeout(resolve, 0));
    await tick();
  }
}

interface FakeSession {
  sessionId: string;
  hostId: string;
  hostName: string;
  status: string;
  connectedAtUtc: number | null;
  lastActivityUtc: number;
  errorMessage: string | null;
  isDemo: boolean;
  generation: number;
}

/** Native session store the fake backend serves `list_active_sessions` from. */
let nativeSessions: FakeSession[] = [];
let pendingSessionList: Promise<FakeSession[]> | undefined;
/** Ordered log of session-mutating commands, to assert call ordering. */
let sessionCommandLog: string[] = [];
/** Every command name the workspace invoked, for "did it dial?" assertions. */
let invokedCommands: string[] = [];
/** Monotonic counter so a freshly created session gets a distinct id. */
let sessionSeq = 0;
/** Hosts the fake backend reports (populated in beforeEach), or an error to raise. */
let nativeHosts: unknown[] = [];
let hostListError: string | null = null;
let sftpHomeError: string | null = null;
let showAssistant = false;

const REAL_HOST = {
  id: 'prod-01',
  name: 'prod-01',
  host: '192.0.2.10',
  port: 22,
  protocol: 'SSH',
  os: 'Linux',
  latencyMs: 0,
  group: '生产环境',
  isFavorite: false,
  isDemo: false,
};

function sessionFor(hostId: string, generation: number, status = 'connected'): FakeSession {
  return {
    sessionId: `sess-${hostId}`,
    hostId,
    hostName: hostId,
    status,
    connectedAtUtc: 1700000000,
    lastActivityUtc: 1700000000,
    errorMessage: null,
    isDemo: false,
    generation,
  };
}

/** Registered native event handlers, keyed by event name. */
const nativeEventHandlers = new Map<string, (event: { payload: unknown }) => void>();

async function dispatchInvoke(command: string, payload?: Record<string, unknown>) {
  invokedCommands.push(command);

  switch (command) {
    case 'get_runtime_profile_status':
      return { isIsolatedTrial: false, memoryOnlyCredentials: false, sshAgentSupported: false };
    case 'list_hosts':
      if (hostListError) throw new Error(hostListError);
      return nativeHosts;
    case 'list_active_sessions': {
      if (pendingSessionList) {
        const pending = pendingSessionList;
        pendingSessionList = undefined;
        return pending;
      }
      return nativeSessions.map((s) => ({ ...s }));
    }
    case 'open_local_terminal':
    case 'connect_session': {
      const hostId = String(payload?.hostId ?? '');
      sessionCommandLog.push(`connect:${hostId}`);
      const existing = nativeSessions.find((s) => s.hostId === hostId);
      // Mirrors the Rust manager: an existing (disconnected) session is reused and
      // its generation advances; a fully closed session is gone, so a genuinely
      // new session id is minted at generation 1.
      const next = existing
        ? { ...existing, status: 'connected', generation: existing.generation + 1 }
        : { ...sessionFor(hostId, 1), sessionId: `sess-${hostId}-${++sessionSeq}` };
      nativeSessions = [...nativeSessions.filter((s) => s.hostId !== hostId), next];
      return { ...next };
    }
    case 'close_session': {
      const sessionId = String(payload?.sessionId ?? '');
      sessionCommandLog.push(`close:${sessionId}`);
      nativeSessions = nativeSessions.filter((s) => s.sessionId !== sessionId);
      return { sessionId, closed: true, aiRequestsCancelled: 0, proposalsInvalidated: 0 };
    }
    case 'disconnect_session':
      sessionCommandLog.push('disconnect');
      return true;
    case 'delete_host':
      sessionCommandLog.push('delete_host');
      return true;
    case 'delete_host_with_report':
      sessionCommandLog.push('delete_host_with_report');
      // The report mirrors what the native side returns: resources stopped,
      // credentials removed, configuration gone, pinned key kept by default.
      return {
        hostId: (payload?.hostId as string) ?? '',
        sessionStopped: true,
        sessionStopError: null,
        credentialsRemoved: ['password', 'private_key', 'passphrase'],
        credentialsFailed: [],
        hostRecordRemoved: true,
        knownHostPinRetained: true,
        knownHostPinRemoved: false,
        auditRecorded: false,
      };
    case 'get_app_settings':
      return {
        executionMode: 'SuggestOnly',
        defaultAiProviderId: null,
        terminalFontSize: 13,
        terminalScrollbackLines: 5000,
        autoRedactContext: true,
        maxContextBytes: 65536,
      };
    case 'list_ai_providers':
      return [];
    case 'get_terminal_buffer':
      return { sessionId: payload?.sessionId ?? '', lines: [], activePrompt: '$' };
    case 'get_workspace_layout':
      return {
        hostPanelVisible: true,
        sftpPanelVisible: true,
        aiPanelVisible: showAssistant,
        demoLogVisible: false,
      };
    case 'save_workspace_layout':
      return true;
    case 'resolve_sftp_home': {
      const sid = String(payload?.sessionId ?? '');
      sessionCommandLog.push(`resolve_sftp_home:${sid}`);
      if (sftpHomeError) throw new Error(sftpHomeError);
      return '/home/ops';
    }
    case 'list_sftp_files': {
      const req = (payload?.req ?? payload) as Record<string, unknown> | undefined;
      const sid = String(req?.sessionId ?? '');
      const path = String(req?.path ?? '');
      sessionCommandLog.push(`list_sftp_files:${sid}:${path}`);
      return [
        {
          name: 'app.log',
          size: 1024,
          isDirectory: false,
          modifiedTime: 1700000000,
          permissions: 'rw-r--r--',
        },
      ];
    }
    case 'send_terminal_input': {
      const sid = String(payload?.sessionId ?? '');
      const input = String(payload?.input ?? '');
      sessionCommandLog.push(`terminal_input:${sid}:${input}`);
      return { sessionId: sid, lines: [], activePrompt: '$' };
    }
    case 'plugin:event|listen':
      return 1;
    case 'plugin:event|unlisten':
      return null;
    default:
      return null;
  }
}

function installFakeTauriInternals() {
  let callbackId = 0;
  const callbacks = new Map<number, unknown>();

  (window as unknown as { __TAURI_INTERNALS__: unknown }).__TAURI_INTERNALS__ = {
    invoke: (cmd: string, args?: Record<string, unknown>) => dispatchInvoke(cmd, args),
    transformCallback: (callback: unknown) => {
      callbackId += 1;
      callbacks.set(callbackId, callback);
      return callbackId;
    },
    unregisterCallback: (id: number) => {
      callbacks.delete(id);
    },
    convertFileSrc: (filePath: string) => filePath,
  };

  // `@tauri-apps/api/event` reaches for this separate global when unlistening.
  // Without it, every `unlisten()` call rejects and vitest reports unhandled
  // rejections, which can mask real failures.
  (
    window as unknown as { __TAURI_EVENT_PLUGIN_INTERNALS__: unknown }
  ).__TAURI_EVENT_PLUGIN_INTERNALS__ = {
    unregisterListener: () => {},
  };
}

describe('Workspace session lifecycle', () => {
  let target: HTMLElement;

  beforeEach(() => {
    nativeSessions = [];
    pendingSessionList = undefined;
    nativeHosts = [REAL_HOST];
    hostListError = null;
    sftpHomeError = null;
    showAssistant = false;
    sessionCommandLog = [];
    invokedCommands = [];
    sessionSeq = 0;
    clearMockTerminalEventListeners();
    installFakeTauriInternals();

    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(() => {
    delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
    delete (window as unknown as { __TAURI_EVENT_PLUGIN_INTERNALS__?: unknown })
      .__TAURI_EVENT_PLUGIN_INTERNALS__;
    target.remove();
  });

  it('reads hosts and sessions through the real IPC boundary', async () => {
    // Guards the suite against a vacuous pass: if the fake IPC boundary stopped
    // working, the "nothing happened" assertions below would succeed trivially.
    const client = await import('../services/tauriClient');
    expect(client.isTauriEnvironment()).toBe(true);
    expect(await client.listHosts()).toHaveLength(1);

    nativeSessions = [sessionFor('prod-01', 1)];
    const active = await client.listActiveSessions();
    expect(active).toHaveLength(1);
    expect(active[0]!.hostId).toBe('prod-01');
    expect(active[0]!.status).toBe('connected');
    expect(active[0]!.generation).toBe(1);
  });

  it('never opens a connection while restoring the workspace', async () => {
    const component = mount(App, { target });
    await flushUi();

    // P0-08: launching the app must not dial a saved host. Restoring view state
    // is not consent to open a network connection to a production server.
    expect(invokedCommands).toContain('list_hosts');
    expect(sessionCommandLog.filter((c) => c.startsWith('connect:'))).toEqual([]);
    expect(nativeSessions).toEqual([]);

    unmount(component);
  });

  it.each([
    ['TIL', 'local', '本机 · 默认 Shell'],
    ['Serial', 'COM3', '串口 · COM3 · 9600 波特'],
    ['RDP', 'desktop.example', 'RDP 3389 · desktop.example'],
  ])('keeps SSH tools off a connected %s tab and restores them on return to SSH', async (protocol, host, label) => {
    showAssistant = true;
    nativeHosts = [REAL_HOST, {
      ...REAL_HOST, id: 'other', name: 'other', protocol, host,
      port: protocol === 'RDP' ? 3389 : 0, serialBaudRate: 9600,
    }];
    nativeSessions = [sessionFor('prod-01', 1), sessionFor('other', 1)];
    const component = mount(App, { target });
    try {
      await vi.waitFor(() => expect(target.textContent).toContain('app.log'));
      const assistantContext = () => target.querySelector('.context-bar')?.textContent;
      expect(assistantContext()).toContain('终端输出');
      const first = target.querySelector('[data-session-id="sess-prod-01"]');
      expect(first).not.toBeNull();
      target.querySelector<HTMLElement>('[data-testid="host-item-other"]')!.click();
      await flushUi();
      expect(target.querySelector('.endpoint-specs')?.textContent).toBe(label);
      expect(target.querySelector('[data-testid="ssh-tools-unavailable"]')).not.toBeNull();
      expect(assistantContext()).toContain('纯对话');
      expect(assistantContext()).not.toContain('终端输出');
      expect(target.querySelector('[data-testid="tool-tab-snippets"]')).toBeNull();
      expect(target.querySelector('[data-testid="btn-toggle-remote-log"]')).toBeNull();
      expect(sessionCommandLog.some((cmd) => cmd.includes('sess-other'))).toBe(false);
      target.querySelector<HTMLElement>('[data-testid="host-item-prod-01"]')!.click();
      await vi.waitFor(() => expect(target.textContent).toContain('app.log'));
      expect(target.querySelector('[data-session-id="sess-prod-01"]')).toBe(first);
      expect(assistantContext()).toContain('终端输出');
      expect(target.querySelector('[data-testid="btn-toggle-remote-log"]')).not.toBeNull();
      expect(invokedCommands).not.toContain('connect_session');
      expect(invokedCommands).not.toContain('open_local_terminal');
    } finally {
      await unmount(component);
    }
  });

  it('opens TIL only through the dedicated window command after an explicit click', async () => {
    nativeHosts = [{ ...REAL_HOST, host: 'local', protocol: 'TIL', port: 0 }];
    const component = mount(App, { target });
    try {
      await vi.waitFor(() => expect(target.querySelector('[data-testid="btn-terminal-connect"]')).not.toBeNull());
      expect(invokedCommands).toContain('get_runtime_profile_status');
      expect(invokedCommands).not.toContain('open_local_terminal');
      target.querySelector<HTMLButtonElement>('[data-testid="btn-terminal-connect"]')!.click();
      await vi.waitFor(() => expect(target.textContent).toContain('本地终端已在独立窗口打开'));
      expect(invokedCommands.filter((cmd) => cmd === 'open_local_terminal')).toHaveLength(1);
      expect(invokedCommands).not.toContain('connect_session');
      expect(invokedCommands).not.toContain('resolve_sftp_home');
      expect(invokedCommands).not.toContain('get_terminal_buffer');
      expect(target.querySelector('[data-testid="terminal-input-hint"]')).toBeNull();
    } finally {
      await unmount(component);
    }
  });

  it.each(['empty list', 'read error'])('ignores a stale startup %s after a successful connect', async (outcome) => {
    let finish!: () => void;
    pendingSessionList = new Promise<FakeSession[]>((resolve, reject) => {
      finish = () => outcome === 'empty list' ? resolve([]) : reject(new Error('obsolete read error'));
    });
    const component = mount(App, { target });
    try {
      await vi.waitFor(() => expect(invokedCommands).toContain('list_active_sessions'));
      target.querySelector<HTMLButtonElement>('[data-testid="btn-terminal-connect"]')!.click();
      await vi.waitFor(() => expect(target.textContent).toContain('app.log'));
      expect(invokedCommands.filter((cmd) => cmd === 'list_active_sessions').length).toBeGreaterThan(1);
      const screen = target.querySelector('[data-session-id="sess-prod-01-1"]');
      expect(screen).not.toBeNull();
      finish();
      await flushUi();
      expect(target.querySelector('[data-session-id="sess-prod-01-1"]')).toBe(screen);
      expect(target.querySelector('.status-badge')?.textContent?.trim()).toBe('已连接');
      expect(target.textContent).not.toContain('obsolete read error');
      expect(invokedCommands.filter((cmd) => cmd === 'connect_session')).toHaveLength(1);
    } finally {
      finish();
      await unmount(component);
    }
  });

  it('restores an already-live session without reconnecting it', async () => {
    nativeSessions = [sessionFor('prod-01', 3)];

    const component = mount(App, { target });
    await flushUi();

    // An existing native session is adopted as-is; no redundant connect is issued.
    expect(sessionCommandLog.filter((c) => c.startsWith('connect:'))).toEqual([]);

    unmount(component);
  });

  it('reconnect tears down the old generation before establishing a new one', async () => {
    nativeSessions = [sessionFor('prod-01', 1)];

    const component = mount(App, { target });
    await flushUi();

    // Precondition: the authoritative session was adopted into the workspace.
    const badge = target.querySelector('.status-badge');
    expect(badge?.textContent?.trim()).toBe('已连接');
    expect(invokedCommands).toContain('list_active_sessions');

    const reconnect = target.querySelector(
      '[data-testid="btn-reconnect-session"]'
    ) as HTMLButtonElement;
    expect(reconnect).not.toBeNull();

    reconnect.click();
    await flushUi(14);

    // The old session must be closed first, then a fresh connect issued. The
    // previous implementation only disconnected the backend and left the local
    // cache saying "connected", so reconnect silently did nothing.
    expect(sessionCommandLog).toContain('close:sess-prod-01');
    const connectIndex = sessionCommandLog.findIndex((c) => c.startsWith('connect:'));
    const closeIndex = sessionCommandLog.findIndex((c) => c.startsWith('close:'));
    expect(connectIndex).toBeGreaterThan(closeIndex);

    // Exactly one live session remains, and it is a genuinely new one rather than
    // the torn-down session being reported as still connected.
    const live = nativeSessions.filter((s) => s.hostId === 'prod-01');
    expect(live).toHaveLength(1);
    expect(live[0]!.sessionId).not.toBe('sess-prod-01');
    expect(live[0]!.status).toBe('connected');

    unmount(component);
  });

  it('does not report a connection that the backend no longer has', async () => {
    nativeSessions = [sessionFor('prod-01', 1)];

    const component = mount(App, { target });
    await flushUi();

    // Precondition: the authoritative session is reflected in the UI.
    expect(target.querySelector('.status-badge')?.textContent?.trim()).toBe('已连接');

    // Open a tab for the host (selection is view-only and must not dial).
    const hostItem = target.querySelector('[data-testid="host-item-prod-01"]') as HTMLElement;
    hostItem.click();
    await flushUi();

    const tab = target.querySelector('[data-testid="tab-prod-01"]');
    expect(tab?.querySelector('.tab-dot.connected')).not.toBeNull();

    // The remote end hangs up: the backend drops the session and reports it on the
    // native session-state channel, as a real SSH disconnect would.
    nativeSessions = [];
    emitMockTerminalState({
      sessionId: 'sess-prod-01',
      generation: 2,
      sequence: 0,
      state: 'disconnected',
      exitStatus: null,
      errorMessage: null,
      timestampUtc: 1700000100,
    });
    await flushUi(14);

    // The workspace re-reads authoritative state, so no phantom "connected"
    // indicator may survive.
    const afterTab = target.querySelector('[data-testid="tab-prod-01"]');
    expect(afterTab?.querySelector('.tab-dot.connected')).toBeNull();
    expect(invokedCommands.filter((c) => c === 'list_active_sessions').length).toBeGreaterThan(1);

    unmount(component);
  });

  it('stops the live session before deleting the host configuration', async () => {
    nativeSessions = [sessionFor('prod-01', 1)];
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true);

    const component = mount(App, { target });
    await flushUi();

    const hostItem = target.querySelector('[data-testid="host-item-prod-01"]');
    expect(hostItem).not.toBeNull();
    const deleteBtn = hostItem!.querySelector('.delete-btn') as HTMLButtonElement;
    expect(deleteBtn).not.toBeNull();

    deleteBtn.click();
    await flushUi(14);

    // Ordering matters: deleting the config first would leave the session running
    // in the background with no UI entry pointing at it.
    const closeIndex = sessionCommandLog.findIndex((c) => c.startsWith('close:'));
    const deleteIndex = sessionCommandLog.indexOf('delete_host_with_report');
    expect(closeIndex).toBeGreaterThanOrEqual(0);
    expect(deleteIndex).toBeGreaterThan(closeIndex);

    // And the host must have no surviving native session.
    expect(nativeSessions).toEqual([]);

    confirmSpy.mockRestore();
    unmount(component);
  });

  it('shows the host list so session assertions are meaningful', async () => {
    const component = mount(App, { target });
    await flushUi();

    // Guards the two "nothing happened" assertions above against a vacuous pass:
    // if the workspace failed to render hosts, those tests would pass trivially.
    expect(target.querySelector('[data-testid="host-item-prod-01"]')).not.toBeNull();

    unmount(component);
  });
});

/**
 * Demo content must stay inside the demo data domain (P0-03).
 *
 * A real workspace showing fixture hosts, fixture conversations or fixture
 * credentials is worse than showing nothing: the user cannot tell invented
 * infrastructure from their own.
 */
describe('Workspace demo-content isolation', () => {
  let target: HTMLElement;

  /** Strings that only ever come from the demo fixtures. */
  const DEMO_MARKERS = [
    'web-prod-01',
    'api-prod-01',
    'db-prod-01',
    'bastion-hk',
    'demo_password',
    '10.0.1.12',
    '192.168.1.10',
    '帮我排查这台服务器的 502 错误',
    '上游应用未启动',
  ];

  beforeEach(() => {
    nativeSessions = [];
    nativeHosts = [REAL_HOST];
    hostListError = null;
    sessionCommandLog = [];
    invokedCommands = [];
    sessionSeq = 0;
    clearMockTerminalEventListeners();
    installFakeTauriInternals();

    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(() => {
    delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
    delete (window as unknown as { __TAURI_EVENT_PLUGIN_INTERNALS__?: unknown })
      .__TAURI_EVENT_PLUGIN_INTERNALS__;
    target.remove();
  });

  it('renders no demo content for a real workspace', async () => {
    const component = mount(App, { target });
    await flushUi();

    const text = target.textContent ?? '';
    for (const marker of DEMO_MARKERS) {
      expect(text).not.toContain(marker);
    }

    // The real host is the only one present.
    expect(target.querySelectorAll('[data-testid^="host-item-"]').length).toBe(1);

    unmount(component);
  });

  it('shows an empty state rather than placeholder hosts when none are saved', async () => {
    nativeHosts = [];

    const component = mount(App, { target });
    await flushUi();

    expect(target.querySelectorAll('[data-testid^="host-item-"]').length).toBe(0);
    const text = target.textContent ?? '';
    for (const marker of DEMO_MARKERS) {
      expect(text).not.toContain(marker);
    }
    // Honest empty state, and the reconnect control is disabled rather than live.
    const reconnect = target.querySelector('[data-testid="btn-reconnect-session"]') as HTMLButtonElement;
    expect(reconnect?.disabled).toBe(true);

    unmount(component);
  });

  it('surfaces a host-list failure instead of falling back to demo hosts', async () => {
    hostListError = 'keyring unavailable';

    const component = mount(App, { target });
    await flushUi();

    const text = target.textContent ?? '';
    expect(text).toContain('主机列表加载失败');
    for (const marker of DEMO_MARKERS) {
      expect(text).not.toContain(marker);
    }

    unmount(component);
  });

  it('opens a real host with an empty assistant conversation', async () => {
    const component = mount(App, { target });
    await flushUi();

    const text = target.textContent ?? '';
    // The fixture 502 diagnosis must not be pre-loaded into a real host's chat.
    expect(text).not.toContain('帮我排查这台服务器的 502 错误');
    expect(text).not.toContain('上游应用未启动');

    unmount(component);
  });

  it('connects a real SSH host, mounts terminal layer, and makes SFTP available with matching session id', async () => {
    const component = mount(App, { target });
    await flushUi();

    // Trigger connect from tab bar reconnect button
    const reconnectBtn = target.querySelector('[data-testid="btn-reconnect-session"]') as HTMLButtonElement;
    expect(reconnectBtn).not.toBeNull();
    reconnectBtn.click();
    await flushUi(12);

    // Session status in UI reflects connected
    expect(target.querySelector('.status-badge')?.textContent?.trim()).toBe('已连接');

    // Terminal session layer is mounted for the real session
    const activeSession = nativeSessions.find((s) => s.hostId === 'prod-01' && s.status === 'connected');
    expect(activeSession).toBeDefined();
    const sessionLayer = target.querySelector(`[data-session-id="${activeSession!.sessionId}"]`);
    expect(sessionLayer).not.toBeNull();

    // SFTP commands invoked with the matching authoritative session id
    expect(sessionCommandLog).toContain(`resolve_sftp_home:${activeSession!.sessionId}`);
    expect(
      sessionCommandLog.some((c) => c.startsWith(`list_sftp_files:${activeSession!.sessionId}:`))
    ).toBe(true);

    unmount(component);
  });

  it('falls back to root directory if remote home directory resolution fails, keeping SFTP usable', async () => {
    sftpHomeError = 'remote home resolution command timed out';
    const component = mount(App, { target });
    await flushUi();

    const reconnectBtn = target.querySelector('[data-testid="btn-reconnect-session"]') as HTMLButtonElement;
    reconnectBtn.click();
    await flushUi(12);

    const activeSession = nativeSessions.find((s) => s.hostId === 'prod-01' && s.status === 'connected');
    expect(activeSession).toBeDefined();

    // SftpPanel attempted resolve_sftp_home, failed, and gracefully fell back to listing '/'
    expect(sessionCommandLog).toContain(`resolve_sftp_home:${activeSession!.sessionId}`);
    expect(sessionCommandLog).toContain(`list_sftp_files:${activeSession!.sessionId}:/`);

    unmount(component);
  });

  it('never fabricates success when native connection fails', async () => {
    const origInvoke = (window as unknown as { __TAURI_INTERNALS__: { invoke: Function } }).__TAURI_INTERNALS__.invoke;
    (window as unknown as { __TAURI_INTERNALS__: { invoke: Function } }).__TAURI_INTERNALS__.invoke = (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === 'connect_session') {
        const hostId = String(args?.hostId ?? '');
        return Promise.resolve({
          sessionId: `sess-fail-${hostId}`,
          hostId,
          hostName: hostId,
          status: 'error',
          connectedAtUtc: null,
          lastActivityUtc: 1700000000,
          errorMessage: '目标主机外部认证凭据未配置或网络不可达',
          isDemo: false,
          generation: 1,
        });
      }
      return origInvoke(cmd, args);
    };

    const component = mount(App, { target });
    await flushUi();

    const reconnectBtn = target.querySelector('[data-testid="btn-reconnect-session"]') as HTMLButtonElement;
    reconnectBtn.click();
    await flushUi(12);

    // Terminal reflects error, not connected
    expect(target.querySelector('.status-badge')?.textContent?.trim()).not.toBe('已连接');
    expect(target.querySelector('[data-testid="terminal-error-state"]')).not.toBeNull();

    // SFTP does not issue file operations against failed session
    expect(sessionCommandLog.filter((c) => c.startsWith('resolve_sftp_home:'))).toHaveLength(0);
    expect(sessionCommandLog.filter((c) => c.startsWith('list_sftp_files:'))).toHaveLength(0);

    unmount(component);
  });
});
