import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';
import App from '../App.svelte';
import SftpPanel from '../components/SftpPanel.svelte';
import SftpPanelHarness from './fixtures/SftpPanelHarness.svelte';
import {
  normalizeWorkspaceLayout,
  canonicalizeRemotePath,
  normalizeSftpLastPaths,
  DEFAULT_WORKSPACE_LAYOUT,
  MAX_SFTP_LAST_PATHS,
  type WorkspaceLayout,
} from '../services/tauriClient';
import type { HostItem, SessionInfo, SftpFileItem } from '../types/workspace';

async function flushUi(rounds = 6) {
  for (let i = 0; i < rounds; i++) {
    await new Promise((resolve) => setTimeout(resolve, 10));
    await tick();
  }
}

async function waitFor(predicate: () => boolean, timeoutMs = 2500): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) {
      throw new Error('waitFor timed out waiting for condition');
    }
    await new Promise((resolve) => setTimeout(resolve, 25));
    await flushUi(2);
  }
}

const HOST_ALPHA: HostItem = {
  id: 'host-alpha',
  name: 'Alpha Host',
  host: '10.0.0.1',
  port: 22,
  protocol: 'SSH',
  os: 'Linux',
  latencyMs: 10,
  group: '生产环境',
  isFavorite: false,
  isDemo: false,
  status: 'online',
};

const HOST_BETA: HostItem = {
  id: 'host-beta',
  name: 'Beta Host',
  host: '10.0.0.2',
  port: 22,
  protocol: 'SSH',
  os: 'Linux',
  latencyMs: 15,
  group: '开发环境',
  isFavorite: false,
  isDemo: false,
  status: 'online',
};

const MOCK_FILES: SftpFileItem[] = [
  {
    name: 'nginx.conf',
    size: '1.2 KB',
    permissions: '-rw-r--r--',
    modifiedAt: '2026-09-21 10:00:00',
    isDirectory: false,
  },
  {
    name: 'logs',
    size: '4.0 KB',
    permissions: 'drwxr-xr-x',
    modifiedAt: '2026-09-21 10:00:00',
    isDirectory: true,
  },
];

describe('SFTP Path Normalization and Validation', () => {
  it('canonicalizes valid Unix remote paths and collapses repeated slashes and dot', () => {
    expect(canonicalizeRemotePath('/')).toBe('/');
    expect(canonicalizeRemotePath('///')).toBe('/');
    expect(canonicalizeRemotePath('/var/log')).toBe('/var/log');
    expect(canonicalizeRemotePath('///var//log/./nginx//')).toBe('/var/log/nginx');
    expect(canonicalizeRemotePath('/./a/./b/.')).toBe('/a/b');
    expect(canonicalizeRemotePath('/home/user/my documents/data')).toBe('/home/user/my documents/data');
  });

  it('rejects invalid paths without mutating to a different security target', () => {
    expect(canonicalizeRemotePath('')).toBeNull();
    expect(canonicalizeRemotePath('   ')).toBeNull();
    expect(canonicalizeRemotePath(' /var/log ')).toBeNull();
    expect(canonicalizeRemotePath('var/log')).toBeNull();
    expect(canonicalizeRemotePath('/var/www/../etc/passwd')).toBeNull();
    expect(canonicalizeRemotePath('/..')).toBeNull();
    expect(canonicalizeRemotePath('/a/b/c/../../../../root')).toBeNull();
    expect(canonicalizeRemotePath('/var\\log')).toBeNull();
    expect(canonicalizeRemotePath('/var/\0/app')).toBeNull();
    expect(canonicalizeRemotePath('/var/\n/app')).toBeNull();
    expect(canonicalizeRemotePath('/var/\r/app')).toBeNull();
    expect(canonicalizeRemotePath(`/${'a'.repeat(4097)}`)).toBeNull();
  });

  it('normalizes camelCase and snake_case inputs with prototype pollution defense', () => {
    const rawWithPollution = JSON.parse(`{
      "__proto__": { "polluted": "yes" },
      "constructor": { "prototype": { "polluted": "yes" } },
      "prototype": "/bad/path",
      "host-1": "///var//log/./nginx//",
      "host-2": "/home/admin"
    }`);

    const normalized = normalizeSftpLastPaths(rawWithPollution);
    expect((normalized as any).polluted).toBeUndefined();
    expect((Object.prototype as any).polluted).toBeUndefined();
    expect(Object.prototype.hasOwnProperty.call(normalized, '__proto__')).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(normalized, 'constructor')).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(normalized, 'prototype')).toBe(false);
    expect(normalized['host-1']).toBe('/var/log/nginx');
    expect(normalized['host-2']).toBe('/home/admin');

    const snakeLayout = normalizeWorkspaceLayout({
      sftp_last_paths: {
        'host-snake': '///srv//data//',
      },
    });
    expect(snakeLayout.sftpLastPaths['host-snake']).toBe('/srv/data');
  });

  it('caps sftpLastPaths to 50 entries and maintains host isolation', () => {
    const manyEntries: Record<string, string> = {};
    for (let i = 0; i < 65; i++) {
      manyEntries[`host-${i.toString().padStart(3, '0')}`] = `/dir/${i}`;
    }

    const normalized = normalizeSftpLastPaths(manyEntries);
    const keys = Object.keys(normalized);
    expect(keys.length).toBe(MAX_SFTP_LAST_PATHS);
    expect(normalized['host-000']).toBe('/dir/0');
    expect(normalized['host-049']).toBe('/dir/49');
    expect(normalized['host-050']).toBeUndefined();
  });
});

describe('SftpPanel component path resolution, persistence, and fallback', () => {
  let target: HTMLElement;

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(() => {
    document.body.innerHTML = '';
    vi.restoreAllMocks();
  });

  it('tries restored canonical path first and confirms path only after list succeeds', async () => {
    const tauriClient = await import('../services/tauriClient');
    const listSpy = vi.spyOn(tauriClient, 'listSftpFiles').mockResolvedValue(MOCK_FILES);
    const homeSpy = vi.spyOn(tauriClient, 'resolveSftpHome').mockResolvedValue('/home/user');
    const onPathConfirmed = vi.fn();

    const component = mount(SftpPanel, {
      target,
      props: {
        files: [],
        transfers: [],
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected',
        restoredPath: '///var//log/./nginx//',
        onPathConfirmed,
      },
    });

    await flushUi(8);

    expect(listSpy).toHaveBeenCalledWith('sess-alpha', '/var/log/nginx');
    expect(homeSpy).not.toHaveBeenCalled();
    expect(onPathConfirmed).toHaveBeenCalledWith('/var/log/nginx');

    unmount(component);
  });

  it('falls back to remote home if stored path fails, and only persists fallback on success', async () => {
    const tauriClient = await import('../services/tauriClient');
    const listSpy = vi.spyOn(tauriClient, 'listSftpFiles').mockImplementation(async (_sess, path) => {
      if (path === '/stale/directory') {
        throw new Error('Directory not found');
      }
      return MOCK_FILES;
    });
    const homeSpy = vi.spyOn(tauriClient, 'resolveSftpHome').mockResolvedValue('/home/developer');
    const onPathConfirmed = vi.fn();

    const component = mount(SftpPanel, {
      target,
      props: {
        files: [],
        transfers: [],
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected',
        restoredPath: '/stale/directory',
        onPathConfirmed,
      },
    });

    await flushUi(8);

    // Stored path tried first
    expect(listSpy).toHaveBeenNthCalledWith(1, 'sess-alpha', '/stale/directory');
    // Fallback to resolveSftpHome
    expect(homeSpy).toHaveBeenCalledWith('sess-alpha');
    // Fallback path listed
    expect(listSpy).toHaveBeenNthCalledWith(2, 'sess-alpha', '/home/developer');
    // Only the successful fallback is confirmed and persisted
    expect(onPathConfirmed).toHaveBeenCalledTimes(1);
    expect(onPathConfirmed).toHaveBeenCalledWith('/home/developer');

    unmount(component);
  });

  it('falls back to root if stored path AND home resolution both fail', async () => {
    const tauriClient = await import('../services/tauriClient');
    const listSpy = vi.spyOn(tauriClient, 'listSftpFiles').mockImplementation(async (_sess, path) => {
      if (path === '/stale/dir') {
        throw new Error('No such directory');
      }
      return MOCK_FILES;
    });
    const homeSpy = vi.spyOn(tauriClient, 'resolveSftpHome').mockRejectedValue(new Error('Home resolution failed'));
    const onPathConfirmed = vi.fn();

    const component = mount(SftpPanel, {
      target,
      props: {
        files: [],
        transfers: [],
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected',
        restoredPath: '/stale/dir',
        onPathConfirmed,
      },
    });

    await flushUi(8);

    expect(listSpy).toHaveBeenNthCalledWith(1, 'sess-alpha', '/stale/dir');
    expect(homeSpy).toHaveBeenCalledWith('sess-alpha');
    expect(listSpy).toHaveBeenNthCalledWith(2, 'sess-alpha', '/');
    expect(onPathConfirmed).toHaveBeenCalledTimes(1);
    expect(onPathConfirmed).toHaveBeenCalledWith('/');

    unmount(component);
  });

  it('does not persist and does not loop infinitely when fallback list also fails', async () => {
    const tauriClient = await import('../services/tauriClient');
    const listSpy = vi.spyOn(tauriClient, 'listSftpFiles').mockRejectedValue(new Error('Permission denied'));
    const homeSpy = vi.spyOn(tauriClient, 'resolveSftpHome').mockResolvedValue('/root');
    const onPathConfirmed = vi.fn();

    const component = mount(SftpPanel, {
      target,
      props: {
        files: [],
        transfers: [],
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected',
        restoredPath: '/missing/path',
        onPathConfirmed,
      },
    });

    await flushUi(8);

    expect(listSpy).toHaveBeenCalledTimes(2); // /missing/path and /root
    expect(onPathConfirmed).not.toHaveBeenCalled();
    expect(target.textContent).toContain('Permission denied');

    unmount(component);
  });

  it('sends zero SFTP requests when session is disconnected or connecting', async () => {
    const tauriClient = await import('../services/tauriClient');
    const listSpy = vi.spyOn(tauriClient, 'listSftpFiles');
    const homeSpy = vi.spyOn(tauriClient, 'resolveSftpHome');

    const component = mount(SftpPanel, {
      target,
      props: {
        files: [],
        transfers: [],
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'disconnected',
        restoredPath: '/var/log',
      },
    });

    await flushUi(6);

    expect(listSpy).not.toHaveBeenCalled();
    expect(homeSpy).not.toHaveBeenCalled();
    expect(target.textContent).toContain('SSH 会话尚未连接');

    unmount(component);
  });

  it('ignores older async results when host or session changes rapidly', async () => {
    const tauriClient = await import('../services/tauriClient');
    let resolveFirstList: (files: SftpFileItem[]) => void;
    const firstListPromise = new Promise<SftpFileItem[]>((res) => {
      resolveFirstList = res;
    });

    const listSpy = vi.spyOn(tauriClient, 'listSftpFiles').mockImplementation((_sess, path) => {
      if (path === '/host-alpha/path') {
        return firstListPromise;
      }
      return Promise.resolve(MOCK_FILES);
    });

    const onPathConfirmed = vi.fn();

    const harness = mount(SftpPanelHarness, {
      target,
      props: {
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected',
        restoredPath: '/host-alpha/path',
        onPathConfirmed,
      },
    });

    await flushUi(2);
    expect(listSpy).toHaveBeenCalledWith('sess-alpha', '/host-alpha/path');

    // Rapid switch to host-beta before sess-alpha resolves
    harness.updateSession('host-beta', 'sess-beta', 'connected', '/host-beta/path');
    await flushUi(6);

    expect(listSpy).toHaveBeenCalledWith('sess-beta', '/host-beta/path');
    expect(onPathConfirmed).toHaveBeenCalledWith('/host-beta/path');

    // Now sess-alpha finishes late
    resolveFirstList!(MOCK_FILES);
    await flushUi(6);

    // host-alpha callback must NOT be called
    expect(onPathConfirmed).not.toHaveBeenCalledWith('/host-alpha/path');
    expect(onPathConfirmed).toHaveBeenCalledTimes(1);

    unmount(harness);
  });

  it('an async result started for host/session A can never call the current callback and store its path under host B after props switch', async () => {
    const tauriClient = await import('../services/tauriClient');
    let resolveAlphaList: (files: SftpFileItem[]) => void;
    const alphaPromise = new Promise<SftpFileItem[]>((res) => {
      resolveAlphaList = res;
    });

    vi.spyOn(tauriClient, 'listSftpFiles').mockImplementation((sess, _path) => {
      if (sess === 'sess-alpha') {
        return alphaPromise;
      }
      return Promise.resolve(MOCK_FILES);
    });

    const confirmedCalls: string[] = [];
    const onPathConfirmed = vi.fn((path: string) => {
      confirmedCalls.push(path);
    });

    const harness = mount(SftpPanelHarness, {
      target,
      props: {
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected',
        restoredPath: '/host-alpha/exclusive',
        onPathConfirmed,
      },
    });

    await flushUi(2);

    // Rapid switch to host-beta
    harness.updateSession('host-beta', 'sess-beta', 'connected', '/host-beta/path');
    await flushUi(6);

    expect(confirmedCalls).toEqual(['/host-beta/path']);

    // Now host-alpha's async list finishes late
    resolveAlphaList!(MOCK_FILES);
    await flushUi(6);

    // Host A's result must NEVER call the callback or be stored after props switch
    expect(confirmedCalls).toEqual(['/host-beta/path']);
    expect(onPathConfirmed).toHaveBeenCalledTimes(1);

    unmount(harness);
  });

  it('validates user input and rejects directory traversal without persisting', async () => {
    const tauriClient = await import('../services/tauriClient');
    const listSpy = vi.spyOn(tauriClient, 'listSftpFiles').mockResolvedValue(MOCK_FILES);
    const onPathConfirmed = vi.fn();

    const component = mount(SftpPanel, {
      target,
      props: {
        files: [],
        transfers: [],
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected',
        restoredPath: '/var/log',
        onPathConfirmed,
      },
    });

    await flushUi(6);
    expect(onPathConfirmed).toHaveBeenCalledWith('/var/log');
    onPathConfirmed.mockClear();
    listSpy.mockClear();

    const pathInput = target.querySelector('.path-bar input') as HTMLInputElement;
    expect(pathInput).not.toBeNull();

    // User types invalid traversal path
    pathInput.value = '/var/www/../etc';
    pathInput.dispatchEvent(new Event('input', { bubbles: true }));
    await tick();
    pathInput.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await flushUi(6);

    expect(target.textContent).toContain('远端路径格式无效');
    expect(listSpy).not.toHaveBeenCalled();
    expect(onPathConfirmed).not.toHaveBeenCalled();

    unmount(component);
  });
});

describe('Workspace Layout restore and host deletion lifecycle', () => {
  let target: HTMLElement;
  let nativeHosts: HostItem[] = [];
  let nativeLayout: WorkspaceLayout = { ...DEFAULT_WORKSPACE_LAYOUT };
  let savedLayouts: WorkspaceLayout[] = [];
  let connectSessionInvocations: string[] = [];

  function installFakeTauri() {
    let callbackId = 0;
    const callbacks = new Map<number, unknown>();

    (window as unknown as { __TAURI_INTERNALS__: unknown }).__TAURI_INTERNALS__ = {
      invoke: async (cmd: string, args?: Record<string, unknown>) => {
        switch (cmd) {
          case 'list_hosts':
            return nativeHosts.map((h) => ({ ...h }));
          case 'get_workspace_layout':
            return { ...nativeLayout };
          case 'save_workspace_layout': {
            const raw = (args?.layout as any) ?? {};
            const normalized = normalizeWorkspaceLayout(raw);
            savedLayouts.push(normalized);
            nativeLayout = { ...normalized };
            return normalized;
          }
          case 'list_active_sessions':
            return [] as SessionInfo[];
          case 'connect_session': {
            const hostId = String(args?.hostId ?? '');
            connectSessionInvocations.push(hostId);
            return {
              sessionId: `sess-${hostId}`,
              hostId,
              hostName: hostId,
              status: 'connected',
              connectedAtUtc: Date.now(),
              lastActivityUtc: Date.now(),
              errorMessage: null,
              isDemo: false,
              generation: 1,
            };
          }
          case 'close_session':
            return { closed: true };
          case 'delete_host_with_report': {
            const hostId = String(args?.hostId ?? '');
            nativeHosts = nativeHosts.filter((h) => h.id !== hostId);
            return {
              hostId,
              sessionStopped: true,
              sessionStopError: null,
              resourcesReleased: true,
              credentialsRemoved: ['password'],
              credentialsFailed: [],
              hostRecordRemoved: true,
              knownHostPinRetained: true,
              knownHostPinRemoved: false,
              auditRecorded: false,
            };
          }
          case 'list_host_groups':
            return [];
          case 'get_app_settings':
            return {
              executionMode: 'SuggestOnly',
              defaultAiProviderId: null,
              terminalFontSize: 13,
              terminalScrollbackLines: 1000,
              autoRedactContext: true,
              maxContextBytes: 32768,
            };
          case 'list_ai_providers':
            return [];
          case 'get_terminal_buffer':
            return { sessionId: args?.sessionId ?? '', lines: [], activePrompt: '$' };
          case 'plugin:event|listen':
            return 1;
          case 'plugin:event|unlisten':
            return null;
          default:
            return null;
        }
      },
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

    (
      window as unknown as { __TAURI_EVENT_PLUGIN_INTERNALS__: unknown }
    ).__TAURI_EVENT_PLUGIN_INTERNALS__ = {
      unregisterListener: () => {},
    };
  }

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
    nativeHosts = [
      { ...HOST_ALPHA, isDemo: false },
      { ...HOST_BETA, isDemo: false },
    ];
    nativeLayout = {
      ...DEFAULT_WORKSPACE_LAYOUT,
      openHostIds: ['host-alpha', 'host-beta'],
      activeHostId: 'host-alpha',
      sftpPanelVisible: true,
      sftpLastPaths: {
        'host-alpha': '/var/log/alpha',
        'host-beta': '/home/beta/data',
        'deleted-ghost-host': '/var/ghost',
      },
    };
    savedLayouts = [];
    connectSessionInvocations = [];
    installFakeTauri();
  });

  afterEach(() => {
    document.body.innerHTML = '';
    delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
    delete (window as unknown as { __TAURI_EVENT_PLUGIN_INTERNALS__?: unknown }).__TAURI_EVENT_PLUGIN_INTERNALS__;
    vi.restoreAllMocks();
  });

  it('restoring view state makes zero connect_session calls and filters out ghost hosts', async () => {
    const component = mount(App, { target });
    await flushUi(8);

    // Restoring layout must NEVER dial a server
    expect(connectSessionInvocations.length).toBe(0);

    // Deleting a host cleans its path from sftpLastPaths
    const deleteBtn = target.querySelector('[data-testid="btn-delete-host-host-alpha"]') as HTMLButtonElement;
    if (deleteBtn) {
      deleteBtn.click();
      await flushUi(8);

      // Wait for debounced layout write
      await waitFor(() => savedLayouts.some((l) => l.sftpLastPaths['host-alpha'] === undefined && l.sftpLastPaths['host-beta'] === '/home/beta/data'));

      const lastSaved = savedLayouts[savedLayouts.length - 1]!;
      expect(lastSaved.sftpLastPaths['host-alpha']).toBeUndefined();
      expect(lastSaved.sftpLastPaths['deleted-ghost-host']).toBeUndefined();
      expect(lastSaved.sftpLastPaths['host-beta']).toBe('/home/beta/data');
    }

    unmount(component);
  });
});
