import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';
import App from '../App.svelte';
import {
  normalizeWorkspaceLayout,
  saveWorkspaceLayout,
  getWorkspaceLayout,
  DEFAULT_WORKSPACE_LAYOUT,
  isValidHostId,
  type WorkspaceLayout,
} from '../services/tauriClient';
import type { HostItem, SessionInfo } from '../types/workspace';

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

const HOST_A: HostItem = {
  id: 'host-a',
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

const HOST_B: HostItem = {
  id: 'host-b',
  name: 'Bravo Host',
  host: '10.0.0.2',
  port: 22,
  protocol: 'SSH',
  os: 'Linux',
  latencyMs: 15,
  group: '生产环境',
  isFavorite: false,
  isDemo: false,
  status: 'online',
};

const HOST_C: HostItem = {
  id: 'host-c',
  name: 'Charlie Host',
  host: '10.0.0.3',
  port: 22,
  protocol: 'SSH',
  os: 'Linux',
  latencyMs: 20,
  group: '开发环境',
  isFavorite: false,
  isDemo: false,
  status: 'online',
};

describe('Workspace tabs layout persistence', () => {
  let target: HTMLElement;
  let nativeHosts: HostItem[] = [];
  let nativeLayout: WorkspaceLayout = { ...DEFAULT_WORKSPACE_LAYOUT };
  let savedLayouts: WorkspaceLayout[] = [];
  let connectSessionInvocations: string[] = [];
  let invokedCommands: string[] = [];

  function installFakeTauri() {
    let callbackId = 0;
    const callbacks = new Map<number, unknown>();

    (window as unknown as { __TAURI_INTERNALS__: unknown }).__TAURI_INTERNALS__ = {
      invoke: async (cmd: string, args?: Record<string, unknown>) => {
        invokedCommands.push(cmd);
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
    nativeHosts = [HOST_A, HOST_B, HOST_C];
    nativeLayout = { ...DEFAULT_WORKSPACE_LAYOUT };
    savedLayouts = [];
    connectSessionInvocations = [];
    invokedCommands = [];

    installFakeTauri();

    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(() => {
    delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
    delete (window as unknown as { __TAURI_EVENT_PLUGIN_INTERNALS__?: unknown })
      .__TAURI_EVENT_PLUGIN_INTERNALS__;
    target.remove();
    vi.restoreAllMocks();
  });

  it('normalizes workspace layout with camel/snake aliases, trimming, deduplication, order preservation, UTF-8 limit, cap 50, and active fallback', async () => {
    expect(isValidHostId('')).toBe(false);
    expect(isValidHostId('   ')).toBe(false);
    expect(isValidHostId('host with space')).toBe(false);
    expect(isValidHostId('host\nbreak')).toBe(false);
    expect(isValidHostId('host\x00null')).toBe(false);
    expect(isValidHostId('x'.repeat(65))).toBe(false);
    expect(isValidHostId('y'.repeat(64))).toBe(true);
    expect(isValidHostId('valid-id-123')).toBe(true);

    const manyIds: string[] = [];
    for (let i = 0; i < 65; i++) {
      manyIds.push(`host-tab-${String(i).padStart(2, '0')}`);
    }

    const dirty = normalizeWorkspaceLayout({
      open_host_ids: [
        '  h1  ',
        '',
        '   ',
        'h2',
        'h1', // duplicate
        'x'.repeat(65), // oversized
        'y'.repeat(64), // max length valid
        'invalid id with spaces',
        'invalid\nid',
        'h3',
        'h2', // duplicate
      ],
      active_host_id: 'h2',
    });

    expect(dirty.openHostIds).toEqual(['h1', 'h2', 'y'.repeat(64), 'h3']);
    expect(dirty.activeHostId).toBe('h2');

    // Stale active tab falls back to first open
    const staleActive = normalizeWorkspaceLayout({
      openHostIds: ['h1', 'h2'],
      activeHostId: 'stale-host',
    });
    expect(staleActive.openHostIds).toEqual(['h1', 'h2']);
    expect(staleActive.activeHostId).toBe('h1');

    // Empty open tabs gives null activeHostId
    const emptyTabs = normalizeWorkspaceLayout({
      openHostIds: [],
      activeHostId: 'h1',
    });
    expect(emptyTabs.openHostIds).toEqual([]);
    expect(emptyTabs.activeHostId).toBeNull();

    // Cap at 50 tabs
    const capped = normalizeWorkspaceLayout({
      openHostIds: manyIds,
      activeHostId: null,
    });
    expect(capped.openHostIds).toHaveLength(50);
    expect(capped.openHostIds[0]).toBe('host-tab-00');
    expect(capped.openHostIds[49]).toBe('host-tab-49');
    expect(capped.activeHostId).toBe('host-tab-00');

    // Browser layout round-trip
    delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
    const roundTripInput: WorkspaceLayout = {
      ...DEFAULT_WORKSPACE_LAYOUT,
      openHostIds: ['host-b', 'host-a'],
      activeHostId: 'host-a',
    };
    await saveWorkspaceLayout(roundTripInput);
    const loaded = await getWorkspaceLayout();
    expect(loaded.openHostIds).toEqual(['host-b', 'host-a']);
    expect(loaded.activeHostId).toBe('host-a');
  });

  it('restores ordered tabs and active tab with zero connect_session invocations', async () => {
    nativeHosts = [HOST_A, HOST_B, HOST_C];
    nativeLayout = {
      ...DEFAULT_WORKSPACE_LAYOUT,
      openHostIds: ['host-b', 'host-a'],
      activeHostId: 'host-a',
    };

    const component = mount(App, { target });

    await waitFor(() => target.querySelectorAll('.tab').length === 2);

    const tabs = Array.from(target.querySelectorAll('.tab'));
    expect(tabs).toHaveLength(2);
    expect(tabs[0]?.getAttribute('data-testid')).toBe('tab-host-b');
    expect(tabs[1]?.getAttribute('data-testid')).toBe('tab-host-a');

    // Active tab is host-a
    const activeTab = target.querySelector('.tab.active');
    expect(activeTab).not.toBeNull();
    expect(activeTab?.getAttribute('data-testid')).toBe('tab-host-a');

    // Critical: zero connect_session invocations during view-state restore
    expect(connectSessionInvocations).toHaveLength(0);
    expect(invokedCommands.filter((c) => c === 'connect_session')).toHaveLength(0);

    unmount(component);
  });

  it('ignores stale IDs on restore, preserves safe selection, and cleans them on safe save', async () => {
    nativeHosts = [HOST_A, HOST_B];
    nativeLayout = {
      ...DEFAULT_WORKSPACE_LAYOUT,
      openHostIds: ['host-b', 'stale-host-99', 'host-a', 'invalid with spaces'],
      activeHostId: 'stale-host-99', // stale active tab
    };

    const component = mount(App, { target });

    // Wait for layoutLoaded and debounced save
    await waitFor(() => target.querySelectorAll('.tab').length === 2);

    const tabs = Array.from(target.querySelectorAll('.tab'));
    expect(tabs).toHaveLength(2);
    expect(tabs[0]?.getAttribute('data-testid')).toBe('tab-host-b');
    expect(tabs[1]?.getAttribute('data-testid')).toBe('tab-host-a');

    // Active tab falls back to the first valid restored tab (host-b)
    const activeTab = target.querySelector('.tab.active');
    expect(activeTab?.getAttribute('data-testid')).toBe('tab-host-b');

    // Zero connect_session calls
    expect(connectSessionInvocations).toHaveLength(0);

    // Wait for debounced save to persist the cleaned layout
    await waitFor(() => savedLayouts.length > 0);
    const lastSaved = savedLayouts[savedLayouts.length - 1]!;
    expect(lastSaved.openHostIds).toEqual(['host-b', 'host-a']);
    expect(lastSaved.activeHostId).toBe('host-b');

    unmount(component);
  });

  it('eventually saves cleaned openHostIds and activeHostId when closing a tab and deleting a host', async () => {
    nativeHosts = [HOST_A, HOST_B];
    nativeLayout = {
      ...DEFAULT_WORKSPACE_LAYOUT,
      openHostIds: ['host-a', 'host-b'],
      activeHostId: 'host-a',
    };

    const component = mount(App, { target });

    await waitFor(() => target.querySelectorAll('.tab').length === 2);
    await waitFor(() => savedLayouts.length > 0);
    savedLayouts.length = 0;

    // 1. Close tab host-a
    const closeBtnA = target.querySelector('[data-testid="tab-close-host-a"]') as HTMLButtonElement;
    expect(closeBtnA).not.toBeNull();
    closeBtnA.click();

    await waitFor(() => target.querySelectorAll('.tab').length === 1);
    await waitFor(() => savedLayouts.length > 0);

    let lastSaved = savedLayouts[savedLayouts.length - 1]!;
    expect(lastSaved.openHostIds).toEqual(['host-b']);
    expect(lastSaved.activeHostId).toBe('host-b');

    savedLayouts.length = 0;

    // 2. Delete host-b through ConnectionManager
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    const delBtnB = target.querySelector(
      '[data-testid="host-item-host-b"] .delete-btn'
    ) as HTMLButtonElement;
    expect(delBtnB).not.toBeNull();
    delBtnB.click();

    await waitFor(() => target.querySelectorAll('.tab').length === 0);
    await waitFor(() => savedLayouts.length > 0);

    lastSaved = savedLayouts[savedLayouts.length - 1]!;
    expect(lastSaved.openHostIds).toEqual([]);
    expect(lastSaved.activeHostId).toBeNull();

    unmount(component);
  });
});
