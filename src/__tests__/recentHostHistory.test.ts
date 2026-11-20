import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';
import ConnectionManager from '../components/ConnectionManager.svelte';
import ConnectionFeedbackHarness from './fixtures/ConnectionFeedbackHarness.svelte';
import App from '../App.svelte';
import { DEFAULT_WORKSPACE_LAYOUT } from '../services/tauriClient';
import type { HostItem, HostRecencyEntry, RecentHostsResponse, SessionInfo } from '../types/workspace';

async function flushUi(rounds = 6) {
  for (let i = 0; i < rounds; i++) {
    await new Promise((resolve) => setTimeout(resolve, 15));
    await tick();
  }
}

const mockHosts: HostItem[] = [
  {
    id: 'host-prod-1',
    name: 'prod-api-server',
    host: '10.0.1.10',
    port: 22,
    protocol: 'SSH',
    os: 'Ubuntu 22.04',
    latencyMs: 12,
    group: '生产环境',
    isFavorite: true,
    status: 'online',
  },
  {
    id: 'host-dev-1',
    name: 'dev-sandbox',
    host: '192.168.1.50',
    port: 22,
    protocol: 'SSH',
    os: 'Debian 12',
    latencyMs: 5,
    group: '开发环境',
    isFavorite: false,
    status: 'offline',
  },
  {
    id: 'host-jump-1',
    name: 'jump-gateway',
    host: 'jump.internal.net',
    port: 2222,
    protocol: 'SSH',
    os: 'Alpine Linux',
    latencyMs: 35,
    group: '跳板机',
    isFavorite: false,
    status: 'online',
  },
];

describe('Recent Host History & Filter (Frontend)', () => {
  let target: HTMLElement;
  const mountedInstances = new Set<Record<string, unknown>>();
  let origConfirmDescriptor: PropertyDescriptor | undefined;
  let origTauriDescriptor: PropertyDescriptor | undefined;

  function safeMount<T extends Record<string, unknown>>(comp: any, opts: any) {
    const inst = mount(comp, opts);
    mountedInstances.add(inst as Record<string, unknown>);
    return inst;
  }

  async function safeUnmount(inst: any) {
    if (mountedInstances.has(inst)) {
      mountedInstances.delete(inst);
      await unmount(inst);
    }
  }

  beforeEach(() => {
    origConfirmDescriptor = Object.getOwnPropertyDescriptor(window, 'confirm');
    origTauriDescriptor = Object.getOwnPropertyDescriptor(window, '__TAURI_INTERNALS__');
    target = document.createElement('div');
    document.body.appendChild(target);
    window.confirm = () => true;
  });

  afterEach(async () => {
    const cleanupErrors: unknown[] = [];
    for (const inst of Array.from(mountedInstances)) {
      mountedInstances.delete(inst);
      try {
        await unmount(inst);
      } catch (err) {
        cleanupErrors.push(err);
      }
    }
    try {
      await tick();
      document.body.innerHTML = '';
      vi.restoreAllMocks();
    } catch (err) {
      cleanupErrors.push(err);
    } finally {
      if (origConfirmDescriptor) {
        Object.defineProperty(window, 'confirm', origConfirmDescriptor);
      } else {
        delete (window as unknown as { confirm?: unknown }).confirm;
      }

      if (origTauriDescriptor) {
        Object.defineProperty(window, '__TAURI_INTERNALS__', origTauriDescriptor);
      } else {
        delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
      }
    }

    if (cleanupErrors.length > 0) {
      throw cleanupErrors[0];
    }
  });

  describe('ConnectionManager Recent Filter & Presentation', () => {
    it('shows only successfully connected hosts in "最近" tab, not all hosts', async () => {
      const recentEntries: HostRecencyEntry[] = [
        { hostId: 'host-dev-1', connectedAtUtc: 1700000000, isDemo: false },
      ];

      const component = safeMount(ConnectionManager, {
        target,
        props: {
          hosts: mockHosts,
          recentEntries,
        },
      });

      await flushUi();

      // Initially on 'all' tab: all 3 hosts are present
      expect(target.querySelector('[data-testid="host-item-host-prod-1"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="host-item-host-dev-1"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="host-item-host-jump-1"]')).not.toBeNull();

      // Click "最近" filter button
      const recentBtn = target.querySelector<HTMLButtonElement>('[data-testid="tab-filter-recent"]');
      expect(recentBtn).not.toBeNull();
      recentBtn?.click();
      await flushUi();

      // In recent tab: ONLY host-dev-1 is present, NOT host-prod-1 or host-jump-1
      expect(target.querySelector('[data-testid="host-item-host-dev-1"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="host-item-host-prod-1"]')).toBeNull();
      expect(target.querySelector('[data-testid="host-item-host-jump-1"]')).toBeNull();

      await safeUnmount(component);
    });

    it('sorts recent hosts most-recent-first chronologically across groups', async () => {
      // host-jump-1 is most recent, then host-prod-1, then host-dev-1
      const recentEntries: HostRecencyEntry[] = [
        { hostId: 'host-jump-1', connectedAtUtc: 1700003000, isDemo: false },
        { hostId: 'host-prod-1', connectedAtUtc: 1700002000, isDemo: false },
        { hostId: 'host-dev-1', connectedAtUtc: 1700001000, isDemo: false },
      ];

      const component = safeMount(ConnectionManager, {
        target,
        props: {
          hosts: mockHosts,
          recentEntries,
        },
      });

      await flushUi();

      // Click "最近" filter button
      const recentBtn = target.querySelector<HTMLButtonElement>('[data-testid="tab-filter-recent"]');
      recentBtn?.click();
      await flushUi();

      // All 3 hosts rendered in recent chronological container
      const recentContainer = target.querySelector('[data-testid="recent-hosts-container"]');
      expect(recentContainer).not.toBeNull();

      const hostCards = recentContainer?.querySelectorAll('[data-testid^="host-item-"]');
      expect(hostCards?.length).toBe(3);

      // Verify exact chronological order: jump-1, then prod-1, then dev-1
      expect(hostCards?.[0]?.getAttribute('data-testid')).toBe('host-item-host-jump-1');
      expect(hostCards?.[1]?.getAttribute('data-testid')).toBe('host-item-host-prod-1');
      expect(hostCards?.[2]?.getAttribute('data-testid')).toBe('host-item-host-dev-1');

      await safeUnmount(component);
    });

    it('composes search query with recent tab filter and allows clearing search', async () => {
      const recentEntries: HostRecencyEntry[] = [
        { hostId: 'host-prod-1', connectedAtUtc: 1700002000, isDemo: false },
        { hostId: 'host-dev-1', connectedAtUtc: 1700001000, isDemo: false },
      ];

      const component = safeMount(ConnectionManager, {
        target,
        props: {
          hosts: mockHosts,
          recentEntries,
        },
      });

      await flushUi();

      // Switch to recent tab
      target.querySelector<HTMLButtonElement>('[data-testid="tab-filter-recent"]')?.click();
      await flushUi();

      const searchInput = target.querySelector<HTMLInputElement>('[data-testid="input-search-hosts"]');
      expect(searchInput).not.toBeNull();

      // Search for "sandbox" (matches dev-1 only)
      if (searchInput) {
        searchInput.value = 'sandbox';
        searchInput.dispatchEvent(new Event('input'));
      }
      await flushUi();

      expect(target.querySelector('[data-testid="host-item-host-dev-1"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="host-item-host-prod-1"]')).toBeNull();

      // Search for something that matches no recent host
      if (searchInput) {
        searchInput.value = 'nonexistent';
        searchInput.dispatchEvent(new Event('input'));
      }
      await flushUi();

      expect(target.querySelector('[data-testid="recent-empty-state"]')).not.toBeNull();
      const clearSearchBtn = target.querySelector<HTMLButtonElement>('[data-testid="btn-clear-recent-search"]');
      expect(clearSearchBtn).not.toBeNull();

      // Click clear search button
      clearSearchBtn?.click();
      await flushUi();

      expect(searchInput?.value).toBe('');
      expect(target.querySelector('[data-testid="host-item-host-dev-1"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="host-item-host-prod-1"]')).not.toBeNull();

      await safeUnmount(component);
    });

    it('recent hosts list reflects authoritative session status, showing neutral indicator for stale online hosts', async () => {
      const recentEntries: HostRecencyEntry[] = [
        { hostId: 'host-prod-1', connectedAtUtc: 1729600000000, isDemo: false },
        { hostId: 'host-dev-1', connectedAtUtc: 1729500000000, isDemo: false },
      ];

      // 1. Initial mount without active session
      const harness = safeMount<any>(ConnectionFeedbackHarness, {
        target,
      });
      harness.setHosts(mockHosts);
      harness.setRecentEntries(recentEntries);
      harness.setSessions({});
      await flushUi();

      const recentTab = target.querySelector<HTMLButtonElement>('[data-testid="tab-filter-recent"]');
      expect(recentTab).not.toBeNull();
      recentTab!.click();
      await flushUi();

      let prodDot = target.querySelector('[data-testid="host-status-host-prod-1"]');
      expect(prodDot).not.toBeNull();
      expect(prodDot?.classList.contains('connected')).toBe(false);
      expect(prodDot?.classList.contains('idle')).toBe(true);
      expect(prodDot?.getAttribute('title')).toBe('未连接');

      let devDot = target.querySelector('[data-testid="host-status-host-dev-1"]');
      expect(devDot).not.toBeNull();
      expect(devDot?.classList.contains('connected')).toBe(false);
      expect(devDot?.classList.contains('idle')).toBe(true);
      expect(devDot?.getAttribute('title')).toBe('未连接');

      // 2. Live transition: provide active connected session for host-dev-1 without remounting
      harness.setSessions({
        'host-dev-1': {
          sessionId: 'sess-dev-1',
          generation: 1,
          hostId: 'host-dev-1',
          hostName: 'dev-sandbox',
          lastActivityUtc: 100,
          isDemo: false,
          status: 'connected',
        },
      });
      await flushUi();

      devDot = target.querySelector('[data-testid="host-status-host-dev-1"]');
      expect(devDot?.classList.contains('connected')).toBe(true);
      expect(devDot?.getAttribute('title')).toBe('已连接');

      prodDot = target.querySelector('[data-testid="host-status-host-prod-1"]');
      expect(prodDot?.classList.contains('connected')).toBe(false);
      expect(prodDot?.classList.contains('idle')).toBe(true);
      expect(prodDot?.getAttribute('title')).toBe('未连接');

      await safeUnmount(harness);
    });

    it('renders truthful empty state when no recent hosts exist and allows switching to all', async () => {
      const component = safeMount(ConnectionManager, {
        target,
        props: {
          hosts: mockHosts,
          recentEntries: [], // Empty history
        },
      });

      await flushUi();

      // Switch to recent tab
      target.querySelector<HTMLButtonElement>('[data-testid="tab-filter-recent"]')?.click();
      await flushUi();

      const emptyState = target.querySelector('[data-testid="recent-empty-state"]');
      expect(emptyState).not.toBeNull();
      expect(emptyState?.textContent).toContain('暂无最近成功连接的主机记录');

      const clearFilterBtn = target.querySelector<HTMLButtonElement>('[data-testid="btn-clear-recent-filter"]');
      expect(clearFilterBtn).not.toBeNull();

      clearFilterBtn?.click();
      await flushUi();

      // Should be back to all filter
      expect(target.querySelector('[data-testid="host-item-host-prod-1"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="host-item-host-dev-1"]')).not.toBeNull();

      await safeUnmount(component);
    });

    it('renders recent load error banner and allows retry without affecting all/fav tabs', async () => {
      let retryCalled = false;
      const component = safeMount(ConnectionManager, {
        target,
        props: {
          hosts: mockHosts,
          recentEntries: [],
          recentLoadError: '最近连接记录读取失败：文件被损坏',
          onRetryRecentHistory: () => {
            retryCalled = true;
          },
        },
      });

      await flushUi();

      // Switch to recent tab
      target.querySelector<HTMLButtonElement>('[data-testid="tab-filter-recent"]')?.click();
      await flushUi();

      const errorBanner = target.querySelector('[data-testid="recent-load-error"]');
      expect(errorBanner).not.toBeNull();
      expect(errorBanner?.textContent).toContain('最近连接记录读取失败：文件被损坏');

      const retryBtn = target.querySelector<HTMLButtonElement>('[data-testid="btn-retry-recent-history"]');
      expect(retryBtn).not.toBeNull();
      retryBtn?.click();
      expect(retryCalled).toBe(true);

      // Switch back to "all": host list is fully intact and not affected by recency error
      target.querySelector<HTMLButtonElement>('[data-testid="tab-filter-all"]')?.click();
      await flushUi();
      expect(target.querySelector('[data-testid="host-item-host-prod-1"]')).not.toBeNull();

      await safeUnmount(component);
    });

    it('renders loading state when isLoadingRecent is true', async () => {
      const component = safeMount(ConnectionManager, {
        target,
        props: {
          hosts: mockHosts,
          isLoadingRecent: true,
        },
      });

      await flushUi();

      target.querySelector<HTMLButtonElement>('[data-testid="tab-filter-recent"]')?.click();
      await flushUi();

      expect(target.querySelector('[data-testid="recent-loading"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="recent-loading"]')?.textContent).toContain('正在读取最近主机');

      await safeUnmount(component);
    });

    it('shows recent-loading when host inventory is pending (isLoadingHosts=true), avoiding false empty state', async () => {
      const component = safeMount(ConnectionManager, {
        target,
        props: {
          hosts: [],
          isLoadingHosts: true,
          recentEntries: [],
        },
      });

      await flushUi();

      target.querySelector<HTMLButtonElement>('[data-testid="tab-filter-recent"]')?.click();
      await flushUi();

      expect(target.querySelector('[data-testid="recent-loading"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="recent-empty-state"]')).toBeNull();

      await safeUnmount(component);
    });
  });

  describe('App E2E Integration & Recency Lifecycle', () => {
    let nativeHosts: HostItem[] = [];
    let nativeRecency: RecentHostsResponse = { entries: [], lastError: null };
    let nativeActiveSessions: SessionInfo[] = [];
    let invokedCommands: { cmd: string; args?: Record<string, unknown> }[] = [];
    let simulateConnectFailure = false;

    function setupTauriMock() {
      nativeHosts = [...mockHosts];
      nativeRecency = { entries: [], lastError: null };
      nativeActiveSessions = [];
      invokedCommands = [];
      simulateConnectFailure = false;

      (window as unknown as { __TAURI_INTERNALS__: unknown }).__TAURI_INTERNALS__ = {
        invoke: async (cmd: string, args?: Record<string, unknown>) => {
          invokedCommands.push({ cmd, args });
          switch (cmd) {
            case 'list_hosts':
              return nativeHosts.map((h) => ({ ...h }));
            case 'list_recent_hosts':
              return {
                entries: [...nativeRecency.entries],
                lastError: nativeRecency.lastError,
              };
            case 'get_workspace_layout':
              return { ...DEFAULT_WORKSPACE_LAYOUT };
            case 'save_workspace_layout':
              return args?.layout ?? { ...DEFAULT_WORKSPACE_LAYOUT };
            case 'list_active_sessions':
              return [...nativeActiveSessions];
            case 'connect_session': {
              const hostId = String(args?.hostId ?? '');
              const host = nativeHosts.find((h) => h.id === hostId);
              if (simulateConnectFailure) {
                return {
                  sessionId: `sess-${hostId}`,
                  hostId,
                  hostName: host?.name ?? hostId,
                  status: 'error',
                  connectedAtUtc: null,
                  lastActivityUtc: Date.now(),
                  errorMessage: 'SSH 连接失败：连接被拒绝',
                  isDemo: false,
                  generation: 1,
                };
              }
              if (!host) {
                return {
                  sessionId: `sess-${hostId}`,
                  hostId,
                  hostName: hostId,
                  status: 'error',
                  connectedAtUtc: Date.now(),
                  lastActivityUtc: Date.now(),
                  errorMessage: '主机不存在',
                  isDemo: false,
                  generation: 1,
                };
              }
              const session: SessionInfo = {
                sessionId: `sess-${hostId}`,
                hostId,
                hostName: host.name,
                status: 'connected',
                connectedAtUtc: Date.now(),
                lastActivityUtc: Date.now(),
                errorMessage: null,
                isDemo: false,
                generation: 1,
              };
              nativeActiveSessions = [session];
              // Simulate backend recording recency on connected
              nativeRecency.entries = [
                { hostId, connectedAtUtc: Date.now(), isDemo: false },
                ...nativeRecency.entries.filter((e) => e.hostId !== hostId),
              ];
              return session;
            }
            case 'close_session':
              nativeActiveSessions = [];
              return { closed: true };
            case 'delete_host_with_report': {
              const hostId = String(args?.hostId ?? '');
              nativeHosts = nativeHosts.filter((h) => h.id !== hostId);
              nativeRecency.entries = nativeRecency.entries.filter((e) => e.hostId !== hostId);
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
              return { executionMode: 'SuggestOnly', defaultTimeoutSeconds: 30 };
            default:
              return null;
          }
        },
      };
    }

    it('loads recent hosts on App mount without initiating auto-connect', async () => {
      setupTauriMock();
      nativeRecency = {
        entries: [{ hostId: 'host-prod-1', connectedAtUtc: 1700000000, isDemo: false }],
        lastError: null,
      };

      const app = safeMount(App, { target });
      await flushUi(8);

      // Verified list_recent_hosts was called
      expect(invokedCommands.some((c) => c.cmd === 'list_recent_hosts')).toBe(true);

      // Verified connect_session was NEVER called (no auto-connect)
      expect(invokedCommands.some((c) => c.cmd === 'connect_session')).toBe(false);

      // Switch to recent tab in App
      const recentFilterBtn = target.querySelector<HTMLButtonElement>('[data-testid="tab-filter-recent"]');
      expect(recentFilterBtn).not.toBeNull();
      recentFilterBtn?.click();
      await flushUi();

      expect(target.querySelector('[data-testid="host-item-host-prod-1"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="host-item-host-dev-1"]')).toBeNull();

      await safeUnmount(app);
    });

    it('updates recent history after successful connection, but not after failed connection', async () => {
      setupTauriMock();
      const app = safeMount(App, { target });
      await flushUi(8);

      // Initially recent is empty
      expect(target.querySelector('[data-testid="tab-filter-recent"]')).not.toBeNull();
      target.querySelector<HTMLButtonElement>('[data-testid="tab-filter-recent"]')?.click();
      await flushUi();
      expect(target.querySelector('[data-testid="recent-empty-state"]')).not.toBeNull();

      // Return to 'all' and select host-dev-1
      target.querySelector<HTMLButtonElement>('[data-testid="tab-filter-all"]')?.click();
      await flushUi();

      target.querySelector<HTMLElement>('[data-testid="host-item-host-dev-1"]')?.click();
      await flushUi();

      // 1. Simulate connection failure
      simulateConnectFailure = true;
      const connectBtn = target.querySelector<HTMLButtonElement>('[data-testid="btn-reconnect-session"]');
      expect(connectBtn).not.toBeNull();
      connectBtn?.click();
      await flushUi(8);

      // Verify recent tab still does NOT contain host-dev-1
      target.querySelector<HTMLButtonElement>('[data-testid="tab-filter-recent"]')?.click();
      await flushUi();
      expect(target.querySelector('[data-testid="host-item-host-dev-1"]')).toBeNull();
      expect(target.querySelector('[data-testid="recent-empty-state"]')).not.toBeNull();

      // 2. Now simulate successful connection for host-prod-1
      simulateConnectFailure = false;
      target.querySelector<HTMLButtonElement>('[data-testid="tab-filter-all"]')?.click();
      await flushUi();

      target.querySelector<HTMLElement>('[data-testid="host-item-host-prod-1"]')?.click();
      await flushUi();

      const connectBtn2 = target.querySelector<HTMLButtonElement>('[data-testid="btn-reconnect-session"]');
      expect(connectBtn2).not.toBeNull();
      connectBtn2?.click();
      await flushUi(8);

      // Switch back to recent tab: host-prod-1 is present, host-dev-1 is still absent
      target.querySelector<HTMLButtonElement>('[data-testid="tab-filter-recent"]')?.click();
      await flushUi();

      expect(target.querySelector('[data-testid="host-item-host-prod-1"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="host-item-host-dev-1"]')).toBeNull();

      await safeUnmount(app);
    });

    it('removes host from recency when host is deleted', async () => {
      setupTauriMock();
      nativeRecency = {
        entries: [
          { hostId: 'host-prod-1', connectedAtUtc: 1700002000, isDemo: false },
          { hostId: 'host-dev-1', connectedAtUtc: 1700001000, isDemo: false },
        ],
        lastError: null,
      };

      const app = safeMount(App, { target });
      await flushUi(8);

      // Switch to recent tab: both are present
      target.querySelector<HTMLButtonElement>('[data-testid="tab-filter-recent"]')?.click();
      await flushUi();
      expect(target.querySelector('[data-testid="host-item-host-prod-1"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="host-item-host-dev-1"]')).not.toBeNull();

      // Switch to all tab, find delete button on host-dev-1
      target.querySelector<HTMLButtonElement>('[data-testid="tab-filter-all"]')?.click();
      await flushUi();

      const devItem = target.querySelector('[data-testid="host-item-host-dev-1"]');
      expect(devItem).not.toBeNull();
      const deleteBtn = devItem?.querySelector<HTMLButtonElement>('.delete-btn');
      expect(deleteBtn).not.toBeNull();
      deleteBtn?.click();
      await flushUi(8);

      // Switch back to recent tab: host-dev-1 is gone, host-prod-1 remains
      target.querySelector<HTMLButtonElement>('[data-testid="tab-filter-recent"]')?.click();
      await flushUi();

      expect(target.querySelector('[data-testid="host-item-host-prod-1"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="host-item-host-dev-1"]')).toBeNull();

      await safeUnmount(app);
    });

    it('restores recent history across simulated restart', async () => {
      setupTauriMock();
      nativeRecency = {
        entries: [
          { hostId: 'host-jump-1', connectedAtUtc: 1700003000, isDemo: false },
          { hostId: 'host-prod-1', connectedAtUtc: 1700002000, isDemo: false },
        ],
        lastError: null,
      };

      // First run
      const app1 = safeMount(App, { target });
      await flushUi(8);
      await safeUnmount(app1);
      target.innerHTML = '';

      // Second run (simulated application restart)
      const app2 = safeMount(App, { target });
      await flushUi(8);

      target.querySelector<HTMLButtonElement>('[data-testid="tab-filter-recent"]')?.click();
      await flushUi();

      const recentContainer = target.querySelector('[data-testid="recent-hosts-container"]');
      expect(recentContainer).not.toBeNull();
      const hostCards = recentContainer?.querySelectorAll('[data-testid^="host-item-"]');
      expect(hostCards?.length).toBe(2);
      expect(hostCards?.[0]?.getAttribute('data-testid')).toBe('host-item-host-jump-1');
      expect(hostCards?.[1]?.getAttribute('data-testid')).toBe('host-item-host-prod-1');

      await safeUnmount(app2);
    });

    it('handles pending recent-read unmount cleanly without unhandled rejection or state corruption', async () => {
      setupTauriMock();

      function createDeferred<T>() {
        let resolve!: (value: T | PromiseLike<T>) => void;
        let reject!: (reason?: any) => void;
        const promise = new Promise<T>((res, rej) => {
          resolve = res;
          reject = rej;
        });
        return { promise, resolve, reject };
      }

      const pendingDeferred = createDeferred<RecentHostsResponse>();

      // Intercept list_recent_hosts to return the pending promise
      const currentInternals = (window as unknown as { __TAURI_INTERNALS__: { invoke: Function } }).__TAURI_INTERNALS__;
      const originalInvoke = currentInternals.invoke;
      currentInternals.invoke = async (cmd: string, args?: Record<string, unknown>) => {
        invokedCommands.push({ cmd, args });
        if (cmd === 'list_recent_hosts') {
          return pendingDeferred.promise;
        }
        return originalInvoke(cmd, args);
      };

      const app = safeMount(App, { target });
      await flushUi(4);

      // Verify list_recent_hosts was called and is currently pending
      expect(invokedCommands.some((c) => c.cmd === 'list_recent_hosts')).toBe(true);

      // Unmount the component while list_recent_hosts is still pending
      await safeUnmount(app);
      target.innerHTML = '';

      // Now resolve the deferred read
      pendingDeferred.resolve({
        entries: [{ hostId: 'host-prod-1', connectedAtUtc: 1700000000, isDemo: false }],
        lastError: null,
      });

      await tick();
      await flushUi(4);
      // Clean completion: no error thrown, component unmounted safely
    });

    it('preserves newest request results when an older recent-read resolves late (newest-request-first / old-late)', async () => {
      setupTauriMock();

      function createDeferred<T>() {
        let resolve!: (value: T | PromiseLike<T>) => void;
        let reject!: (reason?: any) => void;
        const promise = new Promise<T>((res, rej) => {
          resolve = res;
          reject = rej;
        });
        return { promise, resolve, reject };
      }

      const deferred1 = createDeferred<RecentHostsResponse>();
      const deferred2 = createDeferred<RecentHostsResponse>();

      let readCallCount = 0;
      const currentInternals = (window as unknown as { __TAURI_INTERNALS__: { invoke: Function } }).__TAURI_INTERNALS__;
      const originalInvoke = currentInternals.invoke;
      currentInternals.invoke = async (cmd: string, args?: Record<string, unknown>) => {
        invokedCommands.push({ cmd, args });
        if (cmd === 'list_recent_hosts') {
          readCallCount += 1;
          if (readCallCount === 1) {
            return deferred1.promise;
          } else if (readCallCount === 2) {
            return deferred2.promise;
          }
        }
        return originalInvoke(cmd, args);
      };

      const app = safeMount(App, { target });
      await flushUi(4);
      expect(readCallCount).toBe(1);

      // Trigger a second read (revision 2) by clicking reconnect on dev host
      target.querySelector<HTMLElement>('[data-testid="host-item-host-dev-1"]')?.click();
      await flushUi();

      const connectBtn = target.querySelector<HTMLButtonElement>('[data-testid="btn-reconnect-session"]');
      expect(connectBtn).not.toBeNull();
      connectBtn?.click();
      await flushUi(4);
      expect(readCallCount).toBe(2);

      // Settle request 2 FIRST (newest-request-first) with newer entries
      deferred2.resolve({
        entries: [
          { hostId: 'host-dev-1', connectedAtUtc: 1700002000, isDemo: false },
        ],
        lastError: null,
      });
      await flushUi(4);

      // Switch to recent tab: host-dev-1 is present
      target.querySelector<HTMLButtonElement>('[data-testid="tab-filter-recent"]')?.click();
      await flushUi();
      expect(target.querySelector('[data-testid="host-item-host-dev-1"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="host-item-host-prod-1"]')).toBeNull();

      // Settle request 1 LATE (old-late) with stale older entries
      deferred1.resolve({
        entries: [
          { hostId: 'host-prod-1', connectedAtUtc: 1700001000, isDemo: false },
        ],
        lastError: null,
      });
      await flushUi(4);

      // Assert that late older response did NOT overwrite newer state (host-dev-1 remains, host-prod-1 absent)
      expect(target.querySelector('[data-testid="host-item-host-dev-1"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="host-item-host-prod-1"]')).toBeNull();

      await safeUnmount(app);
    });
  });
});
