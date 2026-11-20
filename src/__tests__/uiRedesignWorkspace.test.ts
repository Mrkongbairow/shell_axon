import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';
import App from '../App.svelte';
import TopBar from '../components/TopBar.svelte';
import HostTabBar from '../components/HostTabBar.svelte';
import SidebarNav from '../components/SidebarNav.svelte';
import {
  SIDEBAR_NAV_WIDTH,
  TOPBAR_HEIGHT,
  TAB_STRIP_HEIGHT,
  TAB_SUBBAR_HEIGHT,
  BANNER_HEIGHT,
  MIN_TERMINAL_WIDTH,
  MIN_TERMINAL_HEIGHT,
  computeEffectiveSizes,
} from '../services/workspaceLayoutSizing';
import {
  DEFAULT_WORKSPACE_LAYOUT,
  normalizeWorkspaceLayout,
  type WorkspaceLayout,
} from '../services/tauriClient';
import type { HostItem, SessionInfo, HostLifecycleSummary } from '../types/workspace';

async function flushUi(rounds = 6) {
  for (let i = 0; i < rounds; i += 1) {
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

const TEST_HOST_1: HostItem = {
  id: 'host-web-01',
  name: 'web-prod-01',
  host: '10.0.1.12',
  port: 22,
  protocol: 'SSH',
  os: 'Linux',
  latencyMs: 18,
  group: '生产环境',
  isFavorite: true,
  isDemo: false,
  status: 'online',
};

const TEST_HOST_2: HostItem = {
  id: 'host-db-02',
  name: 'db-node-02',
  host: '10.0.1.20',
  port: 22,
  protocol: 'SSH',
  os: 'Linux',
  latencyMs: 25,
  group: '生产环境',
  isFavorite: false,
  isDemo: false,
  status: 'online',
};

const TEST_HOST_LONG: HostItem = {
  id: 'host-long-name-99',
  name: 'prod-database-primary-cluster-node-01.us-east-2.internal.company.com',
  host: '10.0.99.100',
  port: 22,
  protocol: 'SSH',
  os: 'Linux',
  latencyMs: 40,
  group: '核心集群',
  isFavorite: false,
  isDemo: false,
  status: 'online',
};

describe('uiRedesignWorkspace - Phase 1 Shell & Layout Reclamation', () => {
  let target: HTMLElement;
  let nativeHosts: HostItem[] = [];
  let nativeLayout: WorkspaceLayout = { ...DEFAULT_WORKSPACE_LAYOUT };
  let savedLayouts: WorkspaceLayout[] = [];
  let connectSessionInvocations: string[] = [];
  let closeSessionInvocations: string[] = [];
  let invokedCommands: string[] = [];
  let activeSessionsMap: Record<string, SessionInfo> = {};
  const originalInnerWidth = window.innerWidth;
  const originalInnerHeight = window.innerHeight;
  let originalTauriInternalsDescriptor: PropertyDescriptor | undefined;
  let originalTauriEventDescriptor: PropertyDescriptor | undefined;
  let hadTauriInternals = false;
  let hadTauriEvent = false;

  function installFakeTauri() {
    let callbackId = 0;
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
            return Object.values(activeSessionsMap);
          case 'connect_session': {
            const hostId = String(args?.hostId ?? '');
            connectSessionInvocations.push(hostId);
            const sess: SessionInfo = {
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
            activeSessionsMap[hostId] = sess;
            return sess;
          }
          case 'close_session': {
            const sessionId = String(args?.sessionId ?? '');
            closeSessionInvocations.push(sessionId);
            for (const [hId, s] of Object.entries(activeSessionsMap)) {
              if (s.sessionId === sessionId) {
                delete activeSessionsMap[hId];
              }
            }
            return { closed: true };
          }
          case 'list_host_groups':
            return [];
          case 'list_recent_hosts':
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
          case 'get_runtime_profile_status':
            return {
              isIsolatedTrial: false,
              profileDir: '/test/profile',
              memoryOnlyCredentials: false,
              keyringAvailable: true,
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
        return callbackId;
      },
    };

    (window as unknown as { __TAURI_EVENT_PLUGIN_INTERNALS__: unknown }).__TAURI_EVENT_PLUGIN_INTERNALS__ = {
      unregisterListener: () => {},
    };
  }

  beforeEach(() => {
    hadTauriInternals = Object.prototype.hasOwnProperty.call(window, '__TAURI_INTERNALS__');
    originalTauriInternalsDescriptor = Object.getOwnPropertyDescriptor(window, '__TAURI_INTERNALS__');
    hadTauriEvent = Object.prototype.hasOwnProperty.call(window, '__TAURI_EVENT_PLUGIN_INTERNALS__');
    originalTauriEventDescriptor = Object.getOwnPropertyDescriptor(window, '__TAURI_EVENT_PLUGIN_INTERNALS__');

    target = document.createElement('div');
    document.body.appendChild(target);
    nativeHosts = [{ ...TEST_HOST_1 }, { ...TEST_HOST_2 }];
    nativeLayout = {
      ...DEFAULT_WORKSPACE_LAYOUT,
      openHostIds: [TEST_HOST_1.id, TEST_HOST_2.id],
      activeHostId: TEST_HOST_1.id,
      hostPanelVisible: true,
      aiPanelVisible: false,
      sftpPanelVisible: false,
    };
    savedLayouts = [];
    connectSessionInvocations = [];
    closeSessionInvocations = [];
    invokedCommands = [];
    activeSessionsMap = {};
    installFakeTauri();
  });

  afterEach(async () => {
    if (target && target.parentNode) {
      target.remove();
    }
    document.body.innerHTML = '';
    window.innerWidth = originalInnerWidth;
    window.innerHeight = originalInnerHeight;

    if (hadTauriInternals && originalTauriInternalsDescriptor) {
      Object.defineProperty(window, '__TAURI_INTERNALS__', originalTauriInternalsDescriptor);
    } else {
      delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
    }

    if (hadTauriEvent && originalTauriEventDescriptor) {
      Object.defineProperty(window, '__TAURI_EVENT_PLUGIN_INTERNALS__', originalTauriEventDescriptor);
    } else {
      delete (window as unknown as { __TAURI_EVENT_PLUGIN_INTERNALS__?: unknown }).__TAURI_EVENT_PLUGIN_INTERNALS__;
    }

    vi.restoreAllMocks();
    await flushUi(2);
  });

  it('consolidates workspace header into ONE compact 40px bar with real tabs and no redundant subbar rows', async () => {
    const comp = mount(App, { target });
    try {
      await waitFor(() => target.querySelector(`[data-testid="tab-${TEST_HOST_1.id}"]`) !== null);

      // Verify header structure: single TopBar header with height 40px budgeting
      const topbar = target.querySelector('header.topbar');
      expect(topbar, 'Unified 40px workspace header must exist').not.toBeNull();

      // TopBar contains logo and Shellaxon brand
      expect(topbar?.querySelector('.logo-text')?.textContent?.trim()).toBe('Shellaxon');

      // TopBar contains real tabs
      const tab1 = topbar?.querySelector(`[data-testid="tab-${TEST_HOST_1.id}"]`);
      const tab2 = topbar?.querySelector(`[data-testid="tab-${TEST_HOST_2.id}"]`);
      expect(tab1, 'Tab 1 must be rendered inside header').not.toBeNull();
      expect(tab2, 'Tab 2 must be rendered inside header').not.toBeNull();

      // TopBar contains new tab button
      expect(topbar?.querySelector('[data-testid="btn-new-tab"]')).not.toBeNull();

      // TopBar contains status badge & reconnect button
      expect(topbar?.querySelector('[data-testid="subbar-status-badge"]')).not.toBeNull();
      expect(topbar?.querySelector('[data-testid="btn-reconnect-session"]')).not.toBeNull();

      // TopBar contains layout menu button and search box
      expect(topbar?.querySelector('[data-testid="btn-layout-menu"]')).not.toBeNull();
      expect(topbar?.querySelector('form.search-box')).not.toBeNull();

      // Ensure center-content has NO duplicate HostTabBar / host-subbar rows
      const centerContent = target.querySelector('.center-content');
      expect(centerContent?.querySelector('.host-tab-container'), 'Center content must not duplicate tabs').toBeNull();
      expect(centerContent?.querySelector('.host-subbar'), 'Multi-row subbar must not exist').toBeNull();

      // Constants verification
      expect(TOPBAR_HEIGHT).toBe(40);
      expect(TAB_STRIP_HEIGHT).toBe(0);
      expect(TAB_SUBBAR_HEIGHT).toBe(0);
      expect(SIDEBAR_NAV_WIDTH).toBe(48);
    } finally {
      await unmount(comp);
      await flushUi(2);
    }
  });

  it('renders idle endpoint capsule once without duplicated labels when no host is selected', async () => {
    const comp = mount(HostTabBar, {
      target,
      props: {
        activeHost: null,
        openHosts: [],
      },
    });
    try {
      await flushUi(2);

      const capsule = target.querySelector('.endpoint-capsule.idle');
      expect(capsule).not.toBeNull();

      // Verified: status badge exists with testid and idle styling
      const statusBadge = capsule?.querySelector('[data-testid="subbar-status-badge"]');
      expect(statusBadge).not.toBeNull();
      expect(statusBadge?.classList.contains('badge-idle')).toBe(true);
      expect(statusBadge?.getAttribute('title')).toBe('未选择主机');

      // Verified: redundant endpoint-specs span is NOT rendered
      expect(capsule?.querySelector('.endpoint-specs')).toBeNull();

      // Verified: text '未选择主机' is rendered exactly ONCE in the capsule
      expect(capsule?.textContent?.trim()).toBe('未选择主机');

      // Reconnect button is disabled in idle state
      const reconnectBtn = target.querySelector('[data-testid="btn-reconnect-session"]') as HTMLButtonElement;
      expect(reconnectBtn).not.toBeNull();
      expect(reconnectBtn.disabled).toBe(true);
    } finally {
      await unmount(comp);
      await flushUi(2);
    }
  });

  it('switches, closes, and reconnects tabs through real user interactions', async () => {
    const comp = mount(App, { target });
    try {
      await waitFor(() => target.querySelector(`[data-testid="tab-${TEST_HOST_1.id}"]`) !== null);

      const tab1 = target.querySelector(`[data-testid="tab-${TEST_HOST_1.id}"]`) as HTMLElement;
      const tab2 = target.querySelector(`[data-testid="tab-${TEST_HOST_2.id}"]`) as HTMLElement;

      expect(tab1.getAttribute('aria-selected')).toBe('true');
      expect(tab2.getAttribute('aria-selected')).toBe('false');

      // Click Tab 2 to switch
      tab2.click();
      await flushUi(4);

      expect(tab2.getAttribute('aria-selected')).toBe('true');
      expect(tab1.getAttribute('aria-selected')).toBe('false');

      // Reconnect button invokes connect session
      const reconnectBtn = target.querySelector('[data-testid="btn-reconnect-session"]') as HTMLButtonElement;
      expect(reconnectBtn).not.toBeNull();
      expect(reconnectBtn.disabled).toBe(false);

      reconnectBtn.click();
      await flushUi(4);

      expect(connectSessionInvocations).toContain(TEST_HOST_2.id);

      // Close Tab 2
      const closeBtn2 = target.querySelector(`[data-testid="tab-close-${TEST_HOST_2.id}"]`) as HTMLButtonElement;
      expect(closeBtn2).not.toBeNull();
      closeBtn2.click();
      await flushUi(4);

      expect(target.querySelector(`[data-testid="tab-${TEST_HOST_2.id}"]`)).toBeNull();
      expect(tab1.getAttribute('aria-selected')).toBe('true');
    } finally {
      await unmount(comp);
      await flushUi(2);
    }
  });

  it('implements 48px activity rail with functional host, files, and AI panel toggles', async () => {
    const comp = mount(App, { target });
    try {
      await waitFor(() => target.querySelector('[data-testid="rail-toggle-hosts"]') !== null);

      const rail = target.querySelector('aside.sidebar-nav');
      expect(rail, 'Activity rail must exist').not.toBeNull();
      expect(rail?.getAttribute('aria-label')).toBe('全局活动导航');

      const hostBtn = target.querySelector('[data-testid="rail-toggle-hosts"]') as HTMLButtonElement;
      const sftpBtn = target.querySelector('[data-testid="rail-toggle-sftp"]') as HTMLButtonElement;
      const aiBtn = target.querySelector('[data-testid="rail-toggle-ai"]') as HTMLButtonElement;
      const settingsBtn = target.querySelector('[data-testid="rail-btn-settings"]') as HTMLButtonElement;

      expect(hostBtn).not.toBeNull();
      expect(sftpBtn).not.toBeNull();
      expect(aiBtn).not.toBeNull();
      expect(settingsBtn).not.toBeNull();

      // Initial visibility states: Host=true, SFTP=false, AI=false
      expect(hostBtn.getAttribute('aria-pressed')).toBe('true');
      expect(sftpBtn.getAttribute('aria-pressed')).toBe('false');
      expect(aiBtn.getAttribute('aria-pressed')).toBe('false');
      expect(target.querySelector('#connection-manager-panel')).not.toBeNull();
      expect(target.querySelector('[data-testid="resize-handle-host"]')).not.toBeNull();

      // Toggle Host panel closed
      hostBtn.click();
      await flushUi(4);

      expect(hostBtn.getAttribute('aria-pressed')).toBe('false');
      expect(target.querySelector('#connection-manager-panel'), 'Hidden host panel must be absent from DOM').toBeNull();
      expect(target.querySelector('[data-testid="resize-handle-host"]'), 'Hidden host handle must be absent from DOM').toBeNull();

      // Toggle Host panel back open
      hostBtn.click();
      await flushUi(4);
      expect(hostBtn.getAttribute('aria-pressed')).toBe('true');
      expect(target.querySelector('#connection-manager-panel')).not.toBeNull();

      // Toggle SFTP panel open
      sftpBtn.click();
      await flushUi(4);
      expect(sftpBtn.getAttribute('aria-pressed')).toBe('true');
      expect(target.querySelector('#sftp-panel')).not.toBeNull();
      expect(target.querySelector('[data-testid="resize-handle-sftp"]')).not.toBeNull();

      // Toggle SFTP panel closed
      sftpBtn.click();
      await flushUi(4);
      expect(sftpBtn.getAttribute('aria-pressed')).toBe('false');
      expect(target.querySelector('#sftp-panel')).toBeNull();
      expect(target.querySelector('[data-testid="resize-handle-sftp"]')).toBeNull();

      // Toggle AI panel open
      aiBtn.click();
      await flushUi(4);
      expect(aiBtn.getAttribute('aria-pressed')).toBe('true');
      expect(target.querySelector('aside[aria-label="AI 排障助手"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="resize-handle-ai"]')).not.toBeNull();

      // Toggle AI panel closed
      aiBtn.click();
      await flushUi(4);
      expect(aiBtn.getAttribute('aria-pressed')).toBe('false');
      expect(target.querySelector('aside[aria-label="AI 排障助手"]')).toBeNull();
      expect(target.querySelector('[data-testid="resize-handle-ai"]')).toBeNull();

      // Settings entry opens settings modal
      settingsBtn.click();
      await flushUi(4);
      expect(target.querySelector('#settings-title'), 'Settings modal must open').not.toBeNull();
    } finally {
      await unmount(comp);
      await flushUi(2);
    }
  });

  it('respects restored layout dimensions without forced reset on reload', async () => {
    window.innerWidth = 1440;
    window.innerHeight = 900;
    nativeLayout = {
      ...DEFAULT_WORKSPACE_LAYOUT,
      hostPanelWidth: 320,
      aiPanelWidth: 420,
      sftpPanelHeight: 300,
      hostPanelVisible: true,
      aiPanelVisible: true,
      sftpPanelVisible: true,
      openHostIds: [TEST_HOST_1.id],
      activeHostId: TEST_HOST_1.id,
    };

    const comp = mount(App, { target });
    try {
      await waitFor(() => target.querySelector('#connection-manager-panel') !== null);
      await waitFor(() => target.querySelector('aside[aria-label="AI 排障助手"]') !== null);
      await waitFor(() => target.querySelector('#sftp-panel') !== null);

      const hostPanel = target.querySelector('#connection-manager-panel') as HTMLElement;
      expect(hostPanel.style.width).toBe('320px');

      const sftpPanel = target.querySelector('#sftp-panel') as HTMLElement;
      expect(sftpPanel.style.height).toBe('300px');
    } finally {
      await unmount(comp);
      await flushUi(2);
    }
  });

  it('computes effective compact geometry at 1024x768 reserving terminal minima and keeping saved preferences intact', () => {
    // 1024 width: sidebar 48, host 260, AI 380, handles 10
    // Total side width = 48 + 260 + 380 + 10 = 698
    // Remaining for terminal = 1024 - 698 = 326 >= 280 (MIN_TERMINAL_WIDTH)
    const sizes = computeEffectiveSizes({
      containerWidth: 1024,
      containerHeight: 768 - TOPBAR_HEIGHT, // 728
      isHostVisible: true,
      isAiVisible: true,
      isSftpVisible: true,
      preferredHostWidth: 260,
      preferredAiWidth: 380,
      preferredSftpHeight: 240,
    });

    expect(sizes.effectiveHostWidth).toBe(260);
    expect(sizes.effectiveAiWidth).toBe(380);
    expect(sizes.effectiveSftpHeight).toBe(240);

    const terminalWidth = 1024 - SIDEBAR_NAV_WIDTH - sizes.effectiveHostWidth - sizes.effectiveAiWidth - 10;
    expect(terminalWidth).toBeGreaterThanOrEqual(MIN_TERMINAL_WIDTH);

    const terminalHeight = (768 - TOPBAR_HEIGHT) - sizes.effectiveSftpHeight - 5;
    expect(terminalHeight).toBeGreaterThanOrEqual(MIN_TERMINAL_HEIGHT);

    // On extremely narrow width 400: terminal gets 280, side panels scale down gracefully
    const constrainedSizes = computeEffectiveSizes({
      containerWidth: 400,
      containerHeight: 400,
      isHostVisible: true,
      isAiVisible: false,
      isSftpVisible: false,
      preferredHostWidth: 260,
      preferredAiWidth: 380,
      preferredSftpHeight: 240,
    });
    // Available for panels = 400 - 48 - 280 - 5 = 67px
    expect(constrainedSizes.effectiveHostWidth).toBe(67);
  });

  it('handles long hostnames gracefully without breaking endpoint capsule, reconnect CTA, or search accessibility', async () => {
    nativeHosts = [{ ...TEST_HOST_LONG }];
    nativeLayout = {
      ...DEFAULT_WORKSPACE_LAYOUT,
      openHostIds: [TEST_HOST_LONG.id],
      activeHostId: TEST_HOST_LONG.id,
      hostPanelVisible: true,
    };

    const comp = mount(App, { target });
    try {
      await waitFor(() => target.querySelector(`[data-testid="tab-${TEST_HOST_LONG.id}"]`) !== null);

      const tab = target.querySelector(`[data-testid="tab-${TEST_HOST_LONG.id}"]`) as HTMLElement;
      expect(tab).not.toBeNull();
      expect(tab.title).toBe(TEST_HOST_LONG.name);

      const tabTitle = tab.querySelector('.tab-title') as HTMLElement;
      expect(tabTitle.textContent).toBe(TEST_HOST_LONG.name);

      // Reconnect and status badge remain in the DOM and interactive
      const reconnectBtn = target.querySelector('[data-testid="btn-reconnect-session"]') as HTMLButtonElement;
      expect(reconnectBtn).not.toBeNull();
      expect(reconnectBtn.disabled).toBe(false);

      const statusBadge = target.querySelector('[data-testid="subbar-status-badge"]');
      expect(statusBadge).not.toBeNull();

      const searchInput = target.querySelector('form.search-box input[aria-label="向 AI 提问"]') as HTMLInputElement;
      expect(searchInput).not.toBeNull();
    } finally {
      await unmount(comp);
      await flushUi(2);
    }
  });

  it('keeps isolated trial and profile error banners accessible and truthfully worded', async () => {
    let compTrial: any = null;
    let compError: any = null;

    try {
      compTrial = mount(TopBar, {
        target,
        props: {
          isIsolatedTrial: true,
          profileLoadError: null,
          isLoadingRuntimeProfile: false,
        },
      });

      const trialBadge = target.querySelector('[data-testid="isolated-trial-badge"]');
      expect(trialBadge, 'Isolated trial badge must render in trial mode').not.toBeNull();
      expect(trialBadge?.textContent).toContain('独立试验');
      expect(trialBadge?.getAttribute('title')).toContain('凭据驻留于内存');
    } finally {
      if (compTrial) {
        await unmount(compTrial);
        compTrial = null;
      }
      await flushUi(2);
    }

    try {
      compError = mount(TopBar, {
        target,
        props: {
          isIsolatedTrial: false,
          profileLoadError: '钥匙串访问超时',
          isLoadingRuntimeProfile: false,
        },
      });

      const errorBadge = target.querySelector('[data-testid="profile-load-error-badge"]');
      expect(errorBadge, 'Profile error badge must render on profile load failure').not.toBeNull();
      expect(errorBadge?.textContent).toContain('配置状态异常');
      expect(errorBadge?.getAttribute('title')).toContain('钥匙串访问超时');
    } finally {
      if (compError) {
        await unmount(compError);
        compError = null;
      }
      await flushUi(2);
    }
  });

  it('dispatches AI prompt form submit via current route and handles Ctrl+K focus without clipping header controls', async () => {
    let submittedQuery: string | null = null;
    let comp: any = null;

    try {
      comp = mount(TopBar, {
        target,
        props: {
          onSearch: (q: string) => {
            submittedQuery = q;
          },
        },
      });
      await flushUi();

      const searchInput = target.querySelector('form.search-box input[aria-label="向 AI 提问"]') as HTMLInputElement;
      expect(searchInput, 'AI input with truthful aria-label must exist').not.toBeNull();
      expect(searchInput.getAttribute('placeholder')).toBe('向 AI 提问...');

      // Keyboard shortcut Ctrl+K triggers focus
      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, bubbles: true }));
      await flushUi(2);
      expect(document.activeElement).toBe(searchInput);

      // Typing and submitting the form
      searchInput.value = '排查端口占用';
      searchInput.dispatchEvent(new Event('input', { bubbles: true }));
      const form = searchInput.closest('form') as HTMLFormElement;
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await flushUi(2);

      expect(submittedQuery).toBe('排查端口占用');
      expect(searchInput.value).toBe('');

      // Submitting whitespace or empty does not trigger onSearch again
      submittedQuery = null;
      searchInput.value = '   ';
      searchInput.dispatchEvent(new Event('input', { bubbles: true }));
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await flushUi(2);
      expect(submittedQuery).toBeNull();
    } finally {
      if (comp) {
        await unmount(comp);
        comp = null;
      }
      await flushUi(2);
    }
  });

  it('reflects truthful accessible labels and title states on activity rail and topbar', async () => {
    let comp: any = null;

    try {
      comp = mount(App, { target });
      await waitFor(() => target.querySelector('[data-testid="rail-toggle-hosts"]') !== null);

      // Activity rail host button has truthful title without hardcoded fixed-width (260px) hint
      const hostBtn = target.querySelector('[data-testid="rail-toggle-hosts"]') as HTMLButtonElement;
      expect(hostBtn).not.toBeNull();
      expect(hostBtn.title).toBe('收起主机列表');
      expect(hostBtn.title).not.toContain('(260px)');

      // Toggle host panel closed -> title reflects truthful closed state
      hostBtn.click();
      await flushUi(4);
      expect(hostBtn.title).toBe('展开主机列表');
      expect(hostBtn.title).not.toContain('(260px)');

      // Layout menu trigger has aria-expanded, aria-haspopup="menu"
      const layoutTrigger = target.querySelector('[data-testid="btn-layout-menu"]') as HTMLButtonElement;
      expect(layoutTrigger).not.toBeNull();
      expect(layoutTrigger.getAttribute('aria-haspopup')).toBe('menu');
      expect(layoutTrigger.getAttribute('aria-expanded')).toBe('false');

      // Click to open layout menu
      layoutTrigger.click();
      await flushUi(2);
      expect(layoutTrigger.getAttribute('aria-expanded')).toBe('true');
      const menu = target.querySelector('.layout-menu');
      expect(menu).not.toBeNull();

      // Escape key closes layout menu
      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
      await flushUi(2);
      expect(layoutTrigger.getAttribute('aria-expanded')).toBe('false');
      expect(target.querySelector('.layout-menu')).toBeNull();
    } finally {
      if (comp) {
        await unmount(comp);
        comp = null;
      }
      await flushUi(2);
    }
  });
});
