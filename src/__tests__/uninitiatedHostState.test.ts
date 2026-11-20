import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';
import TerminalPanel from '../components/TerminalPanel.svelte';
import HostTabBar from '../components/HostTabBar.svelte';
import TerminalConnectionHarness from './fixtures/TerminalConnectionHarness.svelte';
import type { HostItem, SessionInfo, HostLifecycleSummary } from '../types/workspace';

async function flushUi(rounds = 4) {
  for (let i = 0; i < rounds; i++) {
    await Promise.resolve();
    await tick();
  }
}

const realHost: HostItem = {
  id: 'prod-01',
  name: 'prod-01',
  host: '192.0.2.10',
  port: 22,
  protocol: 'SSH',
  os: 'Linux',
  latencyMs: 15,
  group: '生产环境',
  isFavorite: false,
  isDemo: false,
};

const demoHost: HostItem = {
  id: 'demo-host-01',
  name: 'demo-host-01',
  host: '10.0.0.1',
  port: 22,
  protocol: 'SSH',
  os: 'Linux',
  latencyMs: 5,
  group: '演示环境',
  isFavorite: false,
  isDemo: true,
};

describe('Uninitiated / Idle Host State UX Invariants', () => {
  let target: HTMLElement;

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(() => {
    document.body.innerHTML = '';
    vi.restoreAllMocks();
  });

  // (1) selected host / no session / no pending => neutral idle and no disconnected banner
  describe('(1) Selected host with no session and no connection in flight', () => {
    it('renders neutral idle state and no disconnected banner in TerminalPanel', async () => {
      const onReconnect = vi.fn();
      const component = mount(TerminalPanel, {
        target,
        props: {
          activeHost: realHost,
          activeSession: null,
          pendingConnect: false,
          onReconnect,
        },
      });

      await flushUi();

      // Neutral idle overlay is rendered with truthful uninitiated wording
      const idleOverlay = target.querySelector('[data-testid="terminal-idle-state"]');
      expect(idleOverlay).not.toBeNull();
      expect(idleOverlay?.textContent).toMatch(/未连接|尚未连接/);

      // Must NOT render alarming disconnected banner or error banner
      expect(target.querySelector('[data-testid="terminal-disconnected-state"]')).toBeNull();
      expect(target.querySelector('[data-testid="terminal-error-state"]')).toBeNull();
      expect(target.querySelector('[data-testid="terminal-connecting-state"]')).toBeNull();
      expect(target.querySelector('[data-testid="terminal-clean-exit-state"]')).toBeNull();
      expect(target.querySelector('[data-testid="terminal-nonzero-exit-state"]')).toBeNull();

      // Offers connect CTA button (labelled '连接', not '重新连接')
      const connectBtn = target.querySelector('[data-testid="btn-terminal-connect"]');
      expect(connectBtn).not.toBeNull();
      expect(connectBtn?.textContent?.trim()).toBe('连接');

      // Status dot has neutral idle class
      const dot = target.querySelector('.status-indicator-dot');
      expect(dot?.classList.contains('idle')).toBe(true);
      expect(dot?.classList.contains('connected')).toBe(false);
      expect(dot?.classList.contains('error')).toBe(false);

      // Real SSH badge is rendered because realHost is selected
      expect(target.querySelector('[data-testid="real-ssh-indicator"]')).not.toBeNull();

      unmount(component);
    });

    it('renders neutral idle label and CTA in HostTabBar', async () => {
      const onSelectTab = vi.fn();
      const onReconnectTab = vi.fn();

      const component = mount(HostTabBar, {
        target,
        props: {
          activeHost: realHost,
          openHosts: [realHost],
          sessions: {},
          pendingHosts: {},
          onSelectTab,
          onReconnectTab,
        },
      });

      await flushUi();

      // Subbar status badge says '未连接' (not '已断开')
      const statusBadge = target.querySelector('[data-testid="subbar-status-badge"]');
      expect(statusBadge).not.toBeNull();
      expect(statusBadge?.textContent?.trim()).toBe('未连接');
      expect(statusBadge?.textContent).not.toContain('已断开');

      // Subbar CTA button says '连接' (not '重连')
      const ctaBtn = target.querySelector('[data-testid="btn-reconnect-session"]') as HTMLButtonElement;
      expect(ctaBtn).not.toBeNull();
      expect(ctaBtn.textContent?.trim()).toBe('连接');
      expect(ctaBtn.textContent).not.toContain('重连');
      expect(ctaBtn.title).toBe('连接会话');

      // Tab dot is neutral idle, not disconnected or connected
      const tabDot = target.querySelector(`[data-testid="tab-dot-${realHost.id}"]`);
      expect(tabDot).not.toBeNull();
      expect(tabDot?.classList.contains('idle')).toBe(true);
      expect(tabDot?.classList.contains('disconnected')).toBe(false);
      expect(tabDot?.classList.contains('connected')).toBe(false);

      unmount(component);
    });
  });

  // (2) no host selected => neutral choose-host
  describe('(2) No host selected state', () => {
    it('shows neutral choose-host state without Real SSH badge or reconnect button in TerminalPanel', async () => {
      const onReconnect = vi.fn();
      const component = mount(TerminalPanel, {
        target,
        props: {
          activeHost: null,
          activeSession: null,
          pendingConnect: false,
          onReconnect,
        },
      });

      await flushUi();

      // Choose-host overlay is rendered
      const noHostOverlay = target.querySelector('[data-testid="terminal-no-host-state"]');
      expect(noHostOverlay).not.toBeNull();
      expect(noHostOverlay?.textContent).toContain('未选择主机');

      // Must NOT render misleading Real SSH badge or Demo badge
      expect(target.querySelector('[data-testid="real-ssh-indicator"]')).toBeNull();
      expect(target.querySelector('[data-testid="demo-sandbox-indicator"]')).toBeNull();

      // Must NOT render reconnect button or connect button
      expect(target.querySelector('[data-testid="btn-terminal-reconnect"]')).toBeNull();
      expect(target.querySelector('[data-testid="btn-terminal-connect"]')).toBeNull();

      // Must NOT render disconnected banner
      expect(target.querySelector('[data-testid="terminal-disconnected-state"]')).toBeNull();

      unmount(component);
    });

    it('shows neutral choose-host breadcrumb and disabled reconnect CTA in HostTabBar', async () => {
      const component = mount(HostTabBar, {
        target,
        props: {
          activeHost: null,
          openHosts: [],
          sessions: {},
          pendingHosts: {},
        },
      });

      await flushUi();

      expect(target.textContent).toContain('未选择主机');
      const ctaBtn = target.querySelector('[data-testid="btn-reconnect-session"]') as HTMLButtonElement;
      expect(ctaBtn).not.toBeNull();
      expect(ctaBtn.disabled).toBe(true);

      unmount(component);
    });
  });

  // (3) pending connect/no SessionInfo => connecting
  describe('(3) Pending connect state before SessionInfo exists', () => {
    it('shows connecting state rather than idle in TerminalPanel when pendingConnect is true', async () => {
      const component = mount(TerminalPanel, {
        target,
        props: {
          activeHost: realHost,
          activeSession: null,
          pendingConnect: true,
        },
      });

      await flushUi();

      // Connecting overlay is rendered
      const connBanner = target.querySelector('[data-testid="terminal-connecting-state"]');
      expect(connBanner).not.toBeNull();
      expect(connBanner?.textContent).toContain('正在建立安全 SSH 连接');

      // Neither idle nor disconnected overlays are rendered
      expect(target.querySelector('[data-testid="terminal-idle-state"]')).toBeNull();
      expect(target.querySelector('[data-testid="terminal-disconnected-state"]')).toBeNull();

      // Indicator dot has connecting class
      const dot = target.querySelector('.status-indicator-dot');
      expect(dot?.classList.contains('connecting')).toBe(true);

      unmount(component);
    });

    it('harness dynamically updates to connecting when pendingConnect is toggled', async () => {
      const harness = mount(TerminalConnectionHarness, { target });
      await flushUi();

      // Initially no host
      expect(target.querySelector('[data-testid="terminal-no-host-state"]')).not.toBeNull();

      // Select host with pendingConnect=true
      harness.setHost(realHost);
      harness.setPendingConnect(true);
      await flushUi();

      expect(target.querySelector('[data-testid="terminal-connecting-state"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="terminal-idle-state"]')).toBeNull();

      // Once connect finishes pendingConnect=false and session is null => transitions to idle
      harness.setPendingConnect(false);
      await flushUi();

      expect(target.querySelector('[data-testid="terminal-idle-state"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="terminal-connecting-state"]')).toBeNull();

      unmount(harness);
    });

    it('shows connecting state in HostTabBar when pendingHosts has connecting', async () => {
      const component = mount(HostTabBar, {
        target,
        props: {
          activeHost: realHost,
          openHosts: [realHost],
          sessions: {},
          pendingHosts: { [realHost.id]: 'connecting' },
        },
      });

      await flushUi();

      const statusBadge = target.querySelector('[data-testid="subbar-status-badge"]');
      expect(statusBadge?.textContent?.trim()).toBe('连接中...');

      const tabDot = target.querySelector(`[data-testid="tab-dot-${realHost.id}"]`);
      expect(tabDot?.classList.contains('connecting')).toBe(true);

      unmount(component);
    });
  });

  // (4) genuine disconnected SessionInfo => prior disconnect alert remains
  describe('(4) Genuine disconnected SessionInfo preserves truthful disconnect feedback', () => {
    it('renders truthful disconnected alert and 重新连接 button when SessionInfo status is disconnected', async () => {
      const onReconnect = vi.fn();
      const discSession: SessionInfo = {
        sessionId: 'sess-real-01',
        hostId: 'prod-01',
        hostName: 'prod-01',
        status: 'disconnected',
        connectedAtUtc: 1700000000,
        lastActivityUtc: 1700001000,
        errorMessage: null,
        isDemo: false,
        generation: 2,
      };

      const component = mount(TerminalPanel, {
        target,
        props: {
          activeHost: realHost,
          activeSession: discSession,
          pendingConnect: false,
          onReconnect,
        },
      });

      await flushUi();

      // Disconnected overlay is present with reconnect button
      const discOverlay = target.querySelector('[data-testid="terminal-disconnected-state"]');
      expect(discOverlay).not.toBeNull();
      expect(discOverlay?.textContent).toContain('终端连接已断开');

      const reconnectBtn = target.querySelector('[data-testid="btn-terminal-reconnect"]') as HTMLButtonElement;
      expect(reconnectBtn).not.toBeNull();
      expect(reconnectBtn.textContent?.trim()).toBe('重新连接');

      // Idle overlay is NOT shown
      expect(target.querySelector('[data-testid="terminal-idle-state"]')).toBeNull();

      unmount(component);
    });

    it('preserves clean exit (0) alert and lifecycle badge with genuine SessionInfo', async () => {
      const onReconnect = vi.fn();
      const discSession: SessionInfo = {
        sessionId: 'sess-real-01',
        hostId: 'prod-01',
        hostName: 'prod-01',
        status: 'disconnected',
        connectedAtUtc: 1700000000,
        lastActivityUtc: 1700001000,
        errorMessage: null,
        isDemo: false,
        generation: 2,
      };

      const exitLifecycle: HostLifecycleSummary = {
        hostId: 'prod-01',
        sessionId: 'sess-real-01',
        generation: 2,
        sequence: 5,
        state: 'exit',
        exitStatus: 0,
        errorMessage: null,
        kind: 'clean_exit',
        label: '正常退出 (0)',
        tooltip: '远程进程已正常退出 (退出码: 0)',
        isBenign: true,
        timestampUtc: Date.now(),
      };

      const component = mount(TerminalPanel, {
        target,
        props: {
          activeHost: realHost,
          activeSession: discSession,
          activeLifecycle: exitLifecycle,
          onReconnect,
        },
      });

      await flushUi();

      const exitBanner = target.querySelector('[data-testid="terminal-clean-exit-state"]');
      expect(exitBanner).not.toBeNull();
      expect(exitBanner?.textContent).toContain('远程进程已正常退出 (退出码 0)');

      unmount(component);
    });

    it('preserves abnormal disconnect alert and sanitized reason with genuine SessionInfo', async () => {
      const onReconnect = vi.fn();
      const discSession: SessionInfo = {
        sessionId: 'sess-real-01',
        hostId: 'prod-01',
        hostName: 'prod-01',
        status: 'disconnected',
        connectedAtUtc: 1700000000,
        lastActivityUtc: 1700001000,
        errorMessage: 'connection reset by peer',
        isDemo: false,
        generation: 2,
      };

      const component = mount(TerminalPanel, {
        target,
        props: {
          activeHost: realHost,
          activeSession: discSession,
          onReconnect,
        },
      });

      await flushUi();

      const abnormalBanner = target.querySelector('[data-testid="terminal-abnormal-disconnect-state"]');
      expect(abnormalBanner).not.toBeNull();
      expect(abnormalBanner?.textContent).toContain('connection reset by peer');

      unmount(component);
    });

    it('renders truthful 已断开 status and 重连 CTA in HostTabBar for disconnected SessionInfo', async () => {
      const discSession: SessionInfo = {
        sessionId: 'sess-real-01',
        hostId: 'prod-01',
        hostName: 'prod-01',
        status: 'disconnected',
        connectedAtUtc: 1700000000,
        lastActivityUtc: 1700001000,
        errorMessage: null,
        isDemo: false,
        generation: 2,
      };

      const component = mount(HostTabBar, {
        target,
        props: {
          activeHost: realHost,
          openHosts: [realHost],
          sessions: { 'prod-01': discSession },
          pendingHosts: {},
        },
      });

      await flushUi();

      const statusBadge = target.querySelector('[data-testid="subbar-status-badge"]');
      expect(statusBadge?.textContent?.trim()).toBe('已断开');

      const ctaBtn = target.querySelector('[data-testid="btn-reconnect-session"]') as HTMLButtonElement;
      expect(ctaBtn?.textContent?.trim()).toBe('重连');
      expect(ctaBtn.title).toBe('重新连接会话');

      unmount(component);
    });
  });

  // (5) connect CTA calls existing callback exactly once only on user click, not on selection
  describe('(5) Connect CTA callback invocation bounds', () => {
    it('does not invoke onReconnect on host selection/mounting; calls exactly once on user click in TerminalPanel', async () => {
      const onReconnect = vi.fn();

      const component = mount(TerminalPanel, {
        target,
        props: {
          activeHost: realHost,
          activeSession: null,
          pendingConnect: false,
          onReconnect,
        },
      });

      await flushUi();

      // Invariant: Selecting/mounting a host tab must NOT dial automatically
      expect(onReconnect).toHaveBeenCalledTimes(0);

      // User explicitly clicks the connect CTA button
      const connectBtn = target.querySelector('[data-testid="btn-terminal-connect"]') as HTMLButtonElement;
      expect(connectBtn).not.toBeNull();

      connectBtn.click();
      await flushUi();

      // Invariant: Called exactly once upon explicit user click
      expect(onReconnect).toHaveBeenCalledTimes(1);

      unmount(component);
    });

    it('does not invoke onReconnectTab on tab selection; calls exactly once on user click in HostTabBar', async () => {
      const onSelectTab = vi.fn();
      const onReconnectTab = vi.fn();

      const component = mount(HostTabBar, {
        target,
        props: {
          activeHost: realHost,
          openHosts: [realHost],
          sessions: {},
          pendingHosts: {},
          onSelectTab,
          onReconnectTab,
        },
      });

      await flushUi();

      // Selecting the tab does not trigger reconnect/dial
      const tab = target.querySelector(`[data-testid="tab-${realHost.id}"]`) as HTMLElement;
      tab.click();
      await flushUi();

      expect(onSelectTab).toHaveBeenCalledWith(realHost.id);
      expect(onReconnectTab).toHaveBeenCalledTimes(0);

      // User clicks the CTA button in the subbar
      const ctaBtn = target.querySelector('[data-testid="btn-reconnect-session"]') as HTMLButtonElement;
      ctaBtn.click();
      await flushUi();

      expect(onReconnectTab).toHaveBeenCalledTimes(1);
      expect(onReconnectTab).toHaveBeenCalledWith(realHost.id);

      unmount(component);
    });
  });

  // Security & Truthfulness Invariant: Stale lifecycle summary alone never claims connected
  describe('Stale lifecycle summary alone rejection', () => {
    it('never lets a stale connected lifecycle summary claim connected in TerminalPanel without SessionInfo', async () => {
      const staleConnectedLifecycle: HostLifecycleSummary = {
        hostId: 'prod-01',
        sessionId: 'sess-stale-01',
        generation: 1,
        sequence: 10,
        state: 'connected',
        exitStatus: null,
        errorMessage: null,
        kind: 'connected',
        label: '已连接',
        tooltip: '会话已安全连接',
        isBenign: true,
        timestampUtc: Date.now(),
      };

      const component = mount(TerminalPanel, {
        target,
        props: {
          activeHost: realHost,
          activeSession: null,
          activeLifecycle: staleConnectedLifecycle,
          pendingConnect: false,
        },
      });

      await flushUi();

      // Must remain in idle state, NOT fake connected
      expect(target.querySelector('[data-testid="terminal-idle-state"]')).not.toBeNull();
      const dot = target.querySelector('.status-indicator-dot');
      expect(dot?.classList.contains('connected')).toBe(false);
      expect(dot?.classList.contains('idle')).toBe(true);

      unmount(component);
    });

    it('never lets a stale connected lifecycle summary claim connected in HostTabBar without SessionInfo', async () => {
      const staleConnectedLifecycle: HostLifecycleSummary = {
        hostId: 'prod-01',
        sessionId: 'sess-stale-01',
        generation: 1,
        sequence: 10,
        state: 'connected',
        exitStatus: null,
        errorMessage: null,
        kind: 'connected',
        label: '已连接',
        tooltip: '会话已安全连接',
        isBenign: true,
        timestampUtc: Date.now(),
      };

      const component = mount(HostTabBar, {
        target,
        props: {
          activeHost: realHost,
          openHosts: [realHost],
          sessions: {},
          lifecycles: { 'prod-01': staleConnectedLifecycle },
          pendingHosts: {},
        },
      });

      await flushUi();

      // Tab dot must NOT be connected
      const tabDot = target.querySelector(`[data-testid="tab-dot-${realHost.id}"]`);
      expect(tabDot?.classList.contains('connected')).toBe(false);
      expect(tabDot?.classList.contains('idle')).toBe(true);

      // Subbar status badge must NOT say 已连接
      const statusBadge = target.querySelector('[data-testid="subbar-status-badge"]');
      expect(statusBadge?.textContent?.trim()).toBe('未连接');
      expect(statusBadge?.textContent).not.toContain('已连接');

      unmount(component);
    });
  });

  // (6) Pre-session connection error presentation without SessionInfo
  describe('(6) Pre-session connection error presentation without SessionInfo', () => {
    const preSessionErrorSummary: HostLifecycleSummary = {
      hostId: 'prod-01',
      sessionId: '',
      generation: 0,
      sequence: 0,
      state: 'error',
      exitStatus: null,
      errorMessage: '连接被拒绝: connection refused',
      kind: 'error',
      label: '连接失败: 连接被拒绝: connectio',
      tooltip: '连接失败：连接被拒绝: connection refused',
      isBenign: false,
      timestampUtc: Date.now(),
    };

    it('renders truthful connection error and retry CTA in TerminalPanel for matching pre-session error summary without SessionInfo', async () => {
      const onReconnect = vi.fn();
      const component = mount(TerminalPanel, {
        target,
        props: {
          activeHost: realHost,
          activeSession: null,
          activeLifecycle: preSessionErrorSummary,
          pendingConnect: false,
          onReconnect,
        },
      });

      await flushUi();

      // Truthful error state banner is rendered, NOT idle
      const errOverlay = target.querySelector('[data-testid="terminal-error-state"]');
      expect(errOverlay).not.toBeNull();
      expect(errOverlay?.textContent).toContain('连接被拒绝: connection refused');
      expect(target.querySelector('[data-testid="terminal-idle-state"]')).toBeNull();

      // Status indicator dot is in error state, not idle or connected
      const dot = target.querySelector('.status-indicator-dot');
      expect(dot?.classList.contains('error')).toBe(true);
      expect(dot?.classList.contains('idle')).toBe(false);
      expect(dot?.classList.contains('connected')).toBe(false);

      // Renders retry CTA button, not plain connect CTA
      const reconnectBtn = target.querySelector('[data-testid="btn-terminal-reconnect"]') as HTMLButtonElement;
      expect(reconnectBtn).not.toBeNull();
      expect(reconnectBtn.textContent?.trim()).toBe('重新连接');
      expect(target.querySelector('[data-testid="btn-terminal-connect"]')).toBeNull();

      // Callback does not fire automatically
      expect(onReconnect).toHaveBeenCalledTimes(0);

      // Callback fires exactly once on explicit user click
      reconnectBtn.click();
      await flushUi();
      expect(onReconnect).toHaveBeenCalledTimes(1);

      unmount(component);
    });

    it('renders truthful connection failure and retry CTA in HostTabBar for matching pre-session error summary without SessionInfo', async () => {
      const onReconnectTab = vi.fn();
      const component = mount(HostTabBar, {
        target,
        props: {
          activeHost: realHost,
          openHosts: [realHost],
          sessions: {},
          lifecycles: { 'prod-01': preSessionErrorSummary },
          pendingHosts: {},
          onReconnectTab,
        },
      });

      await flushUi();

      // Subbar status badge shows error, not idle
      const statusBadge = target.querySelector('[data-testid="subbar-status-badge"]');
      expect(statusBadge).not.toBeNull();
      expect(statusBadge?.textContent).toContain('连接失败');
      expect(statusBadge?.classList.contains('badge-error')).toBe(true);
      expect(statusBadge?.classList.contains('badge-idle')).toBe(false);

      // Subbar CTA shows retry action
      const ctaBtn = target.querySelector('[data-testid="btn-reconnect-session"]') as HTMLButtonElement;
      expect(ctaBtn).not.toBeNull();
      expect(ctaBtn.textContent?.trim()).toBe('重连');
      expect(ctaBtn.title).toBe('重新连接会话');

      // Tab dot shows error
      const tabDot = target.querySelector(`[data-testid="tab-dot-${realHost.id}"]`);
      expect(tabDot?.classList.contains('error')).toBe(true);
      expect(tabDot?.classList.contains('idle')).toBe(false);

      // Tab lifecycle badge shows connection failure
      const lifecycleBadge = target.querySelector(`[data-testid="tab-lifecycle-${realHost.id}"]`);
      expect(lifecycleBadge).not.toBeNull();
      expect(lifecycleBadge?.textContent).toContain('连接失败');
      expect(lifecycleBadge?.classList.contains('error')).toBe(true);

      // Callback does not fire automatically
      expect(onReconnectTab).toHaveBeenCalledTimes(0);

      // Callback fires exactly once on explicit user click
      ctaBtn.click();
      await flushUi();
      expect(onReconnectTab).toHaveBeenCalledTimes(1);
      expect(onReconnectTab).toHaveBeenCalledWith(realHost.id);

      unmount(component);
    });

    it('keeps TerminalPanel in neutral idle when pre-session error summary is for a different (wrong) host', async () => {
      const onReconnect = vi.fn();
      const wrongHostSummary: HostLifecycleSummary = {
        ...preSessionErrorSummary,
        hostId: 'other-host-99',
      };

      const component = mount(TerminalPanel, {
        target,
        props: {
          activeHost: realHost,
          activeSession: null,
          activeLifecycle: wrongHostSummary,
          pendingConnect: false,
          onReconnect,
        },
      });

      await flushUi();

      // Should be neutral idle
      expect(target.querySelector('[data-testid="terminal-idle-state"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="terminal-error-state"]')).toBeNull();

      const dot = target.querySelector('.status-indicator-dot');
      expect(dot?.classList.contains('idle')).toBe(true);
      expect(dot?.classList.contains('error')).toBe(false);

      unmount(component);
    });

    it('keeps HostTabBar in neutral idle when pre-session error summary is for a different (wrong) host', async () => {
      const wrongHostSummary: HostLifecycleSummary = {
        ...preSessionErrorSummary,
        hostId: 'other-host-99',
      };

      const component = mount(HostTabBar, {
        target,
        props: {
          activeHost: realHost,
          openHosts: [realHost],
          sessions: {},
          lifecycles: { 'other-host-99': wrongHostSummary },
          pendingHosts: {},
        },
      });

      await flushUi();

      // Subbar status badge shows idle
      const statusBadge = target.querySelector('[data-testid="subbar-status-badge"]');
      expect(statusBadge?.textContent?.trim()).toBe('未连接');
      expect(statusBadge?.classList.contains('badge-idle')).toBe(true);
      expect(statusBadge?.classList.contains('badge-error')).toBe(false);

      // Subbar CTA shows connect
      const ctaBtn = target.querySelector('[data-testid="btn-reconnect-session"]') as HTMLButtonElement;
      expect(ctaBtn?.textContent?.trim()).toBe('连接');

      // Tab dot shows idle
      const tabDot = target.querySelector(`[data-testid="tab-dot-${realHost.id}"]`);
      expect(tabDot?.classList.contains('idle')).toBe(true);
      expect(tabDot?.classList.contains('error')).toBe(false);

      unmount(component);
    });
  });
});
