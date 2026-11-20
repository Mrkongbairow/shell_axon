import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';
import ConnectionManager from '../components/ConnectionManager.svelte';
import ConnectionFeedbackHarness from './fixtures/ConnectionFeedbackHarness.svelte';
import App from '../App.svelte';
import {
  describeDisconnectReason,
  describeConnectErrorReason,
  getHostDisplayState,
  getAuthoritativeSession,
} from '../services/connectionPresentation';
import {
  emitMockTerminalState,
  clearMockTerminalEventListeners,
} from '../services/tauriClient';
import type { HostItem, SessionInfo, HostLifecycleSummary } from '../types/workspace';

async function flushUi(rounds = 6) {
  for (let i = 0; i < rounds; i++) {
    await new Promise((resolve) => setTimeout(resolve, 10));
    await tick();
  }
}

const testHosts: HostItem[] = [
  {
    id: 'host-online-stale',
    name: 'stale-online-host',
    host: '10.0.0.1',
    port: 22,
    protocol: 'SSH',
    os: 'Ubuntu 22.04',
    latencyMs: 15,
    group: '生产环境',
    status: 'online', // Stale persisted online
    isFavorite: true,
  },
  {
    id: 'host-offline',
    name: 'offline-host',
    host: '10.0.0.2',
    port: 22,
    protocol: 'SSH',
    os: 'Debian 12',
    latencyMs: 10,
    group: '开发环境',
    status: 'offline',
    isFavorite: false,
  },
  {
    id: 'host-demo',
    name: 'demo-host',
    host: 'demo.local',
    port: 22,
    protocol: 'SSH',
    os: 'Demo Linux',
    latencyMs: 1,
    group: '开发环境',
    status: 'online',
    isDemo: true,
    isFavorite: false,
  },
];

function makeSession(partial: Partial<SessionInfo> & { hostId: string; status: SessionInfo['status'] }): SessionInfo {
  return {
    sessionId: partial.sessionId || 'sess-default',
    generation: partial.generation ?? 1,
    hostId: partial.hostId,
    hostName: partial.hostName || partial.hostId,
    status: partial.status,
    lastActivityUtc: partial.lastActivityUtc ?? 1000,
    isDemo: partial.isDemo ?? false,
    errorMessage: partial.errorMessage ?? null,
  };
}

describe('Connection Feedback & Presentation Invariants', () => {
  let target: HTMLElement;
  const mountedInstances = new Set<Record<string, unknown>>();
  let origTauriDescriptor: PropertyDescriptor | undefined;
  let origEventPluginDescriptor: PropertyDescriptor | undefined;

  function safeMount<T extends Record<string, unknown>>(comp: any, opts: any): T {
    const inst = mount(comp, opts);
    mountedInstances.add(inst as Record<string, unknown>);
    return inst as T;
  }

  async function safeUnmount(inst: any) {
    if (mountedInstances.has(inst)) {
      mountedInstances.delete(inst);
      await unmount(inst);
    }
  }

  beforeEach(() => {
    mountedInstances.clear();
    origTauriDescriptor = Object.getOwnPropertyDescriptor(window, '__TAURI_INTERNALS__');
    origEventPluginDescriptor = Object.getOwnPropertyDescriptor(window, '__TAURI_EVENT_PLUGIN_INTERNALS__');
    target = document.createElement('div');
    document.body.appendChild(target);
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
      clearMockTerminalEventListeners();
      await flushUi();
      document.body.innerHTML = '';
      vi.restoreAllMocks();
    } catch (err) {
      cleanupErrors.push(err);
    } finally {
      if (origTauriDescriptor) {
        Object.defineProperty(window, '__TAURI_INTERNALS__', origTauriDescriptor);
      } else {
        delete (window as any).__TAURI_INTERNALS__;
      }
      if (origEventPluginDescriptor) {
        Object.defineProperty(window, '__TAURI_EVENT_PLUGIN_INTERNALS__', origEventPluginDescriptor);
      } else {
        delete (window as any).__TAURI_EVENT_PLUGIN_INTERNALS__;
      }
    }

    if (cleanupErrors.length > 0) {
      throw cleanupErrors[0];
    }
  });

  describe('1. Reason Normalization & Safe Disclosures', () => {
    it('handles channel_stream_ended with understandable Chinese text and bounded technical detail', () => {
      const res = describeDisconnectReason('channel_stream_ended');
      expect(res.userMessage).toBe('通道数据流中断');
      expect(res.badgeLabel).toBe('通道流中断');
      expect(res.heading).toBe('终端异常断开：通道数据流中断');
      expect(res.technicalDetail).toBe('channel_stream_ended');
      expect(res.tooltip).toBe('终端异常断开：通道数据流中断 (channel_stream_ended)');
    });

    it('handles exact canonical keepalive_timeout with specific Chinese text and stable technical detail', () => {
      const res = describeDisconnectReason('keepalive_timeout');
      expect(res.userMessage).toBe('服务器长时间未响应，连接已断开');
      expect(res.badgeLabel).toBe('响应超时');
      expect(res.heading).toBe('终端连接已断开：服务器未响应');
      expect(res.technicalDetail).toBe('keepalive_timeout');
      expect(res.tooltip).toBe('终端连接已断开：服务器未响应 (keepalive_timeout)');
    });

    it('does not upgrade arbitrary prefixed or composite strings containing keepalive_timeout to specific classification', () => {
      // Prefixed string containing timeout should fall back to generic timeout matching, not keepalive_timeout
      const prefixed = describeDisconnectReason('prefixed_keepalive_timeout');
      expect(prefixed.userMessage).toBe('网络连接超时');
      expect(prefixed.badgeLabel).toBe('连接超时');
      expect(prefixed.heading).toBe('终端异常断开：网络连接超时');
      expect(prefixed.userMessage).not.toBe('服务器长时间未响应，连接已断开');

      const customErr = describeDisconnectReason('error: keepalive_timeout observed on probe');
      expect(customErr.userMessage).toBe('网络连接超时');
      expect(customErr.heading).not.toBe('终端连接已断开：服务器未响应');
    });

    it('handles transport reasons like connection reset, broken pipe, timed out', () => {
      const resetRes = describeDisconnectReason('connection reset by peer');
      expect(resetRes.userMessage).toBe('连接被对端重置');
      expect(resetRes.badgeLabel).toBe('连接重置');
      expect(resetRes.technicalDetail).toBe('connection reset by peer');

      const pipeRes = describeDisconnectReason('broken pipe');
      expect(pipeRes.userMessage).toBe('通信管道破裂');
      expect(pipeRes.badgeLabel).toBe('管道破裂');

      const timeoutRes = describeDisconnectReason('connection timed out');
      expect(timeoutRes.userMessage).toBe('网络连接超时');
      expect(timeoutRes.badgeLabel).toBe('连接超时');
    });

    it('handles unknown reasons with generic truthful Chinese description and safe disclosure', () => {
      const unknownRes = describeDisconnectReason('transport_protocol_fault_404');
      expect(unknownRes.userMessage).toBe('连接异常断开');
      expect(unknownRes.badgeLabel).toBe('异常断开');
      expect(unknownRes.heading).toBe('终端异常断开：连接异常断开');
      expect(unknownRes.technicalDetail).toBe('transport_protocol_fault_404');
      expect(unknownRes.tooltip).toContain('transport_protocol_fault_404');
    });

    it('sanitizes reasons with HTML markup or control characters without leaking raw tags', () => {
      const maliciousRes = describeDisconnectReason('<script>alert("xss")</script>channel_stream_ended\x00\x1f');
      expect(maliciousRes.sanitized).not.toContain('<');
      expect(maliciousRes.sanitized).not.toContain('>');
      expect(maliciousRes.technicalDetail).not.toContain('<script>');
      expect(maliciousRes.userMessage).toBe('通道数据流中断');
    });

    it('handles empty or null disconnect reasons truthfully', () => {
      const emptyRes = describeDisconnectReason('');
      expect(emptyRes.userMessage).toBe('终端连接已断开');
      expect(emptyRes.technicalDetail).toBeNull();

      const nullRes = describeDisconnectReason(null);
      expect(nullRes.userMessage).toBe('终端连接已断开');
      expect(nullRes.technicalDetail).toBeNull();
    });
  });

  describe('2. Authoritative Host Display State Derivation', () => {
    it('persisted online profile without active session is neutral and unconnected', () => {
      const state = getHostDisplayState('host-online-stale', {}, {}, {}, testHosts[0]);
      expect(state.kind).toBe('idle');
      expect(state.isConnected).toBe(false);
      expect(state.managerDotClass).toBe('idle');
      expect(state.managerDotTitle).toBe('未连接');
    });

    it('active connected session turns the host green and shows live state', () => {
      const sessions: Record<string, SessionInfo> = {
        'host-online-stale': makeSession({
          sessionId: 'sess-live-01',
          hostId: 'host-online-stale',
          status: 'connected',
          isDemo: false,
        }),
      };
      const state = getHostDisplayState('host-online-stale', sessions, {}, {}, testHosts[0]);
      expect(state.kind).toBe('connected');
      expect(state.isConnected).toBe(true);
      expect(state.managerDotClass).toBe('connected');
      expect(state.managerDotTitle).toBe('已连接');
    });

    it('demo session is clearly distinguished in title and demo tag', () => {
      const sessions: Record<string, SessionInfo> = {
        'host-demo': makeSession({
          sessionId: 'sess-demo-01',
          hostId: 'host-demo',
          status: 'connected',
          isDemo: true,
        }),
      };
      const state = getHostDisplayState('host-demo', sessions, {}, {}, testHosts[2]);
      expect(state.kind).toBe('connected');
      expect(state.managerDotClass).toBe('connected');
      expect(state.managerDotTitle).toBe('已连接 (演示)');
    });

    it('normal exit (0) clears green dot and shows clean exit presentation', () => {
      const sessions: Record<string, SessionInfo> = {
        'host-online-stale': makeSession({
          sessionId: 'sess-exit-01',
          hostId: 'host-online-stale',
          status: 'disconnected',
        }),
      };
      const lifecycles: Record<string, HostLifecycleSummary> = {
        'host-online-stale': {
          hostId: 'host-online-stale',
          sessionId: 'sess-exit-01',
          generation: 1,
          sequence: 2,
          state: 'exit',
          exitStatus: 0,
          errorMessage: null,
          kind: 'clean_exit',
          label: '正常退出 (0)',
          tooltip: '远程进程已正常退出 (退出码: 0)',
          isBenign: true,
          timestampUtc: 100,
        },
      };
      const state = getHostDisplayState('host-online-stale', sessions, lifecycles, {}, testHosts[0]);
      expect(state.kind).toBe('clean_exit');
      expect(state.isConnected).toBe(false);
      expect(state.managerDotClass).toBe('clean-exit');
      expect(state.managerDotTitle).toBe('正常退出 (0)');
    });

    it('abnormal disconnect with channel_stream_ended clears green and shows understandable status', () => {
      const sessions: Record<string, SessionInfo> = {
        'host-online-stale': makeSession({
          sessionId: 'sess-stream-ended',
          hostId: 'host-online-stale',
          status: 'disconnected',
          errorMessage: 'channel_stream_ended',
        }),
      };
      const lifecycles: Record<string, HostLifecycleSummary> = {
        'host-online-stale': {
          hostId: 'host-online-stale',
          sessionId: 'sess-stream-ended',
          generation: 1,
          sequence: 2,
          state: 'disconnected',
          exitStatus: null,
          errorMessage: 'channel_stream_ended',
          kind: 'abnormal_disconnect',
          label: '异常断开: 通道流中断',
          tooltip: '终端异常断开：通道数据流中断 (channel_stream_ended)',
          isBenign: false,
          timestampUtc: 100,
        },
      };
      const state = getHostDisplayState('host-online-stale', sessions, lifecycles, {}, testHosts[0]);
      expect(state.kind).toBe('abnormal_disconnect');
      expect(state.isConnected).toBe(false);
      expect(state.managerDotClass).toBe('abnormal-disconnect');
      expect(state.managerDotTitle).toContain('通道数据流中断');
      expect(state.managerDotTitle).toContain('channel_stream_ended');
    });

    it('in-flight connecting and closing states are reflected truthfully', () => {
      const connectingState = getHostDisplayState(
        'host-online-stale',
        {},
        {},
        { 'host-online-stale': 'connecting' },
        testHosts[0]
      );
      expect(connectingState.kind).toBe('connecting');
      expect(connectingState.managerDotClass).toBe('connecting');
      expect(connectingState.managerDotTitle).toBe('连接中...');
      expect(connectingState.tabBadgeLabel).toBe('连接中...');
      expect(connectingState.subbarLabel).toBe('连接中...');
      expect(connectingState.tooltip).toBe('连接中...');

      const closingState = getHostDisplayState(
        'host-online-stale',
        {
          'host-online-stale': makeSession({
            sessionId: 'sess-01',
            hostId: 'host-online-stale',
            status: 'connected',
          }),
        },
        {},
        { 'host-online-stale': 'closing' },
        testHosts[0]
      );
      expect(closingState.kind).toBe('connecting');
      expect(closingState.managerDotClass).toBe('connecting');
      expect(closingState.managerDotTitle).toBe('断开中...');
      expect(closingState.tabBadgeLabel).toBe('断开中...');
      expect(closingState.subbarLabel).toBe('断开中...');
      expect(closingState.tooltip).toBe('正在断开连接...');
    });

    it('rejects mismatched SessionInfo and does not color or expose another host message', () => {
      const state = getHostDisplayState(
        'host-online-stale',
        {
          'host-online-stale': makeSession({
            sessionId: 'sess-foreign',
            hostId: 'host-other',
            status: 'connected',
            errorMessage: 'foreign error',
            isDemo: true,
          }),
        },
        {},
        {},
        testHosts[0]
      );
      expect(state.kind).toBe('idle');
      expect(state.status).toBe('idle');
      expect(state.isConnected).toBe(false);
      expect(state.managerDotClass).toBe('idle');
      expect(state.managerDotTitle).toBe('未连接');
      expect(state.tooltip).toBe('状态: 未连接');
      expect(state.tabBadgeLabel).toBeNull();
      expect(state.subbarLabel).toBe('未连接');
    });

    it('rejects empty or missing session host identity as neutral without foreign details', () => {
      // 1. Session with empty hostId
      const emptyHostSession = {
        sessionId: 'sess-empty-host',
        generation: 1,
        hostId: '',
        hostName: 'empty-host',
        status: 'connected' as const,
        lastActivityUtc: 1000,
        isDemo: false,
      };
      expect(getAuthoritativeSession('host-online-stale', { 'host-online-stale': emptyHostSession })).toBeUndefined();

      const emptyHostState = getHostDisplayState(
        'host-online-stale',
        { 'host-online-stale': emptyHostSession },
        {},
        {},
        testHosts[0]
      );
      expect(emptyHostState.kind).toBe('idle');
      expect(emptyHostState.status).toBe('idle');
      expect(emptyHostState.isConnected).toBe(false);
      expect(emptyHostState.managerDotClass).toBe('idle');
      expect(emptyHostState.managerDotTitle).toBe('未连接');
      expect(emptyHostState.tooltip).toBe('状态: 未连接');

      // 2. Session with missing/undefined hostId
      const missingHostSession = {
        sessionId: 'sess-missing-host',
        generation: 1,
        hostId: undefined as any,
        hostName: 'missing-host',
        status: 'connected' as const,
        lastActivityUtc: 1000,
        isDemo: false,
      };
      expect(getAuthoritativeSession('host-online-stale', { 'host-online-stale': missingHostSession })).toBeUndefined();

      const missingHostState = getHostDisplayState(
        'host-online-stale',
        { 'host-online-stale': missingHostSession },
        {},
        {},
        testHosts[0]
      );
      expect(missingHostState.kind).toBe('idle');
      expect(missingHostState.status).toBe('idle');
      expect(missingHostState.isConnected).toBe(false);
      expect(missingHostState.managerDotClass).toBe('idle');
      expect(missingHostState.managerDotTitle).toBe('未连接');
    });
  });

  describe('3. ConnectionManager Real Component Status Presentation', () => {
    it('renders stale online host as neutral unconnected dot when no live session exists', async () => {
      const comp = safeMount(ConnectionManager, {
        target,
        props: {
          hosts: testHosts,
          sessions: {},
          lifecycles: {},
          pendingHosts: {},
        },
      });
      await flushUi();

      const dot = target.querySelector('[data-testid="host-status-host-online-stale"]');
      expect(dot).not.toBeNull();
      // Must NOT have connected class or online title
      expect(dot?.classList.contains('connected')).toBe(false);
      expect(dot?.classList.contains('status-online')).toBe(false);
      expect(dot?.classList.contains('idle')).toBe(true);
      expect(dot?.getAttribute('title')).toBe('未连接');

      await safeUnmount(comp);
    });

    it('reflects connected live session with green dot and truthful title, leaving other hosts neutral', async () => {
      const comp = safeMount(ConnectionManager, {
        target,
        props: {
          hosts: testHosts,
          sessions: {
            'host-online-stale': makeSession({
              sessionId: 'sess-live',
              hostId: 'host-online-stale',
              status: 'connected',
              isDemo: false,
            }),
          },
          lifecycles: {},
          pendingHosts: {},
        },
      });
      await flushUi();

      // host-online-stale is connected
      const liveDot = target.querySelector('[data-testid="host-status-host-online-stale"]');
      expect(liveDot?.classList.contains('connected')).toBe(true);
      expect(liveDot?.classList.contains('status-online')).toBe(true);
      expect(liveDot?.getAttribute('title')).toBe('已连接');

      // host-offline is neutral
      const offlineDot = target.querySelector('[data-testid="host-status-host-offline"]');
      expect(offlineDot?.classList.contains('connected')).toBe(false);
      expect(offlineDot?.classList.contains('idle')).toBe(true);
      expect(offlineDot?.getAttribute('title')).toBe('未连接');

      await safeUnmount(comp);
    });

    it('clears green dot when session transitions to disconnected with channel_stream_ended', async () => {
      // 1. Mount with connected live session first
      const harness = safeMount<any>(ConnectionFeedbackHarness, {
        target,
      });
      harness.setHosts(testHosts);
      harness.setSessions({
        'host-online-stale': makeSession({
          sessionId: 'sess-live',
          hostId: 'host-online-stale',
          status: 'connected',
          isDemo: false,
        }),
      });
      await flushUi();

      const dot = target.querySelector('[data-testid="host-status-host-online-stale"]');
      expect(dot).not.toBeNull();
      expect(dot?.classList.contains('connected')).toBe(true);
      expect(dot?.getAttribute('title')).toBe('已连接');

      // 2. Live transition: update sessions & lifecycles dynamically without remounting
      harness.setSessions({
        'host-online-stale': makeSession({
          sessionId: 'sess-live',
          hostId: 'host-online-stale',
          status: 'disconnected',
          errorMessage: 'channel_stream_ended',
        }),
      });
      harness.setLifecycles({
        'host-online-stale': {
          hostId: 'host-online-stale',
          sessionId: 'sess-live',
          generation: 1,
          sequence: 3,
          state: 'disconnected',
          exitStatus: null,
          errorMessage: 'channel_stream_ended',
          kind: 'abnormal_disconnect',
          label: '异常断开: 通道流中断',
          tooltip: '终端异常断开：通道数据流中断 (channel_stream_ended)',
          isBenign: false,
          timestampUtc: 100,
        },
      });
      await flushUi();

      expect(dot?.classList.contains('connected')).toBe(false);
      expect(dot?.classList.contains('status-online')).toBe(false);
      expect(dot?.classList.contains('abnormal-disconnect')).toBe(true);
      expect(dot?.getAttribute('title')).toContain('通道数据流中断');
      expect(dot?.getAttribute('title')).toContain('channel_stream_ended');

      await safeUnmount(harness);
    });

    it('recent view and favorite view agree with grouped view on host status presentation', async () => {
      const comp = safeMount(ConnectionManager, {
        target,
        props: {
          hosts: testHosts,
          recentEntries: [
            { hostId: 'host-online-stale', connectedAtUtc: 1000, isDemo: false },
          ],
          sessions: {
            'host-online-stale': makeSession({
              sessionId: 'sess-recent',
              hostId: 'host-online-stale',
              status: 'connected',
            }),
          },
          lifecycles: {},
          pendingHosts: {},
        },
      });
      await flushUi();

      // 1. Group view check
      let dot = target.querySelector('[data-testid="host-status-host-online-stale"]');
      expect(dot?.classList.contains('connected')).toBe(true);
      expect(dot?.getAttribute('title')).toBe('已连接');

      // 2. Switch to favorite filter
      const favTab = target.querySelector<HTMLButtonElement>('[data-testid="tab-filter-fav"]');
      expect(favTab).not.toBeNull();
      favTab!.click();
      await flushUi();

      dot = target.querySelector('[data-testid="host-status-host-online-stale"]');
      expect(dot?.classList.contains('connected')).toBe(true);
      expect(dot?.getAttribute('title')).toBe('已连接');

      // 3. Switch to recent filter
      const recentTab = target.querySelector<HTMLButtonElement>('[data-testid="tab-filter-recent"]');
      expect(recentTab).not.toBeNull();
      recentTab!.click();
      await flushUi();

      dot = target.querySelector('[data-testid="host-status-host-online-stale"]');
      expect(dot?.classList.contains('connected')).toBe(true);
      expect(dot?.getAttribute('title')).toBe('已连接');

      await safeUnmount(comp);
    });
  });

  describe('4. Mounted Integration, Closing Agreement & Routed App Transitions', () => {
    it('mounted components prove manager, tab, and subheader all agree on closing state during in-flight disconnect', async () => {
      const host = testHosts[0]!;
      const harness = safeMount<any>(ConnectionFeedbackHarness, {
        target,
      });
      harness.setHosts([host]);
      harness.setOpenHosts([host]);
      harness.setActiveHost(host);
      harness.setSelectedHostId(host.id);
      harness.setSessions({
        [host.id]: makeSession({
          sessionId: 'sess-close-01',
          hostId: host.id,
          status: 'connected',
        }),
      });
      await flushUi();

      // Initially connected
      const managerDot = target.querySelector(`[data-testid="host-status-${host.id}"]`);
      expect(managerDot).not.toBeNull();
      expect(managerDot?.classList.contains('connected')).toBe(true);
      expect(managerDot?.getAttribute('title')).toBe('已连接');

      const subbarBadge = target.querySelector('[data-testid="subbar-status-badge"]');
      expect(subbarBadge).not.toBeNull();
      expect(subbarBadge?.textContent?.trim()).toBe('已连接');

      // Trigger closing state
      harness.setPendingHosts({ [host.id]: 'closing' });
      await flushUi();

      // Manager dot title reflects closing
      expect(managerDot?.getAttribute('title')).toBe('断开中...');

      // Tab lifecycle badge reflects closing
      const tabBadge = target.querySelector(`[data-testid="tab-lifecycle-${host.id}"]`);
      expect(tabBadge).not.toBeNull();
      expect(tabBadge?.textContent?.trim()).toBe('断开中...');

      // Subheader badge reflects closing
      expect(subbarBadge?.textContent?.trim()).toBe('断开中...');

      // Tooltips agree on closing description
      expect(tabBadge?.getAttribute('title')).toBe('正在断开连接...');
      expect(subbarBadge?.getAttribute('title')).toBe('正在断开连接...');

      await safeUnmount(harness);
    });

    it('mounted components cleanly handle mismatched SessionInfo without coloring host or leaking foreign details', async () => {
      const host = testHosts[0]!;
      const harness = safeMount<any>(ConnectionFeedbackHarness, {
        target,
      });
      harness.setHosts([host]);
      harness.setOpenHosts([host]);
      harness.setActiveHost(host);
      harness.setSelectedHostId(host.id);
      // Pass a session mapped to host.id whose authoritative hostId is 'foreign-host'
      harness.setSessions({
        [host.id]: makeSession({
          sessionId: 'sess-foreign-99',
          hostId: 'foreign-host',
          status: 'connected',
          errorMessage: 'foreign-host-secret-error',
          isDemo: false,
        }),
      });
      await flushUi();

      // Manager dot must remain idle/unconnected
      const managerDot = target.querySelector(`[data-testid="host-status-${host.id}"]`);
      expect(managerDot).not.toBeNull();
      expect(managerDot?.classList.contains('connected')).toBe(false);
      expect(managerDot?.classList.contains('idle')).toBe(true);
      expect(managerDot?.getAttribute('title')).toBe('未连接');

      // Tab dot must remain idle
      const tabDot = target.querySelector(`[data-testid="tab-dot-${host.id}"]`);
      expect(tabDot).not.toBeNull();
      expect(tabDot?.classList.contains('connected')).toBe(false);
      expect(tabDot?.classList.contains('idle')).toBe(true);
      expect(tabDot?.getAttribute('title')).toBe('状态: 未连接');

      // Subbar status badge must show neutral idle
      const subbarBadge = target.querySelector('[data-testid="subbar-status-badge"]');
      expect(subbarBadge).not.toBeNull();
      expect(subbarBadge?.textContent?.trim()).toBe('未连接');

      // Foreign error details must not leak
      expect(target.textContent).not.toContain('foreign-host-secret-error');

      await safeUnmount(harness);
    });

    it('mounted App using routed UI and mock IPC transitions host-list indicator upon native terminal lifecycle event', async () => {
      const appHost: HostItem = {
        id: 'routed-prod-01',
        name: 'routed-prod-01',
        host: '10.200.1.5',
        port: 22,
        protocol: 'SSH',
        os: 'Linux',
        latencyMs: 8,
        group: '生产环境',
        status: 'online',
        isFavorite: false,
        isDemo: false,
      };

      interface FakeAppSession {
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

      const nativeSessions: FakeAppSession[] = [
        {
          sessionId: 'sess-routed-01',
          hostId: 'routed-prod-01',
          hostName: 'routed-prod-01',
          status: 'connected',
          connectedAtUtc: 1700000000,
          lastActivityUtc: 1700000000,
          errorMessage: null,
          isDemo: false,
          generation: 1,
        },
      ];

      let callbackId = 0;
      const callbacks = new Map<number, unknown>();

      (window as any).__TAURI_INTERNALS__ = {
        invoke: async (cmd: string, _args?: Record<string, unknown>) => {
          switch (cmd) {
            case 'list_hosts':
              return [appHost];
            case 'list_active_sessions':
              return nativeSessions.map((s) => ({ ...s }));
            case 'list_recent_hosts':
              return { entries: [] };
            case 'get_workspace_layout':
              return {
                hostPanelVisible: true,
                sftpPanelVisible: false,
                aiPanelVisible: false,
                demoLogVisible: false,
                openHostIds: [appHost.id],
                activeHostId: appHost.id,
              };
            case 'save_workspace_layout':
              return true;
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
            case 'plugin:event|listen':
              return 1;
            case 'plugin:event|unlisten':
              return null;
            default:
              return null;
          }
        },
        transformCallback: (cb: unknown) => {
          callbackId += 1;
          callbacks.set(callbackId, cb);
          return callbackId;
        },
        unregisterCallback: (id: number) => {
          callbacks.delete(id);
        },
        convertFileSrc: (filePath: string) => filePath,
      };

      (window as any).__TAURI_EVENT_PLUGIN_INTERNALS__ = {
        unregisterListener: () => {},
      };

      const app = safeMount(App, { target });
      await flushUi(8);

      // Verify that App wired the active session into ConnectionManager
      const hostDot = target.querySelector(`[data-testid="host-status-${appHost.id}"]`);
      expect(hostDot).not.toBeNull();
      expect(hostDot?.classList.contains('connected')).toBe(true);
      expect(hostDot?.getAttribute('title')).toBe('已连接');

      // Transition native session and emit native terminal state event
      nativeSessions[0]!.status = 'disconnected';
      nativeSessions[0]!.errorMessage = 'channel_stream_ended';

      emitMockTerminalState({
        sessionId: 'sess-routed-01',
        generation: 1,
        sequence: 1,
        state: 'disconnected',
        exitStatus: null,
        errorMessage: 'channel_stream_ended',
        timestampUtc: 1700000005,
      });

      await flushUi(8);

      // Host indicator in ConnectionManager transitioned live: green dot cleared, abnormal disconnect shown
      expect(hostDot?.classList.contains('connected')).toBe(false);
      expect(hostDot?.classList.contains('abnormal-disconnect')).toBe(true);
      expect(hostDot?.getAttribute('title')).toContain('通道数据流中断');
      expect(hostDot?.getAttribute('title')).toContain('channel_stream_ended');

      await safeUnmount(app);
    });
  });
});
