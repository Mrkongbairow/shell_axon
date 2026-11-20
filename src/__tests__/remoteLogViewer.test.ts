import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mount, tick, unmount, flushSync } from 'svelte';

const { invokeMock } = vi.hoisted(() => ({ invokeMock: vi.fn() }));
vi.mock('@tauri-apps/api/core', () => ({ invoke: invokeMock }));

import TerminalPanel from '../components/TerminalPanel.svelte';
import RemoteLogPanel from '../components/RemoteLogPanel.svelte';
import RemoteLogPanelHarness from './fixtures/RemoteLogPanelHarness.svelte';
import { readRemoteLogTail } from '../services/tauriClient';
import type { HostItem, SessionInfo, RemoteLogTailResponse } from '../types/workspace';

async function flushUi(rounds = 6) {
  for (let i = 0; i < rounds; i++) {
    flushSync();
    await new Promise((resolve) => setTimeout(resolve, 10));
    await tick();
  }
}

function setInputValue(input: HTMLInputElement, value: string) {
  input.value = value;
  input.dispatchEvent(new Event('input', { bubbles: true }));
  flushSync();
}

const REAL_HOST: HostItem = {
  id: 'prod-srv-01',
  name: 'Production Server 1',
  host: '192.168.1.50',
  port: 22,
  protocol: 'SSH',
  os: 'Ubuntu 22.04',
  latencyMs: 12,
  group: '生产环境',
  status: 'online',
  isFavorite: true,
  isDemo: false,
};

const REAL_SESSION: SessionInfo = {
  sessionId: 'sess-prod-99',
  hostId: 'prod-srv-01',
  hostName: 'Production Server 1',
  status: 'connected',
  connectedAtUtc: 1760000000,
  lastActivityUtc: 1760000100,
  isDemo: false,
  generation: 3,
};

const DEMO_HOST: HostItem = {
  id: 'demo-srv-01',
  name: 'Demo Server',
  host: '127.0.0.1',
  port: 22,
  protocol: 'SSH',
  os: 'Debian 12',
  latencyMs: 1,
  group: '演示环境',
  status: 'online',
  isFavorite: false,
  isDemo: true,
};

const DEMO_SESSION: SessionInfo = {
  sessionId: 'sess-demo-01',
  hostId: 'demo-srv-01',
  hostName: 'Demo Server',
  status: 'connected',
  connectedAtUtc: 1760000000,
  lastActivityUtc: 1760000100,
  isDemo: true,
  generation: 1,
};

describe('RemoteLogPanel & Real Remote Log Viewer Integration', () => {
  let target: HTMLElement;
  let cleanupDeferreds: Array<() => void> = [];

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
    invokeMock.mockReset();
    cleanupDeferreds = [];
    (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};
  });

  afterEach(async () => {
    for (const fn of cleanupDeferreds) {
      try { fn(); } catch {}
    }
    cleanupDeferreds = [];
    await flushUi(2);
    document.body.innerHTML = '';
    delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
  });

  describe('UI Visibility, Default State & Collapse Behavior', () => {
    it('is hidden by default without placeholder gutters, discoverable via toggle button', async () => {
      const component = mount(TerminalPanel, {
        target,
        props: {
          activeHost: REAL_HOST,
          activeSession: REAL_SESSION,
        },
      });
      await flushUi();

      // Real log panel is NOT rendered initially
      expect(target.querySelector('[data-testid="real-remote-log-viewer"]')).toBeNull();

      // Compact toggle button is discoverable in header actions
      const toggleBtn = target.querySelector('[data-testid="btn-toggle-remote-log"]') as HTMLButtonElement;
      expect(toggleBtn).not.toBeNull();
      expect(toggleBtn.title).toContain('查看远端日志');

      // Clicking toggle button opens the real log pane
      toggleBtn.click();
      await flushUi();

      const logViewer = target.querySelector('[data-testid="real-remote-log-viewer"]');
      expect(logViewer).not.toBeNull();
      expect(toggleBtn.title).toContain('隐藏远端日志');

      unmount(component);
    });

    it('cleanly collapses when collapse button is clicked', async () => {
      const component = mount(TerminalPanel, {
        target,
        props: {
          activeHost: REAL_HOST,
          activeSession: REAL_SESSION,
        },
      });
      await flushUi();

      // Open log viewer
      const toggleBtn = target.querySelector('[data-testid="btn-toggle-remote-log"]') as HTMLButtonElement;
      toggleBtn.click();
      await flushUi();
      expect(target.querySelector('[data-testid="real-remote-log-viewer"]')).not.toBeNull();

      // Click collapse button inside RemoteLogPanel
      const collapseBtn = target.querySelector('[data-testid="btn-collapse-remote-log"]') as HTMLButtonElement;
      expect(collapseBtn).not.toBeNull();
      collapseBtn.click();
      await flushUi();

      // Log viewer is cleanly removed from DOM
      expect(target.querySelector('[data-testid="real-remote-log-viewer"]')).toBeNull();

      unmount(component);
    });

    it('does not auto-read on connection or panel opening; starts with empty path in idle state', async () => {
      const component = mount(RemoteLogPanel, {
        target,
        props: {
          activeHost: REAL_HOST,
          activeSession: REAL_SESSION,
        },
      });
      await flushUi();

      // No IPC request should have been dispatched
      expect(invokeMock).not.toHaveBeenCalled();

      // Path input is empty
      const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      expect(pathInput.value).toBe('');

      // View starts in idle prompt state
      expect(target.querySelector('[data-testid="remote-log-idle"]')).not.toBeNull();
      expect(target.textContent).toContain('输入远端绝对文件路径并点击「加载」以查看日志尾部快照');

      unmount(component);
    });
  });

  describe('Demo Isolation & No Demo Leakage', () => {
    it('never renders real remote log viewer or toggle button for demo host', async () => {
      const component = mount(TerminalPanel, {
        target,
        props: {
          activeHost: DEMO_HOST,
          activeSession: DEMO_SESSION,
          showDemoLog: true,
        },
      });
      await flushUi();

      // Real log toggle button is NOT shown for demo hosts
      expect(target.querySelector('[data-testid="btn-toggle-remote-log"]')).toBeNull();
      expect(target.querySelector('[data-testid="real-remote-log-viewer"]')).toBeNull();

      // Demo showcase remains visible
      expect(target.querySelector('[data-testid="demo-log-viewer"]')).not.toBeNull();

      unmount(component);
    });

    it('fails closed when RemoteLogPanel is mounted with demo host or demo session', async () => {
      const component = mount(RemoteLogPanel, {
        target,
        props: {
          activeHost: DEMO_HOST,
          activeSession: DEMO_SESSION,
        },
      });
      await flushUi();

      expect(target.querySelector('[data-testid="remote-log-demo-notice"]')).not.toBeNull();
      expect(target.textContent).toContain('Demo 演示环境不支持真实远端日志读取');

      // Input and buttons are disabled
      const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      const loadBtn = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;
      expect(pathInput.disabled).toBe(true);
      expect(loadBtn.disabled).toBe(true);

      unmount(component);
    });

    it('real host never receives hardcoded demo nginx error logs', async () => {
      const component = mount(TerminalPanel, {
        target,
        props: {
          activeHost: REAL_HOST,
          activeSession: REAL_SESSION,
          showDemoLog: true,
        },
      });
      await flushUi();

      // Demo log viewer is NOT rendered for real host
      expect(target.querySelector('[data-testid="demo-log-viewer"]')).toBeNull();
      expect(target.textContent).not.toContain('/var/log/nginx/error.log');

      unmount(component);
    });
  });

  describe('Disconnected, Connecting & Browser Preview Environments', () => {
    it('disables input and displays honest disconnected hint when session is disconnected', async () => {
      const disconnectedSession: SessionInfo = {
        ...REAL_SESSION,
        status: 'disconnected',
      };

      const component = mount(RemoteLogPanel, {
        target,
        props: {
          activeHost: REAL_HOST,
          activeSession: disconnectedSession,
        },
      });
      await flushUi();

      expect(target.querySelector('[data-testid="remote-log-disconnected-hint"]')).not.toBeNull();
      expect(target.textContent).toContain('终端未连接 (当前状态: disconnected)');

      const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      const loadBtn = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;
      expect(pathInput.disabled).toBe(true);
      expect(loadBtn.disabled).toBe(true);

      unmount(component);
    });

    it('fails closed and reports unavailable error in browser preview environment', async () => {
      // Remove Tauri internals to simulate browser preview
      delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;

      await expect(
        readRemoteLogTail({
          hostId: 'prod-srv-01',
          sessionId: 'sess-prod-99',
          generation: 3,
          path: '/var/log/syslog',
        })
      ).rejects.toThrow('浏览器预览环境无法读取真实远端日志');
    });
  });

  describe('Explicit Load, Manual Refresh & Snapshot Presentation', () => {
    it('rejects relative or empty paths inline without calling native IPC', async () => {
      const component = mount(RemoteLogPanel, {
        target,
        props: {
          activeHost: REAL_HOST,
          activeSession: REAL_SESSION,
        },
      });
      await flushUi();

      const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      setInputValue(pathInput, 'var/log/syslog'); // relative path without leading /
      await flushUi();

      const form = pathInput.closest('form') as HTMLFormElement;
      form.dispatchEvent(new Event('submit'));
      await flushUi();

      expect(invokeMock).not.toHaveBeenCalled();
      const errorBanner = target.querySelector('[data-testid="remote-log-error"]');
      expect(errorBanner).not.toBeNull();
      expect(errorBanner?.textContent).toContain('路径格式无效');

      unmount(component);
    });

    it('dispatches typed IPC with host, session, generation, and normalized path', async () => {
      const mockResult: RemoteLogTailResponse = {
        hostId: 'prod-srv-01',
        sessionId: 'sess-prod-99',
        generation: 3,
        path: '/var/log/app.log',
        content: '2026-10-09 10:00:00 [INFO] service ready\n2026-10-09 10:00:01 [INFO] listening on 8080',
        totalBytes: 88,
        readBytes: 88,
        truncated: false,
        isEmpty: false,
        lineCount: 2,
        timestampUtc: 1760000000,
      };

      invokeMock.mockResolvedValueOnce(mockResult);

      const component = mount(RemoteLogPanel, {
        target,
        props: {
          activeHost: REAL_HOST,
          activeSession: REAL_SESSION,
        },
      });
      await flushUi();

      const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      setInputValue(pathInput, '/var/log/app.log');
      await flushUi();

      const loadBtn = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;
      expect(loadBtn.disabled).toBe(false);
      loadBtn.click();
      await flushUi();

      expect(invokeMock).toHaveBeenCalledTimes(1);
      expect(invokeMock).toHaveBeenCalledWith('read_remote_log_tail', {
        req: {
          hostId: 'prod-srv-01',
          sessionId: 'sess-prod-99',
          generation: 3,
          path: '/var/log/app.log',
        },
      });

      // Verify rendered snapshot metadata & content
      expect(target.querySelector('[data-testid="remote-log-path-display"]')?.textContent).toContain('/var/log/app.log');
      expect(target.querySelector('[data-testid="remote-log-info-display"]')?.textContent).toContain('88 B');
      expect(target.querySelector('[data-testid="remote-log-info-display"]')?.textContent).toContain('2 行');
      expect(target.querySelector('[data-testid="remote-log-text"]')?.textContent).toContain('service ready');
      expect(target.querySelector('[data-testid="remote-log-truncated-badge"]')).toBeNull();

      unmount(component);
    });

    it('manual refresh button re-fetches the current path snapshot', async () => {
      const initialSnapshot: RemoteLogTailResponse = {
        hostId: 'prod-srv-01',
        sessionId: 'sess-prod-99',
        generation: 3,
        path: '/var/log/app.log',
        content: 'line 1',
        totalBytes: 6,
        readBytes: 6,
        truncated: false,
        isEmpty: false,
        lineCount: 1,
        timestampUtc: 1760000000,
      };

      const refreshedSnapshot: RemoteLogTailResponse = {
        ...initialSnapshot,
        content: 'line 1\nline 2',
        totalBytes: 13,
        readBytes: 13,
        lineCount: 2,
        timestampUtc: 1760000005,
      };

      invokeMock.mockResolvedValueOnce(initialSnapshot);
      invokeMock.mockResolvedValueOnce(refreshedSnapshot);

      const component = mount(RemoteLogPanel, {
        target,
        props: {
          activeHost: REAL_HOST,
          activeSession: REAL_SESSION,
        },
      });
      await flushUi();

      // Initial load
      const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      setInputValue(pathInput, '/var/log/app.log');
      await flushUi();

      const loadBtn = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;
      loadBtn.click();
      await flushUi();

      expect(target.querySelector('[data-testid="remote-log-text"]')?.textContent).toBe('line 1');

      // Click manual refresh
      const refreshBtn = target.querySelector('[data-testid="btn-refresh-remote-log"]') as HTMLButtonElement;
      expect(refreshBtn.disabled).toBe(false);
      refreshBtn.click();
      await flushUi();

      expect(invokeMock).toHaveBeenCalledTimes(2);
      expect(target.querySelector('[data-testid="remote-log-text"]')?.textContent).toBe('line 1\nline 2');

      unmount(component);
    });

    it('renders honest empty file indicator when file has 0 bytes', async () => {
      const emptyResult: RemoteLogTailResponse = {
        hostId: 'prod-srv-01',
        sessionId: 'sess-prod-99',
        generation: 3,
        path: '/var/log/empty.log',
        content: '',
        totalBytes: 0,
        readBytes: 0,
        truncated: false,
        isEmpty: true,
        lineCount: 0,
        timestampUtc: 1760000000,
      };

      invokeMock.mockResolvedValueOnce(emptyResult);

      const component = mount(RemoteLogPanel, {
        target,
        props: {
          activeHost: REAL_HOST,
          activeSession: REAL_SESSION,
        },
      });
      await flushUi();

      const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      setInputValue(pathInput, '/var/log/empty.log');
      await flushUi();

      const loadBtn = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;
      loadBtn.click();
      await flushUi();

      expect(target.querySelector('[data-testid="remote-log-empty"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="remote-log-empty"]')?.textContent).toContain('日志文件为空 (0 字节)');
      expect(target.querySelector('[data-testid="remote-log-text"]')).toBeNull();

      unmount(component);
    });

    it('displays truncation badge when remote file exceeds read cap', async () => {
      const truncatedResult: RemoteLogTailResponse = {
        hostId: 'prod-srv-01',
        sessionId: 'sess-prod-99',
        generation: 3,
        path: '/var/log/large.log',
        content: '... bounded tail content ...',
        totalBytes: 150000,
        readBytes: 32768,
        truncated: true,
        isEmpty: false,
        lineCount: 500,
        timestampUtc: 1760000000,
      };

      invokeMock.mockResolvedValueOnce(truncatedResult);

      const component = mount(RemoteLogPanel, {
        target,
        props: {
          activeHost: REAL_HOST,
          activeSession: REAL_SESSION,
        },
      });
      await flushUi();

      const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      setInputValue(pathInput, '/var/log/large.log');
      await flushUi();

      const loadBtn = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;
      loadBtn.click();
      await flushUi();

      const badge = target.querySelector('[data-testid="remote-log-truncated-badge"]');
      expect(badge).not.toBeNull();
      expect(badge?.textContent).toContain('已截取最新尾部');

      unmount(component);
    });

    it('displays honest error message on failure and allows retry', async () => {
      invokeMock.mockRejectedValueOnce(new Error('读取远端日志失败；远端错误详情已隐藏'));

      const component = mount(RemoteLogPanel, {
        target,
        props: {
          activeHost: REAL_HOST,
          activeSession: REAL_SESSION,
        },
      });
      await flushUi();

      const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      setInputValue(pathInput, '/var/log/missing.log');
      await flushUi();

      const loadBtn = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;
      loadBtn.click();
      await flushUi();

      const errorBanner = target.querySelector('[data-testid="remote-log-error"]');
      expect(errorBanner).not.toBeNull();
      expect(errorBanner?.textContent).toContain('远端错误详情已隐藏');

      // Retry succeeds
      invokeMock.mockResolvedValueOnce({
        hostId: 'prod-srv-01',
        sessionId: 'sess-prod-99',
        generation: 3,
        path: '/var/log/missing.log',
        content: 'recovered',
        totalBytes: 9,
        readBytes: 9,
        truncated: false,
        isEmpty: false,
        lineCount: 1,
        timestampUtc: 1760000000,
      });

      loadBtn.click();
      await flushUi();

      expect(target.querySelector('[data-testid="remote-log-error"]')).toBeNull();
      expect(target.querySelector('[data-testid="remote-log-text"]')?.textContent).toBe('recovered');

      unmount(component);
    });
  });

  describe('Race Condition Resilience & Context Switch Guards', () => {
    it('enforces physical single-flight guard on path edit until previous read settles, preventing overlap and stale data', async () => {
      let resolveFirst: (res: RemoteLogTailResponse) => void = () => {};
      let resolveSecond: (res: RemoteLogTailResponse) => void = () => {};

      cleanupDeferreds.push(() => {
        try {
          resolveFirst({
            hostId: 'prod-srv-01',
            sessionId: 'sess-prod-99',
            generation: 3,
            path: '/var/log/slow.log',
            content: '',
            totalBytes: 0,
            readBytes: 0,
            truncated: false,
            isEmpty: true,
            lineCount: 0,
            timestampUtc: 1760000000,
          });
        } catch {}
        try {
          resolveSecond({
            hostId: 'prod-srv-01',
            sessionId: 'sess-prod-99',
            generation: 3,
            path: '/var/log/fast.log',
            content: '',
            totalBytes: 0,
            readBytes: 0,
            truncated: false,
            isEmpty: true,
            lineCount: 0,
            timestampUtc: 1760000000,
          });
        } catch {}
      });

      invokeMock.mockImplementationOnce(
        () => new Promise((resolve) => { resolveFirst = resolve; })
      );
      invokeMock.mockImplementationOnce(
        () => new Promise((resolve) => { resolveSecond = resolve; })
      );

      const component = mount(RemoteLogPanel, {
        target,
        props: {
          activeHost: REAL_HOST,
          activeSession: REAL_SESSION,
        },
      });
      await flushUi();

      const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      const loadBtn = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;
      const form = pathInput.closest('form') as HTMLFormElement;

      // First request: /var/log/slow.log
      setInputValue(pathInput, '/var/log/slow.log');
      await flushUi();
      loadBtn.click();
      await flushUi();

      // Bounded single-flight: duplicate click while previous read is pending is guarded
      loadBtn.click();
      await flushUi();
      expect(invokeMock).toHaveBeenCalledTimes(1);

      // Editing path discards pending presentation and clears old state
      setInputValue(pathInput, '/var/log/fast.log');
      await flushUi();

      // Physical guard: while slow.log is still running, repeated click/Enter/form must NOT dispatch second RPC
      expect(loadBtn.disabled).toBe(true);
      expect(target.querySelector('[data-testid="remote-log-previous-pending"]')).not.toBeNull();

      loadBtn.click();
      await flushUi();
      expect(invokeMock).toHaveBeenCalledTimes(1);

      pathInput.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
      await flushUi();
      expect(invokeMock).toHaveBeenCalledTimes(1);

      form.dispatchEvent(new Event('submit', { bubbles: true }));
      await flushUi();
      expect(invokeMock).toHaveBeenCalledTimes(1);

      // Settle the first request (slow.log) late
      resolveFirst({
        hostId: 'prod-srv-01',
        sessionId: 'sess-prod-99',
        generation: 3,
        path: '/var/log/slow.log',
        content: 'STALE SLOW CONTENT',
        totalBytes: 18,
        readBytes: 18,
        truncated: false,
        isEmpty: false,
        lineCount: 1,
        timestampUtc: 1760000001,
      });
      await flushUi();

      // Stale first result must NOT render under fast.log selection
      expect(target.querySelector('[data-testid="remote-log-text"]')).toBeNull();
      expect(target.textContent).not.toContain('STALE SLOW CONTENT');

      // Now physical guard is released, pending notice is gone, and Load button is enabled
      expect(target.querySelector('[data-testid="remote-log-previous-pending"]')).toBeNull();
      expect(loadBtn.disabled).toBe(false);

      // Explicit load of /var/log/fast.log now succeeds
      loadBtn.click();
      await flushUi();

      expect(invokeMock).toHaveBeenCalledTimes(2);
      expect(invokeMock).toHaveBeenLastCalledWith('read_remote_log_tail', {
        req: {
          hostId: 'prod-srv-01',
          sessionId: 'sess-prod-99',
          generation: 3,
          path: '/var/log/fast.log',
        },
      });

      // Second request resolves
      resolveSecond({
        hostId: 'prod-srv-01',
        sessionId: 'sess-prod-99',
        generation: 3,
        path: '/var/log/fast.log',
        content: 'FAST CONTENT',
        totalBytes: 12,
        readBytes: 12,
        truncated: false,
        isEmpty: false,
        lineCount: 1,
        timestampUtc: 1760000002,
      });
      await flushUi();

      expect(target.querySelector('[data-testid="remote-log-text"]')?.textContent).toBe('FAST CONTENT');

      unmount(component);
    });

    it('releases physical guard without stale UI when previous read is rejected or metadata-mismatched', async () => {
      let rejectFirst: (err: Error) => void = () => {};
      let resolveSecond: (res: RemoteLogTailResponse) => void = () => {};

      cleanupDeferreds.push(() => {
        try { rejectFirst(new Error('cleanup')); } catch {}
        try {
          resolveSecond({
            hostId: 'prod-srv-01',
            sessionId: 'sess-prod-99',
            generation: 3,
            path: '/var/log/good.log',
            content: '',
            totalBytes: 0,
            readBytes: 0,
            truncated: false,
            isEmpty: true,
            lineCount: 0,
            timestampUtc: 1760000000,
          });
        } catch {}
      });

      invokeMock.mockImplementationOnce(
        () => new Promise((_, reject) => { rejectFirst = reject; })
      );
      invokeMock.mockImplementationOnce(
        () => new Promise((resolve) => { resolveSecond = resolve; })
      );

      const component = mount(RemoteLogPanel, {
        target,
        props: {
          activeHost: REAL_HOST,
          activeSession: REAL_SESSION,
        },
      });
      await flushUi();

      const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      const loadBtn = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;

      setInputValue(pathInput, '/var/log/failing.log');
      await flushUi();
      loadBtn.click();
      await flushUi();
      expect(invokeMock).toHaveBeenCalledTimes(1);

      // Edit path while failing read is pending
      setInputValue(pathInput, '/var/log/good.log');
      await flushUi();

      // Guarded while unresolved
      loadBtn.click();
      await flushUi();
      expect(invokeMock).toHaveBeenCalledTimes(1);

      // Reject the first read
      rejectFirst(new Error('SFTP failure'));
      await flushUi();

      // Rejected old read does NOT set error banner for the new path
      expect(target.querySelector('[data-testid="remote-log-error"]')).toBeNull();
      expect(loadBtn.disabled).toBe(false);

      // Explicit load of good.log succeeds
      loadBtn.click();
      await flushUi();
      expect(invokeMock).toHaveBeenCalledTimes(2);

      resolveSecond({
        hostId: 'prod-srv-01',
        sessionId: 'sess-prod-99',
        generation: 3,
        path: '/var/log/good.log',
        content: 'GOOD LOG DATA',
        totalBytes: 13,
        readBytes: 13,
        truncated: false,
        isEmpty: false,
        lineCount: 1,
        timestampUtc: 1760000003,
      });
      await flushUi();

      expect(target.querySelector('[data-testid="remote-log-text"]')?.textContent).toBe('GOOD LOG DATA');
      expect(target.querySelector('[data-testid="remote-log-error"]')).toBeNull();

      unmount(component);
    });

    it('prevents stacking reads across disconnect/reconnect or host transition until pending read settles', async () => {
      let resolveFirst: (res: RemoteLogTailResponse) => void = () => {};
      let resolveSecond: (res: RemoteLogTailResponse) => void = () => {};

      cleanupDeferreds.push(() => {
        try {
          resolveFirst({
            hostId: 'prod-srv-01',
            sessionId: 'sess-prod-99',
            generation: 3,
            path: '/var/log/session-reconnect.log',
            content: '',
            totalBytes: 0,
            readBytes: 0,
            truncated: false,
            isEmpty: true,
            lineCount: 0,
            timestampUtc: 1760000000,
          });
        } catch {}
        try {
          resolveSecond({
            hostId: 'prod-srv-01',
            sessionId: 'sess-prod-99',
            generation: 3,
            path: '/var/log/session-reconnect.log',
            content: '',
            totalBytes: 0,
            readBytes: 0,
            truncated: false,
            isEmpty: true,
            lineCount: 0,
            timestampUtc: 1760000000,
          });
        } catch {}
      });

      invokeMock.mockImplementationOnce(
        () => new Promise((resolve) => { resolveFirst = resolve; })
      );
      invokeMock.mockImplementationOnce(
        () => new Promise((resolve) => { resolveSecond = resolve; })
      );

      const harness = mount(RemoteLogPanelHarness, {
        target,
        props: {
          initialHost: REAL_HOST,
          initialSession: REAL_SESSION,
        },
      });
      await flushUi();

      const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      const loadBtn = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;

      setInputValue(pathInput, '/var/log/session-reconnect.log');
      await flushUi();
      loadBtn.click();
      await flushUi();
      expect(invokeMock).toHaveBeenCalledTimes(1);

      // Disconnect session at same generation
      harness.setSession({
        ...REAL_SESSION,
        status: 'disconnected',
      });
      await flushUi();

      // Reconnect session at same generation
      harness.setSession({
        ...REAL_SESSION,
        status: 'connected',
      });
      await flushUi();

      // Attempted load while pre-disconnect read is still unresolved CANNOT stack another read
      loadBtn.click();
      await flushUi();
      expect(invokeMock).toHaveBeenCalledTimes(1);

      // Settle the pre-disconnect read
      resolveFirst({
        hostId: 'prod-srv-01',
        sessionId: 'sess-prod-99',
        generation: 3,
        path: '/var/log/session-reconnect.log',
        content: 'STALE DISCONNECTED CONTENT',
        totalBytes: 26,
        readBytes: 26,
        truncated: false,
        isEmpty: false,
        lineCount: 1,
        timestampUtc: 1760000001,
      });
      await flushUi();

      // Content does not render because session transitioned
      expect(target.querySelector('[data-testid="remote-log-text"]')).toBeNull();

      // Guard is now released, recovery works
      expect(loadBtn.disabled).toBe(false);
      loadBtn.click();
      await flushUi();
      expect(invokeMock).toHaveBeenCalledTimes(2);

      resolveSecond({
        hostId: 'prod-srv-01',
        sessionId: 'sess-prod-99',
        generation: 3,
        path: '/var/log/session-reconnect.log',
        content: 'RECONNECTED FRESH CONTENT',
        totalBytes: 25,
        readBytes: 25,
        truncated: false,
        isEmpty: false,
        lineCount: 1,
        timestampUtc: 1760000002,
      });
      await flushUi();

      expect(target.querySelector('[data-testid="remote-log-text"]')?.textContent).toBe('RECONNECTED FRESH CONTENT');

      unmount(harness);
    });

    it('protects close/reopen from issuing duplicate IPC for same host/session/generation; retry succeeds after settlement', async () => {
      let resolveFirst: (res: RemoteLogTailResponse) => void = () => {};
      let resolveSecond: (res: RemoteLogTailResponse) => void = () => {};

      cleanupDeferreds.push(() => {
        try {
          resolveFirst({
            hostId: 'prod-srv-01',
            sessionId: 'sess-prod-99',
            generation: 3,
            path: '/var/log/app.log',
            content: '',
            totalBytes: 0,
            readBytes: 0,
            truncated: false,
            isEmpty: true,
            lineCount: 0,
            timestampUtc: 1760000000,
          });
        } catch {}
        try {
          resolveSecond({
            hostId: 'prod-srv-01',
            sessionId: 'sess-prod-99',
            generation: 3,
            path: '/var/log/app.log',
            content: '',
            totalBytes: 0,
            readBytes: 0,
            truncated: false,
            isEmpty: true,
            lineCount: 0,
            timestampUtc: 1760000000,
          });
        } catch {}
      });

      invokeMock.mockImplementationOnce(
        () => new Promise((resolve) => { resolveFirst = resolve; })
      );
      invokeMock.mockImplementationOnce(
        () => new Promise((resolve) => { resolveSecond = resolve; })
      );

      // Mount first panel instance
      const comp1 = mount(RemoteLogPanel, {
        target,
        props: {
          activeHost: REAL_HOST,
          activeSession: REAL_SESSION,
        },
      });
      await flushUi();

      const input1 = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      const loadBtn1 = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;

      setInputValue(input1, '/var/log/app.log');
      await flushUi();
      loadBtn1.click();
      await flushUi();
      expect(invokeMock).toHaveBeenCalledTimes(1);

      // Close panel (unmount comp1) while read is still unresolved
      unmount(comp1);
      await flushUi();

      // Reopen panel (mount new comp2 instance for same host/session/generation)
      const comp2 = mount(RemoteLogPanel, {
        target,
        props: {
          activeHost: REAL_HOST,
          activeSession: REAL_SESSION,
        },
      });
      await flushUi();

      const input2 = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      const loadBtn2 = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;

      setInputValue(input2, '/var/log/app.log');
      await flushUi();

      // Attempt to load while previous read is unresolved in tauriClient coordinator
      loadBtn2.click();
      await flushUi();

      // Coordinator rejects before invoke -> no second IPC issued
      expect(invokeMock).toHaveBeenCalledTimes(1);
      expect(target.querySelector('[data-testid="remote-log-error"]')?.textContent).toContain('已有正在进行的远端日志读取请求');

      // Now previous read finishes
      resolveFirst({
        hostId: 'prod-srv-01',
        sessionId: 'sess-prod-99',
        generation: 3,
        path: '/var/log/app.log',
        content: 'FIRST INSTANCE DATA',
        totalBytes: 19,
        readBytes: 19,
        truncated: false,
        isEmpty: false,
        lineCount: 1,
        timestampUtc: 1760000001,
      });
      await flushUi();

      // Retry in comp2 now succeeds and creates second IPC
      loadBtn2.click();
      await flushUi();
      expect(invokeMock).toHaveBeenCalledTimes(2);

      resolveSecond({
        hostId: 'prod-srv-01',
        sessionId: 'sess-prod-99',
        generation: 3,
        path: '/var/log/app.log',
        content: 'SECOND INSTANCE DATA',
        totalBytes: 20,
        readBytes: 20,
        truncated: false,
        isEmpty: false,
        lineCount: 1,
        timestampUtc: 1760000002,
      });
      await flushUi();

      expect(target.querySelector('[data-testid="remote-log-text"]')?.textContent).toBe('SECOND INSTANCE DATA');

      unmount(comp2);
    });

    it('leaves no stuck pending/busy state after IPC error or teardown', async () => {
      invokeMock.mockRejectedValueOnce(new Error('Connection timed out'));

      const component = mount(RemoteLogPanel, {
        target,
        props: {
          activeHost: REAL_HOST,
          activeSession: REAL_SESSION,
        },
      });
      await flushUi();

      const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      const loadBtn = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;

      setInputValue(pathInput, '/var/log/timeout.log');
      await flushUi();
      loadBtn.click();
      await flushUi();

      // Error banner displayed and controls are not stuck in loading/disabled state
      expect(target.querySelector('[data-testid="remote-log-loading"]')).toBeNull();
      expect(target.querySelector('[data-testid="remote-log-error"]')?.textContent).toContain('Connection timed out');
      expect(loadBtn.disabled).toBe(false);

      // Settle second call successfully on retry
      invokeMock.mockResolvedValueOnce({
        hostId: 'prod-srv-01',
        sessionId: 'sess-prod-99',
        generation: 3,
        path: '/var/log/timeout.log',
        content: 'RECOVERED LOG',
        totalBytes: 13,
        readBytes: 13,
        truncated: false,
        isEmpty: false,
        lineCount: 1,
        timestampUtc: 1760000002,
      });

      loadBtn.click();
      await flushUi();

      expect(target.querySelector('[data-testid="remote-log-text"]')?.textContent).toBe('RECOVERED LOG');
      expect(target.querySelector('[data-testid="remote-log-error"]')).toBeNull();

      unmount(component);
    });

    it('clears state on host switch and ignores delayed results from previous host', async () => {
      let resolveFirstHost: (res: RemoteLogTailResponse) => void = () => {};
      invokeMock.mockImplementationOnce(
        () => new Promise((resolve) => { resolveFirstHost = resolve; })
      );

      const harness = mount(RemoteLogPanelHarness, {
        target,
        props: {
          initialHost: REAL_HOST,
          initialSession: REAL_SESSION,
        },
      });
      await flushUi();

      const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      setInputValue(pathInput, '/var/log/hostA.log');
      await flushUi();

      const loadBtn = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;
      loadBtn.click();
      await flushUi();

      // Switch to Host B
      const HOST_B: HostItem = {
        ...REAL_HOST,
        id: 'prod-srv-02',
        name: 'Production Server 2',
      };
      const SESSION_B: SessionInfo = {
        ...REAL_SESSION,
        sessionId: 'sess-prod-100',
        hostId: 'prod-srv-02',
      };

      // Update props to Host B via harness
      harness.setHost(HOST_B);
      harness.setSession(SESSION_B);
      await flushUi();

      // View on Host B should be reset to idle
      expect(target.querySelector('[data-testid="remote-log-text"]')).toBeNull();
      expect(target.querySelector('[data-testid="remote-log-idle"]')).not.toBeNull();

      // Now Host A's delayed request finishes
      resolveFirstHost({
        hostId: 'prod-srv-01',
        sessionId: 'sess-prod-99',
        generation: 3,
        path: '/var/log/hostA.log',
        content: 'HOST A DATA',
        totalBytes: 11,
        readBytes: 11,
        truncated: false,
        isEmpty: false,
        lineCount: 1,
        timestampUtc: 1760000001,
      });
      await flushUi();

      // Host A's data must NEVER appear on Host B
      expect(target.querySelector('[data-testid="remote-log-text"]')).toBeNull();
      expect(target.textContent).not.toContain('HOST A DATA');

      unmount(harness);
    });

    it('ignores delayed results from previous session generation after reconnect', async () => {
      let resolveGen1: (res: RemoteLogTailResponse) => void = () => {};
      invokeMock.mockImplementationOnce(
        () => new Promise((resolve) => { resolveGen1 = resolve; })
      );

      const harness = mount(RemoteLogPanelHarness, {
        target,
        props: {
          initialHost: REAL_HOST,
          initialSession: REAL_SESSION,
        },
      });
      await flushUi();

      const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      setInputValue(pathInput, '/var/log/reconnect.log');
      await flushUi();

      const loadBtn = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;
      loadBtn.click();
      await flushUi();

      // Generation advances from 3 to 4 (e.g. reconnect)
      const RECONNECTED_SESSION: SessionInfo = {
        ...REAL_SESSION,
        generation: 4,
      };
      harness.setSession(RECONNECTED_SESSION);
      await flushUi();

      // View resets on generation advance
      expect(target.querySelector('[data-testid="remote-log-text"]')).toBeNull();
      expect(target.querySelector('[data-testid="remote-log-idle"]')).not.toBeNull();

      // Generation 3's delayed response arrives
      resolveGen1({
        hostId: 'prod-srv-01',
        sessionId: 'sess-prod-99',
        generation: 3,
        path: '/var/log/reconnect.log',
        content: 'OLD GEN DATA',
        totalBytes: 12,
        readBytes: 12,
        truncated: false,
        isEmpty: false,
        lineCount: 1,
        timestampUtc: 1760000001,
      });
      await flushUi();

      // Stale generation data must NOT populate active view
      expect(target.querySelector('[data-testid="remote-log-text"]')).toBeNull();
      expect(target.textContent).not.toContain('OLD GEN DATA');

      unmount(harness);
    });

    it('invalidates pending read, clears snapshot, and disables controls on same-generation disconnect', async () => {
      let resolvePending: (res: RemoteLogTailResponse) => void = () => {};
      invokeMock.mockImplementationOnce(
        () => new Promise((resolve) => { resolvePending = resolve; })
      );

      const harness = mount(RemoteLogPanelHarness, {
        target,
        props: {
          initialHost: REAL_HOST,
          initialSession: REAL_SESSION, // status: 'connected', generation: 3
        },
      });
      await flushUi();

      const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      setInputValue(pathInput, '/var/log/app.log');
      await flushUi();

      const loadBtn = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;
      loadBtn.click();
      await flushUi();

      // Read is pending (loading spinner present)
      expect(target.querySelector('[data-testid="remote-log-loading"]')).not.toBeNull();

      // Disconnect occurs at the SAME generation (generation: 3)
      harness.setSession({
        ...REAL_SESSION,
        status: 'disconnected',
        generation: 3,
      });
      await flushUi();

      // Loading state cleared, disconnected banner shown, input and buttons disabled
      expect(target.querySelector('[data-testid="remote-log-loading"]')).toBeNull();
      expect(target.querySelector('[data-testid="remote-log-disconnected-hint"]')).not.toBeNull();
      expect(pathInput.disabled).toBe(true);
      expect(loadBtn.disabled).toBe(true);

      // Now pending read completes
      resolvePending({
        hostId: 'prod-srv-01',
        sessionId: 'sess-prod-99',
        generation: 3,
        path: '/var/log/app.log',
        content: 'LATE DISCONNECTED DATA',
        totalBytes: 22,
        readBytes: 22,
        truncated: false,
        isEmpty: false,
        lineCount: 1,
        timestampUtc: 1760000001,
      });
      await flushUi();

      // Disconnected view must NOT be overwritten with late snapshot
      expect(target.querySelector('[data-testid="remote-log-text"]')).toBeNull();
      expect(target.textContent).not.toContain('LATE DISCONNECTED DATA');

      unmount(harness);
    });

    it('rejects late reply after disconnect and reconnect to the same IDs and generation', async () => {
      let resolvePreDisconnect: (res: RemoteLogTailResponse) => void = () => {};
      invokeMock.mockImplementationOnce(
        () => new Promise((resolve) => { resolvePreDisconnect = resolve; })
      );

      const harness = mount(RemoteLogPanelHarness, {
        target,
        props: {
          initialHost: REAL_HOST,
          initialSession: REAL_SESSION, // generation: 3
        },
      });
      await flushUi();

      const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      setInputValue(pathInput, '/var/log/syslog');
      await flushUi();

      const loadBtn = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;
      loadBtn.click();
      await flushUi();

      // Disconnect
      harness.setSession({
        ...REAL_SESSION,
        status: 'disconnected',
        generation: 3,
      });
      await flushUi();

      // Reconnect to SAME host, session, and generation
      harness.setSession({
        ...REAL_SESSION,
        status: 'connected',
        generation: 3,
      });
      await flushUi();

      // Delayed reply from the pre-disconnect request arrives
      resolvePreDisconnect({
        hostId: 'prod-srv-01',
        sessionId: 'sess-prod-99',
        generation: 3,
        path: '/var/log/syslog',
        content: 'PRE-DISCONNECT LATE DATA',
        totalBytes: 23,
        readBytes: 23,
        truncated: false,
        isEmpty: false,
        lineCount: 1,
        timestampUtc: 1760000001,
      });
      await flushUi();

      // Late reply must be rejected because transition epoch changed
      expect(target.querySelector('[data-testid="remote-log-text"]')).toBeNull();
      expect(target.textContent).not.toContain('PRE-DISCONNECT LATE DATA');

      unmount(harness);
    });

    it('discards old completions, clears snapshot, and prevents Refresh on path edit without resubmission', async () => {
      const mockResult: RemoteLogTailResponse = {
        hostId: 'prod-srv-01',
        sessionId: 'sess-prod-99',
        generation: 3,
        path: '/var/log/initial.log',
        content: 'INITIAL SNAPSHOT CONTENT',
        totalBytes: 24,
        readBytes: 24,
        truncated: false,
        isEmpty: false,
        lineCount: 1,
        timestampUtc: 1760000000,
      };
      invokeMock.mockResolvedValueOnce(mockResult);

      const component = mount(RemoteLogPanel, {
        target,
        props: {
          activeHost: REAL_HOST,
          activeSession: REAL_SESSION,
        },
      });
      await flushUi();

      const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      const loadBtn = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;
      const refreshBtn = target.querySelector('[data-testid="btn-refresh-remote-log"]') as HTMLButtonElement;

      setInputValue(pathInput, '/var/log/initial.log');
      await flushUi();
      loadBtn.click();
      await flushUi();

      expect(target.querySelector('[data-testid="remote-log-text"]')?.textContent).toBe('INITIAL SNAPSHOT CONTENT');
      expect(refreshBtn.disabled).toBe(false);

      // Now edit the path without submitting
      setInputValue(pathInput, '/var/log/edited.log');
      await flushUi();

      // No new IPC call was made on typing
      expect(invokeMock).toHaveBeenCalledTimes(1);

      // Previous snapshot cleared so it cannot masquerade as the new selection
      expect(target.querySelector('[data-testid="remote-log-text"]')).toBeNull();
      expect(target.querySelector('[data-testid="remote-log-meta-bar"]')).toBeNull();

      // Refresh button is disabled so it cannot silently re-read old path
      expect(refreshBtn.disabled).toBe(true);

      unmount(component);
    });

    it('fails closed and disables panel when session hostId does not match active host id', async () => {
      const mismatchedSession: SessionInfo = {
        ...REAL_SESSION,
        hostId: 'different-host-99', // Mismatched hostId
      };

      const component = mount(RemoteLogPanel, {
        target,
        props: {
          activeHost: REAL_HOST,
          activeSession: mismatchedSession,
        },
      });
      await flushUi();

      // Binding is invalid: input and buttons disabled
      const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      const loadBtn = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;
      expect(pathInput.disabled).toBe(true);
      expect(loadBtn.disabled).toBe(true);

      unmount(component);
    });

    it('rejects rendering response when response metadata does not match captured request', async () => {
      // Server returns response with different path than requested
      const mismatchedResponse: RemoteLogTailResponse = {
        hostId: 'prod-srv-01',
        sessionId: 'sess-prod-99',
        generation: 3,
        path: '/var/log/other.log',
        content: 'MISMATCHED CONTENT',
        totalBytes: 18,
        readBytes: 18,
        truncated: false,
        isEmpty: false,
        lineCount: 1,
        timestampUtc: 1760000000,
      };
      invokeMock.mockResolvedValueOnce(mismatchedResponse);

      const component = mount(RemoteLogPanel, {
        target,
        props: {
          activeHost: REAL_HOST,
          activeSession: REAL_SESSION,
        },
      });
      await flushUi();

      const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      setInputValue(pathInput, '/var/log/target.log');
      await flushUi();

      const loadBtn = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;
      loadBtn.click();
      await flushUi();

      // Mismatched response must NOT be displayed
      expect(target.querySelector('[data-testid="remote-log-text"]')).toBeNull();
      const errorBanner = target.querySelector('[data-testid="remote-log-error"]');
      expect(errorBanner).not.toBeNull();
      expect(errorBanner?.textContent).toContain('不匹配');

      unmount(component);
    });

    it('enforces single-flight guard across button, Enter key, and form submit dispatches', async () => {
      let resolvePromise: (res: RemoteLogTailResponse) => void = () => {};
      invokeMock.mockImplementationOnce(
        () => new Promise((resolve) => { resolvePromise = resolve; })
      );

      const component = mount(RemoteLogPanel, {
        target,
        props: {
          activeHost: REAL_HOST,
          activeSession: REAL_SESSION,
        },
      });
      await flushUi();

      const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      setInputValue(pathInput, '/var/log/app.log');
      await flushUi();

      const loadBtn = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;
      const form = pathInput.closest('form') as HTMLFormElement;

      // 1. Initial click
      loadBtn.click();
      await flushUi();
      expect(invokeMock).toHaveBeenCalledTimes(1);

      // 2. Rapid duplicate click while loading
      loadBtn.click();
      await flushUi();
      expect(invokeMock).toHaveBeenCalledTimes(1);

      // 3. Enter key while loading
      pathInput.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
      await flushUi();
      expect(invokeMock).toHaveBeenCalledTimes(1);

      // 4. Form submit event while loading
      form.dispatchEvent(new Event('submit', { bubbles: true }));
      await flushUi();
      expect(invokeMock).toHaveBeenCalledTimes(1);

      // Resolve the request
      resolvePromise({
        hostId: 'prod-srv-01',
        sessionId: 'sess-prod-99',
        generation: 3,
        path: '/var/log/app.log',
        content: 'SUCCESS DATA',
        totalBytes: 12,
        readBytes: 12,
        truncated: false,
        isEmpty: false,
        lineCount: 1,
        timestampUtc: 1760000000,
      });
      await flushUi();

      expect(target.querySelector('[data-testid="remote-log-text"]')?.textContent).toBe('SUCCESS DATA');

      unmount(component);
    });

    it('discards delayed response from initial visit in an A -> B -> A navigation sequence', async () => {
      let resolveA1: (res: RemoteLogTailResponse) => void = () => {};
      invokeMock.mockImplementationOnce(
        () => new Promise((resolve) => { resolveA1 = resolve; })
      );

      const harness = mount(RemoteLogPanelHarness, {
        target,
        props: {
          initialHost: REAL_HOST,
          initialSession: REAL_SESSION,
        },
      });
      await flushUi();

      const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      setInputValue(pathInput, '/var/log/hostA.log');
      await flushUi();

      const loadBtn = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;
      loadBtn.click();
      await flushUi();

      // Switch to Host B
      const HOST_B: HostItem = { ...REAL_HOST, id: 'prod-srv-02', name: 'Server 2' };
      const SESSION_B: SessionInfo = { ...REAL_SESSION, sessionId: 'sess-02', hostId: 'prod-srv-02' };
      harness.setHost(HOST_B);
      harness.setSession(SESSION_B);
      await flushUi();

      // Switch back to Host A
      harness.setHost(REAL_HOST);
      harness.setSession(REAL_SESSION);
      await flushUi();

      // Delayed response A1 finishes
      resolveA1({
        hostId: 'prod-srv-01',
        sessionId: 'sess-prod-99',
        generation: 3,
        path: '/var/log/hostA.log',
        content: 'STALE A1 CONTENT',
        totalBytes: 16,
        readBytes: 16,
        truncated: false,
        isEmpty: false,
        lineCount: 1,
        timestampUtc: 1760000000,
      });
      await flushUi();

      // Must NOT display stale A1 content
      expect(target.querySelector('[data-testid="remote-log-text"]')).toBeNull();
      expect(target.textContent).not.toContain('STALE A1 CONTENT');

      unmount(harness);
    });

    it('safely discards completion without errors when component is unmounted while request is pending', async () => {
      let resolveDelayed: (res: RemoteLogTailResponse) => void = () => {};
      invokeMock.mockImplementationOnce(
        () => new Promise((resolve) => { resolveDelayed = resolve; })
      );

      const component = mount(RemoteLogPanel, {
        target,
        props: {
          activeHost: REAL_HOST,
          activeSession: REAL_SESSION,
        },
      });
      await flushUi();

      const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      setInputValue(pathInput, '/var/log/unmount.log');
      await flushUi();

      const loadBtn = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;
      loadBtn.click();
      await flushUi();

      // Unmount the component while request is outstanding
      unmount(component);
      await flushUi();

      // Resolve delayed promise after unmount
      expect(() => {
        resolveDelayed({
          hostId: 'prod-srv-01',
          sessionId: 'sess-prod-99',
          generation: 3,
          path: '/var/log/unmount.log',
          content: 'POST UNMOUNT DATA',
          totalBytes: 17,
          readBytes: 17,
          truncated: false,
          isEmpty: false,
          lineCount: 1,
          timestampUtc: 1760000000,
        });
      }).not.toThrow();
      await flushUi();
    });
  });
});
