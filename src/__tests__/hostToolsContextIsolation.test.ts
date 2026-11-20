import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick, flushSync } from 'svelte';
import HostToolsPanelHarness from './fixtures/HostToolsPanelHarness.svelte';
import type { SessionStatus } from '../types/workspace';

const { invokeMock } = vi.hoisted(() => ({ invokeMock: vi.fn() }));
vi.mock('@tauri-apps/api/core', () => ({ invoke: invokeMock }));

async function flushUi(rounds = 6) {
  for (let i = 0; i < rounds; i++) {
    flushSync();
    await new Promise((resolve) => setTimeout(resolve, 10));
    await tick();
  }
}

type TrackedDeferred<T = any> = {
  promise: Promise<T>;
  resolve: (value: T) => void;
  reject: (reason?: any) => void;
  isSettled: () => boolean;
  expectRejection: () => void;
  isExpectedRejection: () => boolean;
};

const trackedDeferreds: Array<TrackedDeferred<any>> = [];
const cleanupDeferreds: Array<() => void> = [];

function defer<T = any>(options?: { expectRejection?: boolean; defaultResolve?: T }): TrackedDeferred<T> {
  let resolve!: (value: T) => void;
  let reject!: (reason?: any) => void;
  let settled = false;
  let expectedRejection = options?.expectRejection ?? false;
  const promise = new Promise<T>((res, rej) => {
    resolve = (val) => {
      if (!settled) {
        settled = true;
        res(val);
      }
    };
    reject = (err) => {
      if (!settled) {
        settled = true;
        rej(err);
      }
    };
  });
  const entry: TrackedDeferred<T> = {
    promise,
    resolve,
    reject,
    isSettled: () => settled,
    expectRejection: () => {
      expectedRejection = true;
    },
    isExpectedRejection: () => expectedRejection,
  };
  trackedDeferreds.push(entry);
  cleanupDeferreds.push(() => {
    if (!settled) {
      if (expectedRejection) {
        entry.reject(new Error('Teardown expected rejection'));
      } else if (options?.defaultResolve !== undefined) {
        entry.resolve(options.defaultResolve);
      } else {
        entry.resolve([] as any);
      }
    }
  });
  return entry;
}

const SAMPLE_PROCESSES = [
  { pid: 1204, user: 'www-data', cpu: '1.2', mem: '2.5', status: 'S', command: 'nginx: worker process' },
  { pid: 3401, user: 'node', cpu: '4.8', mem: '8.1', status: 'R', command: 'node /app/server.js' },
];

const SAMPLE_CONTAINERS = [
  { id: '1a2b3c4d5e01', name: 'web-frontend', image: 'nginx:alpine', status: 'Up 2 hours', ports: '80->80' },
  { id: '2b3c4d5e6f02', name: 'db-postgres', image: 'postgres:15', status: 'Up 5 hours', ports: '5432->5432' },
];

const SAMPLE_CRON_TASKS = [
  { schedule: '0 2 * * *', command: '/opt/scripts/backup.sh', source: 'crontab' },
  { schedule: '*/10 * * * *', command: 'curl -fsS http://localhost/health', source: 'crontab' },
];

describe('Host Tools Context Isolation & Ownership Suite', () => {
  let target: HTMLElement;
  const mountedInstances: Array<any> = [];

  async function ownedUnmount(instance: any): Promise<void> {
    const idx = mountedInstances.indexOf(instance);
    if (idx !== -1) {
      mountedInstances.splice(idx, 1);
    }
    await unmount(instance);
  }

  beforeEach(() => {
    (window as any).__TAURI_INTERNALS__ = {
      invoke: invokeMock,
    };
    invokeMock.mockReset();
    invokeMock.mockResolvedValue([]);
    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(async () => {
    let teardownError: unknown = null;
    try {
      // 1. Centrally owned async unmount cleanup exactly once
      while (mountedInstances.length > 0) {
        const inst = mountedInstances.pop()!;
        await unmount(inst);
      }

      // 2. Settle controlled deferred mocks
      for (const fn of cleanupDeferreds) {
        fn();
      }
      cleanupDeferreds.length = 0;

      // 3. Explicitly settle/await consumed deferred promises and Svelte ticks before restoring mocks/DOM
      const activeDeferreds = [...trackedDeferreds];
      trackedDeferreds.length = 0;
      const settlements = await Promise.allSettled(activeDeferreds.map((d) => d.promise));
      for (let i = 0; i < settlements.length; i++) {
        const settlement = settlements[i];
        const entry = activeDeferreds[i];
        if (settlement && entry && settlement.status === 'rejected') {
          if (!entry.isExpectedRejection()) {
            const reason = settlement.reason;
            throw new Error(
              `Unexpected unhandled deferred rejection in teardown: ${
                reason instanceof Error ? reason.stack || reason.message : String(reason)
              }`
            );
          }
        }
      }
      await tick();
      await flushUi(4);
    } catch (err) {
      teardownError = err;
    } finally {
      cleanupDeferreds.length = 0;
      trackedDeferreds.length = 0;
      // 4. Restore DOM & environment
      document.body.innerHTML = '';
      delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
      if (teardownError) {
        throw teardownError;
      }
    }
  });

  function mountHarness(props: {
    activeHostId?: string;
    activeSessionId?: string;
    activeSessionStatus?: SessionStatus;
    onReviewCommand?: (detail: any) => void;
  } = {}) {
    const harness = mount(HostToolsPanelHarness, {
      target,
      props: {
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected' as SessionStatus,
        ...props,
      },
    });
    mountedInstances.push(harness);
    return harness;
  }

  function clickTab(tabId: 'processes' | 'docker' | 'tasks' | 'ports' | 'sftp') {
    const tabBtn = target.querySelector(`[data-testid="tool-tab-${tabId}"]`) as HTMLButtonElement;
    if (!tabBtn) {
      throw new Error(`Tab button for ${tabId} not found`);
    }
    tabBtn.click();
  }

  describe('1. List Loaders: Ready Entry, Empty States & Single Dispatch', () => {
    it.each([
      { tab: 'processes' as const, cmd: 'list_host_processes', sample: SAMPLE_PROCESSES, matchText: 'nginx: worker process' },
      { tab: 'docker' as const, cmd: 'list_docker_containers', sample: SAMPLE_CONTAINERS, matchText: 'web-frontend' },
      { tab: 'tasks' as const, cmd: 'list_cron_tasks', sample: SAMPLE_CRON_TASKS, matchText: '/opt/scripts/backup.sh' },
    ])('first ready entry for $tab returns exact rows and dispatches exactly once', async ({ tab, cmd, sample, matchText }) => {
      let callCount = 0;
      invokeMock.mockImplementation((c, args) => {
        if (c === cmd) {
          callCount++;
          expect(args).toEqual({ hostId: 'host-alpha', sessionId: 'sess-alpha' });
          return Promise.resolve(sample);
        }
        return Promise.resolve([]);
      });

      mountHarness();
      await flushUi();

      clickTab(tab);
      await flushUi();

      expect(callCount).toBe(1);
      expect(target.textContent).toContain(matchText);

      // Verify no repeat call when clicking active tab again
      clickTab(tab);
      await flushUi();
      expect(callCount).toBe(1);
    });

    it.each([
      { tab: 'processes' as const, cmd: 'list_host_processes', emptyNotice: '未找到匹配的活跃进程' },
      { tab: 'docker' as const, cmd: 'list_docker_containers', emptyNotice: '暂无运行或停止的 Docker 容器' },
      { tab: 'tasks' as const, cmd: 'list_cron_tasks', emptyNotice: '当前用户没有 crontab 任务' },
    ])('legitimate empty results work for $tab and allow manual refresh recovery', async ({ tab, cmd, emptyNotice }) => {
      let returnEmpty = true;
      let callCount = 0;
      invokeMock.mockImplementation((c) => {
        if (c === cmd) {
          callCount++;
          if (returnEmpty) return Promise.resolve([]);
          if (cmd === 'list_host_processes') return Promise.resolve(SAMPLE_PROCESSES);
          if (cmd === 'list_docker_containers') return Promise.resolve(SAMPLE_CONTAINERS);
          return Promise.resolve(SAMPLE_CRON_TASKS);
        }
        return Promise.resolve([]);
      });

      mountHarness();
      await flushUi();

      clickTab(tab);
      await flushUi();

      expect(callCount).toBe(1);
      expect(target.textContent).toContain(emptyNotice);

      // Manual refresh recovery
      returnEmpty = false;
      const refreshBtn = target.querySelector('.btn-refresh-mini') as HTMLButtonElement;
      expect(refreshBtn).not.toBeNull();
      refreshBtn.click();
      await flushUi();

      expect(callCount).toBe(2);
      expect(target.textContent).not.toContain(emptyNotice);
    });
  });

  describe('2. Initial Context, Non-Ready Context Guards & Offline Notices (HT04)', () => {
    it.each([
      {
        tab: 'processes' as const,
        cmd: 'list_host_processes',
        expectedNotice: '未选择活动主机，无法查询进程列表',
        wrongEmptyNotice: '未找到匹配的活跃进程',
        readySample: SAMPLE_PROCESSES,
        matchText: 'nginx: worker process',
      },
      {
        tab: 'docker' as const,
        cmd: 'list_docker_containers',
        expectedNotice: '未选择活动主机，无法查询容器列表',
        wrongEmptyNotice: '暂无运行或停止的 Docker 容器',
        readySample: SAMPLE_CONTAINERS,
        matchText: 'web-frontend',
      },
      {
        tab: 'tasks' as const,
        cmd: 'list_cron_tasks',
        expectedNotice: '未选择活动主机，无法读取 crontab',
        wrongEmptyNotice: '当前用户没有 crontab 任务',
        readySample: SAMPLE_CRON_TASKS,
        matchText: '/opt/scripts/backup.sh',
      },
    ])('initial all-undefined context renders honest unselected notice for $tab without dispatching IPC', async ({
      tab,
      cmd,
      expectedNotice,
      wrongEmptyNotice,
      readySample,
      matchText,
    }) => {
      let callCount = 0;
      invokeMock.mockImplementation((c) => {
        if (c === cmd) {
          callCount++;
          return Promise.resolve(readySample);
        }
        return Promise.resolve([]);
      });

      const harness = mountHarness({
        activeHostId: undefined,
        activeSessionId: undefined,
        activeSessionStatus: undefined,
      });
      await flushUi();

      clickTab(tab);
      await flushUi();

      // Must not dispatch list IPC while context is undefined
      expect(callCount).toBe(0);
      expect(invokeMock).not.toHaveBeenCalledWith(cmd, expect.anything());

      // Must render honest not-ready notice, NOT a legitimate empty list notice
      expect(target.textContent).toContain(expectedNotice);
      expect(target.textContent).not.toContain(wrongEmptyNotice);

      // Now establish connection: recovers and fetches exactly once
      harness.updateSession('host-alpha', 'sess-alpha', 'connected');
      await flushUi();

      expect(callCount).toBe(1);
      expect(invokeMock).toHaveBeenCalledWith(cmd, { hostId: 'host-alpha', sessionId: 'sess-alpha' });
      expect(target.textContent).toContain(matchText);
    });

    it.each([
      { status: 'disconnected' as SessionStatus, expectedNotice: 'SSH 会话未连接' },
      { status: 'connecting' as SessionStatus, expectedNotice: 'SSH 会话正在连接' },
      { status: 'error' as SessionStatus, expectedNotice: 'SSH 会话连接异常' },
      { status: undefined, expectedNotice: '会话尚未就绪' },
    ])('clears prior rows and prevents IPC when status is $status', async ({ status, expectedNotice }) => {
      invokeMock.mockImplementation((cmd) => {
        if (cmd === 'list_host_processes') return Promise.resolve(SAMPLE_PROCESSES);
        return Promise.resolve([]);
      });
      const harness = mountHarness();
      await flushUi();

      clickTab('processes');
      await flushUi();
      expect(target.textContent).toContain('nginx: worker process');

      invokeMock.mockClear();
      harness.setSessionStatus(status);
      await flushUi();

      expect(invokeMock).not.toHaveBeenCalledWith('list_host_processes', expect.anything());
      expect(target.textContent).not.toContain('nginx: worker process');
      expect(target.textContent).toContain(expectedNotice);

      // Recovery to connected status fetches the new ready context
      harness.setSessionStatus('connected');
      await flushUi();

      expect(invokeMock).toHaveBeenCalledWith('list_host_processes', { hostId: 'host-alpha', sessionId: 'sess-alpha' });
      expect(target.textContent).toContain('nginx: worker process');
    });

    it('missing activeHostId or activeSessionId renders honest not-selected notices and blocks IPC', async () => {
      invokeMock.mockImplementation((cmd) => {
        if (cmd === 'list_host_processes') return Promise.resolve(SAMPLE_PROCESSES);
        return Promise.resolve([]);
      });
      const harness = mountHarness();
      await flushUi();

      clickTab('processes');
      await flushUi();
      expect(target.textContent).toContain('nginx: worker process');

      invokeMock.mockClear();
      harness.updateSession(undefined, 'sess-alpha', 'connected');
      await flushUi();

      expect(invokeMock).not.toHaveBeenCalledWith('list_host_processes', expect.anything());
      expect(target.textContent).not.toContain('nginx: worker process');
      expect(target.textContent).toContain('未选择活动主机，无法查询进程列表');

      harness.updateSession('host-alpha', undefined, 'connected');
      await flushUi();

      expect(invokeMock).not.toHaveBeenCalledWith('list_host_processes', expect.anything());
      expect(target.textContent).toContain('未选择活动会话，无法查询进程列表');
    });
  });

  describe('3. Monotonic Tool-View Lifetime & Departure Invalidation (HT01)', () => {
    it.each([
      {
        tab: 'processes' as const,
        cmd: 'list_host_processes',
        sample1: [{ pid: 101, user: 'root', cpu: '0.1', mem: '0.1', status: 'S', command: 'old-proc' }],
        sample2: [{ pid: 202, user: 'root', cpu: '0.2', mem: '0.2', status: 'S', command: 'new-proc' }],
        text1: 'old-proc',
        text2: 'new-proc',
      },
      {
        tab: 'docker' as const,
        cmd: 'list_docker_containers',
        sample1: [{ id: 'c1', name: 'old-cnt', image: 'img1', status: 'Up', ports: '80' }],
        sample2: [{ id: 'c2', name: 'new-cnt', image: 'img2', status: 'Up', ports: '81' }],
        text1: 'old-cnt',
        text2: 'new-cnt',
      },
      {
        tab: 'tasks' as const,
        cmd: 'list_cron_tasks',
        sample1: [{ schedule: '* * * * *', command: 'old-cron', source: 'crontab' }],
        sample2: [{ schedule: '0 * * * *', command: 'new-cron', source: 'crontab' }],
        text1: 'old-cron',
        text2: 'new-cron',
      },
    ])('tab exit invalidates pending $tab read; re-entry issues fresh read without publishing departed data', async ({
      tab,
      cmd,
      sample1,
      sample2,
      text1,
      text2,
    }) => {
      let callCount = 0;
      const def1 = defer<any[]>({ defaultResolve: sample1 });
      const def2 = defer<any[]>({ defaultResolve: sample2 });

      invokeMock.mockImplementation((c) => {
        if (c === cmd) {
          callCount++;
          return callCount === 1 ? def1.promise : def2.promise;
        }
        return Promise.resolve([]);
      });

      mountHarness();
      await flushUi();

      // 1. Ready entry -> dispatches def1
      clickTab(tab);
      await flushUi();

      expect(callCount).toBe(1);

      // 2. Tab exit to SFTP while def1 is pending
      clickTab('sftp');
      await flushUi();

      // 3. def1 resolves while exited
      def1.resolve(sample1);
      await flushUi();

      // Old data must not appear
      expect(target.textContent).not.toContain(text1);

      // 4. Re-enter same tab -> MUST dispatch a new read def2!
      clickTab(tab);
      await flushUi();

      expect(callCount).toBe(2);
      expect(target.textContent).not.toContain(text1);

      // 5. def2 resolves -> fresh data appears
      def2.resolve(sample2);
      await flushUi();

      expect(target.textContent).toContain(text2);

      // Clicking already active tab does NOT duplicate
      clickTab(tab);
      await flushUi();
      expect(callCount).toBe(2);
    });

    it('already-loaded tool view on tab exit and re-entry fetches fresh once without duplicate', async () => {
      let callCount = 0;
      let currentSample = SAMPLE_PROCESSES;

      invokeMock.mockImplementation((c) => {
        if (c === 'list_host_processes') {
          callCount++;
          return Promise.resolve(currentSample);
        }
        return Promise.resolve([]);
      });

      mountHarness();
      await flushUi();

      clickTab('processes');
      await flushUi();

      expect(callCount).toBe(1);
      expect(target.textContent).toContain('nginx: worker process');

      // Exit tab
      clickTab('sftp');
      await flushUi();

      // Backend changes in background
      currentSample = [
        { pid: 9999, user: 'daemon', cpu: '0.1', mem: '0.1', status: 'S', command: 'redis-server' },
      ];

      // Re-enter processes tab
      clickTab('processes');
      await flushUi();

      expect(callCount).toBe(2);
      expect(target.textContent).toContain('redis-server');

      // Clicking already active tab does NOT duplicate
      clickTab('processes');
      await flushUi();
      expect(callCount).toBe(2);
    });

    it('departing tab with pending read rejection does not surface error into replacement view or trigger reload loops', async () => {
      let callCount = 0;
      const defErr = defer<any[]>({ expectRejection: true });
      const defSuccess = defer<any[]>({ defaultResolve: SAMPLE_PROCESSES });

      invokeMock.mockImplementation((c) => {
        if (c === 'list_host_processes') {
          callCount++;
          return callCount === 1 ? defErr.promise : defSuccess.promise;
        }
        return Promise.resolve([]);
      });

      mountHarness();
      await flushUi();

      clickTab('processes');
      await flushUi();

      expect(callCount).toBe(1);

      // Depart to docker tab
      clickTab('docker');
      await flushUi();

      // Old read rejects while in docker tab
      defErr.reject(new Error('Process list read failed'));
      await flushUi();

      // Re-enter processes tab
      clickTab('processes');
      await flushUi();

      expect(callCount).toBe(2);
      expect(target.textContent).not.toContain('Process list read failed');

      defSuccess.resolve(SAMPLE_PROCESSES);
      await flushUi();

      expect(target.textContent).toContain('nginx: worker process');
    });
  });

  describe('4. True Exact-ID Host Transitions & Monotonic Context Epoch Boundaries (HT01)', () => {
    it('true exact-ID host/session A -> B -> A invalidates pending old list; old read cannot overwrite newer view', async () => {
      const defA1 = defer();
      const defB = defer();
      const defA2 = defer();
      let aCallCount = 0;

      invokeMock.mockImplementation((cmd, args) => {
        if (cmd === 'list_host_processes') {
          if (args.hostId === 'host-A' && args.sessionId === 'sess-A') {
            aCallCount++;
            return aCallCount === 1 ? defA1.promise : defA2.promise;
          }
          if (args.hostId === 'host-B') return defB.promise;
        }
        return Promise.resolve([]);
      });

      const harness = mountHarness({ activeHostId: 'host-A', activeSessionId: 'sess-A', activeSessionStatus: 'connected' });
      await flushUi();

      clickTab('processes');
      await flushUi();

      expect(aCallCount).toBe(1);

      // In flight for A: switch to B
      harness.updateSession('host-B', 'sess-B', 'connected');
      await flushUi();

      // In flight for B: switch back to EXACT same host-A and sess-A
      harness.updateSession('host-A', 'sess-A', 'connected');
      await flushUi();

      expect(aCallCount).toBe(2);

      // Late resolve A1 with stale data
      defA1.resolve([
        { pid: 9999, user: 'stale', cpu: '0', mem: '0', status: 'S', command: 'stale-A1-process' },
      ]);
      await flushUi();

      expect(target.textContent).not.toContain('stale-A1-process');

      // Late reject B
      defB.expectRejection();
      defB.reject(new Error('host-B failed'));
      await flushUi();

      expect(target.textContent).not.toContain('host-B failed');

      // A2 completes with fresh data
      defA2.resolve([
        { pid: 1204, user: 'fresh', cpu: '1', mem: '1', status: 'R', command: 'fresh-A2-process' },
      ]);
      await flushUi();

      expect(target.textContent).toContain('fresh-A2-process');
    });

    it('manual refresh out-of-order settlement preserves latest read and loading state', async () => {
      const def1 = defer();
      const def2 = defer();
      let callNum = 0;

      invokeMock.mockImplementation((cmd) => {
        if (cmd === 'list_host_processes') {
          callNum++;
          return callNum === 1 ? def1.promise : def2.promise;
        }
        return Promise.resolve([]);
      });

      mountHarness();
      await flushUi();

      clickTab('processes');
      await flushUi();

      expect(callNum).toBe(1);
      // Older request pending: loading state active
      expect(target.querySelector('.tool-status-box.loading')).not.toBeNull();
      expect(target.textContent).toContain('正在获取活跃进程列表...');

      // Manual refresh dispatches def2
      const refreshBtn = target.querySelector('.btn-refresh-mini') as HTMLButtonElement;
      expect(refreshBtn).not.toBeNull();
      refreshBtn.click();
      await flushUi();

      expect(callNum).toBe(2);
      // While def2 is pending, loading state remains active
      expect(target.querySelector('.tool-status-box.loading')).not.toBeNull();

      // Older def1 settles first with stale data while def2 is still pending
      def1.resolve([
        { pid: 100, user: 'old', cpu: '0', mem: '0', status: 'S', command: 'stale-first-row' },
      ]);
      await flushUi();

      // Def1 completion/finally cannot release def2's loading state or publish stale rows
      expect(target.querySelector('.tool-status-box.loading')).not.toBeNull();
      expect(target.textContent).not.toContain('stale-first-row');

      // Def2 (newer) resolves with fresh data
      def2.resolve([
        { pid: 200, user: 'latest', cpu: '1', mem: '1', status: 'R', command: 'newer-process-row' },
      ]);
      await flushUi();

      // Loading state cleared and fresh data rendered
      expect(target.querySelector('.tool-status-box.loading')).toBeNull();
      expect(target.textContent).toContain('newer-process-row');
      expect(target.textContent).not.toContain('stale-first-row');
    });

    it('manual refresh out-of-order settlement with newer resolving first and older resolving late preserves latest read and loading state', async () => {
      const def1 = defer();
      const def2 = defer();
      let callNum = 0;

      invokeMock.mockImplementation((cmd) => {
        if (cmd === 'list_host_processes') {
          callNum++;
          return callNum === 1 ? def1.promise : def2.promise;
        }
        return Promise.resolve([]);
      });

      mountHarness();
      await flushUi();

      clickTab('processes');
      await flushUi();

      expect(callNum).toBe(1);
      // Older request pending: loading state active
      expect(target.querySelector('.tool-status-box.loading')).not.toBeNull();
      expect(target.textContent).toContain('正在获取活跃进程列表...');

      // Manual refresh dispatches def2
      const refreshBtn = target.querySelector('.btn-refresh-mini') as HTMLButtonElement;
      expect(refreshBtn).not.toBeNull();
      refreshBtn.click();
      await flushUi();

      expect(callNum).toBe(2);
      // While def2 is pending, loading state remains active
      expect(target.querySelector('.tool-status-box.loading')).not.toBeNull();

      // Def2 (newer) resolves first with fresh rows
      def2.resolve([
        { pid: 200, user: 'latest', cpu: '1', mem: '1', status: 'R', command: 'newer-process-row' },
      ]);
      await flushUi();

      // Fresh rows render and loading is complete
      expect(target.querySelector('.tool-status-box.loading')).toBeNull();
      expect(target.textContent).toContain('newer-process-row');

      // Def1 (older) resolves late with stale rows
      def1.resolve([
        { pid: 100, user: 'old', cpu: '0', mem: '0', status: 'S', command: 'stale-first-row' },
      ]);
      await flushUi();

      // Fresh rows remain, stale rows/error do not publish, and loading remains complete
      expect(target.querySelector('.tool-status-box.loading')).toBeNull();
      expect(target.textContent).toContain('newer-process-row');
      expect(target.textContent).not.toContain('stale-first-row');
    });

    it('manual refresh newer-first resolution followed by late older rejection preserves newer rows and loading state', async () => {
      const def1 = defer({ expectRejection: true });
      const def2 = defer();
      let callNum = 0;

      invokeMock.mockImplementation((cmd) => {
        if (cmd === 'list_host_processes') {
          callNum++;
          return callNum === 1 ? def1.promise : def2.promise;
        }
        return Promise.resolve([]);
      });

      mountHarness();
      await flushUi();

      clickTab('processes');
      await flushUi();

      expect(callNum).toBe(1);
      expect(target.querySelector('.tool-status-box.loading')).not.toBeNull();

      const refreshBtn = target.querySelector('.btn-refresh-mini') as HTMLButtonElement;
      expect(refreshBtn).not.toBeNull();
      refreshBtn.click();
      await flushUi();

      expect(callNum).toBe(2);
      expect(target.querySelector('.tool-status-box.loading')).not.toBeNull();

      // Def2 (newer) resolves first with fresh rows
      def2.resolve([
        { pid: 200, user: 'latest', cpu: '1', mem: '1', status: 'R', command: 'newer-process-row' },
      ]);
      await flushUi();

      expect(target.querySelector('.tool-status-box.loading')).toBeNull();
      expect(target.textContent).toContain('newer-process-row');

      // Def1 (older) rejects late with stale error
      def1.reject(new Error('stale-older-rejection-error'));
      await flushUi();

      // Fresh rows remain, stale error does not publish, loading remains complete
      expect(target.querySelector('.tool-status-box.loading')).toBeNull();
      expect(target.textContent).toContain('newer-process-row');
      expect(target.textContent).not.toContain('stale-older-rejection-error');
    });

    it('manual refresh newer rejection followed by late older resolution preserves newer error and loading state', async () => {
      const def1 = defer();
      const def2 = defer({ expectRejection: true });
      let callNum = 0;

      invokeMock.mockImplementation((cmd) => {
        if (cmd === 'list_host_processes') {
          callNum++;
          return callNum === 1 ? def1.promise : def2.promise;
        }
        return Promise.resolve([]);
      });

      mountHarness();
      await flushUi();

      clickTab('processes');
      await flushUi();

      expect(callNum).toBe(1);
      expect(target.querySelector('.tool-status-box.loading')).not.toBeNull();

      const refreshBtn = target.querySelector('.btn-refresh-mini') as HTMLButtonElement;
      expect(refreshBtn).not.toBeNull();
      refreshBtn.click();
      await flushUi();

      expect(callNum).toBe(2);
      expect(target.querySelector('.tool-status-box.loading')).not.toBeNull();

      // Def2 (newer) rejects first
      def2.reject(new Error('newer-refresh-read-error'));
      await flushUi();

      // Newer error displayed and loading complete
      expect(target.querySelector('.tool-status-box.loading')).toBeNull();
      expect(target.textContent).toContain('newer-refresh-read-error');

      // Def1 (older) resolves late with stale data
      def1.resolve([
        { pid: 100, user: 'old', cpu: '0', mem: '0', status: 'S', command: 'stale-first-row' },
      ]);
      await flushUi();

      // Newer error remains, stale rows do not publish, loading remains complete
      expect(target.querySelector('.tool-status-box.loading')).toBeNull();
      expect(target.textContent).toContain('newer-refresh-read-error');
      expect(target.textContent).not.toContain('stale-first-row');
    });

    it.each([
      {
        tab: 'processes' as const,
        cmd: 'list_host_processes',
        loadingText: '正在获取活跃进程列表...',
        freshData: [{ pid: 902, user: 'latest', cpu: '1', mem: '1', status: 'R', command: 'fresh-proc-ordered' }],
        freshMatch: 'fresh-proc-ordered',
        staleErrorText: 'stale-proc-read-error',
      },
      {
        tab: 'docker' as const,
        cmd: 'list_docker_containers',
        loadingText: '正在获取 Docker 容器列表...',
        freshData: [{ id: '1a2b3c4d5e01', name: 'fresh-dock-ordered', image: 'nginx', status: 'Up', ports: '80' }],
        freshMatch: 'fresh-dock-ordered',
        staleErrorText: 'stale-dock-read-error',
      },
      {
        tab: 'tasks' as const,
        cmd: 'list_cron_tasks',
        loadingText: '正在读取当前用户的 crontab…',
        freshData: [{ schedule: '1 1 * * *', command: 'fresh-task-ordered', source: 'crontab' }],
        freshMatch: 'fresh-task-ordered',
        staleErrorText: 'stale-cron-read-error',
      },
    ])('manual refresh out-of-order older rejection preserves latest read and loading state across tools ($tab)', async ({ tab, cmd, loadingText, freshData, freshMatch, staleErrorText }) => {
      const def1 = defer();
      const def2 = defer();
      let callNum = 0;

      invokeMock.mockImplementation((c) => {
        if (c === cmd) {
          callNum++;
          return callNum === 1 ? def1.promise : def2.promise;
        }
        return Promise.resolve([]);
      });

      mountHarness();
      await flushUi();

      clickTab(tab);
      await flushUi();

      expect(callNum).toBe(1);
      expect(target.textContent).toContain(loadingText);

      const refreshBtn = target.querySelector('.btn-refresh-mini') as HTMLButtonElement;
      expect(refreshBtn).not.toBeNull();
      refreshBtn.click();
      await flushUi();

      expect(callNum).toBe(2);
      expect(target.textContent).toContain(loadingText);

      // Def1 rejects while def2 is still pending
      def1.expectRejection();
      def1.reject(new Error(staleErrorText));
      await flushUi();

      // Older rejection must not clear newer pending loading or display stale error
      expect(target.textContent).toContain(loadingText);
      expect(target.textContent).not.toContain(staleErrorText);

      // Def2 resolves successfully
      def2.resolve(freshData);
      await flushUi();

      expect(target.textContent).not.toContain(loadingText);
      expect(target.textContent).toContain(freshMatch);
      expect(target.textContent).not.toContain(staleErrorText);
    });

    it('same-ID disconnect and reconnect invalidates old read across reconnection', async () => {
      const def1 = defer();
      const def2 = defer();
      let callCount = 0;

      invokeMock.mockImplementation((cmd) => {
        if (cmd === 'list_host_processes') {
          callCount++;
          return callCount === 1 ? def1.promise : def2.promise;
        }
        return Promise.resolve([]);
      });

      const harness = mountHarness({ activeHostId: 'host-A', activeSessionId: 'sess-A', activeSessionStatus: 'connected' });
      await flushUi();

      clickTab('processes');
      await flushUi();

      expect(callCount).toBe(1);

      // Disconnect
      harness.setSessionStatus('disconnected');
      await flushUi();

      // Reconnect with same IDs
      harness.setSessionStatus('connected');
      await flushUi();

      expect(callCount).toBe(2);

      // def1 late resolves with stale data
      def1.resolve([
        { pid: 9999, user: 'stale', cpu: '0', mem: '0', status: 'S', command: 'stale-proc' },
      ]);
      await flushUi();

      expect(target.textContent).not.toContain('stale-proc');

      def2.resolve([
        { pid: 1204, user: 'reconnected', cpu: '1', mem: '1', status: 'R', command: 'reconnected-proc' },
      ]);
      await flushUi();

      expect(target.textContent).toContain('reconnected-proc');
    });

    it('does not issue hidden tool list requests when host transitions while another tab is visible', async () => {
      const harness = mountHarness({ activeHostId: 'host-A', activeSessionId: 'sess-A', activeSessionStatus: 'connected' });
      await flushUi();

      // Default active tab is sftp; ports tab or sftp tab is visible
      invokeMock.mockClear();

      // Transition host while SFTP tab is active
      harness.updateSession('host-B', 'sess-B', 'connected');
      await flushUi();

      // No list_host_processes, list_docker_containers, or list_cron_tasks should be dispatched
      expect(invokeMock).not.toHaveBeenCalledWith('list_host_processes', expect.anything());
      expect(invokeMock).not.toHaveBeenCalledWith('list_docker_containers', expect.anything());
      expect(invokeMock).not.toHaveBeenCalledWith('list_cron_tasks', expect.anything());

      // Only upon explicitly entering docker tab does it fetch host-B docker containers
      invokeMock.mockImplementation((cmd) => {
        if (cmd === 'list_docker_containers') return Promise.resolve(SAMPLE_CONTAINERS);
        return Promise.resolve([]);
      });
      clickTab('docker');
      await flushUi();

      expect(invokeMock).toHaveBeenCalledWith('list_docker_containers', { hostId: 'host-B', sessionId: 'sess-B' });
      expect(target.textContent).toContain('web-frontend');
    });
  });

  describe('5. Process Kill & Docker Restart Proposals Ownership & Lock Separation (HT01, HT02)', () => {
    it('proposeKillProcess captures origin IDs; delayed proposal completion across host transition does not open review', async () => {
      const onReviewCommand = vi.fn();
      const defKill = defer();

      invokeMock.mockImplementation((cmd, args) => {
        if (cmd === 'list_host_processes') return Promise.resolve(SAMPLE_PROCESSES);
        if (cmd === 'propose_kill_process') return defKill.promise;
        return Promise.resolve([]);
      });

      const harness = mountHarness({ onReviewCommand });
      await flushUi();

      clickTab('processes');
      await flushUi();

      const killBtn = target.querySelector('.action-link.danger') as HTMLButtonElement;
      expect(killBtn).not.toBeNull();
      killBtn.click();
      await flushUi();

      expect(invokeMock).toHaveBeenCalledWith('propose_kill_process', {
        hostId: 'host-alpha',
        sessionId: 'sess-alpha',
        pid: 1204,
        command: 'nginx: worker process',
      });

      // Context changes while proposal IPC is pending
      harness.updateSession('host-beta', 'sess-beta', 'connected');
      await flushUi();

      // Proposal resolves late
      defKill.resolve({
        proposalId: 'prop-kill-1204',
        digest: 'digest-1204',
        command: 'kill -15 1204',
        riskLevel: 'high',
        capability: 'process:terminate',
      });
      await flushUi();

      // onReviewCommand MUST NOT be called for the stale context
      expect(onReviewCommand).not.toHaveBeenCalled();
    });

    it('proposal completion while another tool is visible or after re-entry does not open review', async () => {
      const onReviewCommand = vi.fn();
      const defKill = defer();

      invokeMock.mockImplementation((cmd) => {
        if (cmd === 'list_host_processes') return Promise.resolve(SAMPLE_PROCESSES);
        if (cmd === 'propose_kill_process') return defKill.promise;
        return Promise.resolve([]);
      });

      mountHarness({ onReviewCommand });
      await flushUi();

      clickTab('processes');
      await flushUi();

      const killBtn = target.querySelector('.action-link.danger') as HTMLButtonElement;
      killBtn.click();
      await flushUi();

      // Depart to docker tab while proposal is in flight
      clickTab('docker');
      await flushUi();

      // Settle proposal while in docker tab
      defKill.resolve({
        proposalId: 'prop-kill-1204',
        digest: 'digest-1204',
        command: 'kill -15 1204',
        riskLevel: 'high',
        capability: 'process:terminate',
      });
      await flushUi();

      // Must NOT open review for departed tool!
      expect(onReviewCommand).not.toHaveBeenCalled();

      // Return to processes tab: must still NOT open review!
      clickTab('processes');
      await flushUi();
      expect(onReviewCommand).not.toHaveBeenCalled();
    });

    it('saved onSuccess callback does not reload after departing tool view (tool -> other tab -> same tool)', async () => {
      let capturedOnSuccess: (() => void) | undefined;
      const onReviewCommand = vi.fn((detail) => {
        capturedOnSuccess = detail.onSuccess;
      });
      let dockerCallCount = 0;

      invokeMock.mockImplementation((cmd) => {
        if (cmd === 'list_docker_containers') {
          dockerCallCount++;
          return Promise.resolve(SAMPLE_CONTAINERS);
        }
        if (cmd === 'propose_restart_container') {
          return Promise.resolve({
            proposalId: 'prop-restart-01',
            digest: 'digest-01',
            command: 'docker restart 1a2b3c4d5e01',
            riskLevel: 'high',
            capability: 'docker:restart',
          });
        }
        return Promise.resolve([]);
      });

      mountHarness({ onReviewCommand });
      await flushUi();

      clickTab('docker');
      await flushUi();

      const restartBtn = target.querySelectorAll('.action-link.danger')[0] as HTMLButtonElement;
      restartBtn.click();
      await flushUi();

      expect(onReviewCommand).toHaveBeenCalledTimes(1);
      expect(capturedOnSuccess).toBeDefined();

      // Intervening tab switch: docker -> ports -> docker
      clickTab('ports');
      await flushUi();

      clickTab('docker');
      await flushUi();

      const countBefore = dockerCallCount;

      // Now call stale captured onSuccess
      capturedOnSuccess!();
      await flushUi();

      // Must NOT revive reload!
      expect(dockerCallCount).toBe(countBefore);
    });

    it('process kill operation lock separation: proposal P1 on A and P2 on B with same PID do not clear each other', async () => {
      const defP1 = defer();
      const defP2 = defer();
      let proposalCallCount = 0;
      const capturedCalls: any[] = [];

      invokeMock.mockImplementation((cmd, args) => {
        if (cmd === 'list_host_processes') {
          if (args.hostId === 'host-A') {
            return Promise.resolve([
              { pid: 1204, user: 'www-data', cpu: '1.2', mem: '2.5', status: 'S', command: 'nginx: worker A' },
              { pid: 3401, user: 'node', cpu: '4.8', mem: '8.1', status: 'R', command: 'node /app/server.js' },
            ]);
          }
          return Promise.resolve([
            { pid: 1204, user: 'www-data', cpu: '1.2', mem: '2.5', status: 'S', command: 'nginx: worker B' },
            { pid: 3401, user: 'node', cpu: '4.8', mem: '8.1', status: 'R', command: 'node /app/server.js' },
          ]);
        }
        if (cmd === 'propose_kill_process') {
          proposalCallCount++;
          capturedCalls.push(args);
          return proposalCallCount === 1 ? defP1.promise : defP2.promise;
        }
        return Promise.resolve([]);
      });

      const harness = mountHarness({ activeHostId: 'host-A', activeSessionId: 'sess-A', activeSessionStatus: 'connected' });
      await flushUi();

      clickTab('processes');
      await flushUi();

      // 1. Propose P1 on Host A for PID 1204
      const killBtnA = target.querySelector('.action-link.danger') as HTMLButtonElement;
      killBtnA.click();
      await flushUi();

      expect(proposalCallCount).toBe(1);
      expect(capturedCalls[0]).toEqual({
        hostId: 'host-A',
        sessionId: 'sess-A',
        pid: 1204,
        command: 'nginx: worker A',
      });
      expect(killBtnA.disabled).toBe(true);
      expect(killBtnA.textContent).toContain('正在准备提案...');

      // 2. Switch to Host B (same PID 1204 present)
      harness.updateSession('host-B', 'sess-B', 'connected');
      await flushUi();

      // On Host B, trigger proposal P2 for PID 1204
      const allKillBtnsB = target.querySelectorAll('.action-link.danger');
      const killBtnB = allKillBtnsB[0] as HTMLButtonElement;
      killBtnB.click();
      await flushUi();

      expect(proposalCallCount).toBe(2);
      expect(capturedCalls[1]).toEqual({
        hostId: 'host-B',
        sessionId: 'sess-B',
        pid: 1204,
        command: 'nginx: worker B',
      });

      // Button on B shows truthful pending proposal wording and disabled state
      expect(killBtnB.textContent).toContain('正在准备提案...');
      expect(killBtnB.disabled).toBe(true);

      // Independent B operations remain usable: PID 3401 on Host B is unlocked
      const killBtnB_indep = allKillBtnsB[1] as HTMLButtonElement;
      expect(killBtnB_indep.disabled).toBe(false);
      expect(killBtnB_indep.textContent).toContain('安全终止');

      // 3. Old P1 on Host A settles
      defP1.resolve({
        proposalId: 'prop-1',
        digest: 'dig-1',
        command: 'kill -15 1204',
        riskLevel: 'high',
        capability: 'process:terminate',
      });
      await flushUi();

      // 4. Old P1 settling MUST NOT unlock P2 on Host B!
      expect(killBtnB.disabled).toBe(true);
      expect(killBtnB.textContent).toContain('正在准备提案...');

      // Normal click on disabled button does not dispatch
      killBtnB.click();
      await flushUi();
      expect(proposalCallCount).toBe(2);

      // Genuinely test handler duplicate guard by bypassing DOM-only disabled property
      killBtnB.disabled = false;
      try {
        killBtnB.click();
        await flushUi();
        expect(proposalCallCount).toBe(2);
      } finally {
        killBtnB.disabled = true;
      }
      expect(killBtnB.disabled).toBe(true);

      // 5. Settle P2 on Host B
      defP2.resolve({
        proposalId: 'prop-2',
        digest: 'dig-2',
        command: 'kill -15 1204',
        riskLevel: 'high',
        capability: 'process:terminate',
      });
      await flushUi();

      // Now B is unlocked
      expect(killBtnB.disabled).toBe(false);
      expect(killBtnB.textContent).toContain('安全终止');

      expect(capturedCalls).toHaveLength(2);
    });

    it('container restart operation lock separation: P1 on A and P2 on B do not clear each other', async () => {
      const defP1 = defer();
      const defP2 = defer();
      let proposalCallCount = 0;
      const capturedCalls: any[] = [];

      invokeMock.mockImplementation((cmd, args) => {
        if (cmd === 'list_docker_containers') {
          if (args.hostId === 'host-A') {
            return Promise.resolve([
              { id: '1a2b3c4d5e01', name: 'web-frontend-A', image: 'nginx:alpine', status: 'Up 2 hours', ports: '80->80' },
              { id: '2b3c4d5e6f02', name: 'db-postgres-A', image: 'postgres:15', status: 'Up 5 hours', ports: '5432->5432' },
            ]);
          }
          return Promise.resolve([
            { id: '1a2b3c4d5e01', name: 'web-frontend-B', image: 'nginx:alpine', status: 'Up 2 hours', ports: '80->80' },
            { id: '2b3c4d5e6f02', name: 'db-postgres-B', image: 'postgres:15', status: 'Up 5 hours', ports: '5432->5432' },
          ]);
        }
        if (cmd === 'propose_restart_container') {
          proposalCallCount++;
          capturedCalls.push(args);
          return proposalCallCount === 1 ? defP1.promise : defP2.promise;
        }
        return Promise.resolve([]);
      });

      const harness = mountHarness({ activeHostId: 'host-A', activeSessionId: 'sess-A', activeSessionStatus: 'connected' });
      await flushUi();

      clickTab('docker');
      await flushUi();

      // 1. Propose P1 on Host A for container '1a2b3c4d5e01'
      const restartBtnA = target.querySelectorAll('.action-link.danger')[0] as HTMLButtonElement;
      restartBtnA.click();
      await flushUi();

      expect(proposalCallCount).toBe(1);
      expect(capturedCalls[0]).toEqual({
        hostId: 'host-A',
        sessionId: 'sess-A',
        containerId: '1a2b3c4d5e01',
      });
      expect(restartBtnA.disabled).toBe(true);
      expect(restartBtnA.textContent).toContain('正在准备提案...');

      // 2. Switch to Host B (same container ID present)
      harness.updateSession('host-B', 'sess-B', 'connected');
      await flushUi();

      const allRestartBtnsB = target.querySelectorAll('.action-link.danger');
      const restartBtnB = allRestartBtnsB[0] as HTMLButtonElement;
      restartBtnB.click();
      await flushUi();

      expect(proposalCallCount).toBe(2);
      expect(capturedCalls[1]).toEqual({
        hostId: 'host-B',
        sessionId: 'sess-B',
        containerId: '1a2b3c4d5e01',
      });
      expect(restartBtnB.disabled).toBe(true);
      expect(restartBtnB.textContent).toContain('正在准备提案...');

      // Independent B operations remain usable: container 2 on Host B is unlocked
      const restartBtnB_indep = allRestartBtnsB[1] as HTMLButtonElement;
      expect(restartBtnB_indep.disabled).toBe(false);
      expect(restartBtnB_indep.textContent).toContain('安全重启');

      // 3. Old P1 on Host A settles
      defP1.resolve({
        proposalId: 'prop-restart-1',
        digest: 'dig-1',
        command: 'docker restart 1a2b3c4d5e01',
        riskLevel: 'high',
        capability: 'docker:restart',
      });
      await flushUi();

      // 4. Repeated clicks on Host B must NOT issue duplicate proposal
      expect(restartBtnB.disabled).toBe(true);
      expect(restartBtnB.textContent).toContain('正在准备提案...');

      restartBtnB.click();
      await flushUi();
      expect(proposalCallCount).toBe(2);

      // Genuinely test handler duplicate guard by bypassing DOM-only disabled property
      restartBtnB.disabled = false;
      try {
        restartBtnB.click();
        await flushUi();
        expect(proposalCallCount).toBe(2);
      } finally {
        restartBtnB.disabled = true;
      }
      expect(restartBtnB.disabled).toBe(true);

      // 5. Settle P2 on Host B
      defP2.resolve({
        proposalId: 'prop-restart-2',
        digest: 'dig-2',
        command: 'docker restart 1a2b3c4d5e01',
        riskLevel: 'high',
        capability: 'docker:restart',
      });
      await flushUi();

      expect(restartBtnB.disabled).toBe(false);
      expect(restartBtnB.textContent).toContain('安全重启');
      expect(capturedCalls).toHaveLength(2);
    });

    it('returning to exact host A while its proposal is unresolved prevents duplicate proposal', async () => {
      const defP1 = defer();
      let proposalCallCount = 0;
      const capturedCalls: any[] = [];

      invokeMock.mockImplementation((cmd, args) => {
        if (cmd === 'list_host_processes') return Promise.resolve(SAMPLE_PROCESSES);
        if (cmd === 'propose_kill_process') {
          proposalCallCount++;
          capturedCalls.push(args);
          return defP1.promise;
        }
        return Promise.resolve([]);
      });

      const harness = mountHarness({ activeHostId: 'host-A', activeSessionId: 'sess-A', activeSessionStatus: 'connected' });
      await flushUi();

      clickTab('processes');
      await flushUi();

      // Trigger proposal P1 on Host A
      const killBtn = target.querySelector('.action-link.danger') as HTMLButtonElement;
      killBtn.click();
      await flushUi();

      expect(proposalCallCount).toBe(1);
      expect(capturedCalls[0]).toEqual({
        hostId: 'host-A',
        sessionId: 'sess-A',
        pid: 1204,
        command: 'nginx: worker process',
      });

      // Switch to Host B and then back to Host A while P1 is STILL pending
      harness.updateSession('host-B', 'sess-B', 'connected');
      await flushUi();

      harness.updateSession('host-A', 'sess-A', 'connected');
      await flushUi();

      // On returning to Host A, PID 1204 lock must still be active!
      const killBtnA2 = target.querySelector('.action-link.danger') as HTMLButtonElement;
      expect(killBtnA2.disabled).toBe(true);
      expect(killBtnA2.textContent).toContain('正在准备提案...');

      killBtnA2.click();
      await flushUi();
      expect(proposalCallCount).toBe(1);

      // Genuinely test handler duplicate guard by bypassing DOM-only disabled property
      killBtnA2.disabled = false;
      try {
        killBtnA2.click();
        await flushUi();
        expect(proposalCallCount).toBe(1);
      } finally {
        killBtnA2.disabled = true;
      }
      expect(killBtnA2.disabled).toBe(true);

      // Settle P1
      defP1.resolve({
        proposalId: 'prop-1',
        digest: 'dig-1',
        command: 'kill -15 1204',
        riskLevel: 'high',
        capability: 'process:terminate',
      });
      await flushUi();

      expect(killBtnA2.disabled).toBe(false);
      expect(killBtnA2.textContent).toContain('安全终止');
    });

    it('returning to exact host A while container restart proposal is unresolved prevents duplicate proposal', async () => {
      const defP1 = defer();
      let proposalCallCount = 0;
      const capturedCalls: any[] = [];

      invokeMock.mockImplementation((cmd, args) => {
        if (cmd === 'list_docker_containers') return Promise.resolve(SAMPLE_CONTAINERS);
        if (cmd === 'propose_restart_container') {
          proposalCallCount++;
          capturedCalls.push(args);
          return defP1.promise;
        }
        return Promise.resolve([]);
      });

      const harness = mountHarness({ activeHostId: 'host-A', activeSessionId: 'sess-A', activeSessionStatus: 'connected' });
      await flushUi();

      clickTab('docker');
      await flushUi();

      const restartBtn = target.querySelector('.action-link.danger') as HTMLButtonElement;
      restartBtn.click();
      await flushUi();

      expect(proposalCallCount).toBe(1);
      expect(capturedCalls[0]).toEqual({
        hostId: 'host-A',
        sessionId: 'sess-A',
        containerId: '1a2b3c4d5e01',
      });

      // Switch to Host B and back to Host A while container restart is STILL pending
      harness.updateSession('host-B', 'sess-B', 'connected');
      await flushUi();

      harness.updateSession('host-A', 'sess-A', 'connected');
      await flushUi();

      const restartBtnA2 = target.querySelector('.action-link.danger') as HTMLButtonElement;
      expect(restartBtnA2.disabled).toBe(true);
      expect(restartBtnA2.textContent).toContain('正在准备提案...');

      restartBtnA2.click();
      await flushUi();
      expect(proposalCallCount).toBe(1);

      // Bypass DOM disabled
      restartBtnA2.disabled = false;
      try {
        restartBtnA2.click();
        await flushUi();
        expect(proposalCallCount).toBe(1);
      } finally {
        restartBtnA2.disabled = true;
      }
      expect(restartBtnA2.disabled).toBe(true);

      // Settle P1
      defP1.resolve({
        proposalId: 'prop-restart-1',
        digest: 'dig-1',
        command: 'docker restart 1a2b3c4d5e01',
        riskLevel: 'high',
        capability: 'docker:restart',
      });
      await flushUi();

      expect(restartBtnA2.disabled).toBe(false);
      expect(restartBtnA2.textContent).toContain('安全重启');
    });

    it('stale row callback cannot propose an old target against a replacement host', async () => {
      let proposalCallCount = 0;
      const capturedProposals: any[] = [];

      invokeMock.mockImplementation((cmd, args) => {
        if (cmd === 'list_host_processes') {
          if (args.hostId === 'host-A') {
            return Promise.resolve([
              { pid: 1204, user: 'hostA-user', cpu: '1', mem: '1', status: 'S', command: 'host-A-nginx' },
              { pid: 3401, user: 'hostA-user', cpu: '2', mem: '2', status: 'R', command: 'host-A-node' },
            ]);
          }
          return Promise.resolve([
            { pid: 9999, user: 'hostB-user', cpu: '0.5', mem: '0.5', status: 'S', command: 'host-B-redis' },
          ]);
        }
        if (cmd === 'propose_kill_process') {
          proposalCallCount++;
          capturedProposals.push(args);
          return Promise.resolve({
            proposalId: 'prop-1',
            digest: 'dig-1',
            command: 'kill -15 1204',
            riskLevel: 'high',
            capability: 'process:terminate',
          });
        }
        return Promise.resolve([]);
      });

      const harness = mountHarness({ activeHostId: 'host-A', activeSessionId: 'sess-A', activeSessionStatus: 'connected' });
      await flushUi();

      clickTab('processes');
      await flushUi();

      // Capture buttons for Host A rows
      const allHostABtns = target.querySelectorAll('.action-link.danger');
      const killBtnHostA = allHostABtns[0] as HTMLButtonElement;
      const testBtnHostA = allHostABtns[1] as HTMLButtonElement;
      expect(killBtnHostA).not.toBeNull();
      expect(testBtnHostA).not.toBeNull();

      // Positive control: demonstrate that Svelte event delegation ignores a detached button,
      // but reattaching it beneath the mounted root successfully routes the event to its captured handler.
      testBtnHostA.remove();
      testBtnHostA.click();
      await flushUi();
      expect(proposalCallCount).toBe(0);

      target.appendChild(testBtnHostA);
      testBtnHostA.click();
      await flushUi();
      expect(proposalCallCount).toBe(1);
      expect(capturedProposals[0]).toEqual({
        hostId: 'host-A',
        sessionId: 'sess-A',
        pid: 3401,
        command: 'host-A-node',
      });
      testBtnHostA.remove();

      // Now switch to Host B
      harness.updateSession('host-B', 'sess-B', 'connected');
      await flushUi();

      // Reattach the retained Host A button beneath target to route its event through Svelte's delegated listener.
      // Deliberately bypass DOM-only disabled property so event reaches Svelte delegation to exercise membership guard.
      killBtnHostA.disabled = false;
      target.appendChild(killBtnHostA);
      killBtnHostA.click();
      await flushUi();

      // Stale row membership guard must reject the event, preventing proposal dispatch and setting error
      expect(proposalCallCount).toBe(1);
      expect(target.textContent).toContain('未处于已连接主机与会话中，无法发起终止进程操作');

      killBtnHostA.remove();
    });

    it('stale container row callback cannot propose an old container against a replacement host', async () => {
      let proposalCallCount = 0;
      const capturedProposals: any[] = [];

      invokeMock.mockImplementation((cmd, args) => {
        if (cmd === 'list_docker_containers') {
          if (args.hostId === 'host-A') {
            return Promise.resolve([
              { id: '1a2b3c4d5e01', name: 'host-A-web', image: 'nginx', status: 'Up', ports: '80' },
              { id: '2b3c4d5e6f02', name: 'host-A-db', image: 'postgres', status: 'Up', ports: '5432' },
            ]);
          }
          return Promise.resolve([
            { id: '3c4d5e6f7a03', name: 'host-B-cache', image: 'redis', status: 'Up', ports: '6379' },
          ]);
        }
        if (cmd === 'propose_restart_container') {
          proposalCallCount++;
          capturedProposals.push(args);
          return Promise.resolve({
            proposalId: 'prop-restart-1',
            digest: 'dig-1',
            command: 'docker restart 1a2b3c4d5e01',
            riskLevel: 'high',
            capability: 'docker:restart',
          });
        }
        return Promise.resolve([]);
      });

      const harness = mountHarness({ activeHostId: 'host-A', activeSessionId: 'sess-A', activeSessionStatus: 'connected' });
      await flushUi();

      clickTab('docker');
      await flushUi();

      const allHostABtns = target.querySelectorAll('.action-link.danger');
      const restartBtnHostA = allHostABtns[0] as HTMLButtonElement;
      const testBtnHostA = allHostABtns[1] as HTMLButtonElement;

      // Positive control: detached click fails, reattached click routes through Svelte delegation
      testBtnHostA.remove();
      testBtnHostA.click();
      await flushUi();
      expect(proposalCallCount).toBe(0);

      target.appendChild(testBtnHostA);
      testBtnHostA.click();
      await flushUi();
      expect(proposalCallCount).toBe(1);
      expect(capturedProposals[0]).toEqual({
        hostId: 'host-A',
        sessionId: 'sess-A',
        containerId: '2b3c4d5e6f02',
      });
      testBtnHostA.remove();

      // Switch to Host B
      harness.updateSession('host-B', 'sess-B', 'connected');
      await flushUi();

      // Reattach retained Host A container button beneath target, bypassing DOM disabled property
      restartBtnHostA.disabled = false;
      target.appendChild(restartBtnHostA);
      restartBtnHostA.click();
      await flushUi();

      // Membership guard blocks proposal on replacement host and reports error
      expect(proposalCallCount).toBe(1);
      expect(target.textContent).toContain('未处于已连接主机与会话中，无法发起重启容器操作');

      restartBtnHostA.remove();
    });
  });

  describe('6. Docker Log Modal & Request Identity (HT01, HT03)', () => {
    it('closing and reopening the same container invalidates older pending read and preserves newer loading state', async () => {
      const defLog1 = defer();
      const defLog2 = defer();
      let callCount = 0;

      invokeMock.mockImplementation((cmd, args) => {
        if (cmd === 'list_docker_containers') return Promise.resolve(SAMPLE_CONTAINERS);
        if (cmd === 'get_docker_logs') {
          callCount++;
          return callCount === 1 ? defLog1.promise : defLog2.promise;
        }
        return Promise.resolve([]);
      });

      mountHarness();
      await flushUi();

      clickTab('docker');
      await flushUi();

      const logBtn = target.querySelectorAll('.action-link')[0] as HTMLButtonElement;
      logBtn.click();
      await flushUi();

      expect(target.querySelector('.docker-logs-modal')).not.toBeNull();
      expect(target.textContent).toContain('正在读取容器日志...');

      // Close modal
      const closeBtn = target.querySelector('.docker-logs-header .close-btn') as HTMLButtonElement;
      closeBtn.click();
      await flushUi();
      expect(target.querySelector('.docker-logs-modal')).toBeNull();

      // Reopen same container
      logBtn.click();
      await flushUi();
      expect(target.querySelector('.docker-logs-modal')).not.toBeNull();
      expect(target.textContent).toContain('正在读取容器日志...');

      // DefLog1 (stale) resolves late with old logs
      defLog1.resolve({ container_id: '1a2b3c4d5e01', logs: 'Old Stale Logs', lines_count: 1 });
      await flushUi();

      // Must NOT overwrite or clear loading state
      expect(target.textContent).not.toContain('Old Stale Logs');
      expect(target.textContent).toContain('正在读取容器日志...');

      // DefLog2 resolves with fresh logs
      defLog2.resolve({ container_id: '1a2b3c4d5e01', logs: 'Fresh Active Logs', lines_count: 1 });
      await flushUi();

      expect(target.textContent).toContain('Fresh Active Logs');
    });

    it('closing and reopening a DIFFERENT replacement container preserves newer dialog and loading state', async () => {
      const defLog1 = defer();
      const defLog2 = defer();
      let callCount = 0;

      invokeMock.mockImplementation((cmd) => {
        if (cmd === 'list_docker_containers') return Promise.resolve(SAMPLE_CONTAINERS);
        if (cmd === 'get_docker_logs') {
          callCount++;
          return callCount === 1 ? defLog1.promise : defLog2.promise;
        }
        return Promise.resolve([]);
      });

      mountHarness();
      await flushUi();

      clickTab('docker');
      await flushUi();

      const logBtns = target.querySelectorAll('.action-link:not(.danger)');
      // Open logs for container 1 (1a2b3c4d5e01)
      (logBtns[0] as HTMLButtonElement).click();
      await flushUi();

      expect(target.querySelector('.docker-logs-modal')).not.toBeNull();
      expect(target.textContent).toContain('web-frontend');

      // Close modal
      const closeBtn = target.querySelector('.docker-logs-header .close-btn') as HTMLButtonElement;
      closeBtn.click();
      await flushUi();

      // Open logs for container 2 (2b3c4d5e6f02 - db-postgres)
      const logBtnsAfter = target.querySelectorAll('.action-link:not(.danger)');
      (logBtnsAfter[1] as HTMLButtonElement).click();
      await flushUi();

      expect(target.querySelector('.docker-logs-modal')).not.toBeNull();
      expect(target.textContent).toContain('db-postgres');
      expect(target.textContent).toContain('正在读取容器日志...');

      // DefLog1 (stale container 1) rejects late
      defLog1.expectRejection();
      defLog1.reject(new Error('Container 1 vanished'));
      await flushUi();

      // Must NOT show error or close container 2's dialog
      expect(target.querySelector('.docker-logs-modal')).not.toBeNull();
      expect(target.textContent).toContain('db-postgres');
      expect(target.textContent).toContain('正在读取容器日志...');
      expect(target.textContent).not.toContain('Container 1 vanished');

      // DefLog2 resolves with container 2's logs
      defLog2.resolve({ container_id: '2b3c4d5e6f02', logs: 'PostgreSQL Database Ready', lines_count: 1 });
      await flushUi();

      expect(target.textContent).toContain('PostgreSQL Database Ready');
    });

    it('Escape key closes modal and host switch immediately resets dialog and invalidates reads', async () => {
      const defLog = defer();
      invokeMock.mockImplementation((cmd) => {
        if (cmd === 'list_docker_containers') return Promise.resolve(SAMPLE_CONTAINERS);
        if (cmd === 'get_docker_logs') return defLog.promise;
        return Promise.resolve([]);
      });

      const harness = mountHarness();
      await flushUi();

      clickTab('docker');
      await flushUi();

      const logBtn = target.querySelectorAll('.action-link')[0] as HTMLButtonElement;
      logBtn.click();
      await flushUi();
      expect(target.querySelector('.docker-logs-modal')).not.toBeNull();

      // Press Escape
      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
      await flushUi();
      expect(target.querySelector('.docker-logs-modal')).toBeNull();

      // Open again, then host transitions to disconnected
      logBtn.click();
      await flushUi();
      expect(target.querySelector('.docker-logs-modal')).not.toBeNull();

      harness.setSessionStatus('disconnected');
      await flushUi();

      // Modal must be closed immediately
      expect(target.querySelector('.docker-logs-modal')).toBeNull();

      // Late resolve must not reopen dialog
      defLog.resolve({ container_id: '1a2b3c4d5e01', logs: 'Should not appear', lines_count: 1 });
      await flushUi();
      expect(target.querySelector('.docker-logs-modal')).toBeNull();
    });

    it('shows honest error on log failure and empty notice on empty output', async () => {
      let fail = true;
      invokeMock.mockImplementation((cmd) => {
        if (cmd === 'list_docker_containers') return Promise.resolve(SAMPLE_CONTAINERS);
        if (cmd === 'get_docker_logs') {
          if (fail) return Promise.reject(new Error('Daemon unreachable'));
          return Promise.resolve({ container_id: '1a2b3c4d5e01', logs: '', lines_count: 0 });
        }
        return Promise.resolve([]);
      });

      mountHarness();
      await flushUi();

      clickTab('docker');
      await flushUi();

      const logBtn = target.querySelectorAll('.action-link')[0] as HTMLButtonElement;
      logBtn.click();
      await flushUi();

      expect(target.textContent).toContain('获取日志失败: Daemon unreachable');

      // Close and retry with empty output
      fail = false;
      const closeBtn = target.querySelector('.docker-logs-header .close-btn') as HTMLButtonElement;
      closeBtn.click();
      await flushUi();

      logBtn.click();
      await flushUi();

      expect(target.textContent).toContain('容器暂无日志输出');
    });

    it('unmount with pending docker log read consumes deferred and cleans up cleanly (single-owned unmount)', async () => {
      const defLog = defer({ defaultResolve: { container_id: '1a2b3c4d5e01', logs: 'Sample', lines_count: 1 } });
      let logCallCount = 0;

      invokeMock.mockImplementation((cmd) => {
        if (cmd === 'list_docker_containers') return Promise.resolve(SAMPLE_CONTAINERS);
        if (cmd === 'get_docker_logs') {
          logCallCount++;
          return defLog.promise;
        }
        return Promise.resolve([]);
      });

      const harness = mountHarness();
      await flushUi();

      clickTab('docker');
      await flushUi();

      const logBtn = target.querySelectorAll('.action-link')[0] as HTMLButtonElement;
      logBtn.click();
      await flushUi();

      expect(logCallCount).toBe(1);
      expect(target.querySelector('.docker-logs-modal')).not.toBeNull();

      // Await owned unmount helper
      await ownedUnmount(harness);
      await flushUi();

      // Resolve consumed deferred late
      defLog.resolve({ container_id: '1a2b3c4d5e01', logs: 'Late Logs', lines_count: 1 });
      await flushUi();

      expect(target.querySelector('.docker-logs-modal')).toBeNull();
    });

    it('unmounted component with pending cron task read ignores late settlement without throwing', async () => {
      const def = defer<any[]>({ defaultResolve: SAMPLE_CRON_TASKS });
      let cronCallCount = 0;
      invokeMock.mockImplementation((cmd) => {
        if (cmd === 'list_cron_tasks') {
          cronCallCount++;
          return def.promise;
        }
        return Promise.resolve([]);
      });

      const harness = mountHarness();
      await flushUi();

      clickTab('tasks');
      await flushUi();

      expect(cronCallCount).toBe(1);

      await ownedUnmount(harness);
      await flushUi();

      def.resolve(SAMPLE_CRON_TASKS);
      await flushUi();

      expect(target.querySelector('.data-table')).toBeNull();
    });
  });
});
