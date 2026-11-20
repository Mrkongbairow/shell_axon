import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick, flushSync } from 'svelte';
import PortForwardPanelHarness from './fixtures/PortForwardPanelHarness.svelte';
import type { PortForwardRule, SessionStatus } from '../types/workspace';

const { invokeMock } = vi.hoisted(() => ({ invokeMock: vi.fn() }));
vi.mock('@tauri-apps/api/core', () => ({ invoke: invokeMock }));

import {
  listPortForwards,
  startPortForward,
  pausePortForward,
  deletePortForward,
} from '../services/tauriClient';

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

function defer<T = any>(options?: { expectRejection?: boolean }): TrackedDeferred<T> {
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
  return entry;
}

type MockNativeRule = {
  id: string;
  description?: string;
  name?: string;
  local_port: number;
  remote_target: string;
  status: 'active' | 'paused' | 'error';
  is_tunnel: boolean;
  session_id: string;
  error_message?: string | null;
};

function createAuthoritativeRegistry(initialRules: MockNativeRule[]) {
  let registry: MockNativeRule[] = initialRules.map((r) => ({ ...r }));
  let listCallCount = 0;
  return {
    getRules: () => registry.map((r) => ({ ...r })),
    getListCallCount: () => listCallCount,
    listHandler: async () => {
      listCallCount++;
      return registry.map((r) => ({ ...r }));
    },
    applyPause: (id: string) => {
      registry = registry.map((r) => (r.id === id ? { ...r, status: 'paused' } : r));
    },
    applyDelete: (id: string) => {
      registry = registry.filter((r) => r.id !== id);
    },
    applyStart: (rule: any) => {
      const added: MockNativeRule = {
        id: rule.id,
        description: rule.description ?? rule.name ?? '新规则',
        local_port: Number(rule.local_port ?? rule.localPort),
        remote_target: rule.remote_target ?? rule.remoteTarget,
        status: 'active',
        is_tunnel: Boolean(rule.session_id && rule.session_id !== ''),
        session_id: rule.session_id ?? rule.sessionId ?? '',
      };
      registry = [...registry.filter((r) => r.id !== added.id), added];
      return added;
    },
  };
}

describe('Port Forward Owner Preservation & Lifecycle Feedback', () => {
  let target: HTMLElement;
  const mountedInstances: any[] = [];
  const cleanupDeferreds: Array<() => void> = [];

  const defaultEmptySavedSnapshot = {
    rules: [],
    is_ready: true,
    load_error: null,
    last_updated_at_utc: null,
  };

  function withSavedPortForwardsDefault(handler?: (cmd: string, ...args: any[]) => any) {
    return async (cmd: string, ...args: any[]) => {
      if (cmd === 'list_saved_port_forwards') {
        return defaultEmptySavedSnapshot;
      }
      if (handler) {
        return handler(cmd, ...args);
      }
      throw new Error(`Unhandled mock command: ${cmd}`);
    };
  }

  function setupInvokeMock(handler?: (cmd: string, ...args: any[]) => any) {
    invokeMock.mockImplementation(withSavedPortForwardsDefault(handler));
  }

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
    invokeMock.mockReset();
    setupInvokeMock();
    (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {
      invoke: invokeMock,
    };
  });

  afterEach(async () => {
    // 1. Central awaited exactly-once unmount FIRST invalidates components
    for (const instance of [...mountedInstances]) {
      try {
        await unmount(instance);
      } catch (err) {
        console.error('Teardown unmount error:', err);
        throw err;
      }
    }
    mountedInstances.length = 0;

    // 2. THEN settle controlled deferred mocks
    for (const fn of cleanupDeferreds) {
      try { fn(); } catch {}
    }
    cleanupDeferreds.length = 0;

    // 3. Explicitly await actual settlement + Svelte ticks before restoring mocks/DOM
    // Distinguish intentionally tested backend failures from unexpected cleanup/production rejections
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

    // 4. Restore DOM & environment
    document.body.innerHTML = '';
    delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
  });

  function mountTestHarness(props: {
    activeHostId?: string;
    activeSessionId?: string;
    activeSessionStatus?: SessionStatus;
  } = {}) {
    const harness = mount(PortForwardPanelHarness, {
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

  describe('1. Tauri Client Mapping & Owner Preservation', () => {
    it('preserves native session_id / sessionId and distinguishes empty reservation vs unknown owner', async () => {
      setupInvokeMock(async (cmd: string) => {
        if (cmd === 'list_port_forwards') {
          return [
            {
              id: 'pf-snake-owned',
              description: 'Snake Owned Tunnel',
              local_port: 8081,
              remote_target: '127.0.0.1:8080',
              status: 'active',
              is_tunnel: true,
              session_id: 'sess-alpha',
              error_message: null,
              total_connections: 5,
              bytes_sent: 100,
              bytes_received: 200,
            },
            {
              id: 'pf-camel-owned',
              name: 'Camel Owned Tunnel',
              localPort: 8082,
              remoteTarget: '127.0.0.1:8082',
              status: 'active',
              isTunnel: true,
              sessionId: 'sess-beta',
              errorMessage: undefined,
              totalConnections: 2,
              bytesSent: 50,
              bytesReceived: 60,
            },
            {
              id: 'pf-unbound-reservation',
              description: 'Unbound Reservation',
              local_port: 9090,
              remote_target: '127.0.0.1:9090',
              status: 'active',
              is_tunnel: false,
              session_id: '',
              error_message: null,
            },
            {
              id: 'pf-unknown-owner',
              description: 'Legacy Rule Without Owner',
              local_port: 9091,
              remote_target: '127.0.0.1:9091',
              status: 'paused',
              is_tunnel: false,
            },
          ];
        }
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      const rules = await listPortForwards();
      expect(rules.length).toBe(4);

      const snakeRule = rules.find((r) => r.id === 'pf-snake-owned');
      expect(snakeRule?.sessionId).toBe('sess-alpha');
      expect(snakeRule?.isTunnel).toBe(true);
      expect(snakeRule?.totalConnections).toBe(5);
      expect(snakeRule?.bytesSent).toBe(100);
      expect(snakeRule?.bytesReceived).toBe(200);

      const camelRule = rules.find((r) => r.id === 'pf-camel-owned');
      expect(camelRule?.sessionId).toBe('sess-beta');
      expect(camelRule?.isTunnel).toBe(true);
      expect(camelRule?.totalConnections).toBe(2);
      expect(camelRule?.bytesSent).toBe(50);
      expect(camelRule?.bytesReceived).toBe(60);

      const unboundRule = rules.find((r) => r.id === 'pf-unbound-reservation');
      expect(unboundRule?.sessionId).toBe('');
      expect(unboundRule?.isTunnel).toBe(false);

      const unknownRule = rules.find((r) => r.id === 'pf-unknown-owner');
      expect(unknownRule?.sessionId).toBeUndefined();
    });

    it('startPortForward passes exact session_id and preserves returned owner and snake/camel counters', async () => {
      let passedPayload: any = null;
      setupInvokeMock(async (cmd: string, args: any) => {
        if (cmd === 'start_port_forward') {
          passedPayload = args;
          return {
            id: args.rule.id,
            description: args.rule.description,
            local_port: args.rule.local_port,
            remote_target: args.rule.remote_target,
            status: 'active',
            is_tunnel: args.rule.session_id !== '',
            session_id: args.rule.session_id,
            error_message: null,
            active_connections: 3,
            total_connections: 10,
            bytes_sent: 512,
            bytes_received: 1024,
          };
        }
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      const reservation = await startPortForward({
        id: 'pf-res-1',
        localPort: 8888,
        remoteTarget: '127.0.0.1:8888',
        name: 'Local Reservation',
        sessionId: '',
      });
      expect(passedPayload?.rule?.session_id).toBe('');
      expect(reservation.sessionId).toBe('');
      expect(reservation.isTunnel).toBe(false);

      const tunnel = await startPortForward({
        id: 'pf-tun-1',
        localPort: 8889,
        remoteTarget: '127.0.0.1:8889',
        name: 'SSH Tunnel',
        sessionId: 'sess-alpha',
      });
      expect(passedPayload?.rule?.session_id).toBe('sess-alpha');
      expect(tunnel.sessionId).toBe('sess-alpha');
      expect(tunnel.isTunnel).toBe(true);
      expect(tunnel.activeConnections).toBe(3);
      expect(tunnel.totalConnections).toBe(10);
      expect(tunnel.bytesSent).toBe(512);
      expect(tunnel.bytesReceived).toBe(1024);
    });

    it('browser-only startPortForward does not mislabel simulated tunnel as real traffic (isTunnel: false)', async () => {
      delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;

      const result = await startPortForward({
        id: 'pf-browser-sim',
        localPort: 8083,
        remoteTarget: '127.0.0.1:8083',
        name: 'Browser Simulation',
        sessionId: 'sess-alpha',
      });

      expect(result.sessionId).toBe('sess-alpha');
      expect(result.isTunnel).toBe(false);
    });

    it('browser-only simulation always keeps isTunnel false even when rule.isTunnel is true but preserves sessionId owner', async () => {
      delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;

      const result = await startPortForward({
        id: 'pf-browser-explicit-tun',
        localPort: 8083,
        remoteTarget: '127.0.0.1:8083',
        name: 'Browser Explicit Tunnel Flag Test',
        sessionId: 'sess-browser-alpha',
        isTunnel: true,
      });

      expect(result.sessionId).toBe('sess-browser-alpha');
      expect(result.isTunnel).toBe(false);
    });
  });

  describe('2. Truly Missing Session/Status Readiness & Matching Owner Guards', () => {
    it('allows pausing and resuming unbound reservations when active session/status is completely absent', async () => {
      let activeRules = [
        {
          id: 'pf-unbound',
          description: 'Local Reservation 8080',
          local_port: 8080,
          remote_target: '127.0.0.1:8080',
          status: 'active',
          is_tunnel: false,
          session_id: '',
        },
      ];

      setupInvokeMock(async (cmd: string, args: any) => {
        if (cmd === 'list_port_forwards') return activeRules;
        if (cmd === 'pause_port_forward') {
          activeRules = activeRules.map((r) => r.id === args.ruleId ? { ...r, status: 'paused' } : r);
          return true;
        }
        if (cmd === 'delete_port_forward') {
          activeRules = activeRules.filter((r) => r.id !== args.ruleId);
          return true;
        }
        if (cmd === 'start_port_forward') {
          const started = {
            id: args.rule.id,
            description: args.rule.description,
            local_port: args.rule.local_port,
            remote_target: args.rule.remote_target,
            status: 'active',
            is_tunnel: false,
            session_id: args.rule.session_id,
          };
          activeRules.push(started);
          return started;
        }
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      mountTestHarness({
        activeHostId: 'host-alpha',
        activeSessionId: undefined,
        activeSessionStatus: undefined,
      });

      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      expect(target.textContent).toContain('端口已预留（未转发）');

      const pauseBtn = Array.from(target.querySelectorAll('.action-link')).find(
        (b) => b.textContent?.includes('暂停')
      ) as HTMLButtonElement;
      expect(pauseBtn).not.toBeUndefined();
      expect(pauseBtn.disabled).toBe(false);

      pauseBtn.click();
      await flushUi();

      expect(target.textContent).toContain('已暂停');

      const resumeBtn = Array.from(target.querySelectorAll('.action-link')).find(
        (b) => b.textContent?.includes('启动')
      ) as HTMLButtonElement;
      expect(resumeBtn).not.toBeUndefined();
      expect(resumeBtn.disabled).toBe(false);

      resumeBtn.click();
      await flushUi();

      expect(target.textContent).toContain('端口已预留（未转发）');
    });

    it('blocks SSH resume when activeSessionStatus is undefined (unknown readiness fails closed)', async () => {
      let deleteCalled = false;
      setupInvokeMock(async (cmd: string) => {
        if (cmd === 'list_port_forwards') {
          return [
            {
              id: 'pf-ssh-rule',
              description: 'SSH Rule',
              local_port: 8081,
              remote_target: '127.0.0.1:8081',
              status: 'paused',
              is_tunnel: true,
              session_id: 'sess-alpha',
            },
          ];
        }
        if (cmd === 'delete_port_forward') {
          deleteCalled = true;
          return true;
        }
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      mountTestHarness({
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: undefined,
      });

      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      const resumeBtn = Array.from(target.querySelectorAll('.action-link')).find(
        (b) => b.textContent?.includes('启动')
      ) as HTMLButtonElement;

      expect(resumeBtn).not.toBeUndefined();
      expect(resumeBtn.disabled).toBe(true);

      resumeBtn.click();
      await flushUi();

      expect(deleteCalled).toBe(false);
    });

    it('blocks SSH resume when session is disconnected or connecting without killing rule', async () => {
      let deleteCalled = false;
      setupInvokeMock(async (cmd: string) => {
        if (cmd === 'list_port_forwards') {
          return [
            {
              id: 'pf-my-session',
              description: 'Rule Owned by My Session',
              local_port: 8081,
              remote_target: '127.0.0.1:8081',
              status: 'paused',
              is_tunnel: true,
              session_id: 'sess-alpha',
            },
          ];
        }
        if (cmd === 'delete_port_forward') {
          deleteCalled = true;
          return true;
        }
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      const harness = mountTestHarness({
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'disconnected' as SessionStatus,
      });

      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      const resumeBtn = Array.from(target.querySelectorAll('.action-link')).find(
        (b) => b.textContent?.includes('启动')
      ) as HTMLButtonElement;

      expect(resumeBtn).not.toBeUndefined();
      expect(resumeBtn.disabled).toBe(true);

      resumeBtn.click();
      await flushUi();

      expect(deleteCalled).toBe(false);

      harness.setSessionStatus('connecting');
      await flushUi();

      expect(resumeBtn.disabled).toBe(true);
      resumeBtn.click();
      await flushUi();

      expect(deleteCalled).toBe(false);
    });

    it('blocks resume and delete for mismatched or unknown session owner without invoking backend delete', async () => {
      let deleteCalled = false;
      let startCalled = false;

      setupInvokeMock(async (cmd: string) => {
        if (cmd === 'list_port_forwards') {
          return [
            {
              id: 'pf-other-session',
              description: 'Rule Owned by Other Session',
              local_port: 8081,
              remote_target: '127.0.0.1:8081',
              status: 'paused',
              is_tunnel: true,
              session_id: 'sess-other',
            },
            {
              id: 'pf-unknown-owner',
              description: 'Rule With Unknown Owner',
              local_port: 8082,
              remote_target: '127.0.0.1:8082',
              status: 'paused',
              is_tunnel: false,
            },
          ];
        }
        if (cmd === 'delete_port_forward') {
          deleteCalled = true;
          return true;
        }
        if (cmd === 'start_port_forward') {
          startCalled = true;
          return {};
        }
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      mountTestHarness({
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected' as SessionStatus,
      });

      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      const actionLinks = Array.from(target.querySelectorAll('.action-link')) as HTMLButtonElement[];
      const resumeButtons = actionLinks.filter((b) => b.textContent?.includes('启动'));
      const deleteButtons = actionLinks.filter((b) => b.textContent?.includes('删除'));

      expect(resumeButtons.length).toBe(2);
      expect(deleteButtons.length).toBe(2);

      for (const btn of resumeButtons) {
        expect(btn.disabled).toBe(true);
        btn.click();
      }
      for (const btn of deleteButtons) {
        expect(btn.disabled).toBe(true);
        btn.click();
      }

      await flushUi();

      expect(deleteCalled).toBe(false);
      expect(startCalled).toBe(false);
    });

    it('new add with activeSessionStatus undefined creates deliberate empty reservation, not upgrading to tunnel', async () => {
      let passedPayload: any = null;
      setupInvokeMock(async (cmd: string, args: any) => {
        if (cmd === 'list_port_forwards') return [];
        if (cmd === 'start_port_forward') {
          passedPayload = args;
          return {
            id: args.rule.id,
            description: args.rule.description,
            local_port: args.rule.local_port,
            remote_target: args.rule.remote_target,
            status: 'active',
            is_tunnel: false,
            session_id: args.rule.session_id,
          };
        }
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      mountTestHarness({
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: undefined,
      });

      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      const addBtn = target.querySelector('.btn-sub-action') as HTMLButtonElement;
      addBtn.click();
      await flushUi();

      const form = target.querySelector('.add-port-form') as HTMLFormElement;
      form.dispatchEvent(new Event('submit'));
      await flushUi();

      expect(passedPayload?.rule?.session_id).toBe('');
    });
  });

  describe('3. Stale View Write Isolation Across Context & Tool Switches', () => {
    it('deferred add success after A-B-A reconciles created rule into view without leaking origin error', async () => {
      const backend = createAuthoritativeRegistry([]);
      const addDef = defer<any>();
      cleanupDeferreds.push(() => {
        const fallback = backend.applyStart({
          id: 'pf-stale-add',
          description: 'Stale Add Rule',
          local_port: 8091,
          remote_target: '127.0.0.1:8091',
          session_id: 'sess-A',
        });
        addDef.resolve(fallback);
      });

      setupInvokeMock(async (cmd: string, args: any) => {
        if (cmd === 'list_port_forwards') return backend.listHandler();
        if (cmd === 'start_port_forward') return addDef.promise;
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      const harness = mountTestHarness({
        activeHostId: 'host-A',
        activeSessionId: 'sess-A',
        activeSessionStatus: 'connected' as SessionStatus,
      });
      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      const addBtn = target.querySelector('.btn-sub-action') as HTMLButtonElement;
      addBtn.click();
      await flushUi();

      const form = target.querySelector('.add-port-form') as HTMLFormElement;
      form.dispatchEvent(new Event('submit'));
      await flushUi();

      // Switch A -> B -> A
      harness.updateSession('host-B', 'sess-B', 'connected');
      await flushUi();
      harness.updateSession('host-A', 'sess-A', 'connected');
      await flushUi();

      // Settle add in native backend
      const newRule = backend.applyStart({
        id: 'pf-stale-add',
        description: 'Stale Add Rule',
        local_port: 8091,
        remote_target: '127.0.0.1:8091',
        session_id: 'sess-A',
      });
      addDef.resolve(newRule);
      await flushUi();

      // View must NOT display stale context-switch error
      expect(target.textContent).not.toContain('上下文已切换');
      expect(target.textContent).not.toContain('已在原生层创建');

      // Native settlement must be reconciled into the current view
      expect(target.textContent).toContain('8091');
      expect(target.textContent).toContain('Stale Add Rule');
    });

    it('deferred pause success after A-B-A reconciles paused state into view without leaking origin error', async () => {
      const backend = createAuthoritativeRegistry([
        {
          id: 'pf-aba-pause',
          description: 'ABA Pause Rule',
          local_port: 8080,
          remote_target: '127.0.0.1:8080',
          status: 'active',
          is_tunnel: false,
          session_id: '',
        },
      ]);
      const pauseDef = defer<boolean>();
      cleanupDeferreds.push(() => {
        backend.applyPause('pf-aba-pause');
        pauseDef.resolve(true);
      });

      setupInvokeMock(async (cmd: string) => {
        if (cmd === 'list_port_forwards') return backend.listHandler();
        if (cmd === 'pause_port_forward') return pauseDef.promise;
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      const harness = mountTestHarness({
        activeHostId: 'host-A',
        activeSessionId: 'sess-A',
        activeSessionStatus: 'connected' as SessionStatus,
      });
      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      const pauseBtn = Array.from(target.querySelectorAll('.action-link')).find(
        (b) => b.textContent?.includes('暂停')
      ) as HTMLButtonElement;
      pauseBtn.click();
      await flushUi();

      // Switch A -> B -> A
      harness.updateSession('host-B', 'sess-B', 'connected');
      await flushUi();
      harness.updateSession('host-A', 'sess-A', 'connected');
      await flushUi();

      // Native settlement applies to backend
      backend.applyPause('pf-aba-pause');
      pauseDef.resolve(true);
      await flushUi();

      expect(target.textContent).not.toContain('上下文已切换');
      expect(target.textContent).not.toContain('已在原生层暂停');

      // Native settlement must be reconciled into the current view
      expect(target.textContent).toContain('已暂停');
      expect(target.textContent).not.toContain('端口已预留（未转发）');
    });

    it('deferred delete success after A-B-A reconciles removed state into view without leaking origin error', async () => {
      const backend = createAuthoritativeRegistry([
        {
          id: 'pf-aba-del',
          description: 'ABA Del Rule',
          local_port: 8080,
          remote_target: '127.0.0.1:8080',
          status: 'active',
          is_tunnel: false,
          session_id: '',
        },
      ]);
      const deleteDef = defer<boolean>();
      cleanupDeferreds.push(() => {
        backend.applyDelete('pf-aba-del');
        deleteDef.resolve(true);
      });

      setupInvokeMock(async (cmd: string) => {
        if (cmd === 'list_port_forwards') return backend.listHandler();
        if (cmd === 'delete_port_forward') return deleteDef.promise;
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      const harness = mountTestHarness({
        activeHostId: 'host-A',
        activeSessionId: 'sess-A',
        activeSessionStatus: 'connected' as SessionStatus,
      });
      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      const delBtn = Array.from(target.querySelectorAll('.action-link')).find(
        (b) => b.textContent?.includes('删除')
      ) as HTMLButtonElement;
      delBtn.click();
      await flushUi();

      harness.updateSession('host-B', 'sess-B', 'connected');
      await flushUi();
      harness.updateSession('host-A', 'sess-A', 'connected');
      await flushUi();

      // Native settlement applies to backend
      backend.applyDelete('pf-aba-del');
      deleteDef.resolve(true);
      await flushUi();

      expect(target.textContent).not.toContain('上下文已切换');
      expect(target.textContent).not.toContain('已在原生层删除');

      // Deleted phantom rule must NOT remain in the current view
      expect(target.textContent).not.toContain('ABA Del Rule');
    });

    it('between-delete/start context switch prevents start AND reconciles deleted state without leaving pre-delete snapshot', async () => {
      const backend = createAuthoritativeRegistry([
        {
          id: 'pf-pause-tun',
          description: 'Tunnel to Restart',
          local_port: 8085,
          remote_target: '127.0.0.1:8085',
          status: 'paused',
          is_tunnel: true,
          session_id: 'sess-alpha',
        },
      ]);
      const deleteDef = defer<boolean>();
      const startDef = defer<any>();
      let startInvoked = false;

      cleanupDeferreds.push(() => {
        backend.applyDelete('pf-pause-tun');
        deleteDef.resolve(true);
        startDef.resolve({});
      });

      setupInvokeMock(async (cmd: string) => {
        if (cmd === 'list_port_forwards') return backend.listHandler();
        if (cmd === 'delete_port_forward') return deleteDef.promise;
        if (cmd === 'start_port_forward') {
          startInvoked = true;
          return startDef.promise;
        }
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      const harness = mountTestHarness({
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected' as SessionStatus,
      });
      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      const resumeBtn = Array.from(target.querySelectorAll('.action-link')).find(
        (b) => b.textContent?.includes('启动')
      ) as HTMLButtonElement;

      resumeBtn.click();
      await flushUi();

      // Switch context to beta and back to alpha while delete is in-flight!
      harness.updateSession('host-beta', 'sess-beta', 'connected');
      await flushUi();
      harness.updateSession('host-alpha', 'sess-alpha', 'connected');
      await flushUi();

      // Settle delete in native backend
      backend.applyDelete('pf-pause-tun');
      deleteDef.resolve(true);
      await flushUi();

      // Start must NOT have been called due to origin mismatch between delete and start
      expect(startInvoked).toBe(false);
      // New view on host-alpha must NOT show pre-delete snapshot
      expect(target.textContent).not.toContain('Tunnel to Restart');
    });

    it('delayed restart rejection after context switch does not write error or filter list in new context', async () => {
      const deleteDef = defer<boolean>();
      const startDef = defer<any>({ expectRejection: true });

      cleanupDeferreds.push(() => {
        deleteDef.resolve(true);
        if (!startDef.isSettled()) startDef.resolve({});
      });

      setupInvokeMock(async (cmd: string) => {
        if (cmd === 'list_port_forwards') {
          return [
            {
              id: 'pf-to-restart-fail',
              description: 'Restart Fail Tunnel',
              local_port: 8086,
              remote_target: '127.0.0.1:8086',
              status: 'paused',
              is_tunnel: true,
              session_id: 'sess-alpha',
            },
          ];
        }
        if (cmd === 'delete_port_forward') return deleteDef.promise;
        if (cmd === 'start_port_forward') return startDef.promise;
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      const harness = mountTestHarness({
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected' as SessionStatus,
      });
      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      const resumeBtn = Array.from(target.querySelectorAll('.action-link')).find(
        (b) => b.textContent?.includes('启动')
      ) as HTMLButtonElement;

      resumeBtn.click();
      await flushUi();

      // Step 1: delete resolves while in host-alpha
      deleteDef.resolve(true);
      await flushUi();

      // Now context switches while start is in flight!
      harness.updateSession('host-beta', 'sess-beta', 'connected');
      await flushUi();

      // Now start rejects
      startDef.reject(new Error('外部进程占用'));
      await flushUi();

      // New view must NOT show error from host-alpha's restart rejection
      expect(target.textContent).not.toContain('外部进程占用');
      expect(target.textContent).not.toContain('请根据原参数重新创建');
    });

    it('tool switch (ports -> snippets -> ports) reconciles native pause settlement to render actual paused registry state', async () => {
      const backend = createAuthoritativeRegistry([
        {
          id: 'pf-tab-switch',
          description: 'Tab Switch Rule',
          local_port: 8080,
          remote_target: '127.0.0.1:8080',
          status: 'active',
          is_tunnel: false,
          session_id: '',
        },
      ]);
      const pauseDef = defer<boolean>();
      cleanupDeferreds.push(() => {
        backend.applyPause('pf-tab-switch');
        pauseDef.resolve(true);
      });

      setupInvokeMock(async (cmd: string) => {
        if (cmd === 'list_port_forwards') return backend.listHandler();
        if (cmd === 'pause_port_forward') return pauseDef.promise;
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      mountTestHarness();
      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      const pauseBtn = Array.from(target.querySelectorAll('.action-link')).find(
        (b) => b.textContent?.includes('暂停')
      ) as HTMLButtonElement;
      pauseBtn.click();
      await flushUi();

      // Switch to snippets tab then back to ports tab
      const snippetsTab = target.querySelector('[data-testid="tool-tab-snippets"]') as HTMLButtonElement;
      snippetsTab.click();
      await flushUi();

      portsTab.click();
      await flushUi();

      // Settle native pause
      backend.applyPause('pf-tab-switch');
      pauseDef.resolve(true);
      await flushUi();

      expect(target.textContent).not.toContain('上下文已切换');
      // Reconciled view must render actual paused state
      expect(target.textContent).toContain('已暂停');
      expect(target.textContent).not.toContain('端口已预留（未转发）');
    });
  });

  describe('4. Operation Lifetime Locks, Snapshot Ordering & Concurrency', () => {
    it('pending operation lock survives A-B-A and second click cannot dispatch duplicate native work', async () => {
      const pauseDef = defer<boolean>();
      cleanupDeferreds.push(() => pauseDef.resolve(true));

      let pauseInvokeCount = 0;
      setupInvokeMock(async (cmd: string) => {
        if (cmd === 'list_port_forwards') {
          return [
            {
              id: 'pf-survive-lock',
              description: 'Lock Survival Rule',
              local_port: 8080,
              remote_target: '127.0.0.1:8080',
              status: 'active',
              is_tunnel: false,
              session_id: '',
            },
          ];
        }
        if (cmd === 'pause_port_forward') {
          pauseInvokeCount++;
          return pauseDef.promise;
        }
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      const harness = mountTestHarness({
        activeHostId: 'host-A',
        activeSessionId: 'sess-A',
        activeSessionStatus: 'connected' as SessionStatus,
      });
      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      const pauseBtn = Array.from(target.querySelectorAll('.action-link')).find(
        (b) => b.textContent?.includes('暂停')
      ) as HTMLButtonElement;
      pauseBtn.click();
      await flushUi();
      expect(pauseInvokeCount).toBe(1);

      // Switch A -> B -> A while pause is still in-flight
      harness.updateSession('host-B', 'sess-B', 'connected');
      await flushUi();
      harness.updateSession('host-A', 'sess-A', 'connected');
      await flushUi();

      // Button should remain locked / disabled and click must NOT dispatch duplicate native work
      const pauseBtnAfterABA = Array.from(target.querySelectorAll('.action-link')).find(
        (b) => b.textContent?.includes('正在暂停') || b.textContent?.includes('暂停')
      ) as HTMLButtonElement;
      expect(pauseBtnAfterABA.disabled).toBe(true);

      pauseBtnAfterABA.click();
      await flushUi();

      expect(pauseInvokeCount).toBe(1);

      pauseDef.resolve(true);
      await flushUi();
    });

    it('row actions and handlers are disabled while portsLoading is true and recover after confirmation', async () => {
      const listDef1 = defer<any[]>();
      const listDef2 = defer<any[]>();
      cleanupDeferreds.push(() => {
        listDef1.resolve([]);
        listDef2.resolve([]);
      });

      let listCallCount = 0;
      let pauseCalled = false;
      setupInvokeMock(async (cmd: string) => {
        if (cmd === 'list_port_forwards') {
          listCallCount++;
          if (listCallCount === 1) return listDef1.promise;
          return listDef2.promise;
        }
        if (cmd === 'pause_port_forward') {
          pauseCalled = true;
          return true;
        }
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      mountTestHarness();
      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      expect(listCallCount).toBe(1);

      // 1. Initial confirmed row resolves
      listDef1.resolve([
        {
          id: 'pf-reload-test',
          description: 'Reload Test Rule',
          local_port: 8080,
          remote_target: '127.0.0.1:8080',
          status: 'active',
          is_tunnel: false,
          session_id: '',
        },
      ]);
      await flushUi();

      const actionBtn = Array.from(target.querySelectorAll('.action-link')).find(
        (b) => b.textContent?.includes('暂停')
      ) as HTMLButtonElement;
      expect(actionBtn).not.toBeUndefined();
      expect(actionBtn.disabled).toBe(false);

      // 2. Trigger a second pending load
      const snippetsTab = target.querySelector('[data-testid="tool-tab-snippets"]') as HTMLButtonElement;
      snippetsTab.click();
      await flushUi();
      portsTab.click();
      await flushUi();

      expect(listCallCount).toBe(2);
      expect(target.textContent).toContain('正在获取端口转发规则');

      // Controls must be disabled while portsLoading is true on the visible row
      const actionBtnWhileLoading = Array.from(target.querySelectorAll('.action-link')).find(
        (b) => b.textContent?.includes('暂停')
      ) as HTMLButtonElement;
      expect(actionBtnWhileLoading.disabled).toBe(true);

      // Click attempts must NOT invoke mutation
      actionBtnWhileLoading.click();
      await flushUi();
      expect(pauseCalled).toBe(false);

      // 3. Resolve second load to prove recovery
      listDef2.resolve([
        {
          id: 'pf-reload-test',
          description: 'Reload Test Rule',
          local_port: 8080,
          remote_target: '127.0.0.1:8080',
          status: 'active',
          is_tunnel: false,
          session_id: '',
        },
      ]);
      await flushUi();

      expect(actionBtnWhileLoading.disabled).toBe(false);
    });

    it('in-flight snapshot reload cannot republish pre-action state after a completed mutation', async () => {
      const slowListDef = defer<any[]>();
      const pauseDef = defer<boolean>();
      cleanupDeferreds.push(() => {
        slowListDef.resolve([]);
        pauseDef.resolve(true);
      });

      let listCallCount = 0;
      let slowListReturned = false;
      let pauseCalled = false;
      setupInvokeMock(async (cmd: string) => {
        if (cmd === 'list_port_forwards') {
          listCallCount++;
          if (listCallCount === 1) {
            return [
              {
                id: 'pf-order-test',
                description: 'Ordering Rule',
                local_port: 8080,
                remote_target: '127.0.0.1:8080',
                status: 'active',
                is_tunnel: false,
                session_id: '',
              },
            ];
          }
          // Secondary reload
          slowListReturned = true;
          return slowListDef.promise;
        }
        if (cmd === 'pause_port_forward') {
          pauseCalled = true;
          return pauseDef.promise;
        }
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      mountTestHarness();
      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      expect(target.textContent).toContain('端口已预留（未转发）');

      const pauseBtn = Array.from(target.querySelectorAll('.action-link')).find(
        (b) => b.textContent?.includes('暂停')
      ) as HTMLButtonElement;

      // 1. Click pause to initiate mutation (pending in-flight)
      pauseBtn.click();
      await flushUi();
      expect(pauseCalled).toBe(true);

      // 2. Trigger secondary reload via refresh control while pause is in flight
      const refreshBtn = target.querySelector('.btn-refresh-mini') as HTMLButtonElement | null;
      if (refreshBtn) {
        refreshBtn.click();
      } else {
        const snippetsTab = target.querySelector('[data-testid="tool-tab-snippets"]') as HTMLButtonElement;
        snippetsTab.click();
        await flushUi();
        portsTab.click();
      }
      await flushUi();

      // Assert exact list invoke count and that the deferred promise was actually returned to production
      expect(listCallCount).toBe(2);
      expect(slowListReturned).toBe(true);

      // 3. Complete the pause mutation first
      pauseDef.resolve(true);
      await flushUi();
      expect(target.textContent).toContain('已暂停');

      // 4. Now the in-flight slowListDef resolves with OLD pre-action 'active' state, it MUST NOT revert
      slowListDef.resolve([
        {
          id: 'pf-order-test',
          description: 'Ordering Rule',
          local_port: 8080,
          remote_target: '127.0.0.1:8080',
          status: 'active',
          is_tunnel: false,
          session_id: '',
        },
      ]);
      await flushUi();

      expect(target.textContent).toContain('已暂停');
      expect(target.textContent).not.toContain('端口已预留（未转发）');
    });

    it('reconciliation from older mutation does not clear or overwrite newer independent action error', async () => {
      const backend = createAuthoritativeRegistry([
        {
          id: 'pf-older-1',
          description: 'Older Rule 1',
          local_port: 8081,
          remote_target: '127.0.0.1:8081',
          status: 'active',
          is_tunnel: false,
          session_id: '',
        },
        {
          id: 'pf-newer-2',
          description: 'Newer Rule 2',
          local_port: 8082,
          remote_target: '127.0.0.1:8082',
          status: 'active',
          is_tunnel: false,
          session_id: '',
        },
      ]);

      const pause1Def = defer<boolean>();
      cleanupDeferreds.push(() => {
        backend.applyPause('pf-older-1');
        pause1Def.resolve(true);
      });

      setupInvokeMock(async (cmd: string, args: any) => {
        if (cmd === 'list_port_forwards') return backend.listHandler();
        if (cmd === 'pause_port_forward') {
          if (args.ruleId === 'pf-older-1') return pause1Def.promise;
          return true;
        }
        if (cmd === 'delete_port_forward') {
          if (args.ruleId === 'pf-newer-2') {
            throw new Error('原生层删除拒绝');
          }
          return true;
        }
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      const harness = mountTestHarness({
        activeHostId: 'host-A',
        activeSessionId: 'sess-A',
        activeSessionStatus: 'connected' as SessionStatus,
      });
      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      // Trigger pause on Rule 1
      const pause1Btn = Array.from(target.querySelectorAll('tr')).find((tr) =>
        tr.textContent?.includes('Older Rule 1')
      )?.querySelector('.action-link') as HTMLButtonElement;
      pause1Btn.click();
      await flushUi();

      // Switch context A -> B -> A
      harness.updateSession('host-B', 'sess-B', 'connected');
      await flushUi();
      harness.updateSession('host-A', 'sess-A', 'connected');
      await flushUi();

      // Now trigger delete on Rule 2 in the current view - it fails!
      const del2Btn = Array.from(target.querySelectorAll('tr')).find((tr) =>
        tr.textContent?.includes('Newer Rule 2')
      )?.querySelector('.action-link.danger') as HTMLButtonElement;
      del2Btn.click();
      await flushUi();

      expect(target.textContent).toContain('原生层删除拒绝');

      // Now older pause mutation on Rule 1 settles, which triggers reconciliation
      backend.applyPause('pf-older-1');
      pause1Def.resolve(true);
      await flushUi();

      // Newer action error MUST NOT be cleared or overwritten by reconciliation
      expect(target.textContent).toContain('原生层删除拒绝');
    });

    it('does not fetch port list while ports view is hidden even when older mutation settles', async () => {
      const backend = createAuthoritativeRegistry([
        {
          id: 'pf-hide-test',
          description: 'Hide Test Rule',
          local_port: 8080,
          remote_target: '127.0.0.1:8080',
          status: 'active',
          is_tunnel: false,
          session_id: '',
        },
      ]);

      const pauseDef = defer<boolean>();
      cleanupDeferreds.push(() => {
        backend.applyPause('pf-hide-test');
        pauseDef.resolve(true);
      });

      setupInvokeMock(async (cmd: string) => {
        if (cmd === 'list_port_forwards') return backend.listHandler();
        if (cmd === 'pause_port_forward') return pauseDef.promise;
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      mountTestHarness();
      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      const pauseBtn = Array.from(target.querySelectorAll('.action-link')).find(
        (b) => b.textContent?.includes('暂停')
      ) as HTMLButtonElement;
      pauseBtn.click();
      await flushUi();

      // Switch to snippets tab (ports is now hidden)
      const snippetsTab = target.querySelector('[data-testid="tool-tab-snippets"]') as HTMLButtonElement;
      snippetsTab.click();
      await flushUi();

      const callsWhileVisible = backend.getListCallCount();

      // Settle the mutation while ports is hidden
      backend.applyPause('pf-hide-test');
      pauseDef.resolve(true);
      await flushUi();

      // No new list fetch must occur while ports is hidden!
      expect(backend.getListCallCount()).toBe(callsWhileVisible);

      // Next entry into ports tab must obtain fresh state
      portsTab.click();
      await flushUi();

      expect(backend.getListCallCount()).toBeGreaterThan(callsWhileVisible);
      expect(target.textContent).toContain('已暂停');
    });

    it('guards against duplicate clicks while operation is pending', async () => {
      const pauseDef = defer<boolean>();
      cleanupDeferreds.push(() => pauseDef.resolve(true));

      let pauseInvokeCount = 0;
      setupInvokeMock(async (cmd: string) => {
        if (cmd === 'list_port_forwards') {
          return [
            {
              id: 'pf-pending-test',
              description: 'Pending Test',
              local_port: 8080,
              remote_target: '127.0.0.1:8080',
              status: 'active',
              is_tunnel: false,
              session_id: '',
            },
          ];
        }
        if (cmd === 'pause_port_forward') {
          pauseInvokeCount++;
          return pauseDef.promise;
        }
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      mountTestHarness();
      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      const pauseBtn = Array.from(target.querySelectorAll('.action-link')).find(
        (b) => b.textContent?.includes('暂停')
      ) as HTMLButtonElement;

      pauseBtn.click();
      await flushUi();

      pauseBtn.click();
      await flushUi();

      expect(pauseInvokeCount).toBe(1);

      pauseDef.resolve(true);
      await flushUi();
    });

    it('reports failure when pause returns false and does NOT falsely render status as paused', async () => {
      setupInvokeMock(async (cmd: string) => {
        if (cmd === 'list_port_forwards') {
          return [
            {
              id: 'pf-active-rule',
              description: 'Active Rule',
              local_port: 8080,
              remote_target: '127.0.0.1:8080',
              status: 'active',
              is_tunnel: false,
              session_id: '',
            },
          ];
        }
        if (cmd === 'pause_port_forward') return false;
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      mountTestHarness();
      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      const pauseBtn = Array.from(target.querySelectorAll('.action-link')).find(
        (b) => b.textContent?.includes('暂停')
      ) as HTMLButtonElement;

      pauseBtn.click();
      await flushUi();

      expect(target.textContent).toContain('失败');
      expect(target.textContent).not.toContain('已暂停');
      expect(target.textContent).toContain('端口已预留（未转发）');
    });

    it('displays clear error with original target and recreation guidance when restart fails after delete', async () => {
      setupInvokeMock(async (cmd: string) => {
        if (cmd === 'list_port_forwards') {
          return [
            {
              id: 'pf-to-fail',
              description: 'Production API Tunnel',
              local_port: 8099,
              remote_target: '10.0.0.1:8099',
              status: 'paused',
              is_tunnel: true,
              session_id: 'sess-alpha',
            },
          ];
        }
        if (cmd === 'delete_port_forward') return true;
        if (cmd === 'start_port_forward') {
          throw new Error('端口 8099 已被外部进程占用');
        }
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      mountTestHarness();
      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      const resumeBtn = Array.from(target.querySelectorAll('.action-link')).find(
        (b) => b.textContent?.includes('启动')
      ) as HTMLButtonElement;

      resumeBtn.click();
      await flushUi();

      expect(target.textContent).toContain('8099');
      expect(target.textContent).toContain('重新创建');
      expect(target.textContent).not.toContain('隧道转发中');
      expect(target.textContent).not.toContain('已暂停');
    });

    it('reports failure when delete returns false and does NOT remove rule', async () => {
      setupInvokeMock(async (cmd: string) => {
        if (cmd === 'list_port_forwards') {
          return [
            {
              id: 'pf-undeletable',
              description: 'Undeletable Rule',
              local_port: 8080,
              remote_target: '127.0.0.1:8080',
              status: 'active',
              is_tunnel: false,
              session_id: '',
            },
          ];
        }
        if (cmd === 'delete_port_forward') return false;
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      mountTestHarness();
      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      const deleteBtn = Array.from(target.querySelectorAll('.action-link')).find(
        (b) => b.textContent?.includes('删除')
      ) as HTMLButtonElement;

      deleteBtn.click();
      await flushUi();

      expect(target.textContent).toContain('删除端口规则失败');
      expect(target.textContent).toContain('Undeletable Rule');
    });

    it('rejects stale A->B->A list completion so older responses cannot overwrite newer view', async () => {
      const listA1 = defer<any[]>();
      const listB = defer<any[]>();
      const listA2 = defer<any[]>();

      cleanupDeferreds.push(() => {
        listA1.resolve([]);
        listB.resolve([]);
        listA2.resolve([]);
      });

      let callCount = 0;
      setupInvokeMock(async (cmd: string) => {
        if (cmd === 'list_port_forwards') {
          callCount++;
          if (callCount === 1) return listA1.promise;
          if (callCount === 2) return listB.promise;
          if (callCount === 3) return listA2.promise;
        }
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      const harness = mountTestHarness({
        activeHostId: 'host-A',
        activeSessionId: 'sess-A',
        activeSessionStatus: 'connected' as SessionStatus,
      });

      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      harness.updateSession('host-B', 'sess-B', 'connected');
      await flushUi();

      harness.updateSession('host-A', 'sess-A', 'connected');
      await flushUi();

      listA2.resolve([
        {
          id: 'pf-latest-a2',
          description: 'Latest A2 Rule',
          local_port: 8089,
          remote_target: '127.0.0.1:8089',
          status: 'active',
          is_tunnel: true,
          session_id: 'sess-A',
        },
      ]);
      await flushUi();

      expect(target.textContent).toContain('Latest A2 Rule');

      listA1.resolve([
        {
          id: 'pf-stale-a1',
          description: 'Stale A1 Rule',
          local_port: 8088,
          remote_target: '127.0.0.1:8088',
          status: 'active',
          is_tunnel: true,
          session_id: 'sess-A',
        },
      ]);
      await flushUi();

      expect(target.textContent).toContain('Latest A2 Rule');
      expect(target.textContent).not.toContain('Stale A1 Rule');
    });

    it('list -> pause -> resume after reload preserves original owner and does not substitute another active session', async () => {
      let passedRestartRule: any = null;
      let registry: any[] = [
        {
          id: 'pf-persistent-owner',
          description: 'Owner Persist Test',
          local_port: 8080,
          remote_target: '127.0.0.1:8080',
          status: 'active',
          is_tunnel: true,
          session_id: 'sess-alpha',
        },
      ];

      setupInvokeMock(async (cmd: string, args: any) => {
        if (cmd === 'list_port_forwards') return registry;
        if (cmd === 'pause_port_forward') {
          registry = registry.map((r) => r.id === args.ruleId ? { ...r, status: 'paused' } : r);
          return true;
        }
        if (cmd === 'delete_port_forward') {
          registry = registry.filter((r) => r.id !== args.ruleId);
          return true;
        }
        if (cmd === 'start_port_forward') {
          passedRestartRule = args.rule;
          const started = {
            id: args.rule.id,
            description: args.rule.description,
            local_port: args.rule.local_port,
            remote_target: args.rule.remote_target,
            status: 'active',
            is_tunnel: args.rule.session_id === 'sess-alpha',
            session_id: args.rule.session_id,
          };
          registry.push(started);
          return started;
        }
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      const list1 = await listPortForwards();
      expect(list1[0]?.sessionId).toBe('sess-alpha');

      await pausePortForward('pf-persistent-owner');

      const list2 = await listPortForwards();
      expect(list2[0]?.status).toBe('paused');
      expect(list2[0]?.sessionId).toBe('sess-alpha');

      mountTestHarness({
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected' as SessionStatus,
      });
      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      const resumeBtn = Array.from(target.querySelectorAll('.action-link')).find(
        (b) => b.textContent?.includes('启动')
      ) as HTMLButtonElement;
      resumeBtn.click();
      await flushUi();

      expect(passedRestartRule?.session_id).toBe('sess-alpha');
      expect(target.textContent).toContain('隧道转发中');
    });

    it('handleAddPortForward honors native is_tunnel response rather than assuming optimistic tunnel', async () => {
      setupInvokeMock(async (cmd: string, args: any) => {
        if (cmd === 'list_port_forwards') return [];
        if (cmd === 'start_port_forward') {
          return {
            id: args.rule.id,
            description: args.rule.description,
            local_port: args.rule.local_port,
            remote_target: args.rule.remote_target,
            status: 'active',
            is_tunnel: false,
            session_id: args.rule.session_id,
          };
        }
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      mountTestHarness({
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected' as SessionStatus,
      });
      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      const addBtn = target.querySelector('.btn-sub-action') as HTMLButtonElement;
      addBtn.click();
      await flushUi();

      const form = target.querySelector('.add-port-form') as HTMLFormElement;
      form.dispatchEvent(new Event('submit'));
      await flushUi();

      expect(target.textContent).toContain('端口已预留（未转发）');
      expect(target.textContent).not.toContain('隧道转发中');
    });

    it('does not load port data when active tool tab is sftp or processes', async () => {
      let listPortsCalled = false;
      setupInvokeMock(async (cmd: string) => {
        if (cmd === 'list_port_forwards') {
          listPortsCalled = true;
          return [];
        }
        if (cmd === 'list_sftp_files') return [];
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      mountTestHarness();
      await flushUi();

      expect(listPortsCalled).toBe(false);
    });

    it('settles cleanly on unmount during in-flight port reload without error', async () => {
      const listDef = defer<any[]>();
      cleanupDeferreds.push(() => listDef.resolve([]));

      setupInvokeMock(async (cmd: string) => {
        if (cmd === 'list_port_forwards') return listDef.promise;
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      const harness = mountTestHarness();
      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      await unmount(harness);
      const idx = mountedInstances.indexOf(harness);
      if (idx !== -1) mountedInstances.splice(idx, 1);

      listDef.resolve([
        {
          id: 'pf-unmount-rule',
          description: 'Unmount Rule',
          local_port: 8080,
          remote_target: '127.0.0.1:8080',
          status: 'active',
          is_tunnel: false,
          session_id: '',
        },
      ]);
      await flushUi();

      expect(target.innerHTML).toBe('');
    });

    it('PF08: unconfirmed reconciliation after native settlement leaves visible warning, unusable mutations at handler and DOM levels, and recovers on retry', async () => {
      const backend = createAuthoritativeRegistry([
        {
          id: 'pf-unconfirm-r1',
          description: 'Unconfirmed Pause Rule',
          local_port: 8080,
          remote_target: '127.0.0.1:8080',
          status: 'active',
          is_tunnel: false,
          session_id: '',
        },
      ]);

      const pauseDef = defer<boolean>();
      const failReconcilDef = defer<any[]>({ expectRejection: true });
      let reconcilCalled = false;
      let mutatingCommandInvoked = false;

      cleanupDeferreds.push(() => {
        backend.applyPause('pf-unconfirm-r1');
        pauseDef.resolve(true);
        if (!failReconcilDef.isSettled()) {
          failReconcilDef.resolve([]);
        }
      });

      setupInvokeMock(async (cmd: string, args: any) => {
        if (cmd === 'list_port_forwards') {
          if (reconcilCalled) {
            return failReconcilDef.promise;
          }
          return backend.listHandler();
        }
        if (cmd === 'pause_port_forward') {
          if (mutatingCommandInvoked) {
            throw new Error('Mutating command invoked while snapshot unconfirmed');
          }
          return pauseDef.promise;
        }
        if (cmd === 'delete_port_forward' || cmd === 'start_port_forward') {
          mutatingCommandInvoked = true;
          throw new Error('Unexpected mutation command while unconfirmed');
        }
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      const harness = mountTestHarness({
        activeHostId: 'host-A',
        activeSessionId: 'sess-A',
        activeSessionStatus: 'connected' as SessionStatus,
      });
      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      const pauseBtn = Array.from(target.querySelectorAll('.action-link')).find(
        (b) => b.textContent?.includes('暂停')
      ) as HTMLButtonElement;
      expect(pauseBtn).not.toBeUndefined();
      expect(pauseBtn.disabled).toBe(false);

      // Trigger pause (deferred)
      pauseBtn.click();
      await flushUi();

      // Trigger context switch A -> B -> A while pause is in flight
      harness.updateSession('host-B', 'sess-B', 'connected');
      await flushUi();
      harness.updateSession('host-A', 'sess-A', 'connected');
      await flushUi();

      // Now set mock for reconciliation to fail
      reconcilCalled = true;

      // Native settlement applies to backend
      backend.applyPause('pf-unconfirm-r1');
      pauseDef.resolve(true);
      await flushUi();

      // Fresh reconciliation fetch rejects
      failReconcilDef.reject(new Error('网络连接中断'));
      await flushUi();

      // 1. Assert visible unconfirmed / retry state
      expect(target.textContent).toContain('未确认');
      expect(target.textContent).toContain('网络连接中断');

      // 2. Assert mutating controls are disabled at DOM level
      const pauseBtnUnconf = Array.from(target.querySelectorAll('.action-link')).find(
        (b) => b.textContent?.includes('暂停')
      ) as HTMLButtonElement;
      const delBtnUnconf = Array.from(target.querySelectorAll('.action-link.danger')).find(
        (b) => b.textContent?.includes('删除')
      ) as HTMLButtonElement;

      expect(pauseBtnUnconf.disabled).toBe(true);
      expect(delBtnUnconf.disabled).toBe(true);

      // 3. Dispatching synthetic events cannot bypass disabled buttons
      mutatingCommandInvoked = false;
      pauseBtnUnconf.click();
      pauseBtnUnconf.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
      delBtnUnconf.click();
      delBtnUnconf.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
      await flushUi();
      expect(mutatingCommandInvoked).toBe(false);

      // 4. Successful explicit retry restores exact registry state
      setupInvokeMock(async (cmd: string) => {
        if (cmd === 'list_port_forwards') return backend.listHandler();
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      const retryBtn = Array.from(target.querySelectorAll('button')).find(
        (b) => b.textContent?.includes('重试刷新')
      ) as HTMLButtonElement;
      expect(retryBtn).not.toBeUndefined();
      retryBtn.click();
      await flushUi();

      expect(target.textContent).toContain('已暂停');
      expect(target.textContent).not.toContain('网络连接中断');
      expect(pauseBtnUnconf.disabled).toBe(false);
    });

    it('PF08: unconfirmed reconciliation failure does not clear or overwrite existing newer independent action error', async () => {
      const backend = createAuthoritativeRegistry([
        {
          id: 'pf-indep-1',
          description: 'Independent Rule 1',
          local_port: 8081,
          remote_target: '127.0.0.1:8081',
          status: 'active',
          is_tunnel: false,
          session_id: '',
        },
        {
          id: 'pf-indep-2',
          description: 'Independent Rule 2',
          local_port: 8082,
          remote_target: '127.0.0.1:8082',
          status: 'active',
          is_tunnel: false,
          session_id: '',
        },
      ]);

      const pause1Def = defer<boolean>();
      const failReconcilDef = defer<any[]>({ expectRejection: true });
      let reconcilCalled = false;

      cleanupDeferreds.push(() => {
        backend.applyPause('pf-indep-1');
        pause1Def.resolve(true);
        if (!failReconcilDef.isSettled()) failReconcilDef.resolve([]);
      });

      setupInvokeMock(async (cmd: string, args: any) => {
        if (cmd === 'list_port_forwards') {
          if (reconcilCalled) return failReconcilDef.promise;
          return backend.listHandler();
        }
        if (cmd === 'pause_port_forward') {
          if (args.ruleId === 'pf-indep-1') return pause1Def.promise;
          return true;
        }
        if (cmd === 'delete_port_forward') {
          if (args.ruleId === 'pf-indep-2') {
            throw new Error('原生层拒绝删除独立规则2');
          }
          return true;
        }
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      const harness = mountTestHarness({
        activeHostId: 'host-A',
        activeSessionId: 'sess-A',
        activeSessionStatus: 'connected' as SessionStatus,
      });
      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      // Initiate pause on Rule 1
      const pause1Btn = Array.from(target.querySelectorAll('tr')).find((tr) =>
        tr.textContent?.includes('Independent Rule 1')
      )?.querySelector('.action-link') as HTMLButtonElement;
      pause1Btn.click();
      await flushUi();

      // Switch context A -> B -> A
      harness.updateSession('host-B', 'sess-B', 'connected');
      await flushUi();
      harness.updateSession('host-A', 'sess-A', 'connected');
      await flushUi();

      // Trigger failing delete on Rule 2 in current view
      const del2Btn = Array.from(target.querySelectorAll('tr')).find((tr) =>
        tr.textContent?.includes('Independent Rule 2')
      )?.querySelector('.action-link.danger') as HTMLButtonElement;
      del2Btn.click();
      await flushUi();

      expect(target.textContent).toContain('原生层拒绝删除独立规则2');

      // Now Rule 1 pause settles in backend, triggering reconciliation
      reconcilCalled = true;
      backend.applyPause('pf-indep-1');
      pause1Def.resolve(true);
      await flushUi();

      failReconcilDef.reject(new Error('同步服务故障'));
      await flushUi();

      // BOTH errors must be visible; sync failure not hidden, newer action error not overwritten
      expect(target.textContent).toContain('原生层拒绝删除独立规则2');
      expect(target.textContent).toContain('同步服务故障');
      expect(target.textContent).toContain('未确认');

      // Recover via retry
      setupInvokeMock(async (cmd: string) => {
        if (cmd === 'list_port_forwards') return backend.listHandler();
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      const retryBtn = Array.from(target.querySelectorAll('button')).find(
        (b) => b.textContent?.includes('重试刷新')
      ) as HTMLButtonElement;
      retryBtn.click();
      await flushUi();

      // Exact registry state restored, action error preserved
      expect(target.textContent).toContain('原生层拒绝删除独立规则2');
      expect(target.textContent).not.toContain('同步服务故障');
      expect(target.textContent).toContain('已暂停');
    });

    it('PF08: stale list rejection from previous context does not affect newer view, error, or confirmation', async () => {
      const staleFetchDef = defer<any[]>({ expectRejection: true });
      cleanupDeferreds.push(() => {
        if (!staleFetchDef.isSettled()) staleFetchDef.resolve([]);
      });

      let callCount = 0;
      setupInvokeMock(async (cmd: string) => {
        if (cmd === 'list_port_forwards') {
          callCount++;
          if (callCount === 1) return staleFetchDef.promise;
          return [
            {
              id: 'pf-epoch-rule',
              description: 'Epoch Rule',
              local_port: 8089,
              remote_target: '127.0.0.1:8089',
              status: 'active',
              is_tunnel: false,
              session_id: '',
            },
          ];
        }
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      const harness = mountTestHarness({
        activeHostId: 'host-A',
        activeSessionId: 'sess-A',
        activeSessionStatus: 'connected' as SessionStatus,
      });
      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      // Switch context to B, then back to A (new epoch)
      harness.updateSession('host-B', 'sess-B', 'connected');
      await flushUi();
      harness.updateSession('host-A', 'sess-A', 'connected');
      await flushUi();

      expect(target.textContent).toContain('Epoch Rule');

      // Now stale fetch from epoch 1 rejects
      staleFetchDef.reject(new Error('旧请求超时中断'));
      await flushUi();

      expect(target.textContent).not.toContain('旧请求超时中断');
      expect(target.textContent).toContain('Epoch Rule');
      expect(target.textContent).not.toContain('未确认');
    });

    it('PF09: real same-origin resume delete -> deferred start -> refresh intermediate [] -> successful start leaves tunnel visible with exact owner and status', async () => {
      const backend = createAuthoritativeRegistry([
        {
          id: 'pf-restart-interleave',
          description: 'Interleaved Restart Tunnel',
          local_port: 8095,
          remote_target: '127.0.0.1:8095',
          status: 'paused',
          is_tunnel: true,
          session_id: 'sess-alpha',
        },
      ]);

      let deleteCount = 0;
      let startCount = 0;
      let listCount = 0;
      const startDef = defer<any>();
      const intermediateListDef = defer<any[]>();

      cleanupDeferreds.push(() => {
        if (!startDef.isSettled()) {
          startDef.resolve(
            backend.applyStart({
              id: 'pf-restart-interleave',
              description: 'Interleaved Restart Tunnel',
              local_port: 8095,
              remote_target: '127.0.0.1:8095',
              session_id: 'sess-alpha',
            })
          );
        }
        if (!intermediateListDef.isSettled()) intermediateListDef.resolve([]);
      });

      setupInvokeMock(async (cmd: string, args: any) => {
        if (cmd === 'list_port_forwards') {
          listCount++;
          if (listCount === 1) return backend.getRules();
          if (listCount === 2) return intermediateListDef.promise;
          return backend.listHandler();
        }
        if (cmd === 'delete_port_forward') {
          deleteCount++;
          backend.applyDelete(args.ruleId);
          return true;
        }
        if (cmd === 'start_port_forward') {
          startCount++;
          return startDef.promise;
        }
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      mountTestHarness({
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected' as SessionStatus,
      });
      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      expect(listCount).toBe(1);
      expect(target.textContent).toContain('Interleaved Restart Tunnel');
      expect(target.textContent).toContain('已暂停');

      // Click resume: delete succeeds, start is deferred
      const resumeBtn = Array.from(target.querySelectorAll('.action-link')).find(
        (b) => b.textContent?.includes('启动')
      ) as HTMLButtonElement;
      resumeBtn.click();
      await flushUi();

      expect(deleteCount).toBe(1);
      expect(startCount).toBe(1);

      // Intermediate refresh click while start is pending
      const refreshBtn = target.querySelector('.btn-refresh-mini') as HTMLButtonElement;
      refreshBtn.click();
      await flushUi();

      expect(listCount).toBe(2);

      // Resolve intermediate list with backend registry (which has 0 rules after delete)
      intermediateListDef.resolve(backend.getRules());
      await flushUi();

      // Rule is absent in intermediate snapshot
      expect(target.textContent).not.toContain('Interleaved Restart Tunnel');

      // Now native start succeeds
      const restarted = backend.applyStart({
        id: 'pf-restart-interleave',
        description: 'Interleaved Restart Tunnel',
        local_port: 8095,
        remote_target: '127.0.0.1:8095',
        session_id: 'sess-alpha',
      });
      startDef.resolve(restarted);
      await flushUi();

      // Recreated owner/status row must be visible and authoritative
      expect(target.textContent).toContain('Interleaved Restart Tunnel');
      expect(target.textContent).toContain('8095');
      expect(target.textContent).toContain('隧道转发中');
      expect(target.textContent).toContain('当前会话');

      // Exactly 1 delete and 1 start
      expect(deleteCount).toBe(1);
      expect(startCount).toBe(1);
    });

    it('PF09: restart failure after delete truthfully reports error without resurrecting deleted rule', async () => {
      const backend = createAuthoritativeRegistry([
        {
          id: 'pf-restart-fail',
          description: 'Failed Restart Tunnel',
          local_port: 8096,
          remote_target: '127.0.0.1:8096',
          status: 'paused',
          is_tunnel: true,
          session_id: 'sess-alpha',
        },
      ]);

      const startDef = defer<any>({ expectRejection: true });
      cleanupDeferreds.push(() => {
        if (!startDef.isSettled()) startDef.reject(new Error('端口占用'));
      });

      setupInvokeMock(async (cmd: string, args: any) => {
        if (cmd === 'list_port_forwards') return backend.listHandler();
        if (cmd === 'delete_port_forward') {
          backend.applyDelete(args.ruleId);
          return true;
        }
        if (cmd === 'start_port_forward') {
          return startDef.promise;
        }
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      mountTestHarness({
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected' as SessionStatus,
      });
      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      const resumeBtn = Array.from(target.querySelectorAll('.action-link')).find(
        (b) => b.textContent?.includes('启动')
      ) as HTMLButtonElement;
      resumeBtn.click();
      await flushUi();

      startDef.reject(new Error('端口 8096 已被占用'));
      await flushUi();

      expect(target.textContent).toContain('恢复启动失败');
      expect(target.textContent).toContain('8096');
      expect(target.textContent).not.toContain('隧道转发中');
      expect(target.textContent).not.toContain('已暂停');
    });

    it('PF09: older context-stale successful mutation and newer same-origin mutation coalesce to include both native effects in final view', async () => {
      const backend = createAuthoritativeRegistry([
        {
          id: 'pf-both-1',
          description: 'Both Effects Rule 1',
          local_port: 8097,
          remote_target: '127.0.0.1:8097',
          status: 'active',
          is_tunnel: false,
          session_id: '',
        },
        {
          id: 'pf-both-2',
          description: 'Both Effects Rule 2',
          local_port: 8098,
          remote_target: '127.0.0.1:8098',
          status: 'active',
          is_tunnel: false,
          session_id: '',
        },
      ]);

      const pause1Def = defer<boolean>();
      const delayedListDef = defer<any[]>();
      let delayedListConsumed = false;

      cleanupDeferreds.push(() => {
        backend.applyPause('pf-both-1');
        pause1Def.resolve(true);
        if (!delayedListDef.isSettled()) delayedListDef.resolve(backend.getRules());
      });

      setupInvokeMock(async (cmd: string, args: any) => {
        if (cmd === 'list_port_forwards') {
          if (delayedListConsumed) {
            return backend.listHandler();
          }
          if (pause1Def.isSettled()) {
            delayedListConsumed = true;
            return delayedListDef.promise;
          }
          return backend.listHandler();
        }
        if (cmd === 'pause_port_forward') {
          if (args.ruleId === 'pf-both-1') return pause1Def.promise;
          return true;
        }
        if (cmd === 'delete_port_forward') {
          backend.applyDelete(args.ruleId);
          return true;
        }
        throw new Error(`Unhandled mock command: ${cmd}`);
      });

      const harness = mountTestHarness({
        activeHostId: 'host-A',
        activeSessionId: 'sess-A',
        activeSessionStatus: 'connected' as SessionStatus,
      });
      await flushUi();

      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
      portsTab.click();
      await flushUi();

      // 1. Pause Rule 1
      const pause1Btn = Array.from(target.querySelectorAll('tr')).find((tr) =>
        tr.textContent?.includes('Both Effects Rule 1')
      )?.querySelector('.action-link') as HTMLButtonElement;
      pause1Btn.click();
      await flushUi();

      // 2. Switch context A -> B -> A
      harness.updateSession('host-B', 'sess-B', 'connected');
      await flushUi();
      harness.updateSession('host-A', 'sess-A', 'connected');
      await flushUi();

      // 3. Settle Rule 1 pause in backend, scheduling delayed reconciliation
      backend.applyPause('pf-both-1');
      pause1Def.resolve(true);
      await flushUi();

      // 4. Before delayed read settles: in current view, user deletes Rule 2!
      const del2Btn = Array.from(target.querySelectorAll('tr')).find((tr) =>
        tr.textContent?.includes('Both Effects Rule 2')
      )?.querySelector('.action-link.danger') as HTMLButtonElement;
      del2Btn.click();
      await flushUi();

      // 5. Now delayed read settles with stale snapshot (Rule 2 was still active when that read began)
      delayedListDef.resolve([
        {
          id: 'pf-both-1',
          description: 'Both Effects Rule 1',
          local_port: 8097,
          remote_target: '127.0.0.1:8097',
          status: 'paused',
          is_tunnel: false,
          session_id: '',
        },
        {
          id: 'pf-both-2',
          description: 'Both Effects Rule 2',
          local_port: 8098,
          remote_target: '127.0.0.1:8098',
          status: 'active',
          is_tunnel: false,
          session_id: '',
        },
      ]);
      await flushUi();

      // 6. Assert final view includes BOTH native effects:
      // Rule 1 is paused, Rule 2 is removed, not resurrected
      expect(target.textContent).toContain('Both Effects Rule 1');
      expect(target.textContent).toContain('已暂停');
      expect(target.textContent).not.toContain('Both Effects Rule 2');
    });
  });
});
