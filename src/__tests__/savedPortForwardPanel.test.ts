import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick, flushSync } from 'svelte';
import SavedPortForwardPanelHarness from './fixtures/SavedPortForwardPanelHarness.svelte';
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

describe('Saved Port Forward Panel & SftpPanel Integration Regressions', () => {
  let target: HTMLElement;
  const mountedInstances: any[] = [];
  const cleanupDeferreds: Array<() => void> = [];
  let originalTauriDescriptor: PropertyDescriptor | undefined;

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
    invokeMock.mockReset();
    originalTauriDescriptor = Object.getOwnPropertyDescriptor(window, '__TAURI_INTERNALS__');
    (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {
      invoke: invokeMock,
    };
  });

  afterEach(async () => {
    let firstError: unknown = null;
    const recordError = (err: unknown) => {
      if (!firstError) firstError = err;
    };

    try {
      // 1. Observe all tracked promises BEFORE invoking cleanup resolvers/rejectors
      const activeDeferreds = [...trackedDeferreds];
      trackedDeferreds.length = 0;
      const settlementPromise = Promise.allSettled(activeDeferreds.map((d) => d.promise));

      // 2. Attempt unmount once for every tracked component; accumulate unexpected errors
      const instances = [...mountedInstances];
      mountedInstances.length = 0;
      for (const instance of instances) {
        try {
          await unmount(instance);
        } catch (err) {
          console.error('Teardown unmount error:', err);
          recordError(err);
        }
      }

      // 3. Settle controlled deferred mocks
      const cleanups = [...cleanupDeferreds];
      cleanupDeferreds.length = 0;
      for (const fn of cleanups) {
        try {
          fn();
        } catch (err) {
          recordError(err);
        }
      }

      // 4. If a cleanup callback failed and leaves a controlled test promise unsettled, explicitly settle it as an OBSERVED cleanup failure
      for (const entry of activeDeferreds) {
        if (!entry.isSettled()) {
          try {
            if (entry.isExpectedRejection()) {
              entry.reject(new Error('Teardown expected rejection'));
            } else {
              const forcedErr = new Error('Teardown observed cleanup failure: unsettled controlled promise');
              recordError(forcedErr);
              entry.reject(forcedErr);
            }
          } catch {}
        }
      }

      // 5. Await actual settlement + Svelte ticks
      try {
        const settlements = await settlementPromise;
        for (let i = 0; i < settlements.length; i++) {
          const settlement = settlements[i];
          const entry = activeDeferreds[i];
          if (settlement && entry && settlement.status === 'rejected') {
            if (!entry.isExpectedRejection()) {
              const reason = settlement.reason;
              recordError(
                new Error(
                  `Unexpected unhandled deferred rejection in teardown: ${
                    reason instanceof Error ? reason.stack || reason.message : String(reason)
                  }`
                )
              );
            }
          }
        }
        await tick();
        await flushUi(4);
      } catch (err) {
        recordError(err);
      }
    } finally {
      // RESTORE FIRST: descriptor, mocks and owned DOM even when cleanup fails
      try {
        if (target && target.parentNode) {
          target.parentNode.removeChild(target);
        }
        document.body.innerHTML = '';
      } catch (err) {
        recordError(err);
      }

      try {
        if (originalTauriDescriptor) {
          Object.defineProperty(window, '__TAURI_INTERNALS__', originalTauriDescriptor);
        } else {
          delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
        }
      } catch (err) {
        recordError(err);
      }

      try {
        invokeMock.mockReset();
      } catch (err) {
        recordError(err);
      }

      // Then throw aggregate / first failure
      if (firstError) {
        throw firstError;
      }
    }
  });

  function mountHarness(props: {
    activeHostId?: string;
    activeHostName?: string;
    activeSessionId?: string;
    activeSessionStatus?: SessionStatus;
    activeSessionGeneration?: number;
    mountSftpPanel?: boolean;
    onConfirmedSavedIds?: (ids: string[]) => void;
    onMutationSettled?: () => void;
  } = {}) {
    const harness = mount(SavedPortForwardPanelHarness, {
      target,
      props: {
        activeHostId: 'host-alpha',
        activeHostName: 'Alpha Server',
        activeSessionId: 'sess-100',
        activeSessionStatus: 'connected' as SessionStatus,
        activeSessionGeneration: 1,
        ...props,
      },
    });
    mountedInstances.push(harness);
    return harness;
  }

  it('1. create + save without start: saves configuration only and never auto-starts sockets', async () => {
    let savedList: any[] = [];
    invokeMock.mockImplementation(async (cmd: string, args?: any) => {
      if (cmd === 'list_saved_port_forwards') {
        return {
          rules: savedList,
          is_ready: true,
          load_error: null,
          last_updated_at_utc: 1700000000,
        };
      }
      if (cmd === 'save_port_forward_definition') {
        const def = args.definition;
        const newRule = {
          definition: {
            id: 'pf-saved-new',
            owner: def.owner,
            forward_type: 'local',
            local_port: def.local_port,
            remote_target: def.remote_target,
            description: def.description,
          },
          runtime: null,
          owner_available: true,
          host_name: 'Alpha Server',
        };
        savedList = [newRule];
        return newRule.definition;
      }
      throw new Error(`Unhandled mock command: ${cmd}`);
    });

    mountHarness();
    await flushUi(6);

    // Click '+ 保存转发配置'
    const addBtn = target.querySelector('.btn-add-saved') as HTMLButtonElement;
    expect(addBtn).not.toBeNull();
    addBtn.click();
    await flushUi(4);

    // Form is displayed
    const form = target.querySelector('.saved-add-form') as HTMLFormElement;
    expect(form).not.toBeNull();

    // Fill form
    const portInput = form.querySelector('input[type="number"]') as HTMLInputElement;
    portInput.value = '8090';
    portInput.dispatchEvent(new Event('input'));

    const targetInput = form.querySelectorAll('input[type="text"]')[0] as HTMLInputElement;
    targetInput.value = '127.0.0.1:8090';
    targetInput.dispatchEvent(new Event('input'));

    const descInput = form.querySelectorAll('input[type="text"]')[1] as HTMLInputElement;
    descInput.value = 'New Saved Web Forward';
    descInput.dispatchEvent(new Event('input'));

    // Submit form
    const submitBtn = form.querySelector('.btn-submit-saved') as HTMLButtonElement;
    expect(submitBtn.disabled).toBe(false);
    submitBtn.click();
    await flushUi(6);

    // Verified save was called with configuration ONLY
    expect(invokeMock).toHaveBeenCalledWith('save_port_forward_definition', {
      definition: {
        id: '',
        owner: { kind: 'host', host_id: 'host-alpha' },
        forward_type: 'local',
        local_port: 8090,
        remote_target: '127.0.0.1:8090',
        description: 'New Saved Web Forward',
      },
    });

    // Start was NEVER invoked!
    expect(invokeMock).not.toHaveBeenCalledWith('start_saved_port_forward', expect.anything());

    // Row appears in table as not started
    const rowState = target.querySelector('[data-testid="saved-pf-state-pf-saved-new"]');
    expect(rowState?.textContent).toContain('未启动 (已保存)');
  });

  it('2. reload after remount with saved rows: restores configurations but never auto-starts listeners', async () => {
    const existingRule = {
      definition: {
        id: 'pf-persisted-1',
        owner: { kind: 'host', host_id: 'host-alpha' },
        forward_type: 'local',
        local_port: 9000,
        remote_target: '127.0.0.1:9000',
        description: 'Persisted Config',
      },
      runtime: null,
      owner_available: true,
      host_name: 'Alpha Server',
    };

    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'list_saved_port_forwards') {
        return {
          rules: [existingRule],
          is_ready: true,
          load_error: null,
          last_updated_at_utc: 1700000000,
        };
      }
      throw new Error(`Unhandled command: ${cmd}`);
    });

    // Mount 1
    const h1 = mountHarness();
    await flushUi(6);

    expect(target.querySelector('[data-testid="saved-pf-state-pf-persisted-1"]')?.textContent).toContain(
      '未启动 (已保存)'
    );

    // Unmount
    await unmount(h1);
    const idx = mountedInstances.indexOf(h1);
    if (idx >= 0) mountedInstances.splice(idx, 1);
    await flushUi(4);

    // Mount 2 (client restart / navigation return simulation)
    mountHarness();
    await flushUi(6);

    expect(target.querySelector('[data-testid="saved-pf-state-pf-persisted-1"]')?.textContent).toContain(
      '未启动 (已保存)'
    );

    // Neither start_saved_port_forward nor legacy start was called
    expect(invokeMock).not.toHaveBeenCalledWith('start_saved_port_forward', expect.anything());
    expect(invokeMock).not.toHaveBeenCalledWith('start_port_forward', expect.anything());
  });

  it('3. explicit owner / no silent fallback: no active host disables Host radio and requires explicit choice', async () => {
    invokeMock.mockResolvedValue({
      rules: [],
      is_ready: true,
      load_error: null,
      last_updated_at_utc: null,
    });

    mountHarness({ activeHostId: undefined, activeHostName: undefined });
    await flushUi(6);

    const addBtn = target.querySelector('.btn-add-saved') as HTMLButtonElement;
    addBtn.click();
    await flushUi(4);

    const hostRadio = target.querySelector('input[type="radio"][value="host"]') as HTMLInputElement;
    const resRadio = target.querySelector('input[type="radio"][value="reservation"]') as HTMLInputElement;
    const submitBtn = target.querySelector('.btn-submit-saved') as HTMLButtonElement;

    // Host radio is disabled because activeHostId is absent
    expect(hostRadio.disabled).toBe(true);
    // Reservation is NOT automatically selected
    expect(resRadio.checked).toBe(false);
    // Submit is disabled until owner is deliberately chosen
    expect(submitBtn.disabled).toBe(true);

    // User explicitly selects reservation
    resRadio.click();
    await flushUi(4);

    expect(resRadio.checked).toBe(true);
    expect(submitBtn.disabled).toBe(false);
  });

  it('4. correct host start vs wrong/stale/unknown/missing generation refusal', async () => {
    const hostRule = {
      definition: {
        id: 'pf-host-rule',
        owner: { kind: 'host', host_id: 'host-alpha' },
        forward_type: 'local',
        local_port: 8080,
        remote_target: '127.0.0.1:80',
        description: 'Host Rule',
      },
      runtime: null,
      owner_available: true,
      host_name: 'Alpha Server',
    };

    invokeMock.mockImplementation(async (cmd: string, args?: any) => {
      if (cmd === 'list_saved_port_forwards') {
        return {
          rules: [hostRule],
          is_ready: true,
          load_error: null,
          last_updated_at_utc: 1700000000,
        };
      }
      if (cmd === 'start_saved_port_forward') {
        return {
          id: 'pf-host-rule',
          forward_type: 'local',
          local_port: 8080,
          remote_target: '127.0.0.1:80',
          description: 'Host Rule',
          status: 'active',
          error_message: null,
          session_id: args.req.session_id,
          session_generation: args.req.session_generation,
          is_tunnel: true,
          active_connections: 0,
          total_connections: 0,
          bytes_sent: 0,
          bytes_received: 0,
        };
      }
      throw new Error(`Unhandled: ${cmd}`);
    });

    const harness = mountHarness({
      activeHostId: 'host-alpha',
      activeSessionId: 'sess-alpha',
      activeSessionStatus: 'connected',
      activeSessionGeneration: 5,
    });
    await flushUi(6);

    const startBtn = target.querySelector('.saved-action-start') as HTMLButtonElement;
    expect(startBtn.disabled).toBe(false);

    // Switch generation to 0 (invalid)
    harness.setSessionGeneration(0);
    await flushUi(4);
    expect(startBtn.disabled).toBe(true);
    expect(startBtn.title).toContain('会话代次无效');

    // Switch session status to disconnected
    harness.setSessionGeneration(5);
    harness.setSessionStatus('disconnected');
    await flushUi(4);
    expect(startBtn.disabled).toBe(true);
    expect(startBtn.title).toContain('未建立有效 SSH 连接');

    // Switch host to another host
    harness.updateSession('host-beta', 'Beta Server', 'sess-beta', 'connected', 1);
    await flushUi(4);
    expect(startBtn.disabled).toBe(true);
    expect(startBtn.title).toContain('仅可在所属主机启动');

    // Restore correct host context
    harness.updateSession('host-alpha', 'Alpha Server', 'sess-alpha', 'connected', 7);
    await flushUi(4);
    expect(startBtn.disabled).toBe(false);

    // Click Start captures exact context
    startBtn.click();
    await flushUi(6);

    expect(invokeMock).toHaveBeenCalledWith('start_saved_port_forward', {
      req: {
        rule_id: 'pf-host-rule',
        session_id: 'sess-alpha',
        session_generation: 7,
      },
    });
  });

  it('5. reservation remains reservation: start sends null context and updates state', async () => {
    const resRule = {
      definition: {
        id: 'pf-res-rule',
        owner: { kind: 'reservation' },
        forward_type: 'local',
        local_port: 9001,
        remote_target: '127.0.0.1:9001',
        description: 'Local Reservation',
      },
      runtime: null,
      owner_available: true,
      host_name: null,
    };

    let isRunning = false;
    invokeMock.mockImplementation(async (cmd: string, args?: any) => {
      if (cmd === 'list_saved_port_forwards') {
        return {
          rules: [
            {
              ...resRule,
              runtime: isRunning
                ? {
                    id: 'pf-res-rule',
                    forward_type: 'local',
                    local_port: 9001,
                    remote_target: '127.0.0.1:9001',
                    description: 'Local Reservation',
                    status: 'active',
                    error_message: null,
                    session_id: '',
                    session_generation: 0,
                    is_tunnel: false,
                    active_connections: 0,
                    total_connections: 0,
                    bytes_sent: 0,
                    bytes_received: 0,
                  }
                : null,
            },
          ],
          is_ready: true,
          load_error: null,
          last_updated_at_utc: 1700000000,
        };
      }
      if (cmd === 'start_saved_port_forward') {
        isRunning = true;
        return {
          id: 'pf-res-rule',
          forward_type: 'local',
          local_port: 9001,
          remote_target: '127.0.0.1:9001',
          description: 'Local Reservation',
          status: 'active',
          error_message: null,
          session_id: '',
          session_generation: 0,
          is_tunnel: false,
          active_connections: 0,
          total_connections: 0,
          bytes_sent: 0,
          bytes_received: 0,
        };
      }
      throw new Error(`Unhandled: ${cmd}`);
    });

    mountHarness();
    await flushUi(6);

    const startBtn = target.querySelector('.saved-action-start') as HTMLButtonElement;
    expect(startBtn.disabled).toBe(false);

    startBtn.click();
    await flushUi(6);

    expect(invokeMock).toHaveBeenCalledWith('start_saved_port_forward', {
      req: {
        rule_id: 'pf-res-rule',
        session_id: null,
        session_generation: null,
      },
    });

    const statusTag = target.querySelector('[data-testid="saved-pf-state-pf-res-rule"]');
    expect(statusTag?.textContent).toContain('端口已预留（未转发）');
  });

  it('6. stop retains config: stop button releases runtime while keeping definition in table', async () => {
    let hasRuntime = true;
    invokeMock.mockImplementation(async (cmd: string, args?: any) => {
      if (cmd === 'list_saved_port_forwards') {
        return {
          rules: [
            {
              definition: {
                id: 'pf-stop-demo',
                owner: { kind: 'reservation' },
                forward_type: 'local',
                local_port: 9002,
                remote_target: '127.0.0.1:9002',
                description: 'Stop Rule',
              },
              runtime: hasRuntime
                ? {
                    id: 'pf-stop-demo',
                    forward_type: 'local',
                    local_port: 9002,
                    remote_target: '127.0.0.1:9002',
                    description: 'Stop Rule',
                    status: 'active',
                    error_message: null,
                    session_id: '',
                    session_generation: 0,
                    is_tunnel: false,
                    active_connections: 0,
                    total_connections: 0,
                    bytes_sent: 0,
                    bytes_received: 0,
                  }
                : null,
              owner_available: true,
              host_name: null,
            },
          ],
          is_ready: true,
          load_error: null,
          last_updated_at_utc: 1700000000,
        };
      }
      if (cmd === 'stop_saved_port_forward') {
        hasRuntime = false;
        return true;
      }
      throw new Error(`Unhandled: ${cmd}`);
    });

    mountHarness();
    await flushUi(6);

    const stopBtn = target.querySelector('.saved-action-stop') as HTMLButtonElement;
    expect(stopBtn).not.toBeNull();
    stopBtn.click();
    await flushUi(6);

    expect(invokeMock).toHaveBeenCalledWith('stop_saved_port_forward', {
      ruleId: 'pf-stop-demo',
    });

    // Definition retained, status is not started
    const statusTag = target.querySelector('[data-testid="saved-pf-state-pf-stop-demo"]');
    expect(statusTag?.textContent).toContain('未启动 (已保存)');
  });

  it('7. failed delete retains definition but shows refreshed stopped status if runtime was stopped', async () => {
    let runtimeActive = true;
    invokeMock.mockImplementation(async (cmd: string, args?: any) => {
      if (cmd === 'list_saved_port_forwards') {
        return {
          rules: [
            {
              definition: {
                id: 'pf-del-fail',
                owner: { kind: 'reservation' },
                forward_type: 'local',
                local_port: 9003,
                remote_target: '127.0.0.1:9003',
                description: 'Failed Delete Rule',
              },
              runtime: runtimeActive
                ? {
                    id: 'pf-del-fail',
                    forward_type: 'local',
                    local_port: 9003,
                    remote_target: '127.0.0.1:9003',
                    description: 'Failed Delete Rule',
                    status: 'active',
                    error_message: null,
                    session_id: '',
                    session_generation: 0,
                    is_tunnel: false,
                    active_connections: 0,
                    total_connections: 0,
                    bytes_sent: 0,
                    bytes_received: 0,
                  }
                : null,
              owner_available: true,
              host_name: null,
            },
          ],
          is_ready: true,
          load_error: null,
          last_updated_at_utc: 1700000000,
        };
      }
      if (cmd === 'delete_saved_port_forward') {
        // Runtime was stopped first by native coordinator, but store.remove failed
        runtimeActive = false;
        throw new Error('磁盘重命名冲突: 无法删除配置文件');
      }
      throw new Error(`Unhandled: ${cmd}`);
    });

    mountHarness();
    await flushUi(6);

    const delBtn = target.querySelector('.saved-action-delete') as HTMLButtonElement;
    delBtn.click();
    await flushUi(6);

    // Error banner is displayed
    const alertBox = target.querySelector('.saved-status-box.error');
    expect(alertBox?.textContent).toContain('无法删除配置文件');

    // Definition is still in the table!
    const rowState = target.querySelector('[data-testid="saved-pf-state-pf-del-fail"]');
    expect(rowState?.textContent).toContain('未启动 (已保存)');
  });

  it('8. corrupt/read/retry state retains last-known readonly rows and provides retry', async () => {
    let callCount = 0;
    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'list_saved_port_forwards') {
        callCount++;
        if (callCount === 1) {
          return {
            rules: [
              {
                definition: {
                  id: 'pf-last-known',
                  owner: { kind: 'reservation' },
                  forward_type: 'local',
                  local_port: 9004,
                  remote_target: '127.0.0.1:9004',
                  description: 'Last Known Rule',
                },
                runtime: null,
                owner_available: true,
                host_name: null,
              },
            ],
            is_ready: true,
            load_error: null,
            last_updated_at_utc: 1700000000,
          };
        } else {
          return {
            rules: [
              {
                definition: {
                  id: 'pf-last-known',
                  owner: { kind: 'reservation' },
                  forward_type: 'local',
                  local_port: 9004,
                  remote_target: '127.0.0.1:9004',
                  description: 'Last Known Rule',
                },
                runtime: null,
                owner_available: true,
                host_name: null,
              },
            ],
            is_ready: false,
            load_error: '配置文件校验和错误',
            last_updated_at_utc: 1700000000,
          };
        }
      }
      if (cmd === 'reload_saved_port_forwards') {
        return {
          rules: [
            {
              definition: {
                id: 'pf-last-known',
                owner: { kind: 'reservation' },
                forward_type: 'local',
                local_port: 9004,
                remote_target: '127.0.0.1:9004',
                description: 'Last Known Rule',
              },
              runtime: null,
              owner_available: true,
              host_name: null,
            },
          ],
          is_ready: true,
          load_error: null,
          last_updated_at_utc: 1700000001,
        };
      }
      throw new Error(`Unhandled: ${cmd}`);
    });

    mountHarness();
    await flushUi(6);

    expect(target.querySelector('[data-testid="saved-pf-state-pf-last-known"]')).not.toBeNull();

    // Trigger refresh which returns corrupt / not ready
    const refreshBtn = target.querySelector('.btn-saved-refresh') as HTMLButtonElement;
    refreshBtn.click();
    await flushUi(6);

    // Warning banner shows store error
    const warnBox = target.querySelector('.saved-status-box.warning');
    expect(warnBox?.textContent).toContain('配置文件校验和错误');

    // Last known rows are STILL retained in table!
    expect(target.querySelector('[data-testid="saved-pf-state-pf-last-known"]')).not.toBeNull();

    // Click retry from disk
    const retryBtn = warnBox?.querySelector('button') as HTMLButtonElement;
    expect(retryBtn).not.toBeNull();
    retryBtn.click();
    await flushUi(6);

    expect(invokeMock).toHaveBeenCalledWith('reload_saved_port_forwards');
    // Error banner is gone
    expect(target.querySelector('.saved-status-box.warning')).toBeNull();
  });

  it('9. orphan row: host deleted displays warning and disables Start but allows Stop/Delete', async () => {
    invokeMock.mockResolvedValue({
      rules: [
        {
          definition: {
            id: 'pf-orphan-1',
            owner: { kind: 'host', host_id: 'deleted-host' },
            forward_type: 'local',
            local_port: 7000,
            remote_target: '127.0.0.1:7000',
            description: 'Orphan Forward',
          },
          runtime: null,
          owner_available: false,
          host_name: null,
        },
      ],
      is_ready: true,
      load_error: null,
      last_updated_at_utc: 1700000000,
    });

    mountHarness({ activeHostId: 'some-other-host' });
    await flushUi(6);

    // Orphan indicator present
    expect(target.querySelector('.badge-owner.session')?.textContent).toContain('(不可用)');

    // Start button is disabled
    const startBtn = target.querySelector('.saved-action-start') as HTMLButtonElement;
    expect(startBtn.disabled).toBe(true);
    expect(startBtn.title).toContain('所属主机不可用');

    // Delete button remains active
    const delBtn = target.querySelector('.saved-action-delete') as HTMLButtonElement;
    expect(delBtn.disabled).toBe(false);
  });

  it('10. list / mutation ordering: older pending read does not overwrite newer confirmed mutation', async () => {
    const slowSaveDeferred = defer<any>();
    const slowListDeferred = defer<any>();

    const savedRuleDef = {
      id: 'pf-newer-save',
      owner: { kind: 'reservation' as const },
      forward_type: 'local',
      local_port: 8081,
      remote_target: '127.0.0.1:3000',
      description: 'API 后端服务代理',
    };

    cleanupDeferreds.push(() => {
      if (!slowSaveDeferred.isSettled()) {
        slowSaveDeferred.resolve(savedRuleDef);
      }
      if (!slowListDeferred.isSettled()) {
        slowListDeferred.resolve({
          rules: [],
          is_ready: true,
          load_error: null,
          last_updated_at_utc: 100,
        });
      }
    });

    let listInvocations = 0;
    invokeMock.mockImplementation(async (cmd: string, args?: any) => {
      if (cmd === 'list_saved_port_forwards') {
        listInvocations++;
        if (listInvocations === 1) {
          // 1. Initial load resolves immediately with empty confirmed snapshot
          return {
            rules: [],
            is_ready: true,
            load_error: null,
            last_updated_at_utc: 50,
          };
        }
        if (listInvocations === 2) {
          // 2. Slow refresh triggered while save is in flight
          return slowListDeferred.promise;
        }
        // 3. Post-mutation reconciliation reload returns the newer saved rule
        return {
          rules: [
            {
              definition: savedRuleDef,
              runtime: null,
              owner_available: true,
              host_name: null,
            },
          ],
          is_ready: true,
          load_error: null,
          last_updated_at_utc: 200,
        };
      }
      if (cmd === 'save_port_forward_definition') {
        return slowSaveDeferred.promise;
      }
      throw new Error(`Unhandled: ${cmd}`);
    });

    mountHarness();
    await flushUi(6);
    expect(listInvocations).toBe(1);

    // Initial snapshot is confirmed. Open create form:
    const addBtn = target.querySelector('.btn-add-saved') as HTMLButtonElement;
    expect(addBtn.disabled).toBe(false);
    addBtn.click();
    await flushUi(4);

    const resRadio = target.querySelector('input[type="radio"][value="reservation"]') as HTMLInputElement;
    expect(resRadio).not.toBeNull();
    resRadio.click();
    await flushUi(4);

    // Start deferred save:
    const submitBtn = target.querySelector('.btn-submit-saved') as HTMLButtonElement;
    expect(submitBtn.disabled).toBe(false);
    submitBtn.click();
    await flushUi(2);

    // Verify exact native call dispatched:
    expect(invokeMock).toHaveBeenCalledWith('save_port_forward_definition', {
      definition: {
        id: '',
        owner: { kind: 'reservation' },
        forward_type: 'local',
        local_port: 8081,
        remote_target: '127.0.0.1:3000',
        description: 'API 后端服务代理',
      },
    });

    // While save is in flight, explicitly trigger a refresh (call 2):
    const refreshBtn = target.querySelector('.btn-saved-refresh') as HTMLButtonElement;
    refreshBtn.click();
    await flushUi(2);
    expect(listInvocations).toBe(2);

    // Resolve save with a FULL response matching the submitted payload:
    slowSaveDeferred.resolve(savedRuleDef);
    await flushUi(6);

    // Fresh reconciliation read (call 3) returned the actual saved rule
    expect(listInvocations).toBe(3);
    const ruleStateEl = target.querySelector('[data-testid="saved-pf-state-pf-newer-save"]');
    expect(ruleStateEl).not.toBeNull();
    expect(ruleStateEl?.textContent).toContain('未启动');

    // Now resolve the older slow list reply (call 2) last:
    slowListDeferred.resolve({
      rules: [],
      is_ready: true,
      load_error: null,
      last_updated_at_utc: 75,
    });
    await flushUi(6);

    // The newer saved rule MUST NOT be overwritten by the old empty list!
    const ruleStateElAfterOldRead = target.querySelector('[data-testid="saved-pf-state-pf-newer-save"]');
    expect(ruleStateElAfterOldRead).not.toBeNull();
    expect(ruleStateElAfterOldRead?.textContent).toContain('未启动');
  });

  it('11. unmount while actions/reads pending terminates cleanly without unhandled rejection', async () => {
    const slowActionDeferred = defer({ expectRejection: false });
    cleanupDeferreds.push(() => {
      if (!slowActionDeferred.isSettled()) {
        slowActionDeferred.resolve(true);
      }
    });

    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'list_saved_port_forwards') {
        return {
          rules: [
            {
              definition: {
                id: 'pf-unmount-test',
                owner: { kind: 'reservation' },
                forward_type: 'local',
                local_port: 8888,
                remote_target: '127.0.0.1:8888',
                description: 'Unmount Test',
              },
              runtime: null,
              owner_available: true,
              host_name: null,
            },
          ],
          is_ready: true,
          load_error: null,
          last_updated_at_utc: 1700000000,
        };
      }
      if (cmd === 'delete_saved_port_forward') {
        return slowActionDeferred.promise;
      }
      throw new Error(`Unhandled: ${cmd}`);
    });

    const harness = mountHarness();
    await flushUi(6);

    const delBtn = target.querySelector('.saved-action-delete') as HTMLButtonElement;
    delBtn.click();
    await flushUi(2);

    // Unmount harness while action is pending
    await unmount(harness);
    const idx = mountedInstances.indexOf(harness);
    if (idx >= 0) mountedInstances.splice(idx, 1);

    // Resolve after unmount
    slowActionDeferred.resolve(true);
    await flushUi(4);
  });

  it('12. draft preservation on failure and double-click prevention', async () => {
    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'list_saved_port_forwards') {
        return {
          rules: [],
          is_ready: true,
          load_error: null,
          last_updated_at_utc: 1700000000,
        };
      }
      if (cmd === 'save_port_forward_definition') {
        throw new Error('端口已被其他进程占用');
      }
      throw new Error(`Unhandled: ${cmd}`);
    });

    mountHarness();
    await flushUi(6);

    const addBtn = target.querySelector('.btn-add-saved') as HTMLButtonElement;
    addBtn.click();
    await flushUi(4);

    const form = target.querySelector('.saved-add-form') as HTMLFormElement;
    const portInput = form.querySelector('input[type="number"]') as HTMLInputElement;
    portInput.value = '8099';
    portInput.dispatchEvent(new Event('input'));

    const descInput = form.querySelectorAll('input[type="text"]')[1] as HTMLInputElement;
    descInput.value = 'Preserved Draft Desc';
    descInput.dispatchEvent(new Event('input'));

    const resRadio = form.querySelector('input[type="radio"][value="reservation"]') as HTMLInputElement;
    resRadio.click();
    await flushUi(4);

    const submitBtn = form.querySelector('.btn-submit-saved') as HTMLButtonElement;
    submitBtn.click();
    await flushUi(6);

    // Error is shown
    expect(target.querySelector('.saved-status-box.error')?.textContent).toContain('端口已被其他进程占用');

    // Draft values are preserved in the form!
    expect(portInput.value).toBe('8099');
    expect(descInput.value).toBe('Preserved Draft Desc');
  });

  it('13. SftpPanel port tab integration hides managed persistent IDs from transient table', async () => {
    const savedRule = {
      definition: {
        id: 'pf-saved-managed',
        owner: { kind: 'reservation' },
        forward_type: 'local',
        local_port: 8080,
        remote_target: '127.0.0.1:80',
        description: 'Saved Managed Rule',
      },
      runtime: {
        id: 'pf-saved-managed',
        forward_type: 'local',
        local_port: 8080,
        remote_target: '127.0.0.1:80',
        description: 'Saved Managed Rule',
        status: 'active',
        error_message: null,
        session_id: '',
        session_generation: 0,
        is_tunnel: false,
        active_connections: 0,
        total_connections: 0,
        bytes_sent: 0,
        bytes_received: 0,
      },
      owner_available: true,
      host_name: null,
    };

    const transientRule = {
      id: 'pf-transient-pure',
      name: 'Transient Rule',
      local_port: 8081,
      remote_target: '127.0.0.1:81',
      status: 'active',
      is_tunnel: true,
      session_id: 'sess-100',
      description: 'Transient Rule',
    };

    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'list_saved_port_forwards') {
        return {
          rules: [savedRule],
          is_ready: true,
          load_error: null,
          last_updated_at_utc: 1700000000,
        };
      }
      if (cmd === 'list_port_forwards') {
        // Native returns BOTH runtime entries
        return [
          {
            id: 'pf-saved-managed',
            local_port: 8080,
            remote_target: '127.0.0.1:80',
            status: 'active',
            is_tunnel: false,
            session_id: '',
            description: 'Saved Managed Rule',
          },
          transientRule,
        ];
      }
      throw new Error(`Unhandled: ${cmd}`);
    });

    mountHarness({ mountSftpPanel: true });
    await flushUi(8);

    // 1. Saved section renders the managed rule
    const savedSection = target.querySelector('[data-testid="saved-pf-section"]');
    expect(savedSection).not.toBeNull();
    expect(savedSection?.querySelector('[data-testid="saved-pf-state-pf-saved-managed"]')).not.toBeNull();

    // 2. Transient section contains header label '临时转发（仅本次运行）'
    expect(target.textContent).toContain('临时转发（仅本次运行）');

    // 3. Transient table hides pf-saved-managed and only renders pf-transient-pure!
    const transientStateManaged = target.querySelector('[data-testid="pf-state-pf-saved-managed"]');
    expect(transientStateManaged).toBeNull();

    const transientStatePure = target.querySelector('[data-testid="pf-state-pf-transient-pure"]');
    expect(transientStatePure).not.toBeNull();
  });

  it('14. read rejection with old ready rows readonly: failure keeps confirmed rows with disabled mutations', async () => {
    let callCount = 0;
    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'list_saved_port_forwards') {
        callCount++;
        if (callCount === 1) {
          return {
            rules: [
              {
                definition: {
                  id: 'pf-read-rej-1',
                  owner: { kind: 'reservation' },
                  forward_type: 'local',
                  local_port: 8085,
                  remote_target: '127.0.0.1:8085',
                  description: 'Read Rejection Rule',
                },
                runtime: null,
                owner_available: true,
                host_name: null,
              },
            ],
            is_ready: true,
            load_error: null,
            last_updated_at_utc: 1700000000,
          };
        }
        throw new Error('网络连接中断');
      }
      throw new Error(`Unhandled: ${cmd}`);
    });

    mountHarness();
    await flushUi(6);
    expect(target.querySelector('[data-testid="saved-pf-state-pf-read-rej-1"]')).not.toBeNull();

    // Trigger refresh that rejects
    const refreshBtn = target.querySelector('.btn-saved-refresh') as HTMLButtonElement;
    refreshBtn.click();
    await flushUi(6);

    // Old ready rows are retained
    expect(target.querySelector('[data-testid="saved-pf-state-pf-read-rej-1"]')).not.toBeNull();
    // Warning banner shows sync error
    const warnBox = target.querySelector('.saved-status-box.warning');
    expect(warnBox?.textContent).toContain('网络连接中断');

    // Controls are read-only / disabled
    const addBtn = target.querySelector('.btn-add-saved') as HTMLButtonElement;
    expect(addBtn.disabled).toBe(true);
    const startBtn = target.querySelector('.saved-action-start') as HTMLButtonElement;
    expect(startBtn.disabled).toBe(true);
    const delBtn = target.querySelector('.saved-action-delete') as HTMLButtonElement;
    expect(delBtn.disabled).toBe(true);
  });

  it('15. initial read failure no mutations: does not render ready-empty or permit actions', async () => {
    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'list_saved_port_forwards') {
        throw new Error('后端持久化服务不可用');
      }
      throw new Error(`Unhandled: ${cmd}`);
    });

    mountHarness();
    await flushUi(6);

    // Error banner is displayed
    const warnBox = target.querySelector('.saved-status-box.warning');
    expect(warnBox?.textContent).toContain('后端持久化服务不可用');

    // Does NOT render ready-empty "暂无已保存的端口转发配置"
    expect(target.textContent).not.toContain('暂无已保存的端口转发配置');
    expect(target.querySelector('.saved-unconfirmed-notice')?.textContent).toContain('配置状态未确认');

    // Add button is disabled
    const addBtn = target.querySelector('.btn-add-saved') as HTMLButtonElement;
    expect(addBtn.disabled).toBe(true);
  });

  it('16. host/session/status/generation A-B-A during pending action: old deferred reply does not leak stale errors to new epoch', async () => {
    const pendingStartDef = defer<any>({ expectRejection: true });
    cleanupDeferreds.push(() => {
      if (!pendingStartDef.isSettled()) {
        pendingStartDef.reject(new Error('旧代次会话已终止'));
      }
    });

    const hostRule = {
      definition: {
        id: 'pf-aba-rule',
        owner: { kind: 'host', host_id: 'host-alpha' },
        forward_type: 'local',
        local_port: 8092,
        remote_target: '127.0.0.1:8092',
        description: 'ABA Rule',
      },
      runtime: null,
      owner_available: true,
      host_name: 'Alpha Server',
    };

    let listCount = 0;
    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'list_saved_port_forwards') {
        listCount++;
        return {
          rules: [hostRule],
          is_ready: true,
          load_error: null,
          last_updated_at_utc: 1700000000 + listCount,
        };
      }
      if (cmd === 'start_saved_port_forward') {
        return pendingStartDef.promise;
      }
      throw new Error(`Unhandled: ${cmd}`);
    });

    const harness = mountHarness({
      activeHostId: 'host-alpha',
      activeSessionId: 'sess-alpha-1',
      activeSessionStatus: 'connected',
      activeSessionGeneration: 1,
    });
    await flushUi(6);

    // 1. Click Start in Epoch 1 (in-flight)
    const startBtn = target.querySelector('.saved-action-start') as HTMLButtonElement;
    startBtn.click();
    await flushUi(4);

    // 2. Perform A-B-A context transition: switch to host-beta, then back to host-alpha
    harness.updateSession('host-beta', 'Beta Server', 'sess-beta', 'connected', 1);
    await flushUi(4);
    harness.updateSession('host-alpha', 'Alpha Server', 'sess-alpha-1', 'connected', 2);
    await flushUi(6);

    // 3. Now the old pending start from Epoch 1 fails
    pendingStartDef.reject(new Error('旧代次会话已终止'));
    await flushUi(6);

    // Old mutation failure MUST NOT leak error into the new context epoch!
    expect(target.querySelector('.saved-status-box.error')).toBeNull();
  });

  it('17. old save success after new draft: does not clear or overwrite newer user draft', async () => {
    let capturedSavePayload: any = null;
    let slowSaveDef = defer<any>();

    cleanupDeferreds.push(() => {
      if (!slowSaveDef.isSettled()) {
        slowSaveDef.resolve({
          id: 'pf-save-old',
          owner: capturedSavePayload?.owner ?? { kind: 'reservation' },
          forward_type: capturedSavePayload?.forward_type ?? 'local',
          local_port: capturedSavePayload?.local_port ?? 8081,
          remote_target: capturedSavePayload?.remote_target ?? '127.0.0.1:3000',
          description: capturedSavePayload?.description ?? 'Draft 1',
        });
      }
    });

    invokeMock.mockImplementation(async (cmd: string, args?: any) => {
      if (cmd === 'list_saved_port_forwards') {
        return {
          rules: [],
          is_ready: true,
          load_error: null,
          last_updated_at_utc: 1700000000,
        };
      }
      if (cmd === 'save_port_forward_definition') {
        capturedSavePayload = args?.definition;
        return slowSaveDef.promise;
      }
      throw new Error(`Unhandled: ${cmd}`);
    });

    mountHarness();
    await flushUi(6);

    const openForm = async () => {
      const addBtn = target.querySelector('.btn-add-saved') as HTMLButtonElement;
      if (!target.querySelector('.saved-add-form')) {
        addBtn.click();
        await flushUi(4);
      }
      const resRadio = target.querySelector('input[type="radio"][value="reservation"]') as HTMLInputElement;
      if (!resRadio.checked) {
        resRadio.click();
        await flushUi(4);
      }
    };

    // 1. Independent coverage for description change while deferred save is pending:
    await openForm();
    let form = target.querySelector('.saved-add-form') as HTMLFormElement;
    let descInput = form.querySelectorAll('input[type="text"]')[1] as HTMLInputElement;
    descInput.value = 'Draft 1';
    descInput.dispatchEvent(new Event('input', { bubbles: true }));
    await flushUi(2);

    let submitBtn = form.querySelector('.btn-submit-saved') as HTMLButtonElement;
    submitBtn.click();
    await flushUi(4);

    // User updates description while save in flight:
    descInput.value = 'Draft 2 Newer';
    descInput.dispatchEvent(new Event('input', { bubbles: true }));
    await flushUi(2);

    // Resolve old save with actual captured payload returned:
    slowSaveDef.resolve({
      id: 'pf-save-desc',
      owner: capturedSavePayload.owner,
      forward_type: capturedSavePayload.forward_type,
      local_port: capturedSavePayload.local_port,
      remote_target: capturedSavePayload.remote_target,
      description: capturedSavePayload.description,
    });
    await flushUi(6);

    // Form stays open and newer description is preserved:
    expect(target.querySelector('.saved-add-form')).not.toBeNull();
    expect(descInput.value).toBe('Draft 2 Newer');

    // 2. Independent coverage for local port change while deferred save is pending:
    slowSaveDef = defer<any>();
    cleanupDeferreds.push(() => {
      if (!slowSaveDef.isSettled()) {
        slowSaveDef.resolve({
          id: 'pf-save-port',
          owner: capturedSavePayload?.owner ?? { kind: 'reservation' },
          forward_type: capturedSavePayload?.forward_type ?? 'local',
          local_port: capturedSavePayload?.local_port ?? 8081,
          remote_target: capturedSavePayload?.remote_target ?? '127.0.0.1:3000',
          description: capturedSavePayload?.description ?? 'Draft 2 Newer',
        });
      }
    });

    form = target.querySelector('.saved-add-form') as HTMLFormElement;
    submitBtn = form.querySelector('.btn-submit-saved') as HTMLButtonElement;
    submitBtn.click();
    await flushUi(4);

    // User updates local port while save in flight:
    const portInput = form.querySelector('input[type="number"]') as HTMLInputElement;
    portInput.value = '8095';
    portInput.dispatchEvent(new Event('input', { bubbles: true }));
    await flushUi(2);

    // Resolve save with actual captured payload returned:
    slowSaveDef.resolve({
      id: 'pf-save-port',
      owner: capturedSavePayload.owner,
      forward_type: capturedSavePayload.forward_type,
      local_port: capturedSavePayload.local_port,
      remote_target: capturedSavePayload.remote_target,
      description: capturedSavePayload.description,
    });
    await flushUi(6);

    // Form stays open and newer local port is preserved:
    expect(target.querySelector('.saved-add-form')).not.toBeNull();
    expect(portInput.value).toBe('8095');

    // 3. Independent coverage for remote target change while deferred save is pending:
    slowSaveDef = defer<any>();
    cleanupDeferreds.push(() => {
      if (!slowSaveDef.isSettled()) {
        slowSaveDef.resolve({
          id: 'pf-save-target',
          owner: capturedSavePayload?.owner ?? { kind: 'reservation' },
          forward_type: capturedSavePayload?.forward_type ?? 'local',
          local_port: capturedSavePayload?.local_port ?? 8095,
          remote_target: capturedSavePayload?.remote_target ?? '127.0.0.1:3000',
          description: capturedSavePayload?.description ?? 'Draft 2 Newer',
        });
      }
    });

    form = target.querySelector('.saved-add-form') as HTMLFormElement;
    submitBtn = form.querySelector('.btn-submit-saved') as HTMLButtonElement;
    submitBtn.click();
    await flushUi(4);

    // User updates remote target while save in flight:
    const targetInput = form.querySelectorAll('input[type="text"]')[0] as HTMLInputElement;
    targetInput.value = '127.0.0.1:4000';
    targetInput.dispatchEvent(new Event('input', { bubbles: true }));
    await flushUi(2);

    // Resolve save with actual captured payload returned:
    slowSaveDef.resolve({
      id: 'pf-save-target',
      owner: capturedSavePayload.owner,
      forward_type: capturedSavePayload.forward_type,
      local_port: capturedSavePayload.local_port,
      remote_target: capturedSavePayload.remote_target,
      description: capturedSavePayload.description,
    });
    await flushUi(6);

    // Form stays open and newer remote target is preserved:
    expect(target.querySelector('.saved-add-form')).not.toBeNull();
    expect(targetInput.value).toBe('127.0.0.1:4000');
    expect(descInput.value).toBe('Draft 2 Newer');
  });

  it('18. failed mutation notifies parent settlement exactly once and retains error', async () => {
    let parentNotificationCount = 0;
    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'list_saved_port_forwards') {
        return {
          rules: [
            {
              definition: {
                id: 'pf-parent-notify-fail',
                owner: { kind: 'reservation' },
                forward_type: 'local',
                local_port: 9005,
                remote_target: '127.0.0.1:9005',
                description: 'Notify Fail Rule',
              },
              runtime: null,
              owner_available: true,
              host_name: null,
            },
          ],
          is_ready: true,
          load_error: null,
          last_updated_at_utc: 1700000000,
        };
      }
      if (cmd === 'delete_saved_port_forward') {
        throw new Error('原生存储删除失败');
      }
      throw new Error(`Unhandled: ${cmd}`);
    });

    mountHarness({
      onMutationSettled: () => {
        parentNotificationCount++;
      },
    });
    await flushUi(6);

    const delBtn = target.querySelector('.saved-action-delete') as HTMLButtonElement;
    delBtn.click();
    await flushUi(6);

    // Error is shown
    expect(target.querySelector('.saved-status-box.error')?.textContent).toContain('原生存储删除失败');
    // Parent was notified exactly once despite failure!
    expect(parentNotificationCount).toBe(1);
  });

  it('19. fractional or non-positive generation disables host start button with explanation', async () => {
    invokeMock.mockResolvedValue({
      rules: [
        {
          definition: {
            id: 'pf-frac-gen',
            owner: { kind: 'host', host_id: 'host-alpha' },
            forward_type: 'local',
            local_port: 8080,
            remote_target: '127.0.0.1:80',
            description: 'Gen Test',
          },
          runtime: null,
          owner_available: true,
          host_name: 'Alpha Server',
        },
      ],
      is_ready: true,
      load_error: null,
      last_updated_at_utc: 1700000000,
    });

    const harness = mountHarness({
      activeHostId: 'host-alpha',
      activeSessionId: 'sess-alpha',
      activeSessionStatus: 'connected',
      activeSessionGeneration: 2.5, // fractional
    });
    await flushUi(6);

    const startBtn = target.querySelector('.saved-action-start') as HTMLButtonElement;
    expect(startBtn.disabled).toBe(true);
    expect(startBtn.title).toContain('会话代次无效');

    // Switch to negative generation
    harness.setSessionGeneration(-1);
    await flushUi(4);
    expect(startBtn.disabled).toBe(true);
    expect(startBtn.title).toContain('会话代次无效');
  });

  it('20. missing or mismatched native DTO is rejected with unconfirmed status', async () => {
    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'list_saved_port_forwards') {
        // Corrupt/invalid DTO: definition port does not match runtime port
        return {
          rules: [
            {
              definition: {
                id: 'pf-mismatch-rule',
                owner: { kind: 'reservation' },
                forward_type: 'local',
                local_port: 8080,
                remote_target: '127.0.0.1:80',
                description: 'Mismatch Rule',
              },
              runtime: {
                id: 'pf-mismatch-rule',
                forward_type: 'local',
                local_port: 9090, // Mismatched!
                remote_target: '127.0.0.1:80',
                description: 'Mismatch Rule',
                status: 'active',
                error_message: null,
                session_id: '',
                session_generation: 0,
                is_tunnel: false,
                active_connections: 0,
                total_connections: 0,
                bytes_sent: 0,
                bytes_received: 0,
              },
              owner_available: true,
              host_name: null,
            },
          ],
          is_ready: true,
          load_error: null,
          last_updated_at_utc: 1700000000,
        };
      }
      throw new Error(`Unhandled: ${cmd}`);
    });

    mountHarness();
    await flushUi(6);

    // Error banner is displayed
    const warnBox = target.querySelector('.saved-status-box.warning');
    expect(warnBox?.textContent).toContain('不匹配');

    // Controls are disabled due to unconfirmed state
    const addBtn = target.querySelector('.btn-add-saved') as HTMLButtonElement;
    expect(addBtn.disabled).toBe(true);
  });

  it('21. rapid double click ignores duplicate invocation while operation is in flight', async () => {
    const slowDelDef = defer<any>();
    cleanupDeferreds.push(() => {
      if (!slowDelDef.isSettled()) {
        slowDelDef.resolve(true);
      }
    });

    let deleteCallCount = 0;
    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'list_saved_port_forwards') {
        return {
          rules: [
            {
              definition: {
                id: 'pf-double-click',
                owner: { kind: 'reservation' },
                forward_type: 'local',
                local_port: 9006,
                remote_target: '127.0.0.1:9006',
                description: 'Double Click Rule',
              },
              runtime: null,
              owner_available: true,
              host_name: null,
            },
          ],
          is_ready: true,
          load_error: null,
          last_updated_at_utc: 1700000000,
        };
      }
      if (cmd === 'delete_saved_port_forward') {
        deleteCallCount++;
        return slowDelDef.promise;
      }
      throw new Error(`Unhandled: ${cmd}`);
    });

    mountHarness();
    await flushUi(6);

    const delBtn = target.querySelector('.saved-action-delete') as HTMLButtonElement;
    // Rapid double click:
    delBtn.click();
    delBtn.click();
    await flushUi(4);

    expect(deleteCallCount).toBe(1);

    slowDelDef.resolve(true);
    await flushUi(6);
  });

  it('22. unmount with late rejection terminates cleanly without unhandled exceptions', async () => {
    const slowActionDeferred = defer({ expectRejection: true });
    cleanupDeferreds.push(() => {
      if (!slowActionDeferred.isSettled()) {
        slowActionDeferred.reject(new Error('组件销毁后被拒绝'));
      }
    });

    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'list_saved_port_forwards') {
        return {
          rules: [
            {
              definition: {
                id: 'pf-late-rej-test',
                owner: { kind: 'reservation' },
                forward_type: 'local',
                local_port: 8889,
                remote_target: '127.0.0.1:8889',
                description: 'Late Rej Test',
              },
              runtime: null,
              owner_available: true,
              host_name: null,
            },
          ],
          is_ready: true,
          load_error: null,
          last_updated_at_utc: 1700000000,
        };
      }
      if (cmd === 'delete_saved_port_forward') {
        return slowActionDeferred.promise;
      }
      throw new Error(`Unhandled: ${cmd}`);
    });

    const harness = mountHarness();
    await flushUi(6);

    const delBtn = target.querySelector('.saved-action-delete') as HTMLButtonElement;
    delBtn.click();
    await flushUi(2);

    // Unmount harness while action is pending
    await unmount(harness);
    const idx = mountedInstances.indexOf(harness);
    if (idx >= 0) mountedInstances.splice(idx, 1);

    // Reject after unmount
    slowActionDeferred.reject(new Error('组件销毁后被拒绝'));
    await flushUi(4);
  });

  it('23. failed or stale reloadFromDisk notifies parent settlement callback exactly once', async () => {
    let parentNotificationCount = 0;
    const slowReloadDef = defer<any>({ expectRejection: true });
    cleanupDeferreds.push(() => {
      if (!slowReloadDef.isSettled()) {
        slowReloadDef.reject(new Error('磁盘严重损坏'));
      }
    });

    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'list_saved_port_forwards') {
        return {
          rules: [],
          is_ready: false,
          load_error: '初始读取磁盘损坏',
          last_updated_at_utc: 1700000000,
        };
      }
      if (cmd === 'reload_saved_port_forwards') {
        return slowReloadDef.promise;
      }
      throw new Error(`Unhandled: ${cmd}`);
    });

    mountHarness({
      onMutationSettled: () => {
        parentNotificationCount++;
      },
    });
    await flushUi(6);

    // Initial load error button is present
    const retryBtn = target.querySelector('.btn-saved-retry') as HTMLButtonElement;
    expect(retryBtn).not.toBeNull();
    retryBtn.click();
    await flushUi(2);

    // Reload rejects
    slowReloadDef.reject(new Error('从磁盘重载时发生 I/O 错误'));
    await flushUi(6);

    // Parent settlement callback was notified exactly once despite failure
    expect(parentNotificationCount).toBe(1);
    // Error is shown in status box
    expect(target.querySelector('.saved-status-box.error')?.textContent).toContain('从磁盘重载时发生 I/O 错误');
  });

  it('24. dynamic SOCKS5 rule renders its type/target and starts with host session context', async () => {
    let started = false;
    const runtime = {
      id: 'pf-dyn-1',
      forward_type: 'dynamic',
      local_port: 1080,
      remote_target: '',
      description: 'SOCKS5 proxy',
      status: 'active',
      error_message: null,
      session_id: 'sess-100',
      session_generation: 1,
      is_tunnel: true,
      active_connections: 0,
      total_connections: 0,
      bytes_sent: 0,
      bytes_received: 0,
    };

    invokeMock.mockImplementation(async (cmd: string, args?: any) => {
      if (cmd === 'list_saved_port_forwards') {
        return {
          rules: [
            {
              definition: {
                id: 'pf-dyn-1',
                owner: { kind: 'host', host_id: 'host-alpha' },
                forward_type: 'dynamic',
                local_port: 1080,
                remote_target: '',
                description: 'SOCKS5 proxy',
              },
              runtime: started ? runtime : null,
              owner_available: true,
              host_name: 'Alpha Server',
            },
          ],
          is_ready: true,
          load_error: null,
          last_updated_at_utc: 1700000000,
        };
      }
      if (cmd === 'start_saved_port_forward') {
        expect(args.req).toEqual({
          rule_id: 'pf-dyn-1',
          session_id: 'sess-100',
          session_generation: 1,
        });
        started = true;
        return runtime;
      }
      throw new Error(`Unhandled mock command: ${cmd}`);
    });

    mountHarness();
    await flushUi(6);

    expect(
      target.querySelector('[data-testid="saved-pf-type-pf-dyn-1"]')?.textContent
    ).toContain('Dynamic (D)');
    expect(target.textContent).toContain('SOCKS5 客户端动态指定');

    const startBtn = target.querySelector('.saved-action-start') as HTMLButtonElement;
    expect(startBtn).not.toBeNull();
    startBtn.click();
    await flushUi(8);

    expect(
      target.querySelector('[data-testid="saved-pf-state-pf-dyn-1"]')?.textContent
    ).toContain('隧道转发中');
  });

  it('25. dynamic form hides the fixed target, disables reservation, and saves an empty target', async () => {
    let savedList: any[] = [];
    invokeMock.mockImplementation(async (cmd: string, args?: any) => {
      if (cmd === 'list_saved_port_forwards') {
        return {
          rules: savedList,
          is_ready: true,
          load_error: null,
          last_updated_at_utc: 1700000000,
        };
      }
      if (cmd === 'save_port_forward_definition') {
        const def = args.definition;
        const newRule = {
          definition: {
            id: 'pf-saved-dyn',
            owner: def.owner,
            forward_type: def.forward_type,
            local_port: def.local_port,
            remote_target: def.remote_target,
            description: def.description,
          },
          runtime: null,
          owner_available: true,
          host_name: 'Alpha Server',
        };
        savedList = [newRule];
        return newRule.definition;
      }
      throw new Error(`Unhandled mock command: ${cmd}`);
    });

    mountHarness();
    await flushUi(6);

    (target.querySelector('.btn-add-saved') as HTMLButtonElement).click();
    await flushUi(4);

    const form = target.querySelector('.saved-add-form') as HTMLFormElement;
    expect(form).not.toBeNull();

    const typeSelect = form.querySelector('[data-testid="saved-form-type"]') as HTMLSelectElement;
    typeSelect.value = 'dynamic';
    typeSelect.dispatchEvent(new Event('change', { bubbles: true }));
    await flushUi(3);

    expect(form.querySelector('[data-testid="saved-form-target"]')).toBeNull();
    expect(form.querySelector('[data-testid="saved-form-target-dynamic"]')?.textContent).toContain(
      '由 SOCKS5 客户端指定'
    );

    const reservationRadio = form.querySelector(
      'input[name="savedOwnerKind"][value="reservation"]'
    ) as HTMLInputElement;
    expect(reservationRadio.disabled).toBe(true);

    const descInput = form.querySelector('[data-testid="saved-form-desc"]') as HTMLInputElement;
    descInput.value = 'Dynamic SOCKS5 proxy';
    descInput.dispatchEvent(new Event('input'));

    (form.querySelector('.btn-submit-saved') as HTMLButtonElement).click();
    await flushUi(6);

    expect(invokeMock).toHaveBeenCalledWith('save_port_forward_definition', {
      definition: {
        id: '',
        owner: { kind: 'host', host_id: 'host-alpha' },
        forward_type: 'dynamic',
        local_port: 8081,
        remote_target: '',
        description: 'Dynamic SOCKS5 proxy',
      },
    });
  });

  it('26. remote rule renders its type/local target and starts with host session context', async () => {
    let started = false;
    const runtime = {
      id: 'pf-rem-1',
      forward_type: 'remote',
      local_port: 2222,
      remote_target: '127.0.0.1:3000',
      description: 'Reverse tunnel',
      status: 'active',
      error_message: null,
      session_id: 'sess-100',
      session_generation: 1,
      is_tunnel: true,
      active_connections: 0,
      total_connections: 0,
      bytes_sent: 0,
      bytes_received: 0,
    };

    invokeMock.mockImplementation(async (cmd: string, args?: any) => {
      if (cmd === 'list_saved_port_forwards') {
        return {
          rules: [
            {
              definition: {
                id: 'pf-rem-1',
                owner: { kind: 'host', host_id: 'host-alpha' },
                forward_type: 'remote',
                local_port: 2222,
                remote_target: '127.0.0.1:3000',
                description: 'Reverse tunnel',
              },
              runtime: started ? runtime : null,
              owner_available: true,
              host_name: 'Alpha Server',
            },
          ],
          is_ready: true,
          load_error: null,
          last_updated_at_utc: 1700000000,
        };
      }
      if (cmd === 'start_saved_port_forward') {
        expect(args.req).toEqual({
          rule_id: 'pf-rem-1',
          session_id: 'sess-100',
          session_generation: 1,
        });
        started = true;
        return runtime;
      }
      throw new Error(`Unhandled mock command: ${cmd}`);
    });

    mountHarness();
    await flushUi(6);

    expect(
      target.querySelector('[data-testid="saved-pf-type-pf-rem-1"]')?.textContent
    ).toContain('Remote (R)');
    expect(target.textContent).toContain('本地目标 127.0.0.1:3000');

    const startBtn = target.querySelector('.saved-action-start') as HTMLButtonElement;
    expect(startBtn).not.toBeNull();
    startBtn.click();
    await flushUi(8);

    expect(
      target.querySelector('[data-testid="saved-pf-state-pf-rem-1"]')?.textContent
    ).toContain('隧道转发中');
  });

  it('27. remote form warns, disables reservation, rejects non-loopback targets, and saves loopback', async () => {
    let savedList: any[] = [];
    invokeMock.mockImplementation(async (cmd: string, args?: any) => {
      if (cmd === 'list_saved_port_forwards') {
        return {
          rules: savedList,
          is_ready: true,
          load_error: null,
          last_updated_at_utc: 1700000000,
        };
      }
      if (cmd === 'save_port_forward_definition') {
        const def = args.definition;
        const newRule = {
          definition: {
            id: 'pf-saved-rem',
            owner: def.owner,
            forward_type: def.forward_type,
            local_port: def.local_port,
            remote_target: def.remote_target,
            description: def.description,
          },
          runtime: null,
          owner_available: true,
          host_name: 'Alpha Server',
        };
        savedList = [newRule];
        return newRule.definition;
      }
      throw new Error(`Unhandled mock command: ${cmd}`);
    });

    mountHarness();
    await flushUi(6);

    (target.querySelector('.btn-add-saved') as HTMLButtonElement).click();
    await flushUi(4);

    const form = target.querySelector('.saved-add-form') as HTMLFormElement;
    const typeSelect = form.querySelector('[data-testid="saved-form-type"]') as HTMLSelectElement;
    typeSelect.value = 'remote';
    typeSelect.dispatchEvent(new Event('change', { bubbles: true }));
    await flushUi(3);

    expect(form.querySelector('[data-testid="saved-form-remote-warning"]')?.textContent).toContain(
      '127.0.0.1'
    );
    expect(form.querySelector('[data-testid="saved-form-target"]')).toBeNull();
    expect(form.querySelector('[data-testid="saved-form-remote-target"]')).not.toBeNull();

    const reservationRadio = form.querySelector(
      'input[name="savedOwnerKind"][value="reservation"]'
    ) as HTMLInputElement;
    expect(reservationRadio.disabled).toBe(true);

    const targetInput = form.querySelector(
      '[data-testid="saved-form-remote-target"]'
    ) as HTMLInputElement;
    targetInput.value = '10.0.0.5:3000';
    targetInput.dispatchEvent(new Event('input'));
    (form.querySelector('.btn-submit-saved') as HTMLButtonElement).click();
    await flushUi(6);

    expect(invokeMock).not.toHaveBeenCalledWith(
      'save_port_forward_definition',
      expect.anything()
    );
    expect(target.querySelector('.saved-status-box.error')?.textContent).toContain(
      '127.0.0.1'
    );

    targetInput.value = '127.0.0.1:3000';
    targetInput.dispatchEvent(new Event('input'));
    const descInput = form.querySelector('[data-testid="saved-form-desc"]') as HTMLInputElement;
    descInput.value = 'Reverse tunnel';
    descInput.dispatchEvent(new Event('input'));
    (form.querySelector('.btn-submit-saved') as HTMLButtonElement).click();
    await flushUi(6);

    expect(invokeMock).toHaveBeenCalledWith('save_port_forward_definition', {
      definition: {
        id: '',
        owner: { kind: 'host', host_id: 'host-alpha' },
        forward_type: 'remote',
        local_port: 8081,
        remote_target: '127.0.0.1:3000',
        description: 'Reverse tunnel',
      },
    });
  });
});
