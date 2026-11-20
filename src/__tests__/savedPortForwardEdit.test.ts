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

function makeSnapshot(rules: any[], isReady = true, loadError: string | null = null) {
  return {
    rules,
    is_ready: isReady,
    load_error: loadError,
    last_updated_at_utc: 1700000000,
  };
}

function makeReservationItem(
  id: string,
  port = 8081,
  target = '127.0.0.1:3000',
  desc = 'Res Rule',
  runtime: any = null
) {
  return {
    definition: {
      id,
      owner: { kind: 'reservation' as const },
      forward_type: 'local',
      local_port: port,
      remote_target: target,
      description: desc,
    },
    runtime,
    owner_available: true,
    host_name: null,
  };
}

function makeHostItem(
  id: string,
  hostId = 'host-alpha',
  hostName = 'Alpha Server',
  port = 8082,
  target = '127.0.0.1:5000',
  desc = 'Host Rule',
  runtime: any = null,
  ownerAvailable = true
) {
  return {
    definition: {
      id,
      owner: { kind: 'host' as const, host_id: hostId },
      forward_type: 'local',
      local_port: port,
      remote_target: target,
      description: desc,
    },
    runtime,
    owner_available: ownerAvailable,
    host_name: hostName,
  };
}

function makeHostRuntime(
  id: string,
  port: number,
  target: string,
  desc: string,
  status: 'active' | 'paused' | 'error' = 'active',
  errorMsg: string | null = null,
  sessionId = 'sess-100',
  sessionGeneration = 1
) {
  return {
    id,
    forward_type: 'local',
    local_port: port,
    remote_target: target,
    description: desc,
    status,
    error_message: errorMsg,
    session_id: sessionId,
    session_generation: sessionGeneration,
    is_tunnel: true,
    active_connections: 1,
    total_connections: 2,
    bytes_sent: 100,
    bytes_received: 200,
  };
}

function setInputValue(input: HTMLInputElement, value: string) {
  input.value = value;
  input.dispatchEvent(new Event('input', { bubbles: true }));
}

describe('Saved Port Forward Configuration Edit Regressions', () => {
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

  async function unmountTracked(instance: any) {
    const idx = mountedInstances.indexOf(instance);
    if (idx !== -1) {
      mountedInstances.splice(idx, 1);
    }
    await unmount(instance);
  }

  afterEach(async () => {
    let firstError: unknown = null;
    const recordError = (err: unknown) => {
      if (!firstError) firstError = err;
    };

    try {
      const activeDeferreds = [...trackedDeferreds];
      trackedDeferreds.length = 0;
      const settlementPromise = Promise.allSettled(activeDeferreds.map((d) => d.promise));

      const instances = [...mountedInstances];
      mountedInstances.length = 0;
      for (const instance of instances) {
        try {
          await unmount(instance);
        } catch (err) {
          recordError(err);
        }
      }

      const cleanups = [...cleanupDeferreds];
      cleanupDeferreds.length = 0;
      for (const fn of cleanups) {
        try {
          fn();
        } catch (err) {
          recordError(err);
        }
      }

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
      try {
        if (target && target.parentNode) {
          target.parentNode.removeChild(target);
        }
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

  // (a) stopped Reservation edit without host sends same ID/owner and changed all3 fields, list shows confirmed update, NO start/stop/delete
  it('(a) stopped Reservation edit without host sends same ID/owner and changed all3 fields, list shows confirmed update, NO start/stop/delete', async () => {
    let currentRules = [
      makeReservationItem('pf-res-1', 8085, '127.0.0.1:4000', 'Original Reservation'),
    ];
    const invokeCommands: string[] = [];
    let capturedSavePayload: any = null;

    invokeMock.mockImplementation(async (cmd: string, args?: any) => {
      invokeCommands.push(cmd);
      if (cmd === 'list_saved_port_forwards') {
        return makeSnapshot(currentRules);
      }
      if (cmd === 'save_port_forward_definition') {
        capturedSavePayload = args.definition;
        const updatedItem = {
          definition: {
            id: capturedSavePayload.id,
            owner: capturedSavePayload.owner,
            forward_type: 'local',
            local_port: capturedSavePayload.local_port,
            remote_target: capturedSavePayload.remote_target,
            description: capturedSavePayload.description,
          },
          runtime: null,
          owner_available: true,
          host_name: null,
        };
        currentRules = [updatedItem];
        return updatedItem.definition;
      }
      throw new Error(`Unhandled mock command: ${cmd}`);
    });

    // Mount without active host
    mountHarness({
      activeHostId: undefined,
      activeHostName: undefined,
      activeSessionId: undefined,
      activeSessionStatus: 'disconnected' as SessionStatus,
      activeSessionGeneration: undefined,
    });
    await flushUi(6);

    const editBtn = target.querySelector('[data-testid="saved-action-edit-pf-res-1"]') as HTMLButtonElement;
    expect(editBtn).not.toBeNull();
    expect(editBtn.disabled).toBe(false);

    // Click edit
    editBtn.click();
    await flushUi(4);

    // Form is displayed with edit header and readonly reservation owner
    const form = target.querySelector('.saved-add-form') as HTMLFormElement;
    expect(form).not.toBeNull();
    const editTitle = target.querySelector('[data-testid="saved-edit-title"]');
    expect(editTitle?.textContent?.trim()).toBe('编辑转发配置');

    const ownerReadonly = target.querySelector('[data-testid="saved-edit-owner-readonly"]');
    expect(ownerReadonly?.textContent).toContain('本地预留');

    // Change all 3 fields with bubbling events
    const portInput = form.querySelector('[data-testid="saved-form-port"]') as HTMLInputElement;
    const targetInput = form.querySelector('[data-testid="saved-form-target"]') as HTMLInputElement;
    const descInput = form.querySelector('[data-testid="saved-form-desc"]') as HTMLInputElement;

    expect(portInput.value).toBe('8085');
    expect(targetInput.value).toBe('127.0.0.1:4000');
    expect(descInput.value).toBe('Original Reservation');

    setInputValue(portInput, '9095');
    setInputValue(targetInput, '10.0.0.1:8080');
    setInputValue(descInput, 'Updated Reservation Desc');
    await flushUi(2);

    // Submit modification
    const submitBtn = form.querySelector('[data-testid="saved-edit-submit"]') as HTMLButtonElement;
    expect(submitBtn.textContent?.trim()).toBe('保存修改');
    submitBtn.click();
    await flushUi(6);

    // Verify invoke calls: save was called with original id and same owner
    expect(invokeCommands).toContain('save_port_forward_definition');
    expect(invokeCommands).not.toContain('start_saved_port_forward');
    expect(invokeCommands).not.toContain('stop_saved_port_forward');
    expect(invokeCommands).not.toContain('delete_saved_port_forward');

    // Assert exact outgoing id, original reservation owner and all 3 values
    expect(capturedSavePayload).not.toBeNull();
    expect(capturedSavePayload.id).toBe('pf-res-1');
    expect(capturedSavePayload.owner).toEqual({ kind: 'reservation' });
    expect(capturedSavePayload.forward_type).toBe('local');
    expect(capturedSavePayload.local_port).toBe(9095);
    expect(capturedSavePayload.remote_target).toBe('10.0.0.1:8080');
    expect(capturedSavePayload.description).toBe('Updated Reservation Desc');

    // Confirmed table shows updated values
    expect(target.textContent).toContain('9095');
    expect(target.textContent).toContain('10.0.0.1:8080');
    expect(target.textContent).toContain('Updated Reservation Desc');
  });

  // (b) Host edit on its active owning host while DISCONNECTED saves only config, hidden owner controls cannot reassign
  it('(b) Host edit on its active owning host while DISCONNECTED saves only config, hidden owner controls cannot reassign', async () => {
    let currentRules = [
      makeHostItem('pf-host-1', 'host-alpha', 'Alpha Server', 8086, '127.0.0.1:3000', 'Host Service Offline'),
    ];
    let capturedSavePayload: any = null;

    invokeMock.mockImplementation(async (cmd: string, args?: any) => {
      if (cmd === 'list_saved_port_forwards') {
        return makeSnapshot(currentRules);
      }
      if (cmd === 'save_port_forward_definition') {
        capturedSavePayload = args.definition;
        const updatedItem = {
          definition: {
            id: capturedSavePayload.id,
            owner: capturedSavePayload.owner,
            forward_type: 'local',
            local_port: capturedSavePayload.local_port,
            remote_target: capturedSavePayload.remote_target,
            description: capturedSavePayload.description,
          },
          runtime: null,
          owner_available: true,
          host_name: 'Alpha Server',
        };
        currentRules = [updatedItem];
        return updatedItem.definition;
      }
      throw new Error(`Unhandled mock command: ${cmd}`);
    });

    // Active host matches host-alpha, but status is DISCONNECTED
    mountHarness({
      activeHostId: 'host-alpha',
      activeHostName: 'Alpha Server',
      activeSessionId: undefined,
      activeSessionStatus: 'disconnected' as SessionStatus,
      activeSessionGeneration: undefined,
    });
    await flushUi(6);

    // Start button is disabled because host is disconnected
    const startBtn = target.querySelector('.saved-action-start') as HTMLButtonElement;
    expect(startBtn.disabled).toBe(true);

    // Edit button is ENABLED because offline valid owning host can edit config
    const editBtn = target.querySelector('[data-testid="saved-action-edit-pf-host-1"]') as HTMLButtonElement;
    expect(editBtn.disabled).toBe(false);

    editBtn.click();
    await flushUi(4);

    const form = target.querySelector('.saved-add-form') as HTMLFormElement;
    expect(form).not.toBeNull();
    const editTitle = target.querySelector('[data-testid="saved-edit-title"]');
    expect(editTitle?.textContent?.trim()).toBe('编辑转发配置');

    // Owner controls are NOT editable radios; owner is read-only text
    expect(form.querySelectorAll('input[type="radio"]').length).toBe(0);
    const ownerSpan = target.querySelector('[data-testid="saved-edit-owner-readonly"]');
    expect(ownerSpan?.textContent).toContain('Alpha Server');

    // Modify local port
    const portInput = form.querySelector('[data-testid="saved-form-port"]') as HTMLInputElement;
    setInputValue(portInput, '8088');
    await flushUi(2);

    const submitBtn = form.querySelector('[data-testid="saved-edit-submit"]') as HTMLButtonElement;
    submitBtn.click();
    await flushUi(6);

    expect(capturedSavePayload).not.toBeNull();
    expect(capturedSavePayload.id).toBe('pf-host-1');
    expect(capturedSavePayload.local_port).toBe(8088);
    expect(capturedSavePayload.remote_target).toBe('127.0.0.1:3000');
    expect(capturedSavePayload.description).toBe('Host Service Offline');
    expect(capturedSavePayload.owner).toEqual({ kind: 'host', host_id: 'host-alpha' });
    expect(target.textContent).toContain('8088');
  });

  // (c) active/paused/error runtimes disabled and no mutation, after explicit existing Stop and confirmed snapshot editor works, no implicit stop; foreign/missing host disabled
  it('(c) active/paused/error runtimes disabled and no mutation, after explicit existing Stop and confirmed snapshot editor works, no implicit stop; foreign/missing host disabled', async () => {
    let currentRules = [
      makeHostItem(
        'pf-act',
        'host-alpha',
        'Alpha Server',
        8081,
        '127.0.0.1:3000',
        'Active Rule',
        makeHostRuntime('pf-act', 8081, '127.0.0.1:3000', 'Active Rule', 'active', null)
      ),
      makeHostItem(
        'pf-pau',
        'host-alpha',
        'Alpha Server',
        8082,
        '127.0.0.1:3000',
        'Paused Rule',
        makeHostRuntime('pf-pau', 8082, '127.0.0.1:3000', 'Paused Rule', 'paused', null)
      ),
      makeHostItem(
        'pf-err',
        'host-alpha',
        'Alpha Server',
        8083,
        '127.0.0.1:3000',
        'Error Rule',
        makeHostRuntime('pf-err', 8083, '127.0.0.1:3000', 'Error Rule', 'error', 'Tunnel connection error')
      ),
      makeHostItem('pf-foreign', 'host-beta', 'Beta Server', 8084, '127.0.0.1:3000', 'Foreign Host Rule', null),
      makeHostItem('pf-orphan', 'host-alpha', 'Alpha Server', 8085, '127.0.0.1:3000', 'Unavailable Host Rule', null, false),
    ];
    let stopCalledWithId: string | null = null;

    invokeMock.mockImplementation(async (cmd: string, args?: any) => {
      if (cmd === 'list_saved_port_forwards') {
        return makeSnapshot(currentRules);
      }
      if (cmd === 'stop_saved_port_forward') {
        stopCalledWithId = args.ruleId;
        const targetRule = currentRules.find((r) => r.definition.id === args.ruleId);
        if (targetRule) {
          targetRule.runtime = null;
        }
        return null;
      }
      throw new Error(`Unhandled mock command: ${cmd}`);
    });

    mountHarness({ activeHostId: 'host-alpha' });
    await flushUi(6);

    const editAct = target.querySelector('[data-testid="saved-action-edit-pf-act"]') as HTMLButtonElement;
    const editPau = target.querySelector('[data-testid="saved-action-edit-pf-pau"]') as HTMLButtonElement;
    const editErr = target.querySelector('[data-testid="saved-action-edit-pf-err"]') as HTMLButtonElement;
    const editForeign = target.querySelector('[data-testid="saved-action-edit-pf-foreign"]') as HTMLButtonElement;
    const editOrphan = target.querySelector('[data-testid="saved-action-edit-pf-orphan"]') as HTMLButtonElement;

    expect(editAct.disabled).toBe(true);
    expect(editAct.title).toBe('先停止再编辑');

    expect(editPau.disabled).toBe(true);
    expect(editPau.title).toBe('先停止再编辑');

    expect(editErr.disabled).toBe(true);
    expect(editErr.title).toBe('先停止再编辑');

    expect(editForeign.disabled).toBe(true);
    expect(editForeign.title).toContain('仅可在所属主机编辑');

    expect(editOrphan.disabled).toBe(true);
    expect(editOrphan.title).toContain('所属主机不可用或不是有效 SSH 主机');

    // Click edit on running row does nothing and causes no mutation
    editAct.click();
    await flushUi(4);
    expect(target.querySelector('.saved-add-form')).toBeNull();
    expect(stopCalledWithId).toBeNull();

    // Now user explicitly clicks Stop on pf-act
    const stopBtn = target.querySelector('.saved-action-stop') as HTMLButtonElement;
    stopBtn.click();
    await flushUi(6);

    expect(stopCalledWithId).toBe('pf-act');

    // Now that runtime is confirmed stopped (runtime===null), edit button is enabled!
    const editActAfterStop = target.querySelector('[data-testid="saved-action-edit-pf-act"]') as HTMLButtonElement;
    expect(editActAfterStop.disabled).toBe(false);

    editActAfterStop.click();
    await flushUi(4);
    expect(target.querySelector('.saved-add-form')).not.toBeNull();
  });

  // (d) cancel is mutation-free and preserves confirmed row
  it('(d) cancel is mutation-free and preserves confirmed row', async () => {
    const originalRules = [
      makeHostItem('pf-cancel-test', 'host-alpha', 'Alpha Server', 8090, '127.0.0.1:3000', 'Unchanged Rule'),
    ];
    let saveMutationAttempted = false;

    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'list_saved_port_forwards') {
        return makeSnapshot(originalRules);
      }
      if (cmd === 'save_port_forward_definition') {
        saveMutationAttempted = true;
        throw new Error('Should not mutate on cancel');
      }
      throw new Error(`Unhandled mock command: ${cmd}`);
    });

    mountHarness({ activeHostId: 'host-alpha' });
    await flushUi(6);

    const editBtn = target.querySelector('[data-testid="saved-action-edit-pf-cancel-test"]') as HTMLButtonElement;
    editBtn.click();
    await flushUi(4);

    const form = target.querySelector('.saved-add-form') as HTMLFormElement;
    const portInput = form.querySelector('[data-testid="saved-form-port"]') as HTMLInputElement;
    setInputValue(portInput, '9999');
    await flushUi(2);

    // Click cancel
    const cancelBtn = target.querySelector('[data-testid="saved-edit-cancel"]') as HTMLButtonElement;
    expect(cancelBtn).not.toBeNull();
    cancelBtn.click();
    await flushUi(4);

    // Form is closed and no mutation occurred
    expect(target.querySelector('.saved-add-form')).toBeNull();
    expect(saveMutationAttempted).toBe(false);

    // Confirmed row remains unchanged with 8090
    expect(target.textContent).toContain('8090');
    expect(target.textContent).not.toContain('9999');
  });

  // (e) save rejects, visible error + exact unsaved fields/ID remain, retry same identity
  it('(e) save rejects, visible error + exact unsaved fields/ID remain, retry same identity', async () => {
    let currentRules = [
      makeHostItem('pf-retry-test', 'host-alpha', 'Alpha Server', 8081, '127.0.0.1:3000', 'Service'),
    ];
    let shouldFail = true;
    let savedDefs: any[] = [];

    invokeMock.mockImplementation(async (cmd: string, args?: any) => {
      if (cmd === 'list_saved_port_forwards') {
        return makeSnapshot(currentRules);
      }
      if (cmd === 'save_port_forward_definition') {
        if (shouldFail) {
          throw new Error('磁盘写入被拒绝 (EACCES)');
        }
        const def = args.definition;
        savedDefs.push(def);
        const updated = makeHostItem(def.id, 'host-alpha', 'Alpha Server', def.local_port, def.remote_target, def.description);
        currentRules = [updated];
        return {
          id: def.id,
          owner: def.owner,
          forward_type: 'local',
          local_port: def.local_port,
          remote_target: def.remote_target,
          description: def.description,
        };
      }
      throw new Error(`Unhandled mock command: ${cmd}`);
    });

    mountHarness({ activeHostId: 'host-alpha' });
    await flushUi(6);

    const editBtn = target.querySelector('[data-testid="saved-action-edit-pf-retry-test"]') as HTMLButtonElement;
    editBtn.click();
    await flushUi(4);

    const form = target.querySelector('.saved-add-form') as HTMLFormElement;
    const editTitle = target.querySelector('[data-testid="saved-edit-title"]');
    expect(editTitle?.textContent?.trim()).toBe('编辑转发配置');

    const portInput = form.querySelector('[data-testid="saved-form-port"]') as HTMLInputElement;
    const targetInput = form.querySelector('[data-testid="saved-form-target"]') as HTMLInputElement;

    setInputValue(portInput, '8888');
    setInputValue(targetInput, '127.0.0.1:9090');
    await flushUi(2);

    // Click submit (fails)
    const submitBtn = form.querySelector('[data-testid="saved-edit-submit"]') as HTMLButtonElement;
    submitBtn.click();
    await flushUi(6);

    // Visible error reported
    const errorBox = target.querySelector('.saved-status-box.error');
    expect(errorBox).not.toBeNull();
    expect(errorBox?.textContent).toContain('保存修改失败: 磁盘写入被拒绝 (EACCES)');

    // Exact unsaved fields remain in the still-open editor
    expect(target.querySelector('.saved-add-form')).not.toBeNull();
    expect((form.querySelector('[data-testid="saved-form-port"]') as HTMLInputElement).value).toBe('8888');
    expect((form.querySelector('[data-testid="saved-form-target"]') as HTMLInputElement).value).toBe('127.0.0.1:9090');

    // Now configure mock to succeed and retry
    shouldFail = false;
    submitBtn.click();
    await flushUi(6);

    // Succeeded: editor closed, table updated with 8888 and 127.0.0.1:9090
    expect(target.querySelector('.saved-add-form')).toBeNull();
    expect(target.textContent).toContain('8888');
    expect(target.textContent).toContain('127.0.0.1:9090');
    expect(savedDefs.length).toBe(1);
    expect(savedDefs[0].id).toBe('pf-retry-test');
  });

  // (f1) pending-save cancellation keeps row locked and isolates newer draft when old save settles (success or failure)
  it.each([
    { outcome: 'success' as const, desc: 'settles successfully' },
    { outcome: 'failure' as const, desc: 'rejects with error' },
  ])('(f1) pending-save cancellation keeps row locked and isolates newer draft when old save $desc', async ({ outcome }) => {
    let currentRules = [
      makeHostItem('pf-old', 'host-alpha', 'Alpha Server', 8081, '127.0.0.1:3000', 'Old Rule'),
      makeHostItem('pf-new', 'host-alpha', 'Alpha Server', 8082, '127.0.0.1:3000', 'New Rule'),
    ];
    const oldSaveDeferred = defer<any>({ expectRejection: outcome === 'failure' });
    cleanupDeferreds.push(() => {
      if (!oldSaveDeferred.isSettled()) {
        if (outcome === 'failure') {
          oldSaveDeferred.reject(new Error('Cleanup rejection'));
        } else {
          oldSaveDeferred.resolve({
            id: 'pf-old',
            owner: { kind: 'host', host_id: 'host-alpha' },
            forward_type: 'local',
            local_port: 8111,
            remote_target: '127.0.0.1:3000',
            description: 'Old Rule',
          });
        }
      }
    });

    let saveCalls = 0;
    let capturedSubmittedDef: any = null;

    invokeMock.mockImplementation(async (cmd: string, args?: any) => {
      if (cmd === 'list_saved_port_forwards') {
        return makeSnapshot(currentRules);
      }
      if (cmd === 'save_port_forward_definition') {
        saveCalls++;
        capturedSubmittedDef = args.definition;
        return oldSaveDeferred.promise;
      }
      throw new Error(`Unhandled mock command: ${cmd}`);
    });

    mountHarness({ activeHostId: 'host-alpha' });
    await flushUi(6);

    // Edit pf-old
    const editOldBtn = target.querySelector('[data-testid="saved-action-edit-pf-old"]') as HTMLButtonElement;
    editOldBtn.click();
    await flushUi(4);

    const form = target.querySelector('.saved-add-form') as HTMLFormElement;
    expect(form).not.toBeNull();
    const portInput = form.querySelector('[data-testid="saved-form-port"]') as HTMLInputElement;
    setInputValue(portInput, '8111');
    await flushUi(2);

    // Submit save for pf-old (now pending)
    const submitBtn = form.querySelector('[data-testid="saved-edit-submit"]') as HTMLButtonElement;
    submitBtn.click();
    await flushUi(4);

    // Observe invoke before proceeding
    expect(saveCalls).toBe(1);
    expect(capturedSubmittedDef).not.toBeNull();
    expect(capturedSubmittedDef.id).toBe('pf-old');
    expect(capturedSubmittedDef.local_port).toBe(8111);

    // Cancel button MUST be enabled while save is pending
    const cancelBtn = target.querySelector('[data-testid="saved-edit-cancel"]') as HTMLButtonElement;
    expect(cancelBtn).not.toBeNull();
    expect(cancelBtn.disabled).toBe(false);

    // Click actual enabled Cancel button
    cancelBtn.click();
    await flushUi(4);

    // Assert form closes
    expect(target.querySelector('.saved-add-form')).toBeNull();

    // Assert pending row remains locked!
    const editOldBtnLocked = target.querySelector('[data-testid="saved-action-edit-pf-old"]') as HTMLButtonElement;
    expect(editOldBtnLocked.disabled).toBe(true);
    expect(editOldBtnLocked.title).toBe('操作进行中...');

    // Reopen another row (pf-new)
    const editNewBtn = target.querySelector('[data-testid="saved-action-edit-pf-new"]') as HTMLButtonElement;
    expect(editNewBtn.disabled).toBe(false);
    editNewBtn.click();
    await flushUi(4);

    const newForm = target.querySelector('.saved-add-form') as HTMLFormElement;
    expect(newForm).not.toBeNull();
    const ownerReadonly = target.querySelector('[data-testid="saved-edit-owner-readonly"]');
    expect(ownerReadonly?.textContent).toContain('Alpha Server');

    // Input all relevant fields on newer draft
    const portInputNew = newForm.querySelector('[data-testid="saved-form-port"]') as HTMLInputElement;
    const targetInputNew = newForm.querySelector('[data-testid="saved-form-target"]') as HTMLInputElement;
    const descInputNew = newForm.querySelector('[data-testid="saved-form-desc"]') as HTMLInputElement;

    setInputValue(portInputNew, '8222');
    setInputValue(targetInputNew, '127.0.0.1:5555');
    setInputValue(descInputNew, 'Updated New Draft');
    await flushUi(2);

    // Now settle old save (success or failure)
    if (outcome === 'success') {
      currentRules = [
        makeHostItem('pf-old', 'host-alpha', 'Alpha Server', 8111, '127.0.0.1:3000', 'Old Rule'),
        makeHostItem('pf-new', 'host-alpha', 'Alpha Server', 8082, '127.0.0.1:3000', 'New Rule'),
      ];
      oldSaveDeferred.resolve({
        id: capturedSubmittedDef.id,
        owner: capturedSubmittedDef.owner,
        forward_type: 'local',
        local_port: capturedSubmittedDef.local_port,
        remote_target: capturedSubmittedDef.remote_target,
        description: capturedSubmittedDef.description,
      });
    } else {
      oldSaveDeferred.reject(new Error('旧规则保存失败: 磁盘写入超时'));
    }
    await flushUi(6);

    // Assert new draft and owner stay intact
    expect(target.querySelector('.saved-add-form')).not.toBeNull();
    expect(target.querySelector('[data-testid="saved-edit-owner-readonly"]')?.textContent).toContain('Alpha Server');
    expect((target.querySelector('[data-testid="saved-form-port"]') as HTMLInputElement).value).toBe('8222');
    expect((target.querySelector('[data-testid="saved-form-target"]') as HTMLInputElement).value).toBe('127.0.0.1:5555');
    expect((target.querySelector('[data-testid="saved-form-desc"]') as HTMLInputElement).value).toBe('Updated New Draft');

    // Assert no stale error!
    expect(target.querySelector('.saved-status-box.error')).toBeNull();

    // Assert old row lock is released after settlement
    const editOldBtnAfter = target.querySelector('[data-testid="saved-action-edit-pf-old"]') as HTMLButtonElement;
    expect(editOldBtnAfter.disabled).toBe(false);
    expect(editOldBtnAfter.title).not.toBe('操作进行中...');
  });

  // (f2) direct switch to another edit row without cancel preserves newer draft when old save settles
  it('(f2) direct switch to another edit row without cancel preserves newer draft when old save settles', async () => {
    let currentRules = [
      makeHostItem('pf-old', 'host-alpha', 'Alpha Server', 8081, '127.0.0.1:3000', 'Old Rule'),
      makeHostItem('pf-new', 'host-alpha', 'Alpha Server', 8082, '127.0.0.1:3000', 'New Rule'),
    ];
    const saveDeferred = defer<any>();
    cleanupDeferreds.push(() => {
      if (!saveDeferred.isSettled()) {
        saveDeferred.resolve({
          id: 'pf-old',
          owner: { kind: 'host', host_id: 'host-alpha' },
          forward_type: 'local',
          local_port: 8111,
          remote_target: '127.0.0.1:3000',
          description: 'Old Rule',
        });
      }
    });

    invokeMock.mockImplementation(async (cmd: string, args?: any) => {
      if (cmd === 'list_saved_port_forwards') {
        return makeSnapshot(currentRules);
      }
      if (cmd === 'save_port_forward_definition') {
        return saveDeferred.promise;
      }
      throw new Error(`Unhandled mock command: ${cmd}`);
    });

    mountHarness({ activeHostId: 'host-alpha' });
    await flushUi(6);

    // Edit pf-old
    const editOldBtn = target.querySelector('[data-testid="saved-action-edit-pf-old"]') as HTMLButtonElement;
    editOldBtn.click();
    await flushUi(4);

    const form = target.querySelector('.saved-add-form') as HTMLFormElement;
    const portInput = form.querySelector('[data-testid="saved-form-port"]') as HTMLInputElement;
    setInputValue(portInput, '8111');
    await flushUi(2);

    // Submit save for pf-old (pending)
    const submitBtn = form.querySelector('[data-testid="saved-edit-submit"]') as HTMLButtonElement;
    submitBtn.click();
    await flushUi(4);

    // Switch directly to pf-new
    const editNewBtn = target.querySelector('[data-testid="saved-action-edit-pf-new"]') as HTMLButtonElement;
    editNewBtn.click();
    await flushUi(4);

    // User edits pf-new port to 8222
    const portInputNew = target.querySelector('[data-testid="saved-form-port"]') as HTMLInputElement;
    setInputValue(portInputNew, '8222');
    await flushUi(2);

    // Verify editor is currently open with pf-new owner and port 8222
    expect(target.querySelector('[data-testid="saved-edit-owner-readonly"]')?.textContent).toContain('Alpha Server');
    expect(portInputNew.value).toBe('8222');

    // Settle old delayed save
    currentRules = [
      makeHostItem('pf-old', 'host-alpha', 'Alpha Server', 8111, '127.0.0.1:3000', 'Old Rule'),
      makeHostItem('pf-new', 'host-alpha', 'Alpha Server', 8082, '127.0.0.1:3000', 'New Rule'),
    ];
    saveDeferred.resolve({
      id: 'pf-old',
      owner: { kind: 'host', host_id: 'host-alpha' },
      forward_type: 'local',
      local_port: 8111,
      remote_target: '127.0.0.1:3000',
      description: 'Old Rule',
    });
    await flushUi(6);

    // pf-new editor remains intact with port 8222
    expect(target.querySelector('.saved-add-form')).not.toBeNull();
    expect((target.querySelector('[data-testid="saved-form-port"]') as HTMLInputElement).value).toBe('8222');
  });

  // (g1) context switch A->B->A closes editor and stale success or error cannot revive it while mounted
  it('(g1) context switch A->B->A closes editor and stale success or error cannot revive it while mounted', async () => {
    const currentRules = [
      makeHostItem('pf-ctx', 'host-alpha', 'Alpha Server', 8081, '127.0.0.1:3000', 'Ctx Rule'),
    ];
    const saveDeferred = defer<any>();
    cleanupDeferreds.push(() => {
      if (!saveDeferred.isSettled()) {
        saveDeferred.resolve({
          id: 'pf-ctx',
          owner: { kind: 'host', host_id: 'host-alpha' },
          forward_type: 'local',
          local_port: 8099,
          remote_target: '127.0.0.1:3000',
          description: 'Ctx Rule',
        });
      }
    });

    let saveCalled = false;
    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'list_saved_port_forwards') {
        return makeSnapshot(currentRules);
      }
      if (cmd === 'save_port_forward_definition') {
        saveCalled = true;
        return saveDeferred.promise;
      }
      throw new Error(`Unhandled mock command: ${cmd}`);
    });

    const parentSettledMock = vi.fn();
    const harness = mountHarness({
      activeHostId: 'host-alpha',
      onMutationSettled: parentSettledMock,
    });
    await flushUi(6);

    const editBtn = target.querySelector('[data-testid="saved-action-edit-pf-ctx"]') as HTMLButtonElement;
    editBtn.click();
    await flushUi(4);

    const portInput = target.querySelector('[data-testid="saved-form-port"]') as HTMLInputElement;
    setInputValue(portInput, '8099');
    await flushUi(2);

    const submitBtn = target.querySelector('[data-testid="saved-edit-submit"]') as HTMLButtonElement;
    submitBtn.click();
    await flushUi(4);

    expect(saveCalled).toBe(true);

    // Host switches A -> B
    harness.updateSession('host-beta', 'Beta Server', 'sess-200', 'connected', 2);
    await flushUi(4);

    // Verify editor actually closes on context switch
    expect(target.querySelector('.saved-add-form')).toBeNull();

    // Host switches B -> A
    harness.updateSession('host-alpha', 'Alpha Server', 'sess-300', 'connected', 3);
    await flushUi(4);

    // Editor remains closed
    expect(target.querySelector('.saved-add-form')).toBeNull();

    // Settle pending save while component remains mounted
    saveDeferred.resolve({
      id: 'pf-ctx',
      owner: { kind: 'host', host_id: 'host-alpha' },
      forward_type: 'local',
      local_port: 8099,
      remote_target: '127.0.0.1:3000',
      description: 'Ctx Rule',
    });
    await flushUi(6);

    // Editor and error cannot revive while mounted
    expect(target.querySelector('.saved-add-form')).toBeNull();
    expect(target.querySelector('.saved-status-box.error')).toBeNull();

    // Parent callback called once
    expect(parentSettledMock).toHaveBeenCalledTimes(1);
  });

  // (g2) unmount during pending save still invokes captured parent callback once and makes no stale snapshot requests
  it('(g2) unmount during pending save still invokes captured parent callback once and makes no stale snapshot requests', async () => {
    const currentRules = [
      makeHostItem('pf-ctx2', 'host-alpha', 'Alpha Server', 8081, '127.0.0.1:3000', 'Ctx Rule 2'),
    ];
    const saveDeferred = defer<any>();
    cleanupDeferreds.push(() => {
      if (!saveDeferred.isSettled()) {
        saveDeferred.resolve({
          id: 'pf-ctx2',
          owner: { kind: 'host', host_id: 'host-alpha' },
          forward_type: 'local',
          local_port: 8099,
          remote_target: '127.0.0.1:3000',
          description: 'Ctx Rule 2',
        });
      }
    });

    let listCallCount = 0;
    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'list_saved_port_forwards') {
        listCallCount++;
        return makeSnapshot(currentRules);
      }
      if (cmd === 'save_port_forward_definition') {
        return saveDeferred.promise;
      }
      throw new Error(`Unhandled mock command: ${cmd}`);
    });

    const parentSettledMock = vi.fn();
    const harness = mountHarness({
      activeHostId: 'host-alpha',
      onMutationSettled: parentSettledMock,
    });
    await flushUi(6);

    const editBtn = target.querySelector('[data-testid="saved-action-edit-pf-ctx2"]') as HTMLButtonElement;
    editBtn.click();
    await flushUi(4);

    const portInput = target.querySelector('[data-testid="saved-form-port"]') as HTMLInputElement;
    setInputValue(portInput, '8099');
    await flushUi(2);

    const submitBtn = target.querySelector('[data-testid="saved-edit-submit"]') as HTMLButtonElement;
    submitBtn.click();
    await flushUi(4);

    const listCallsBeforeUnmount = listCallCount;

    // Explicitly unmount using local tracking helper while save is still pending
    await unmountTracked(harness);
    await flushUi(4);

    const listCallsAtUnmount = listCallCount;
    expect(listCallsAtUnmount).toBe(listCallsBeforeUnmount);

    // Settle pending save after unmount
    saveDeferred.resolve({
      id: 'pf-ctx2',
      owner: { kind: 'host', host_id: 'host-alpha' },
      forward_type: 'local',
      local_port: 8099,
      remote_target: '127.0.0.1:3000',
      description: 'Ctx Rule 2',
    });
    await flushUi(6);

    // Captured parent callback called exactly once
    expect(parentSettledMock).toHaveBeenCalledTimes(1);

    // No stale snapshot request made after unmount
    expect(listCallCount).toBe(listCallsAtUnmount);
  });

  // (h) unconfirmed/corrupt snapshot and row removed/runtime changed on refresh deny edit/save until valid current state
  it('(h) unconfirmed/corrupt snapshot and row removed/runtime changed on refresh deny edit/save until valid current state', async () => {
    let currentSnapshot = makeSnapshot([], false, '数据库损坏 (corrupted)');
    let saveIpcAttempted = false;

    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'list_saved_port_forwards') {
        return currentSnapshot;
      }
      if (cmd === 'save_port_forward_definition') {
        saveIpcAttempted = true;
        throw new Error('Should not save on invalid state');
      }
      throw new Error(`Unhandled mock command: ${cmd}`);
    });

    mountHarness({ activeHostId: 'host-alpha' });
    await flushUi(6);

    // 1. Corrupt snapshot blocks edit operations
    const addBtn = target.querySelector('.btn-add-saved') as HTMLButtonElement;
    expect(addBtn.disabled).toBe(true);

    // Now provide valid snapshot with a stopped rule
    let ruleItem = makeHostItem('pf-refresh-target', 'host-alpha', 'Alpha Server', 8081, '127.0.0.1:3000', 'Target Rule');
    currentSnapshot = makeSnapshot([ruleItem], true, null);

    const refreshBtn = target.querySelector('.btn-saved-refresh') as HTMLButtonElement;
    refreshBtn.click();
    await flushUi(6);

    const editBtn = target.querySelector('[data-testid="saved-action-edit-pf-refresh-target"]') as HTMLButtonElement;
    expect(editBtn.disabled).toBe(false);
    editBtn.click();
    await flushUi(4);

    // 2. Row removed on refresh while editing
    currentSnapshot = makeSnapshot([], true, null);
    refreshBtn.click();
    await flushUi(6);

    // User clicks submit on the vanished rule
    const submitBtn = target.querySelector('[data-testid="saved-edit-submit"]') as HTMLButtonElement;
    submitBtn.click();
    await flushUi(4);

    // Save blocked with visible feedback, draft remains
    expect(target.querySelector('.saved-status-box.error')?.textContent).toContain('待编辑的配置规则已不存在或已被移除');
    expect(target.querySelector('.saved-add-form')).not.toBeNull();
    expect(saveIpcAttempted).toBe(false);

    // 3. Mutate SAME SELECTED ID from runtime:null to active runtime in confirmed native snapshot
    ruleItem = makeHostItem('pf-refresh-target', 'host-alpha', 'Alpha Server', 8081, '127.0.0.1:3000', 'Target Rule', null);
    currentSnapshot = makeSnapshot([ruleItem], true, null);
    refreshBtn.click();
    await flushUi(6);

    // Open edit on SAME SELECTED ID again
    const editBtnAgain = target.querySelector('[data-testid="saved-action-edit-pf-refresh-target"]') as HTMLButtonElement;
    expect(editBtnAgain.disabled).toBe(false);
    editBtnAgain.click();
    await flushUi(4);

    // Input changes on draft
    const form = target.querySelector('.saved-add-form') as HTMLFormElement;
    expect(form).not.toBeNull();
    const portInput = form.querySelector('[data-testid="saved-form-port"]') as HTMLInputElement;
    setInputValue(portInput, '8099');
    await flushUi(2);

    // Now mutate SAME SELECTED ID to active runtime in confirmed snapshot
    const activeRuntime = makeHostRuntime('pf-refresh-target', 8081, '127.0.0.1:3000', 'Target Rule', 'active', null);
    ruleItem = makeHostItem('pf-refresh-target', 'host-alpha', 'Alpha Server', 8081, '127.0.0.1:3000', 'Target Rule', activeRuntime);
    currentSnapshot = makeSnapshot([ruleItem], true, null);
    refreshBtn.click();
    await flushUi(6);

    // Submit via actual form
    saveIpcAttempted = false;
    const submitBtn2 = target.querySelector('[data-testid="saved-edit-submit"]') as HTMLButtonElement;
    submitBtn2.click();
    await flushUi(4);

    // Assert save IPC never called
    expect(saveIpcAttempted).toBe(false);

    // Assert draft retained with modified port
    expect(target.querySelector('.saved-add-form')).not.toBeNull();
    expect((target.querySelector('[data-testid="saved-form-port"]') as HTMLInputElement).value).toBe('8099');

    // Assert visible stop-first feedback
    expect(target.querySelector('.saved-status-box.error')?.textContent).toContain('该规则当前存在运行态，先停止再保存修改');

    // On row, edit button is disabled with stop-first title
    const editRunningBtn = target.querySelector('[data-testid="saved-action-edit-pf-refresh-target"]') as HTMLButtonElement;
    expect(editRunningBtn.disabled).toBe(true);
    expect(editRunningBtn.title).toBe('先停止再编辑');
  });

  // (i) edit locks that row in DOM and handlers against start and delete
  it('(i) edit locks that row in DOM and handlers against start and delete', async () => {
    const currentRules = [
      makeHostItem('pf-lock-test', 'host-alpha', 'Alpha Server', 8081, '127.0.0.1:3000', 'Lock Test Rule'),
    ];

    invokeMock.mockImplementation(async (cmd: string) => {
      if (cmd === 'list_saved_port_forwards') {
        return makeSnapshot(currentRules);
      }
      throw new Error(`Unhandled mock command: ${cmd}`);
    });

    mountHarness({ activeHostId: 'host-alpha' });
    await flushUi(6);

    const startBtn = target.querySelector('.saved-action-start') as HTMLButtonElement;
    const deleteBtn = target.querySelector('.saved-action-delete') as HTMLButtonElement;
    const editBtn = target.querySelector('[data-testid="saved-action-edit-pf-lock-test"]') as HTMLButtonElement;

    expect(startBtn.disabled).toBe(false);
    expect(deleteBtn.disabled).toBe(false);

    // Start editing pf-lock-test
    editBtn.click();
    await flushUi(4);

    // Both start and delete for that row must now be disabled in DOM
    expect(startBtn.disabled).toBe(true);
    expect(startBtn.title).toContain('正在编辑此配置');

    expect(deleteBtn.disabled).toBe(true);
    expect(deleteBtn.title).toContain('正在编辑此配置');
  });
});
