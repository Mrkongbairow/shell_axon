import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';
import HostGroupManagerHarness from './fixtures/HostGroupManagerHarness.svelte';
import type { HostItem } from '../types/workspace';
import * as tauriClient from '../services/tauriClient';

async function flushUi(passes = 4) {
  for (let i = 0; i < passes; i++) {
    await Promise.resolve();
    await tick();
  }
}

interface TrackedDeferred<T> {
  promise: Promise<T>;
  resolve: (value: T | PromiseLike<T>) => void;
  reject: (reason?: any) => void;
  isExpectedRejection: () => boolean;
  expectRejection: () => void;
  isSettled: boolean;
}

function createDeferred<T>(expectedRejection = false): TrackedDeferred<T> {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: any) => void;
  let isExpected = expectedRejection;
  let isSettled = false;
  const promise = new Promise<T>((res, rej) => {
    resolve = (val) => {
      isSettled = true;
      res(val);
    };
    reject = (err) => {
      isSettled = true;
      rej(err);
    };
  });
  return {
    promise,
    resolve,
    reject,
    isExpectedRejection: () => isExpected,
    expectRejection: () => {
      isExpected = true;
    },
    get isSettled() {
      return isSettled;
    },
  };
}

const sampleHosts: HostItem[] = [
  {
    id: 'host-1',
    name: 'web-prod-01',
    host: '10.0.1.12',
    port: 22,
    protocol: 'SSH',
    os: 'Ubuntu 22.04',
    latencyMs: 20,
    username: 'ops',
    authMethod: 'key_file',
    group: '生产环境',
    status: 'online',
    isFavorite: true,
  },
  {
    id: 'host-2',
    name: 'api-dev-01',
    host: '192.168.1.105',
    port: 22,
    protocol: 'SSH',
    os: 'Ubuntu 24.04',
    latencyMs: 5,
    username: 'dev',
    authMethod: 'password',
    group: '开发环境',
    status: 'offline',
    isFavorite: false,
  },
];

describe('Host Group Management - Codex Plan Acceptance Suite', () => {
  let target: HTMLElement;
  const mountedInstances: Array<any> = [];
  const trackedDeferreds: Array<TrackedDeferred<any>> = [];

  function registerTrackedDeferred<T>(expectedRejection = false): TrackedDeferred<T> {
    const deferred = createDeferred<T>(expectedRejection);
    trackedDeferreds.push(deferred);
    return deferred;
  }

  function ownedMount(props: any) {
    const instance = mount(HostGroupManagerHarness, {
      target,
      props,
    });
    mountedInstances.push(instance);
    return instance;
  }

  async function ownedUnmount(instance: any): Promise<void> {
    const idx = mountedInstances.indexOf(instance);
    if (idx !== -1) {
      mountedInstances.splice(idx, 1);
    }
    await unmount(instance);
  }

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
    trackedDeferreds.length = 0;
  });

  afterEach(async () => {
    const teardownErrors: unknown[] = [];

    // 1. Centrally owned async unmount cleanup exactly once
    while (mountedInstances.length > 0) {
      const inst = mountedInstances[mountedInstances.length - 1];
      try {
        await ownedUnmount(inst);
      } catch (err) {
        teardownErrors.push(err);
      }
    }

    // 2. Explicitly settle/await consumed deferred promises
    const activeDeferreds = [...trackedDeferreds];
    trackedDeferreds.length = 0;
    for (const d of activeDeferreds) {
      if (!d.isSettled) {
        d.resolve([] as any);
      }
    }
    try {
      const settlements = await Promise.allSettled(activeDeferreds.map((d) => d.promise));
      for (let i = 0; i < settlements.length; i++) {
        const settlement = settlements[i];
        const entry = activeDeferreds[i];
        if (settlement && entry && settlement.status === 'rejected') {
          if (!entry.isExpectedRejection()) {
            const reason = settlement.reason;
            teardownErrors.push(
              new Error(
                `Unexpected unhandled deferred rejection in teardown: ${
                  reason instanceof Error ? reason.stack || reason.message : String(reason)
                }`
              )
            );
          }
        }
      }
      await flushUi(4);
    } catch (err) {
      teardownErrors.push(err);
    } finally {
      trackedDeferreds.length = 0;
      vi.restoreAllMocks();
      if (target && target.parentNode) {
        target.remove();
      }
      document.body.innerHTML = '';
      if (teardownErrors.length === 1) {
        throw teardownErrors[0];
      } else if (teardownErrors.length > 1) {
        throw new AggregateError(teardownErrors, `Teardown encountered ${teardownErrors.length} unexpected errors`);
      }
    }
  });

  // ---------------------------------------------------------------------------
  // 1. Persisted empty groups visibility and creation flows
  // ---------------------------------------------------------------------------

  it('renders persisted empty group with hosts=[] in All view with count 0, truthful empty text, and rename/delete/order controls', async () => {
    const emptyGroup: tauriClient.HostGroup = {
      id: 'grp-empty-1',
      name: '预发布环境',
      order: 1,
      createdAtUtc: 100,
      updatedAtUtc: 100,
    };
    vi.spyOn(tauriClient, 'listHostGroups').mockResolvedValue([emptyGroup]);

    ownedMount({ hosts: [] });
    await flushUi();

    const container = target.querySelector('[data-testid="group-container-预发布环境"]');
    expect(container).not.toBeNull();
    expect(container?.querySelector('.group-name')?.textContent).toBe('预发布环境');
    expect(container?.querySelector('.group-count')?.textContent).toBe('0');

    const emptyState = container?.querySelector('[data-testid="empty-group-预发布环境"]');
    expect(emptyState).not.toBeNull();
    expect(emptyState?.textContent).toContain('此分组暂无主机');

    expect(target.querySelector('[data-testid="btn-rename-group-预发布环境"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="btn-delete-group-预发布环境"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="btn-move-up-group-预发布环境"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="btn-move-down-group-预发布环境"]')).not.toBeNull();
  });

  it('allows standalone group creation from sidebar header without configuring a host', async () => {
    const createdGroup: tauriClient.HostGroup = {
      id: 'grp-standalone-1',
      name: '大数据集群',
      order: 1,
      createdAtUtc: 200,
      updatedAtUtc: 200,
    };

    let groupsState: tauriClient.HostGroup[] = [];
    vi.spyOn(tauriClient, 'listHostGroups').mockImplementation(async () => [...groupsState]);
    const createSpy = vi.spyOn(tauriClient, 'createHostGroup').mockImplementation(async (name: string) => {
      const g = { ...createdGroup, name };
      groupsState.push(g);
      return g;
    });

    ownedMount({ hosts: [] });
    await flushUi();

    const addGroupBtn = target.querySelector('[data-testid="btn-add-group"]') as HTMLButtonElement;
    expect(addGroupBtn).not.toBeNull();
    addGroupBtn.click();
    await flushUi();

    const input = target.querySelector('[data-testid="input-new-group-standalone"]') as HTMLInputElement;
    expect(input).not.toBeNull();

    input.value = '大数据集群';
    input.dispatchEvent(new Event('input'));
    await flushUi();

    const confirmBtn = target.querySelector('[data-testid="btn-confirm-group-standalone"]') as HTMLButtonElement;
    expect(confirmBtn).not.toBeNull();
    confirmBtn.click();
    await flushUi();

    expect(createSpy).toHaveBeenCalledWith('大数据集群');
    expect(target.querySelector('[data-testid="group-container-大数据集群"]')).not.toBeNull();
  });

  it('validates empty name in standalone creator and does not dispatch IPC', async () => {
    vi.spyOn(tauriClient, 'listHostGroups').mockResolvedValue([]);
    const createSpy = vi.spyOn(tauriClient, 'createHostGroup');

    ownedMount({ hosts: [] });
    await flushUi();

    (target.querySelector('[data-testid="btn-add-group"]') as HTMLButtonElement).click();
    await flushUi();

    const input = target.querySelector('[data-testid="input-new-group-standalone"]') as HTMLInputElement;
    input.value = '   ';
    input.dispatchEvent(new Event('input'));
    await flushUi();

    (target.querySelector('[data-testid="btn-confirm-group-standalone"]') as HTMLButtonElement).click();
    await flushUi();

    expect(createSpy).not.toHaveBeenCalled();
    const errorEl = target.querySelector('[data-testid="standalone-group-error"]');
    expect(errorEl?.textContent).toContain('请输入分组名称');
  });

  // ---------------------------------------------------------------------------
  // 2. Originating Modal/Creator and Selection (HG02)
  // ---------------------------------------------------------------------------

  it('preserves existing inline create in host-modal and updates modal formGroup on positive completion', async () => {
    let groupsState: tauriClient.HostGroup[] = [];
    vi.spyOn(tauriClient, 'listHostGroups').mockImplementation(async () => [...groupsState]);
    const createSpy = vi.spyOn(tauriClient, 'createHostGroup').mockImplementation(async (name: string) => {
      const g = {
        id: 'grp-modal-1',
        name,
        order: groupsState.length + 1,
        createdAtUtc: 300,
        updatedAtUtc: 300,
      };
      groupsState.push(g);
      return g;
    });

    ownedMount({ hosts: sampleHosts });
    await flushUi();

    (target.querySelector('[data-testid="btn-add-host"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="advanced-settings-summary"]') as HTMLElement).click();
    await flushUi();

    (target.querySelector('[data-testid="btn-create-group"]') as HTMLButtonElement).click();
    await flushUi();

    const input = target.querySelector('[data-testid="input-new-group"]') as HTMLInputElement;
    input.value = 'AI计算组';
    input.dispatchEvent(new Event('input'));
    await flushUi();

    (target.querySelector('[data-testid="btn-confirm-group"]') as HTMLButtonElement).click();
    await flushUi();

    expect(createSpy).toHaveBeenCalledWith('AI计算组');
    const select = target.querySelector('[data-testid="select-host-group"]') as HTMLSelectElement;
    expect(select.value).toBe('AI计算组');
  });

  it('pending inline create with close origin and open replacement modal leaves new draft untouched', async () => {
    let groupsState: tauriClient.HostGroup[] = [];
    vi.spyOn(tauriClient, 'listHostGroups').mockImplementation(async () => [...groupsState]);

    const deferred = registerTrackedDeferred<tauriClient.HostGroup>();
    const createSpy = vi.spyOn(tauriClient, 'createHostGroup').mockImplementation(async (name: string) => {
      return deferred.promise;
    });

    ownedMount({ hosts: sampleHosts });
    await flushUi();

    // 1. Open create host modal (Modal A)
    (target.querySelector('[data-testid="btn-add-host"]') as HTMLButtonElement).click();
    await flushUi();

    // Start inline group creation in Modal A
    (target.querySelector('[data-testid="btn-create-group"]') as HTMLButtonElement).click();
    await flushUi();

    const input = target.querySelector('[data-testid="input-new-group"]') as HTMLInputElement;
    input.value = '新模态组A';
    input.dispatchEvent(new Event('input'));
    await flushUi();

    // Click confirm -> createHostGroup is now pending in background
    (target.querySelector('[data-testid="btn-confirm-group"]') as HTMLButtonElement).click();
    await flushUi();

    expect(createSpy).toHaveBeenCalledWith('新模态组A');

    // 2. User closes Modal A
    const closeBtn = target.querySelector('.close-icon-btn') as HTMLButtonElement;
    closeBtn.click();
    await flushUi();

    expect(target.querySelector('.modal-box')).toBeNull();

    // 3. User opens edit modal for host-2 (Modal B), which has group '开发环境'
    const editBtns = target.querySelectorAll('.action-btn.edit-btn');
    const editBtn = editBtns[1] as HTMLButtonElement;
    expect(editBtn).not.toBeNull();
    editBtn.click();
    await flushUi();
    (target.querySelector('[data-testid="advanced-settings-summary"]') as HTMLElement).click();
    await flushUi();

    const modalBTitle = target.querySelector('#modal-title');
    expect(modalBTitle?.textContent).toBe('编辑主机连接');
    const selectB = target.querySelector('[data-testid="select-host-group"]') as HTMLSelectElement;
    expect(selectB.value).toBe('开发环境');

    // 4. Now background createHostGroup for Modal A settles
    const createdA: tauriClient.HostGroup = {
      id: 'grp-a',
      name: '新模态组A',
      order: 1,
      createdAtUtc: 1,
      updatedAtUtc: 1,
    };
    groupsState.push(createdA);
    deferred.resolve(createdA);
    await flushUi(4);

    // 5. Modal B's draft is pristine: select is STILL '开发环境', creator not reopened, no error banner
    expect(selectB.value).toBe('开发环境');
    expect(target.querySelector('[data-testid="input-new-group"]')).toBeNull();
    expect(target.querySelector('[data-testid="group-mutation-error"]')).toBeNull();
  });

  it('pending inline create with selection changed within origin form preserves user selection', async () => {
    let groupsState: tauriClient.HostGroup[] = [];
    vi.spyOn(tauriClient, 'listHostGroups').mockImplementation(async () => [...groupsState]);

    const deferred = registerTrackedDeferred<tauriClient.HostGroup>();
    const createSpy = vi.spyOn(tauriClient, 'createHostGroup').mockReturnValue(deferred.promise);

    ownedMount({ hosts: sampleHosts });
    await flushUi();

    (target.querySelector('[data-testid="btn-add-host"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="advanced-settings-summary"]') as HTMLElement).click();
    await flushUi();

    const select = target.querySelector('[data-testid="select-host-group"]') as HTMLSelectElement;
    select.value = '生产环境';
    select.dispatchEvent(new Event('change'));
    await flushUi();

    // Open inline creator and start create
    (target.querySelector('[data-testid="btn-create-group"]') as HTMLButtonElement).click();
    await flushUi();

    const input = target.querySelector('[data-testid="input-new-group"]') as HTMLInputElement;
    input.value = '后台计算组';
    input.dispatchEvent(new Event('input'));
    await flushUi();

    (target.querySelector('[data-testid="btn-confirm-group"]') as HTMLButtonElement).click();
    await flushUi();

    expect(createSpy).toHaveBeenCalledWith('后台计算组');
    expect(createSpy).toHaveBeenCalledTimes(1);

    // While pending, user deliberately changes dropdown selection to '开发环境'
    select.value = '开发环境';
    select.dispatchEvent(new Event('change'));
    await flushUi();

    // Now resolve the pending create
    const created: tauriClient.HostGroup = {
      id: 'grp-compute',
      name: '后台计算组',
      order: 1,
      createdAtUtc: 1,
      updatedAtUtc: 1,
    };
    groupsState.push(created);
    deferred.resolve(created);
    await flushUi(4);

    // User's deliberate change to '开发环境' was NOT overwritten
    expect(select.value).toBe('开发环境');
  });

  it('pending inline create with creator closure does not revive closed creator on error', async () => {
    const deferred = registerTrackedDeferred<tauriClient.HostGroup>(true);
    vi.spyOn(tauriClient, 'listHostGroups').mockResolvedValue([]);
    const createSpy = vi.spyOn(tauriClient, 'createHostGroup').mockReturnValue(deferred.promise);

    ownedMount({ hosts: sampleHosts });
    await flushUi();

    (target.querySelector('[data-testid="btn-add-host"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="advanced-settings-summary"]') as HTMLElement).click();
    await flushUi();

    (target.querySelector('[data-testid="btn-create-group"]') as HTMLButtonElement).click();
    await flushUi();

    const input = target.querySelector('[data-testid="input-new-group"]') as HTMLInputElement;
    input.value = '失败组';
    input.dispatchEvent(new Event('input'));
    await flushUi();

    (target.querySelector('[data-testid="btn-confirm-group"]') as HTMLButtonElement).click();
    await flushUi();

    expect(createSpy).toHaveBeenCalledWith('失败组');
    expect(createSpy).toHaveBeenCalledTimes(1);

    // While pending, user cancels creator via cancel button
    const cancelBtn = target.querySelector('[data-testid="btn-cancel-group"]') as HTMLButtonElement;
    expect(cancelBtn).not.toBeNull();
    cancelBtn.click();
    await flushUi();

    expect(target.querySelector('[data-testid="input-new-group"]')).toBeNull();

    // Reject deferred
    deferred.expectRejection();
    deferred.reject(new Error('原生唯一键冲突'));
    await flushUi(4);

    // Closed creator is NOT revived, and no error banner appears
    expect(target.querySelector('[data-testid="input-new-group"]')).toBeNull();
    expect(target.querySelector('.group-error')).toBeNull();
  });

  // ---------------------------------------------------------------------------
  // 3. Rename & Delete Lifetime, Reconciliation & False Deletions (HG01)
  // ---------------------------------------------------------------------------

  it('empty group rename and cancel call exact native ID and update UI', async () => {
    const initialGroup: tauriClient.HostGroup = {
      id: 'grp-empty-rename',
      name: '预发组',
      order: 1,
      createdAtUtc: 100,
      updatedAtUtc: 100,
    };
    let groupsState = [initialGroup];
    vi.spyOn(tauriClient, 'listHostGroups').mockImplementation(async () => [...groupsState]);
    const renameSpy = vi.spyOn(tauriClient, 'renameHostGroup').mockImplementation(async (id, name) => {
      const renamed = { ...initialGroup, name, updatedAtUtc: 200 };
      groupsState = [renamed];
      return renamed;
    });
    const promptSpy = vi.spyOn(window, 'prompt');
    const onGroupsChanged = vi.fn();

    ownedMount({ hosts: [], onGroupsChanged });
    await flushUi();

    // 1. Cancel rename
    promptSpy.mockReturnValueOnce(null);
    (target.querySelector('[data-testid="btn-rename-group-预发组"]') as HTMLButtonElement).click();
    await flushUi();
    expect(renameSpy).not.toHaveBeenCalled();

    // 2. Confirm rename
    promptSpy.mockReturnValueOnce('预发组-新');
    (target.querySelector('[data-testid="btn-rename-group-预发组"]') as HTMLButtonElement).click();
    await flushUi(4);

    expect(renameSpy).toHaveBeenCalledWith('grp-empty-rename', '预发组-新');
    expect(onGroupsChanged).toHaveBeenCalled();
    expect(target.querySelector('[data-testid="group-container-预发组-新"]')).not.toBeNull();
  });

  it('rename committing after child unmount invokes owning onGroupsChanged exactly once without stale local writes', async () => {
    const initialGroup: tauriClient.HostGroup = {
      id: 'grp-unmount-rename',
      name: '卸载前改名组',
      order: 1,
      createdAtUtc: 100,
      updatedAtUtc: 100,
    };
    vi.spyOn(tauriClient, 'listHostGroups').mockResolvedValue([initialGroup]);

    const deferred = registerTrackedDeferred<tauriClient.HostGroup>();
    const renameSpy = vi.spyOn(tauriClient, 'renameHostGroup').mockReturnValue(deferred.promise);
    vi.spyOn(window, 'prompt').mockReturnValue('卸载后已改名');
    const onGroupsChanged = vi.fn().mockResolvedValue(undefined);

    const component = ownedMount({ hosts: [], onGroupsChanged });
    await flushUi();

    (target.querySelector('[data-testid="btn-rename-group-卸载前改名组"]') as HTMLButtonElement).click();
    await tick();

    expect(renameSpy).toHaveBeenCalledTimes(1);
    expect(onGroupsChanged).not.toHaveBeenCalled();

    // Unmount while IPC is pending
    await ownedUnmount(component);
    expect(target.children.length).toBe(0);

    // Now native mutation commits
    deferred.resolve({
      ...initialGroup,
      name: '卸载后已改名',
      updatedAtUtc: 200,
    });
    await flushUi(4);

    // Owning callback is invoked exactly once
    expect(onGroupsChanged).toHaveBeenCalledTimes(1);
    // No stale local writes
    expect(target.children.length).toBe(0);
  });

  it('delete committing after child unmount invokes owning onGroupsChanged exactly once without stale local writes', async () => {
    const initialGroup: tauriClient.HostGroup = {
      id: 'grp-unmount-del',
      name: '卸载前删除组',
      order: 1,
      createdAtUtc: 100,
      updatedAtUtc: 100,
    };
    vi.spyOn(tauriClient, 'listHostGroups').mockResolvedValue([initialGroup]);

    const deferred = registerTrackedDeferred<boolean>();
    const deleteSpy = vi.spyOn(tauriClient, 'deleteHostGroup').mockReturnValue(deferred.promise);
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    const onGroupsChanged = vi.fn().mockResolvedValue(undefined);

    const component = ownedMount({ hosts: [], onGroupsChanged });
    await flushUi();

    (target.querySelector('[data-testid="btn-delete-group-卸载前删除组"]') as HTMLButtonElement).click();
    await tick();

    expect(deleteSpy).toHaveBeenCalledTimes(1);
    expect(onGroupsChanged).not.toHaveBeenCalled();

    // Unmount while IPC is pending
    await ownedUnmount(component);
    expect(target.children.length).toBe(0);

    // Now native mutation commits
    deferred.resolve(true);
    await flushUi(4);

    // Owning callback invoked exactly once
    expect(onGroupsChanged).toHaveBeenCalledTimes(1);
    expect(target.children.length).toBe(0);
  });

  it('parent reconciliation begins promptly upon mutation ack despite pending child list reread', async () => {
    const initialGroup: tauriClient.HostGroup = {
      id: 'grp-parallel-1',
      name: '并发刷新组',
      order: 1,
      createdAtUtc: 100,
      updatedAtUtc: 100,
    };
    const renamedGroup = { ...initialGroup, name: '并发刷新组-新' };

    const childReadDeferred = registerTrackedDeferred<tauriClient.HostGroup[]>();
    let listCall = 0;
    vi.spyOn(tauriClient, 'listHostGroups').mockImplementation(async () => {
      listCall++;
      if (listCall === 1) return [initialGroup];
      return childReadDeferred.promise;
    });
    vi.spyOn(tauriClient, 'renameHostGroup').mockResolvedValue(renamedGroup);
    vi.spyOn(window, 'prompt').mockReturnValue('并发刷新组-新');

    const parentDeferred = registerTrackedDeferred<void>();
    const onGroupsChanged = vi.fn().mockReturnValue(parentDeferred.promise);

    ownedMount({ hosts: [], onGroupsChanged });
    await flushUi();

    (target.querySelector('[data-testid="btn-rename-group-并发刷新组"]') as HTMLButtonElement).click();
    await flushUi(2);

    // Parent refresh was NOT delayed behind childReadDeferred: it was started promptly!
    expect(onGroupsChanged).toHaveBeenCalledTimes(1);

    // Child read is still pending
    expect(listCall).toBe(2);

    // Settle both
    parentDeferred.resolve();
    childReadDeferred.resolve([renamedGroup]);
    await flushUi(4);

    expect(target.querySelector('[data-testid="group-container-并发刷新组-新"]')).not.toBeNull();
  });

  it('deleteHostGroup returning false displays actionable error, keeps truthful state, and does NOT emit onGroupsChanged', async () => {
    const group: tauriClient.HostGroup = {
      id: 'grp-reject',
      name: '无法删除组',
      order: 1,
      createdAtUtc: 1,
      updatedAtUtc: 1,
    };
    vi.spyOn(tauriClient, 'listHostGroups').mockResolvedValue([group]);
    vi.spyOn(tauriClient, 'deleteHostGroup').mockResolvedValue(false);
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    const onGroupsChanged = vi.fn();

    ownedMount({ hosts: [], onGroupsChanged });
    await flushUi();

    (target.querySelector('[data-testid="btn-delete-group-无法删除组"]') as HTMLButtonElement).click();
    await flushUi(4);

    const errorEl = target.querySelector('[data-testid="group-mutation-error"]');
    expect(errorEl?.textContent).toContain('删除分组「无法删除组」失败');
    expect(target.querySelector('[data-testid="group-container-无法删除组"]')).not.toBeNull();
    expect(onGroupsChanged).not.toHaveBeenCalled();
  });

  it('rejected mutation results in zero onGroupsChanged callbacks and honest error banner', async () => {
    const group: tauriClient.HostGroup = {
      id: 'grp-fail-rename',
      name: '拒绝改名组',
      order: 1,
      createdAtUtc: 1,
      updatedAtUtc: 1,
    };
    vi.spyOn(tauriClient, 'listHostGroups').mockResolvedValue([group]);
    vi.spyOn(tauriClient, 'renameHostGroup').mockRejectedValue(new Error('原生校验未通过'));
    vi.spyOn(window, 'prompt').mockReturnValue('新名');
    const onGroupsChanged = vi.fn();

    ownedMount({ hosts: [], onGroupsChanged });
    await flushUi();

    (target.querySelector('[data-testid="btn-rename-group-拒绝改名组"]') as HTMLButtonElement).click();
    await flushUi(4);

    expect(onGroupsChanged).not.toHaveBeenCalled();
    const errorEl = target.querySelector('[data-testid="group-mutation-error"]');
    expect(errorEl?.textContent).toContain('原生校验未通过');
    expect(target.querySelector('[data-testid="group-container-拒绝改名组"]')).not.toBeNull();
  });

  it('empty group delete prompts confirm, cancel respects choice, and delete never calls onDeleteHost', async () => {
    const initialGroup: tauriClient.HostGroup = {
      id: 'grp-empty-del',
      name: '待销毁组',
      order: 1,
      createdAtUtc: 100,
      updatedAtUtc: 100,
    };
    let groupsState = [initialGroup];
    vi.spyOn(tauriClient, 'listHostGroups').mockImplementation(async () => [...groupsState]);
    const deleteSpy = vi.spyOn(tauriClient, 'deleteHostGroup').mockImplementation(async () => {
      groupsState = [];
      return true;
    });
    const confirmSpy = vi.spyOn(window, 'confirm');
    const promptSpy = vi.spyOn(window, 'prompt');
    const onDeleteHost = vi.fn();
    const onGroupsChanged = vi.fn();

    ownedMount({ hosts: [], onDeleteHost, onGroupsChanged });
    await flushUi();

    // 1. Cancel delete
    confirmSpy.mockReturnValueOnce(false);
    (target.querySelector('[data-testid="btn-delete-group-待销毁组"]') as HTMLButtonElement).click();
    await flushUi();
    expect(deleteSpy).not.toHaveBeenCalled();

    // 2. Confirm delete
    confirmSpy.mockReturnValueOnce(true);
    (target.querySelector('[data-testid="btn-delete-group-待销毁组"]') as HTMLButtonElement).click();
    await flushUi(4);

    expect(promptSpy).not.toHaveBeenCalled();
    expect(deleteSpy).toHaveBeenCalledWith('grp-empty-del', undefined);
    expect(onDeleteHost).not.toHaveBeenCalled();
    expect(onGroupsChanged).toHaveBeenCalled();
    expect(target.querySelector('[data-testid="group-container-待销毁组"]')).toBeNull();
  });

  it('nonempty group delete prompts where to move hosts, moves or cancels, and never calls onDeleteHost', async () => {
    const prodGroup: tauriClient.HostGroup = {
      id: 'grp-prod',
      name: '生产环境',
      order: 1,
      createdAtUtc: 100,
      updatedAtUtc: 100,
    };
    vi.spyOn(tauriClient, 'listHostGroups').mockResolvedValue([prodGroup]);
    const deleteSpy = vi.spyOn(tauriClient, 'deleteHostGroup').mockResolvedValue(true);
    const promptSpy = vi.spyOn(window, 'prompt');
    const confirmSpy = vi.spyOn(window, 'confirm');
    const onDeleteHost = vi.fn();
    const onGroupsChanged = vi.fn();

    ownedMount({ hosts: sampleHosts, onDeleteHost, onGroupsChanged });
    await flushUi();

    // 1. Cancel move prompt
    promptSpy.mockReturnValueOnce(null);
    (target.querySelector('[data-testid="btn-delete-group-生产环境"]') as HTMLButtonElement).click();
    await flushUi();
    expect(deleteSpy).not.toHaveBeenCalled();

    // 2. Confirm move to '开发环境'
    promptSpy.mockReturnValueOnce('开发环境');
    (target.querySelector('[data-testid="btn-delete-group-生产环境"]') as HTMLButtonElement).click();
    await flushUi(4);

    expect(confirmSpy).not.toHaveBeenCalled();
    expect(deleteSpy).toHaveBeenCalledWith('grp-prod', '开发环境');
    expect(onDeleteHost).not.toHaveBeenCalled();
    expect(onGroupsChanged).toHaveBeenCalled();
  });

  // ---------------------------------------------------------------------------
  // 4. Ordering Controls, Complete Payload, Boundaries, Special Buckets
  // ---------------------------------------------------------------------------

  it('renders compact Up/Down controls with truthful disabled boundaries on initial authoritative order', async () => {
    const groups: tauriClient.HostGroup[] = [
      { id: 'g1', name: '分组1', order: 1, createdAtUtc: 1, updatedAtUtc: 1 },
      { id: 'g2', name: '分组2', order: 2, createdAtUtc: 2, updatedAtUtc: 2 },
      { id: 'g3', name: '分组3', order: 3, createdAtUtc: 3, updatedAtUtc: 3 },
    ];
    vi.spyOn(tauriClient, 'listHostGroups').mockResolvedValue(groups);

    ownedMount({ hosts: [] });
    await flushUi();

    const upG1 = target.querySelector('[data-testid="btn-move-up-group-分组1"]') as HTMLButtonElement;
    const downG1 = target.querySelector('[data-testid="btn-move-down-group-分组1"]') as HTMLButtonElement;
    const upG2 = target.querySelector('[data-testid="btn-move-up-group-分组2"]') as HTMLButtonElement;
    const downG2 = target.querySelector('[data-testid="btn-move-down-group-分组2"]') as HTMLButtonElement;
    const upG3 = target.querySelector('[data-testid="btn-move-up-group-分组3"]') as HTMLButtonElement;
    const downG3 = target.querySelector('[data-testid="btn-move-down-group-分组3"]') as HTMLButtonElement;

    expect(upG1.disabled).toBe(true);
    expect(downG1.disabled).toBe(false);
    expect(upG2.disabled).toBe(false);
    expect(downG2.disabled).toBe(false);
    expect(upG3.disabled).toBe(false);
    expect(downG3.disabled).toBe(true);

    expect(upG1.getAttribute('aria-label')).toBe('上移分组 分组1');
    expect(downG1.getAttribute('aria-label')).toBe('下移分组 分组1');
  });

  it('move up/down swaps and sends complete persisted-ID payload, not just visible subset', async () => {
    let currentGroups: tauriClient.HostGroup[] = [
      { id: 'g1', name: '分组1', order: 1, createdAtUtc: 1, updatedAtUtc: 1 },
      { id: 'g2', name: '分组2', order: 2, createdAtUtc: 2, updatedAtUtc: 2 },
      { id: 'g3', name: '分组3', order: 3, createdAtUtc: 3, updatedAtUtc: 3 },
    ];
    vi.spyOn(tauriClient, 'listHostGroups').mockImplementation(async () => [...currentGroups]);
    const reorderSpy = vi.spyOn(tauriClient, 'reorderHostGroups').mockImplementation(async (ids: string[]) => {
      currentGroups = ids.map((id, index) => {
        const found = currentGroups.find((g) => g.id === id)!;
        return { ...found, order: index + 1 };
      });
      return [...currentGroups];
    });

    ownedMount({ hosts: [] });
    await flushUi();

    // 1. Move G1 down -> swapped complete order is ['g2', 'g1', 'g3']
    const downG1 = target.querySelector('[data-testid="btn-move-down-group-分组1"]') as HTMLButtonElement;
    downG1.click();
    await flushUi();

    expect(reorderSpy).toHaveBeenCalledWith(['g2', 'g1', 'g3']);

    // 2. Filter with search "分组3" (only G3 visible)
    const searchInput = target.querySelector('[data-testid="input-search-hosts"]') as HTMLInputElement;
    searchInput.value = '分组3';
    searchInput.dispatchEvent(new Event('input'));
    await flushUi();

    expect(target.querySelector('[data-testid="group-container-分组3"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="group-container-分组1"]')).toBeNull();

    const upG3 = target.querySelector('[data-testid="btn-move-up-group-分组3"]') as HTMLButtonElement;
    const downG3 = target.querySelector('[data-testid="btn-move-down-group-分组3"]') as HTMLButtonElement;
    expect(downG3.disabled).toBe(true);
    expect(upG3.disabled).toBe(false);

    // Click Up on G3 -> swaps G3 with G1 in complete list ['g2', 'g1', 'g3'] -> new complete list ['g2', 'g3', 'g1']
    upG3.click();
    await flushUi();

    expect(reorderSpy).toHaveBeenCalledWith(['g2', 'g3', 'g1']);
  });

  it('未分组 and legacy unbacked buckets never have order controls or participate in reorder IDs', async () => {
    const hostUngrouped: HostItem = {
      ...sampleHosts[0]!,
      id: 'h-un',
      group: '未分组',
    };
    const hostLegacy: HostItem = {
      ...sampleHosts[1]!,
      id: 'h-leg',
      group: 'LegacyBucket',
    };
    vi.spyOn(tauriClient, 'listHostGroups').mockResolvedValue([
      { id: 'g-persisted', name: '正式分组', order: 1, createdAtUtc: 1, updatedAtUtc: 1 },
    ]);

    ownedMount({ hosts: [hostUngrouped, hostLegacy] });
    await flushUi();

    expect(target.querySelector('[data-testid="btn-move-up-group-未分组"]')).toBeNull();
    expect(target.querySelector('[data-testid="btn-move-down-group-未分组"]')).toBeNull();
    expect(target.querySelector('[data-testid="btn-rename-group-未分组"]')).toBeNull();
    expect(target.querySelector('[data-testid="btn-delete-group-未分组"]')).toBeNull();

    expect(target.querySelector('[data-testid="btn-move-up-group-LegacyBucket"]')).toBeNull();
    expect(target.querySelector('[data-testid="btn-move-down-group-LegacyBucket"]')).toBeNull();
    expect(target.querySelector('[data-testid="btn-rename-group-LegacyBucket"]')).toBeNull();
    expect(target.querySelector('[data-testid="btn-delete-group-LegacyBucket"]')).toBeNull();

    expect(target.querySelector('[data-testid="btn-move-up-group-正式分组"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="btn-move-down-group-正式分组"]')).not.toBeNull();
  });

  it('saved order is reproduced via actual unmount, remount, and authoritative list response', async () => {
    const reorderedGroups: tauriClient.HostGroup[] = [
      { id: 'g2', name: '分组2', order: 1, createdAtUtc: 2, updatedAtUtc: 2 },
      { id: 'g1', name: '分组1', order: 2, createdAtUtc: 1, updatedAtUtc: 1 },
    ];
    let store = [
      { id: 'g1', name: '分组1', order: 1, createdAtUtc: 1, updatedAtUtc: 1 },
      { id: 'g2', name: '分组2', order: 2, createdAtUtc: 2, updatedAtUtc: 2 },
    ];
    vi.spyOn(tauriClient, 'listHostGroups').mockImplementation(async () => [...store]);
    vi.spyOn(tauriClient, 'reorderHostGroups').mockImplementation(async () => {
      store = [...reorderedGroups];
      return [...store];
    });

    const comp1 = ownedMount({ hosts: [] });
    await flushUi();

    (target.querySelector('[data-testid="btn-move-down-group-分组1"]') as HTMLButtonElement).click();
    await flushUi();

    await ownedUnmount(comp1);
    expect(target.children.length).toBe(0);

    // Remount
    ownedMount({ hosts: [] });
    await flushUi();

    const headers = target.querySelectorAll('.group-name');
    expect(headers[0]?.textContent).toBe('分组2');
    expect(headers[1]?.textContent).toBe('分组1');
  });

  // ---------------------------------------------------------------------------
  // 5. Synchronous Action Guards & Disabled Bypass Verification (HG04)
  // ---------------------------------------------------------------------------

  it('synchronous single-flight action guard blocks duplicate writes on rapid clicks with disabled bypass and positive control', async () => {
    const initialGroups: tauriClient.HostGroup[] = [
      { id: 'g1', name: '分组1', order: 1, createdAtUtc: 1, updatedAtUtc: 1 },
      { id: 'g2', name: '分组2', order: 2, createdAtUtc: 2, updatedAtUtc: 2 },
    ];
    vi.spyOn(tauriClient, 'listHostGroups').mockResolvedValue(initialGroups);

    const deferred = registerTrackedDeferred<tauriClient.HostGroup[]>();
    const reorderSpy = vi.spyOn(tauriClient, 'reorderHostGroups').mockReturnValue(deferred.promise);

    ownedMount({ hosts: [] });
    await flushUi();

    const downBtn = target.querySelector('[data-testid="btn-move-down-group-分组1"]') as HTMLButtonElement;
    expect(downBtn.disabled).toBe(false);

    // 1. First click initiates operation
    downBtn.click();
    await tick();

    // Verify genuine pending DOM disabled state
    expect(downBtn.disabled).toBe(true);

    // 2. Deliberately set disabled=false to bypass framework suppression and test handler guard
    downBtn.disabled = false;
    downBtn.dispatchEvent(new MouseEvent('click', { bubbles: true }));

    // Handler guard prevents extra write
    expect(reorderSpy).toHaveBeenCalledTimes(1);

    // Restore DOM state
    downBtn.disabled = true;

    // 3. Resolve deferred
    deferred.resolve([
      { id: 'g2', name: '分组2', order: 1, createdAtUtc: 2, updatedAtUtc: 2 },
      { id: 'g1', name: '分组1', order: 2, createdAtUtc: 1, updatedAtUtc: 1 },
    ]);
    await flushUi();

    // 4. Positive control: after settling, button is re-enabled and dispatches
    const upBtn = target.querySelector('[data-testid="btn-move-up-group-分组1"]') as HTMLButtonElement;
    expect(upBtn.disabled).toBe(false);
    upBtn.click();
    await flushUi();
    expect(reorderSpy).toHaveBeenCalledTimes(2);
  });

  it('blocks alternative group actions while an operation is pending with disabled bypass and positive control', async () => {
    const initialGroups: tauriClient.HostGroup[] = [
      { id: 'g1', name: '分组1', order: 1, createdAtUtc: 1, updatedAtUtc: 1 },
      { id: 'g2', name: '分组2', order: 2, createdAtUtc: 2, updatedAtUtc: 2 },
    ];
    vi.spyOn(tauriClient, 'listHostGroups').mockResolvedValue(initialGroups);

    const deferred = registerTrackedDeferred<tauriClient.HostGroup[]>();
    vi.spyOn(tauriClient, 'reorderHostGroups').mockReturnValue(deferred.promise);
    const deleteSpy = vi.spyOn(tauriClient, 'deleteHostGroup').mockResolvedValue(true);
    vi.spyOn(window, 'confirm').mockReturnValue(true);

    ownedMount({ hosts: [] });
    await flushUi();

    // Start move operation
    (target.querySelector('[data-testid="btn-move-down-group-分组1"]') as HTMLButtonElement).click();
    await tick();

    // Delete button on 分组2 is genuinely disabled
    const deleteBtn = target.querySelector('[data-testid="btn-delete-group-分组2"]') as HTMLButtonElement;
    expect(deleteBtn.disabled).toBe(true);

    // Bypass disabled attribute to verify handler guard
    deleteBtn.disabled = false;
    deleteBtn.dispatchEvent(new MouseEvent('click', { bubbles: true }));

    // Handler guard prevented delete
    expect(deleteSpy).not.toHaveBeenCalled();

    // Restore DOM state
    deleteBtn.disabled = true;

    // Resolve reorder
    deferred.resolve(initialGroups);
    await flushUi();

    // Positive control: now delete succeeds
    expect(deleteBtn.disabled).toBe(false);
    deleteBtn.click();
    await flushUi();
    expect(deleteSpy).toHaveBeenCalledWith('g2', undefined);
  });

  it('blocks group mutation actions while initial list load is pending with disabled bypass and positive control', async () => {
    const initialLoadDeferred = registerTrackedDeferred<tauriClient.HostGroup[]>();
    vi.spyOn(tauriClient, 'listHostGroups').mockReturnValue(initialLoadDeferred.promise);
    const createSpy = vi.spyOn(tauriClient, 'createHostGroup');

    ownedMount({ hosts: [] });
    await tick();

    const addGroupBtn = target.querySelector('[data-testid="btn-add-group"]') as HTMLButtonElement;
    expect(addGroupBtn.disabled).toBe(true);

    // Bypass disabled attribute to verify handler guard
    addGroupBtn.disabled = false;
    addGroupBtn.dispatchEvent(new MouseEvent('click', { bubbles: true }));

    // Standalone creator is NOT opened because handler guard blocks dispatch
    expect(target.querySelector('[data-testid="input-new-group-standalone"]')).toBeNull();

    // Restore DOM state
    addGroupBtn.disabled = true;

    // Resolve initial load
    initialLoadDeferred.resolve([]);
    await flushUi();

    // Positive control: now button works
    expect(addGroupBtn.disabled).toBe(false);
    addGroupBtn.click();
    await flushUi();
    expect(target.querySelector('[data-testid="input-new-group-standalone"]')).not.toBeNull();
  });

  // ---------------------------------------------------------------------------
  // 6. Snapshot Coordinator & Read-Only Recovery (HG03 & HG04)
  // ---------------------------------------------------------------------------

  it('fresh authoritative list from native store supersedes older create/rename acknowledgment', async () => {
    const initialGroup: tauriClient.HostGroup = {
      id: 'grp-1',
      name: '旧名字',
      order: 1,
      createdAtUtc: 1,
      updatedAtUtc: 1,
    };
    const authoritativeGroup: tauriClient.HostGroup = {
      id: 'grp-1',
      name: '权威标准名',
      order: 1,
      createdAtUtc: 1,
      updatedAtUtc: 2,
    };

    let listCount = 0;
    vi.spyOn(tauriClient, 'listHostGroups').mockImplementation(async () => {
      listCount++;
      if (listCount === 1) return [initialGroup];
      // Native server returns normalized authoritative name
      return [authoritativeGroup];
    });

    vi.spyOn(tauriClient, 'renameHostGroup').mockResolvedValue({
      id: 'grp-1',
      name: '用户输入的暂态名',
      order: 1,
      createdAtUtc: 1,
      updatedAtUtc: 2,
    });
    vi.spyOn(window, 'prompt').mockReturnValue('用户输入的暂态名');

    ownedMount({ hosts: [] });
    await flushUi();

    (target.querySelector('[data-testid="btn-rename-group-旧名字"]') as HTMLButtonElement).click();
    await flushUi(4);

    // Fresh native list is authoritative: UI shows '权威标准名', NOT '用户输入的暂态名'
    expect(target.querySelector('[data-testid="group-container-权威标准名"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="group-container-用户输入的暂态名"]')).toBeNull();
  });

  it('failed follow-up read after committed mutation gives honest saved-but-refresh-failed feedback and read-only recovery without second mutation', async () => {
    const initialGroup: tauriClient.HostGroup = {
      id: 'grp-1',
      name: '原名',
      order: 1,
      createdAtUtc: 1,
      updatedAtUtc: 1,
    };
    const renamedGroup: tauriClient.HostGroup = {
      ...initialGroup,
      name: '新名',
      updatedAtUtc: 2,
    };

    let listCallCount = 0;
    vi.spyOn(tauriClient, 'listHostGroups').mockImplementation(async () => {
      listCallCount++;
      if (listCallCount === 1) return [initialGroup];
      if (listCallCount === 2) throw new Error('网络暂时不可用');
      return [renamedGroup];
    });

    const renameSpy = vi.spyOn(tauriClient, 'renameHostGroup').mockResolvedValue(renamedGroup);
    vi.spyOn(window, 'prompt').mockReturnValue('新名');

    ownedMount({ hosts: [] });
    await flushUi();

    (target.querySelector('[data-testid="btn-rename-group-原名"]') as HTMLButtonElement).click();
    await flushUi(4);

    // Mutation succeeded (called exactly once)
    expect(renameSpy).toHaveBeenCalledTimes(1);

    // Follow-up read failed: feedback is honest and does not claim mutation failed
    const errorBanner = target.querySelector('[data-testid="group-mutation-error"]');
    expect(errorBanner?.textContent).toContain('刷新分组列表失败');

    // Retry button is available
    const retryBtn = target.querySelector('[data-testid="btn-retry-load-groups"]') as HTMLButtonElement;
    expect(retryBtn).not.toBeNull();

    // Click retry -> performs read-only recovery, never repeats mutation
    retryBtn.click();
    await flushUi(4);

    expect(renameSpy).toHaveBeenCalledTimes(1); // STILL 1 call
    expect(target.querySelector('[data-testid="group-load-error"]')).toBeNull();
    expect(target.querySelector('[data-testid="group-mutation-error"]')).toBeNull();
    expect(target.querySelector('[data-testid="group-container-新名"]')).not.toBeNull();
  });

  it('committed mutation with rejected parent reconciliation shows refresh-failed feedback and recovers on read-only retry', async () => {
    const initialGroup: tauriClient.HostGroup = {
      id: 'grp-p1',
      name: '父刷新测试组',
      order: 1,
      createdAtUtc: 1,
      updatedAtUtc: 1,
    };
    const renamedGroup = { ...initialGroup, name: '父刷新测试组-改名' };

    let listCall = 0;
    vi.spyOn(tauriClient, 'listHostGroups').mockImplementation(async () => {
      listCall++;
      if (listCall === 1) return [initialGroup];
      return [renamedGroup];
    });
    const renameSpy = vi.spyOn(tauriClient, 'renameHostGroup').mockResolvedValue(renamedGroup);
    vi.spyOn(window, 'prompt').mockReturnValue('父刷新测试组-改名');

    let parentCalls = 0;
    const onGroupsChanged = vi.fn().mockImplementation(async () => {
      parentCalls++;
      if (parentCalls === 1) throw new Error('工作区关联刷新异常');
      return undefined;
    });

    ownedMount({ hosts: [], onGroupsChanged });
    await flushUi();

    (target.querySelector('[data-testid="btn-rename-group-父刷新测试组"]') as HTMLButtonElement).click();
    await flushUi(4);

    expect(renameSpy).toHaveBeenCalledTimes(1);
    expect(onGroupsChanged).toHaveBeenCalledTimes(1);

    // Displays honest parent refresh failure banner
    const errorBanner = target.querySelector('[data-testid="group-mutation-error"]');
    expect(errorBanner?.textContent).toContain('刷新关联状态失败');

    // Retry button is available
    const retryBtn = target.querySelector('[data-testid="btn-retry-load-groups"]') as HTMLButtonElement;
    expect(retryBtn).not.toBeNull();

    // Click retry
    retryBtn.click();
    await flushUi(4);

    expect(renameSpy).toHaveBeenCalledTimes(1); // NO repeat of mutation
    expect(onGroupsChanged).toHaveBeenCalledTimes(2); // Read-only recovery invoked
    expect(target.querySelector('[data-testid="group-mutation-error"]')).toBeNull();
  });

  it('initial load failure displays honest error banner, disables actions, and retry button recovers state', async () => {
    let call = 0;
    vi.spyOn(tauriClient, 'listHostGroups').mockImplementation(async () => {
      call++;
      if (call === 1) throw new Error('原生配置损坏');
      return [{ id: 'g1', name: '恢复组', order: 1, createdAtUtc: 1, updatedAtUtc: 1 }];
    });

    ownedMount({ hosts: [] });
    await flushUi(4);

    const loadError = target.querySelector('[data-testid="group-load-error"]');
    expect(loadError?.textContent).toContain('原生配置损坏');

    const retryBtn = target.querySelector('[data-testid="btn-retry-load-groups"]') as HTMLButtonElement;
    expect(retryBtn).not.toBeNull();

    // Action buttons are disabled during load error
    const addBtn = target.querySelector('[data-testid="btn-add-group"]') as HTMLButtonElement;
    expect(addBtn.disabled).toBe(true);

    // Click retry
    retryBtn.click();
    await flushUi(4);

    expect(target.querySelector('[data-testid="group-load-error"]')).toBeNull();
    expect(target.querySelector('[data-testid="group-container-恢复组"]')).not.toBeNull();
    expect(addBtn.disabled).toBe(false);
  });

  it('reorder rejection preserves last truthful state and surfaces actionable error', async () => {
    const initialGroups: tauriClient.HostGroup[] = [
      { id: 'g1', name: '分组1', order: 1, createdAtUtc: 1, updatedAtUtc: 1 },
      { id: 'g2', name: '分组2', order: 2, createdAtUtc: 2, updatedAtUtc: 2 },
    ];
    vi.spyOn(tauriClient, 'listHostGroups').mockResolvedValue(initialGroups);
    vi.spyOn(tauriClient, 'reorderHostGroups').mockRejectedValue(new Error('原生重排序拒绝'));

    ownedMount({ hosts: [] });
    await flushUi();

    const downBtn = target.querySelector('[data-testid="btn-move-down-group-分组1"]') as HTMLButtonElement;
    downBtn.click();
    await flushUi(4);

    const errorEl = target.querySelector('[data-testid="group-mutation-error"]');
    expect(errorEl?.textContent).toContain('原生重排序拒绝');

    const groupHeaders = target.querySelectorAll('.group-name');
    expect(groupHeaders[0]?.textContent).toBe('分组1');
    expect(groupHeaders[1]?.textContent).toBe('分组2');
  });

  // ---------------------------------------------------------------------------
  // 7. Search, Filtering, and Lifecycle Teardown
  // ---------------------------------------------------------------------------

  it('search finds matching empty group names and does not label populated group as empty when search hides hosts', async () => {
    const emptyGroup: tauriClient.HostGroup = {
      id: 'grp-empty',
      name: '测试环境空组',
      order: 1,
      createdAtUtc: 1,
      updatedAtUtc: 1,
    };
    const prodGroup: tauriClient.HostGroup = {
      id: 'grp-prod',
      name: '生产环境',
      order: 2,
      createdAtUtc: 2,
      updatedAtUtc: 2,
    };
    vi.spyOn(tauriClient, 'listHostGroups').mockResolvedValue([emptyGroup, prodGroup]);

    ownedMount({ hosts: sampleHosts });
    await flushUi();

    const searchInput = target.querySelector('[data-testid="input-search-hosts"]') as HTMLInputElement;

    // 1. Search matching empty group name
    searchInput.value = '空组';
    searchInput.dispatchEvent(new Event('input'));
    await flushUi();

    expect(target.querySelector('[data-testid="group-container-测试环境空组"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="empty-group-测试环境空组"]')?.textContent).toContain('此分组暂无主机');
    expect(target.querySelector('[data-testid="group-container-生产环境"]')).toBeNull();

    // 2. Search matching host in 生产环境
    searchInput.value = 'web-prod';
    searchInput.dispatchEvent(new Event('input'));
    await flushUi();

    expect(target.querySelector('[data-testid="group-container-生产环境"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="empty-group-生产环境"]')).toBeNull();
    expect(target.querySelector('[data-testid="group-container-测试环境空组"]')).toBeNull();

    // 3. Search matching nothing
    searchInput.value = 'xyz-no-match-at-all';
    searchInput.dispatchEvent(new Event('input'));
    await flushUi();

    expect(target.querySelector('.empty-title')?.textContent).toBe('未找到匹配的主机');
    expect(target.querySelector('[data-testid="group-container-生产环境"]')).toBeNull();
    expect(target.querySelector('[data-testid="group-container-测试环境空组"]')).toBeNull();
  });

  it('favorites filter displays only groups containing favorite hosts', async () => {
    const emptyGroup: tauriClient.HostGroup = {
      id: 'grp-empty',
      name: '空组',
      order: 1,
      createdAtUtc: 1,
      updatedAtUtc: 1,
    };
    const prodGroup: tauriClient.HostGroup = {
      id: 'grp-prod',
      name: '生产环境',
      order: 2,
      createdAtUtc: 2,
      updatedAtUtc: 2,
    };
    vi.spyOn(tauriClient, 'listHostGroups').mockResolvedValue([emptyGroup, prodGroup]);

    ownedMount({ hosts: sampleHosts }); // sampleHosts[0] is in 生产环境 and isFavorite: true
    await flushUi();

    const favTab = target.querySelector('[data-testid="tab-filter-fav"]') as HTMLButtonElement;
    favTab.click();
    await flushUi();

    expect(target.querySelector('[data-testid="group-container-生产环境"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="group-container-空组"]')).toBeNull();
  });

  it('handles explicit unmount during pending operation cleanly with central ownership helper', async () => {
    const deferred = registerTrackedDeferred<tauriClient.HostGroup>();
    vi.spyOn(tauriClient, 'listHostGroups').mockResolvedValue([]);
    const createSpy = vi.spyOn(tauriClient, 'createHostGroup').mockReturnValue(deferred.promise);

    const component = ownedMount({ hosts: [] });
    await flushUi();

    (target.querySelector('[data-testid="btn-add-group"]') as HTMLButtonElement).click();
    await flushUi();

    const input = target.querySelector('[data-testid="input-new-group-standalone"]') as HTMLInputElement;
    input.value = '测试挂起';
    input.dispatchEvent(new Event('input'));
    (target.querySelector('[data-testid="btn-confirm-group-standalone"]') as HTMLButtonElement).click();
    await tick();

    expect(createSpy).toHaveBeenCalledWith('测试挂起');
    expect(createSpy).toHaveBeenCalledTimes(1);

    // Explicit unmount using central ownership helper
    await ownedUnmount(component);

    // Resolve deferred
    deferred.resolve({
      id: 'g-pending',
      name: '测试挂起',
      order: 1,
      createdAtUtc: 1,
      updatedAtUtc: 1,
    });
    await flushUi();

    expect(target.children.length).toBe(0);
  });

  // ---------------------------------------------------------------------------
  // 7. Focused Regressions for HG02-R1, HG03-R1/R2, and HG04-R1
  // ---------------------------------------------------------------------------

  it('delayed parent recovery maintains pending disabled state, blocks duplicate routed events, dispatches exactly one parent call without extra list or mutation, and recovers after settlement', async () => {
    const initialGroup: tauriClient.HostGroup = {
      id: 'grp-parent-delay',
      name: '延时父组',
      order: 1,
      createdAtUtc: 1,
      updatedAtUtc: 1,
    };
    const renamedGroup = { ...initialGroup, name: '延时父组-改名' };

    let listCalls = 0;
    const listSpy = vi.spyOn(tauriClient, 'listHostGroups').mockImplementation(async () => {
      listCalls++;
      if (listCalls === 1) return [initialGroup];
      return [renamedGroup];
    });
    const renameSpy = vi.spyOn(tauriClient, 'renameHostGroup').mockResolvedValue(renamedGroup);
    vi.spyOn(window, 'prompt').mockReturnValue('延时父组-改名');

    let parentCalls = 0;
    const parentDeferred = registerTrackedDeferred<void>();
    const onGroupsChanged = vi.fn().mockImplementation(async () => {
      parentCalls++;
      if (parentCalls === 1) throw new Error('首次元数据刷新故障');
      return parentDeferred.promise;
    });

    ownedMount({ hosts: [], onGroupsChanged });
    await flushUi();

    // Trigger rename mutation
    (target.querySelector('[data-testid="btn-rename-group-延时父组"]') as HTMLButtonElement).click();
    await flushUi(4);

    expect(renameSpy).toHaveBeenCalledTimes(1);
    expect(onGroupsChanged).toHaveBeenCalledTimes(1);
    expect(listCalls).toBe(2);

    // Honest parent error notice and reachable retry button
    const errorBanner = target.querySelector('[data-testid="group-mutation-error"]');
    expect(errorBanner?.textContent).toContain('刷新关联状态失败');
    const retryBtn = target.querySelector('[data-testid="btn-retry-load-groups"]') as HTMLButtonElement;
    expect(retryBtn).not.toBeNull();
    expect(retryBtn.disabled).toBe(false);

    // Click retry -> parent recovery enters pending state
    retryBtn.click();
    await tick();

    // 1. Real pending disabled state in DOM
    expect(retryBtn.disabled).toBe(true);
    const addBtn = target.querySelector('[data-testid="btn-add-group"]') as HTMLButtonElement;
    expect(addBtn.disabled).toBe(true);

    // 2. Deliberately bypass disabled attribute and dispatch normal routed click events
    retryBtn.disabled = false;
    retryBtn.dispatchEvent(new MouseEvent('click', { bubbles: true }));
    addBtn.disabled = false;
    addBtn.dispatchEvent(new MouseEvent('click', { bubbles: true }));
    await tick();

    // Exactly one parent callback dispatched for retry (2 total), no extra list or mutation
    expect(onGroupsChanged).toHaveBeenCalledTimes(2);
    expect(listCalls).toBe(2);
    expect(renameSpy).toHaveBeenCalledTimes(1);

    // 3. Positive recovery works after settlement
    parentDeferred.resolve();
    await flushUi(4);

    expect(target.querySelector('[data-testid="group-mutation-error"]')).toBeNull();
    expect(target.querySelector('[data-testid="btn-retry-load-groups"]')).toBeNull();
    expect((target.querySelector('[data-testid="btn-add-group"]') as HTMLButtonElement).disabled).toBe(false);
  });

  it('parent rejects originally and again on retry in parent-only failure: error and retry stay reachable, writes remain blocked in DOM and handler, mutation count remains 1, and later recovery clears state', async () => {
    const initialGroup: tauriClient.HostGroup = {
      id: 'grp-parent-only',
      name: '纯父故障组',
      order: 1,
      createdAtUtc: 1,
      updatedAtUtc: 1,
    };
    const renamedGroup = { ...initialGroup, name: '纯父故障组-改名' };

    let listCalls = 0;
    vi.spyOn(tauriClient, 'listHostGroups').mockImplementation(async () => {
      listCalls++;
      if (listCalls === 1) return [initialGroup];
      return [renamedGroup];
    });
    const renameSpy = vi.spyOn(tauriClient, 'renameHostGroup').mockResolvedValue(renamedGroup);
    vi.spyOn(window, 'prompt').mockReturnValue('纯父故障组-改名');

    let parentCalls = 0;
    const onGroupsChanged = vi.fn().mockImplementation(async () => {
      parentCalls++;
      if (parentCalls <= 2) throw new Error('父刷新重试再次失败');
      return undefined;
    });

    ownedMount({ hosts: [], onGroupsChanged });
    await flushUi();

    // Trigger rename
    (target.querySelector('[data-testid="btn-rename-group-纯父故障组"]') as HTMLButtonElement).click();
    await flushUi(4);

    expect(renameSpy).toHaveBeenCalledTimes(1);
    expect(onGroupsChanged).toHaveBeenCalledTimes(1);
    expect(target.querySelector('[data-testid="group-load-error"]')).toBeNull(); // List read succeeded!

    const errorBanner = target.querySelector('[data-testid="group-mutation-error"]');
    expect(errorBanner?.textContent).toContain('刷新关联状态失败');
    const retryBtn = target.querySelector('[data-testid="btn-retry-load-groups"]') as HTMLButtonElement;
    expect(retryBtn).not.toBeNull();

    // First retry: parent rejects again
    retryBtn.click();
    await flushUi(4);

    expect(onGroupsChanged).toHaveBeenCalledTimes(2);
    expect(renameSpy).toHaveBeenCalledTimes(1); // Mutation count remains 1!

    // Error and retry stay reachable
    expect(target.querySelector('[data-testid="group-load-error"]')).toBeNull();
    const errorBannerAfterRetry = target.querySelector('[data-testid="group-mutation-error"]');
    expect(errorBannerAfterRetry?.textContent).toContain('刷新关联状态失败');
    const retryBtnAfterRetry = target.querySelector('[data-testid="btn-retry-load-groups"]') as HTMLButtonElement;
    expect(retryBtnAfterRetry).not.toBeNull();

    // Writes remain blocked in DOM AND handler
    const addBtn = target.querySelector('[data-testid="btn-add-group"]') as HTMLButtonElement;
    expect(addBtn.disabled).toBe(true);
    addBtn.disabled = false;
    addBtn.dispatchEvent(new MouseEvent('click', { bubbles: true }));
    await flushUi();
    expect(target.querySelector('[data-testid="standalone-group-creator"]')).toBeNull();

    // Second retry: succeeds
    retryBtnAfterRetry.click();
    await flushUi(4);

    expect(onGroupsChanged).toHaveBeenCalledTimes(3);
    expect(renameSpy).toHaveBeenCalledTimes(1);
    expect(target.querySelector('[data-testid="group-mutation-error"]')).toBeNull();
    expect(target.querySelector('[data-testid="btn-retry-load-groups"]')).toBeNull();
    expect((target.querySelector('[data-testid="btn-add-group"]') as HTMLButtonElement).disabled).toBe(false);
  });

  it('mixed parent and list failure: list succeeds on retry while parent rejects again without clearing parent error; later recovery clears all', async () => {
    const initialGroup: tauriClient.HostGroup = {
      id: 'grp-mixed-fail',
      name: '双重故障组',
      order: 1,
      createdAtUtc: 1,
      updatedAtUtc: 1,
    };
    const renamedGroup = { ...initialGroup, name: '双重故障组-改名' };

    let listCalls = 0;
    vi.spyOn(tauriClient, 'listHostGroups').mockImplementation(async () => {
      listCalls++;
      if (listCalls === 1) return [initialGroup];
      if (listCalls === 2) throw new Error('首发列表刷新崩溃'); // child read fails after rename
      return [renamedGroup]; // succeeds on retry
    });
    const renameSpy = vi.spyOn(tauriClient, 'renameHostGroup').mockResolvedValue(renamedGroup);
    vi.spyOn(window, 'prompt').mockReturnValue('双重故障组-改名');

    let parentCalls = 0;
    const onGroupsChanged = vi.fn().mockImplementation(async () => {
      parentCalls++;
      if (parentCalls <= 2) throw new Error('父刷新持续失败');
      return undefined;
    });

    ownedMount({ hosts: [], onGroupsChanged });
    await flushUi();

    (target.querySelector('[data-testid="btn-rename-group-双重故障组"]') as HTMLButtonElement).click();
    await flushUi(4);

    expect(renameSpy).toHaveBeenCalledTimes(1);
    expect(onGroupsChanged).toHaveBeenCalledTimes(1);

    // Both errors present
    expect(target.querySelector('[data-testid="group-load-error"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="group-mutation-error"]')).not.toBeNull();

    // First retry: native list succeeds, but parent rejects again
    const retryBtn1 = target.querySelector('[data-testid="btn-retry-load-groups"]') as HTMLButtonElement;
    retryBtn1.click();
    await flushUi(4);

    expect(onGroupsChanged).toHaveBeenCalledTimes(2);
    expect(renameSpy).toHaveBeenCalledTimes(1);

    // Resolved list error is cleared, unresolved parent error remains without being cleared
    expect(target.querySelector('[data-testid="group-load-error"]')).toBeNull();
    const parentBanner = target.querySelector('[data-testid="group-mutation-error"]');
    expect(parentBanner?.textContent).toContain('刷新关联状态失败');

    // Retry button remains reachable in group-mutation-error
    const retryBtn2 = target.querySelector('[data-testid="btn-retry-load-groups"]') as HTMLButtonElement;
    expect(retryBtn2).not.toBeNull();

    // Writes stay blocked
    const addBtn = target.querySelector('[data-testid="btn-add-group"]') as HTMLButtonElement;
    expect(addBtn.disabled).toBe(true);

    // Second retry: parent succeeds
    retryBtn2.click();
    await flushUi(4);

    expect(onGroupsChanged).toHaveBeenCalledTimes(3);
    expect(renameSpy).toHaveBeenCalledTimes(1);
    expect(target.querySelector('[data-testid="group-mutation-error"]')).toBeNull();
    expect(target.querySelector('[data-testid="btn-retry-load-groups"]')).toBeNull();
    expect(addBtn.disabled).toBe(false);
  });

  it('creator cancel followed by acknowledged create leaves host draft untouched, reflects group globally, routed Escape closes only creator, and following Escape closes host modal', async () => {
    let groupsState: tauriClient.HostGroup[] = [];
    vi.spyOn(tauriClient, 'listHostGroups').mockImplementation(async () => [...groupsState]);

    const deferred = registerTrackedDeferred<tauriClient.HostGroup>();
    const createSpy = vi.spyOn(tauriClient, 'createHostGroup').mockReturnValue(deferred.promise);

    ownedMount({ hosts: sampleHosts });
    await flushUi();

    // 1. Open create host modal
    (target.querySelector('[data-testid="btn-add-host"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="advanced-settings-summary"]') as HTMLElement).click();
    await flushUi();

    const select = target.querySelector('[data-testid="select-host-group"]') as HTMLSelectElement;
    const initialSelectedGroup = select.value;

    // 2. Open inline group creator
    (target.querySelector('[data-testid="btn-create-group"]') as HTMLButtonElement).click();
    await flushUi();

    const input = target.querySelector('[data-testid="input-new-group"]') as HTMLInputElement;
    input.value = '取消后确认组';
    input.dispatchEvent(new Event('input'));
    await flushUi();

    // 3. Submit creation -> createHostGroup is pending
    (target.querySelector('[data-testid="btn-confirm-group"]') as HTMLButtonElement).click();
    await flushUi();

    expect(createSpy).toHaveBeenCalledWith('取消后确认组');
    expect(createSpy).toHaveBeenCalledTimes(1);

    // 4. Test routed Escape on creator input closes ONLY creator, leaving modal open
    input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
    await flushUi();

    // Inline creator is closed
    expect(target.querySelector('[data-testid="input-new-group"]')).toBeNull();
    // Enclosing modal is STILL open
    expect(target.querySelector('.modal-box')).not.toBeNull();

    // 5. While host modal remains open, background create acknowledges
    const created: tauriClient.HostGroup = {
      id: 'grp-ack-after-cancel',
      name: '取消后确认组',
      order: 1,
      createdAtUtc: 1,
      updatedAtUtc: 1,
    };
    groupsState.push(created);
    deferred.resolve(created);
    await flushUi(4);

    // Origin host draft untouched: select value remains initialSelectedGroup
    expect(select.value).toBe(initialSelectedGroup);
    expect(select.value).not.toBe('取消后确认组');
    // Group globally truthful in sidebar
    expect(target.querySelector('[data-testid="group-container-取消后确认组"]')).not.toBeNull();
    // No extra writes
    expect(createSpy).toHaveBeenCalledTimes(1);

    // 6. Optional following Escape on modal closes host modal
    const modalBox = target.querySelector('.modal-box') as HTMLElement;
    modalBox.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
    await flushUi();
    expect(target.querySelector('.modal-box')).toBeNull();
  });

  it('guarded read-overlap model prevents duplicate concurrent list reads during pending retry and bypass clicks', async () => {
    let listCallCount = 0;
    const retryDeferred = registerTrackedDeferred<tauriClient.HostGroup[]>();
    const listSpy = vi.spyOn(tauriClient, 'listHostGroups').mockImplementation(async () => {
      listCallCount++;
      if (listCallCount === 1) throw new Error('首发读取故障');
      return retryDeferred.promise;
    });

    ownedMount({ hosts: [] });
    await flushUi(4);

    expect(listCallCount).toBe(1);
    const retryBtn = target.querySelector('[data-testid="btn-retry-load-groups"]') as HTMLButtonElement;
    expect(retryBtn).not.toBeNull();

    // Click retry -> enters pending state
    retryBtn.click();
    await tick();

    expect(listCallCount).toBe(2);
    expect(retryBtn.disabled).toBe(true);

    // Deliberately bypass disabled and dispatch multiple clicks
    retryBtn.disabled = false;
    retryBtn.dispatchEvent(new MouseEvent('click', { bubbles: true }));
    retryBtn.dispatchEvent(new MouseEvent('click', { bubbles: true }));
    await tick();

    // Guarded read-overlap model: exactly 2 list calls consumed (no concurrent duplicates!)
    expect(listSpy).toHaveBeenCalledTimes(2);

    // Settle pending read
    retryDeferred.resolve([{ id: 'g-overlap', name: '防重叠组', order: 1, createdAtUtc: 1, updatedAtUtc: 1 }]);
    await flushUi(4);

    expect(target.querySelector('[data-testid="group-load-error"]')).toBeNull();
    expect(target.querySelector('[data-testid="group-container-防重叠组"]')).not.toBeNull();
  });

  it('favorites-narrowed order reordering sends complete persisted native IDs payload, not only visible favorites', async () => {
    const g1: tauriClient.HostGroup = { id: 'grp-fav-1', name: '收藏组1', order: 1, createdAtUtc: 1, updatedAtUtc: 1 };
    const g2: tauriClient.HostGroup = { id: 'grp-nonfav-2', name: '非收藏组2', order: 2, createdAtUtc: 2, updatedAtUtc: 2 };
    const g3: tauriClient.HostGroup = { id: 'grp-fav-3', name: '收藏组3', order: 3, createdAtUtc: 3, updatedAtUtc: 3 };

    vi.spyOn(tauriClient, 'listHostGroups').mockResolvedValue([g1, g2, g3]);
    const reorderSpy = vi.spyOn(tauriClient, 'reorderHostGroups').mockResolvedValue([g2, g1, g3]);

    const hostsForFilter: HostItem[] = [
      { ...sampleHosts[0]!, id: 'h1', name: 'host-1', group: '收藏组1', isFavorite: true },
      { ...sampleHosts[1]!, id: 'h2', name: 'host-2', group: '非收藏组2', isFavorite: false },
      { ...sampleHosts[0]!, id: 'h3', name: 'host-3', group: '收藏组3', isFavorite: true },
    ];

    ownedMount({ hosts: hostsForFilter });
    await flushUi();

    // Switch to favorites tab
    const favTab = target.querySelector('[data-testid="tab-filter-fav"]') as HTMLButtonElement;
    favTab.click();
    await flushUi();

    // Only 收藏组1 and 收藏组3 are visible under favorites filter
    expect(target.querySelector('[data-testid="group-container-收藏组1"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="group-container-非收藏组2"]')).toBeNull();
    expect(target.querySelector('[data-testid="group-container-收藏组3"]')).not.toBeNull();

    // Move down 收藏组1
    const moveDownBtn = target.querySelector('[data-testid="btn-move-down-group-收藏组1"]') as HTMLButtonElement;
    expect(moveDownBtn).not.toBeNull();
    moveDownBtn.click();
    await flushUi(4);

    // Verified: payload contains ALL persisted native IDs ('grp-nonfav-2', 'grp-fav-1', 'grp-fav-3'), NOT just visible ones
    expect(reorderSpy).toHaveBeenCalledWith(['grp-nonfav-2', 'grp-fav-1', 'grp-fav-3']);
  });
});
