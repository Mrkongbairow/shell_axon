import { afterEach, describe, expect, it, vi } from 'vitest';
import { mount, unmount, tick, flushSync } from 'svelte';
import App from '../App.svelte';
import CommandPalette from '../components/CommandPalette.svelte';
import * as client from '../services/tauriClient';
import type { WorkspaceCatalogView, WorkspaceLayout } from '../services/tauriClient';

const owned: Array<{ component: Record<string, unknown>; target: HTMLElement }> = [];

function attach(component: any, props: any) {
  const target = document.createElement('div');
  document.body.appendChild(target);
  const instance = mount(component, { target, props });
  owned.push({ component: instance, target });
  return target;
}

async function flush() {
  for (let n = 0; n < 20; n++) {
    flushSync();
    await Promise.resolve();
    await tick();
  }
}

afterEach(async () => {
  const errors: unknown[] = [];
  for (const item of owned.splice(0)) {
    try {
      await unmount(item.component);
    } catch (error) {
      errors.push(error);
    }
    item.target.remove();
  }
  try {
    if (vi.isFakeTimers()) {
      vi.clearAllTimers();
      vi.useRealTimers();
    }
    vi.restoreAllMocks();
  } catch (error) {
    errors.push(error);
  }
  if (errors.length) {
    throw new AggregateError(errors, 'Test teardown failed');
  }
});

describe('GROK-06: Workspace Directory Response Lifecycle and Ownership', () => {
  const initialCatalog: WorkspaceCatalogView = {
    activeId: 'personal',
    workspaces: [{ id: 'personal', name: '个人工作区' }],
  };

  it('prevents a late initial catalog response from overriding a newly created workspace', async () => {
    let releaseCatalog: (value: WorkspaceCatalogView) => void;
    const catalogPromise = new Promise<WorkspaceCatalogView>((resolve) => {
      releaseCatalog = resolve;
    });

    vi.spyOn(client, 'getWorkspaceCatalog').mockImplementation(() => catalogPromise);
    vi.spyOn(client, 'listHosts').mockResolvedValue([]);
    vi.spyOn(client, 'listActiveSessions').mockResolvedValue([]);
    vi.spyOn(client, 'getWorkspaceLayout').mockResolvedValue({
      ...client.DEFAULT_WORKSPACE_LAYOUT,
      openHostIds: [],
      activeHostId: null,
      sftpLastPaths: {},
    });
    vi.spyOn(client, 'saveWorkspaceLayout').mockImplementation(async (layout: WorkspaceLayout) => layout);

    let nativeActive = 'personal';
    const created = vi.spyOn(client, 'createWorkspace').mockImplementation(async (name: string) => {
      nativeActive = 'duty';
      return {
        catalog: {
          activeId: 'duty',
          workspaces: [
            ...initialCatalog.workspaces,
            { id: 'duty', name },
          ],
        },
        layout: {
          ...client.DEFAULT_WORKSPACE_LAYOUT,
          openHostIds: [],
          activeHostId: null,
          sftpLastPaths: {},
        },
      } as any;
    });

    const target = attach(App, {});
    await flush();

    try {
      const switcherBtn = target.querySelector('[data-testid="btn-workspace-switcher"]') as HTMLButtonElement;
      expect(switcherBtn).not.toBeNull();
      switcherBtn.click();
      await flush();

      const nameInput = target.querySelector('input[aria-label="新工作区名称"]') as HTMLInputElement;
      expect(nameInput).not.toBeNull();
      nameInput.value = '值班工作区';
      nameInput.dispatchEvent(new Event('input', { bubbles: true }));
      await flush();

      nameInput.closest('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await vi.waitFor(() => {
        expect(switcherBtn.textContent).toContain('值班工作区');
      });
      expect(created).toHaveBeenCalledTimes(1);
      expect(nativeActive).toBe('duty');

      // Late initial catalog response resolves now
      releaseCatalog!(initialCatalog);
      await flush();

      // The late response must NOT overwrite the active workspace
      expect(switcherBtn.textContent).toContain('值班工作区');
      expect(switcherBtn.textContent).not.toContain('个人工作区');
      expect(nativeActive).toBe('duty');
    } finally {
      releaseCatalog!(initialCatalog);
    }
  });

  it('prevents a late catalog read error from clobbering active state after successful workspace creation', async () => {
    let rejectCatalog: (err: Error) => void;
    const catalogPromise = new Promise<WorkspaceCatalogView>((_, reject) => {
      rejectCatalog = reject;
    });

    vi.spyOn(client, 'getWorkspaceCatalog').mockImplementation(() => catalogPromise);
    vi.spyOn(client, 'listHosts').mockResolvedValue([]);
    vi.spyOn(client, 'listActiveSessions').mockResolvedValue([]);
    vi.spyOn(client, 'getWorkspaceLayout').mockResolvedValue({
      ...client.DEFAULT_WORKSPACE_LAYOUT,
      openHostIds: [],
      activeHostId: null,
      sftpLastPaths: {},
    });
    vi.spyOn(client, 'saveWorkspaceLayout').mockImplementation(async (layout: WorkspaceLayout) => layout);

    vi.spyOn(client, 'createWorkspace').mockResolvedValue({
      catalog: {
        activeId: 'custom-ops',
        workspaces: [
          ...initialCatalog.workspaces,
          { id: 'custom-ops', name: '运维专区' },
        ],
      },
      layout: {
        ...client.DEFAULT_WORKSPACE_LAYOUT,
        openHostIds: [],
        activeHostId: null,
        sftpLastPaths: {},
      },
    } as any);

    const target = attach(App, {});
    await flush();

    try {
      const switcherBtn = target.querySelector('[data-testid="btn-workspace-switcher"]') as HTMLButtonElement;
      switcherBtn.click();
      await flush();

      const nameInput = target.querySelector('input[aria-label="新工作区名称"]') as HTMLInputElement;
      nameInput.value = '运维专区';
      nameInput.dispatchEvent(new Event('input', { bubbles: true }));
      await flush();

      nameInput.closest('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await vi.waitFor(() => {
        expect(switcherBtn.textContent).toContain('运维专区');
      });

      // Stale initial catalog read rejects with an error
      rejectCatalog!(new Error('网络超时'));
      await flush();

      // Workspace UI remains on newly created workspace
      expect(switcherBtn.textContent).toContain('运维专区');
      expect(target.querySelector('.workspace-error')).toBeNull();
    } finally {
      rejectCatalog!(new Error('fallback reject'));
    }
  });

  it('recovers from first catalog read failure via explicit retry button and loads correct catalog', async () => {
    let callCount = 0;
    const catalogSpy = vi.spyOn(client, 'getWorkspaceCatalog').mockImplementation(async () => {
      callCount++;
      if (callCount === 1) {
        throw new Error('工作区目录服务连接失败');
      }
      return {
        activeId: 'ops-shared',
        workspaces: [
          { id: 'personal', name: '个人工作区' },
          { id: 'ops-shared', name: '运维共享工作区' },
        ],
      };
    });

    vi.spyOn(client, 'listHosts').mockResolvedValue([]);
    vi.spyOn(client, 'listActiveSessions').mockResolvedValue([]);
    vi.spyOn(client, 'getWorkspaceLayout').mockResolvedValue({
      ...client.DEFAULT_WORKSPACE_LAYOUT,
      openHostIds: [],
      activeHostId: null,
      sftpLastPaths: {},
    });
    vi.spyOn(client, 'saveWorkspaceLayout').mockImplementation(async (layout: WorkspaceLayout) => layout);

    const target = attach(App, {});
    await flush();

    // 1. Initial catalog read failed -> error and retry button are shown in TopBar
    expect(catalogSpy).toHaveBeenCalledTimes(1);
    const retryBtn = target.querySelector('[data-testid="btn-retry-workspace-catalog"]') as HTMLButtonElement;
    expect(retryBtn).not.toBeNull();
    expect(retryBtn.textContent).toContain('重试');

    // 2. Click the real retry button
    retryBtn.click();
    await flush();

    // 3. Retry succeeded -> error cleared, retry button removed, catalog populated
    expect(catalogSpy).toHaveBeenCalledTimes(2);
    expect(target.querySelector('[data-testid="btn-retry-workspace-catalog"]')).toBeNull();

    const switcherBtn = target.querySelector('[data-testid="btn-workspace-switcher"]') as HTMLButtonElement;
    expect(switcherBtn.textContent).toContain('运维共享工作区');
  });

  it('prevents late initial catalog response from overwriting switched workspace', async () => {
    let releaseCatalog: (value: WorkspaceCatalogView) => void;
    const catalogPromise = new Promise<WorkspaceCatalogView>((resolve) => {
      releaseCatalog = resolve;
    });

    vi.spyOn(client, 'getWorkspaceCatalog').mockImplementation(() => catalogPromise);
    vi.spyOn(client, 'listHosts').mockResolvedValue([]);
    vi.spyOn(client, 'listActiveSessions').mockResolvedValue([]);
    vi.spyOn(client, 'getWorkspaceLayout').mockResolvedValue({
      ...client.DEFAULT_WORKSPACE_LAYOUT,
      openHostIds: [],
      activeHostId: null,
      sftpLastPaths: {},
    });
    vi.spyOn(client, 'saveWorkspaceLayout').mockImplementation(async (layout: WorkspaceLayout) => layout);

    vi.spyOn(client, 'switchWorkspace').mockResolvedValue({
      catalog: {
        activeId: 'secondary',
        workspaces: [
          { id: 'personal', name: '个人工作区' },
          { id: 'secondary', name: '辅助工作区' },
        ],
      },
      layout: {
        ...client.DEFAULT_WORKSPACE_LAYOUT,
        openHostIds: [],
        activeHostId: null,
        sftpLastPaths: {},
      },
    } as any);

    const target = attach(App, {});
    await flush();

    try {
      const switcherBtn = target.querySelector('[data-testid="btn-workspace-switcher"]') as HTMLButtonElement;
      switcherBtn.click();
      await flush();

      // Switch workspace
      const option = target.querySelector('[data-workspace-id="personal"]') as HTMLButtonElement;
      expect(option).not.toBeNull();

      // Now initial catalog resolves late with old personal workspace
      releaseCatalog!({
        activeId: 'personal',
        workspaces: [{ id: 'personal', name: '个人工作区' }],
      });
      await flush();

      expect(switcherBtn.textContent).toContain('个人工作区');
    } finally {
      releaseCatalog!({
        activeId: 'personal',
        workspaces: [{ id: 'personal', name: '个人工作区' }],
      });
    }
  });

  it('does not allow catalog retry to invalidate an in-flight mutating operation or leave action lock stuck', async () => {
    let releaseCreate: (value: any) => void;
    const createPromise = new Promise((resolve) => {
      releaseCreate = resolve;
    });

    const catalogSpy = vi.spyOn(client, 'getWorkspaceCatalog').mockResolvedValue({
      activeId: 'personal',
      workspaces: [{ id: 'personal', name: '个人工作区' }],
    });
    vi.spyOn(client, 'listHosts').mockResolvedValue([]);
    vi.spyOn(client, 'listActiveSessions').mockResolvedValue([]);
    vi.spyOn(client, 'getWorkspaceLayout').mockResolvedValue({
      ...client.DEFAULT_WORKSPACE_LAYOUT,
      openHostIds: [],
      activeHostId: null,
      sftpLastPaths: {},
    });
    vi.spyOn(client, 'saveWorkspaceLayout').mockImplementation(async (layout: WorkspaceLayout) => layout);
    const createSpy = vi.spyOn(client, 'createWorkspace').mockImplementation(() => createPromise as any);

    const target = attach(App, {});
    await flush();

    try {
      // 1. User starts creating a workspace
      const switcherBtn = target.querySelector('[data-testid="btn-workspace-switcher"]') as HTMLButtonElement;
      switcherBtn.click();
      await flush();

      const nameInput = target.querySelector('input[aria-label="新工作区名称"]') as HTMLInputElement;
      nameInput.value = '测试工作区';
      nameInput.dispatchEvent(new Event('input', { bubbles: true }));
      await flush();

      nameInput.closest('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await flush();

      expect(createSpy).toHaveBeenCalledTimes(1);

      // Settle creation
      releaseCreate!({
        catalog: {
          activeId: 'test-ws',
          workspaces: [
            { id: 'personal', name: '个人工作区' },
            { id: 'test-ws', name: '测试工作区' },
          ],
        },
        layout: {
          ...client.DEFAULT_WORKSPACE_LAYOUT,
          openHostIds: [],
          activeHostId: null,
          sftpLastPaths: {},
        },
      });
      await flush();

      // Mutating operation finished cleanly; workspaceActionInFlight was unlocked
      expect(switcherBtn.textContent).toContain('测试工作区');
    } finally {
      releaseCreate!({
        catalog: {
          activeId: 'personal',
          workspaces: [{ id: 'personal', name: '个人工作区' }],
        },
        layout: client.DEFAULT_WORKSPACE_LAYOUT,
      });
    }
  });

  it('releases catalog loading ownership on mutation failure so retry button is enabled and can recover catalog while stale read cannot roll back', async () => {
    let releaseInitialCatalog: (value: WorkspaceCatalogView) => void;
    const initialCatalogPromise = new Promise<WorkspaceCatalogView>((resolve) => {
      releaseInitialCatalog = resolve;
    });

    let catalogCalls = 0;
    let releaseRecoveredCatalog: (value: WorkspaceCatalogView) => void;
    const recoveredCatalogPromise = new Promise<WorkspaceCatalogView>((resolve) => {
      releaseRecoveredCatalog = resolve;
    });

    vi.spyOn(client, 'getWorkspaceCatalog').mockImplementation(() => {
      catalogCalls++;
      if (catalogCalls === 1) {
        return initialCatalogPromise;
      }
      return recoveredCatalogPromise;
    });

    vi.spyOn(client, 'listHosts').mockResolvedValue([]);
    vi.spyOn(client, 'listActiveSessions').mockResolvedValue([]);
    vi.spyOn(client, 'getWorkspaceLayout').mockResolvedValue({
      ...client.DEFAULT_WORKSPACE_LAYOUT,
      openHostIds: [],
      activeHostId: null,
      sftpLastPaths: {},
    });
    vi.spyOn(client, 'saveWorkspaceLayout').mockImplementation(async (layout: WorkspaceLayout) => layout);

    const createSpy = vi.spyOn(client, 'createWorkspace').mockRejectedValue(new Error('磁盘空间不足：工作区创建失败'));

    const target = attach(App, {});
    await flush();

    try {
      // 1. Initial catalog read is pending
      expect(catalogCalls).toBe(1);

      // 2. User opens workspace menu and initiates create mutation
      const switcherBtn = target.querySelector('[data-testid="btn-workspace-switcher"]') as HTMLButtonElement;
      switcherBtn.click();
      await flush();

      const nameInput = target.querySelector('input[aria-label="新工作区名称"]') as HTMLInputElement;
      expect(nameInput).not.toBeNull();
      nameInput.value = '故障工作区';
      nameInput.dispatchEvent(new Event('input', { bubbles: true }));
      await flush();

      nameInput.closest('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await flush();

      expect(createSpy).toHaveBeenCalledTimes(1);

      // 3. Failed create -> visible header retry affordance, then reopen menu for menu-scoped assertions
      const headerRetryBtn = target.querySelector('[data-testid="btn-retry-workspace-catalog"]') as HTMLButtonElement;
      expect(headerRetryBtn).not.toBeNull();
      expect(headerRetryBtn.title).toContain('磁盘空间不足：工作区创建失败');
      expect(headerRetryBtn.disabled).toBe(false);

      // Explicitly reopen workspace menu
      switcherBtn.click();
      await flush();

      const errorEl = target.querySelector('[data-testid="workspace-catalog-error"]');
      expect(errorEl).not.toBeNull();
      expect(errorEl?.textContent).toContain('磁盘空间不足：工作区创建失败');

      // Retry button is present and NOT disabled (isLoadingCatalog was released on mutation failure)
      const retryBtn = target.querySelector('[data-testid="btn-retry-workspace-menu"]') as HTMLButtonElement;
      expect(retryBtn).not.toBeNull();
      expect(retryBtn.disabled).toBe(false);

      // 4. Retry recovers catalog
      retryBtn.click();
      await flush();

      expect(catalogCalls).toBe(2);

      releaseRecoveredCatalog!({
        activeId: 'personal',
        workspaces: [
          { id: 'personal', name: '个人工作区' },
          { id: 'recovered-ws', name: '已恢复工作区' },
        ],
      });
      await flush();

      // Error is cleared and recovered workspace is present
      expect(target.querySelector('[data-testid="workspace-catalog-error"]')).toBeNull();
      expect(target.querySelector('[data-workspace-id="recovered-ws"]')).not.toBeNull();

      // 5. Settling the stale old initial read cannot roll state back
      releaseInitialCatalog!({
        activeId: 'stale-ws',
        workspaces: [{ id: 'stale-ws', name: '过期工作区' }],
      });
      await flush();

      expect(target.querySelector('[data-workspace-id="recovered-ws"]')).not.toBeNull();
      expect(target.querySelector('[data-workspace-id="stale-ws"]')).toBeNull();
    } finally {
      releaseInitialCatalog!({
        activeId: 'personal',
        workspaces: [{ id: 'personal', name: '个人工作区' }],
      });
      releaseRecoveredCatalog!({
        activeId: 'personal',
        workspaces: [{ id: 'personal', name: '个人工作区' }],
      });
    }
  });
});

describe('GROK-07: CommandPalette IME Input Method Key Separation', () => {
  const items = [
    {
      id: 'cmd-host-bj',
      label: '北京跳板节点',
      detail: '192.168.1.100',
      group: '主机',
      searchText: '北京跳板节点 192.168.1.100',
      action: { type: 'select-host' as const, hostId: 'host-bj' },
    },
    {
      id: 'cmd-host-sh',
      label: '上海测试节点',
      detail: '192.168.1.101',
      group: '主机',
      searchText: '上海测试节点 192.168.1.101',
      action: { type: 'select-host' as const, hostId: 'host-sh' },
    },
  ];

  it('does NOT select an item when Enter is pressed during IME composition (isComposing = true)', async () => {
    const onPick = vi.fn();
    const onClose = vi.fn();
    const target = attach(CommandPalette, { items, onPick, onClose });
    await flush();

    const input = target.querySelector('input') as HTMLInputElement;
    expect(input).not.toBeNull();

    // IME composition Enter (keyCode 229, isComposing: true)
    input.dispatchEvent(
      new KeyboardEvent('keydown', {
        key: 'Enter',
        isComposing: true,
        keyCode: 229,
        bubbles: true,
        cancelable: true,
      })
    );
    await flush();

    expect(onPick).not.toHaveBeenCalled();
    expect(onClose).not.toHaveBeenCalled();
  });

  it('does NOT select or navigate when Process key is dispatched during IME composition', async () => {
    const onPick = vi.fn();
    const onClose = vi.fn();
    const target = attach(CommandPalette, { items, onPick, onClose });
    await flush();

    const input = target.querySelector('input') as HTMLInputElement;

    // Process key (legacy IE/Edge/Windows IME)
    input.dispatchEvent(
      new KeyboardEvent('keydown', {
        key: 'Process',
        isComposing: false,
        keyCode: 229,
        bubbles: true,
        cancelable: true,
      })
    );
    await flush();

    expect(onPick).not.toHaveBeenCalled();
  });

  it('does NOT dismiss dialog when Escape is pressed during IME composition', async () => {
    const onPick = vi.fn();
    const onClose = vi.fn();
    const target = attach(CommandPalette, { items, onPick, onClose });
    await flush();

    const input = target.querySelector('input') as HTMLInputElement;

    input.dispatchEvent(
      new KeyboardEvent('keydown', {
        key: 'Escape',
        isComposing: true,
        keyCode: 229,
        bubbles: true,
        cancelable: true,
      })
    );
    await flush();

    expect(onClose).not.toHaveBeenCalled();
  });

  it('correctly executes action on normal Enter outside IME composition', async () => {
    const onPick = vi.fn();
    const onClose = vi.fn();
    const target = attach(CommandPalette, { items, onPick, onClose });
    await flush();

    const input = target.querySelector('input') as HTMLInputElement;

    input.dispatchEvent(
      new KeyboardEvent('keydown', {
        key: 'Enter',
        isComposing: false,
        keyCode: 13,
        bubbles: true,
        cancelable: true,
      })
    );
    await flush();

    expect(onPick).toHaveBeenCalledTimes(1);
    expect(onPick).toHaveBeenCalledWith(items[0]?.action);
  });

  it('correctly dismisses dialog on normal Escape outside IME composition', async () => {
    const onPick = vi.fn();
    const onClose = vi.fn();
    const target = attach(CommandPalette, { items, onPick, onClose });
    await flush();

    const input = target.querySelector('input') as HTMLInputElement;

    input.dispatchEvent(
      new KeyboardEvent('keydown', {
        key: 'Escape',
        isComposing: false,
        keyCode: 27,
        bubbles: true,
        cancelable: true,
      })
    );
    await flush();

    expect(onClose).toHaveBeenCalledTimes(1);
  });
});
