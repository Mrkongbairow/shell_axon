import { afterEach, describe, expect, it, vi } from 'vitest';
import { mount, unmount, tick, flushSync } from 'svelte';
import ConnectionManager from '../components/ConnectionManager.svelte';
import * as client from '../services/tauriClient';
import type { HostItem } from '../types/workspace';

const owned: Array<{ component: Record<string, unknown>; target: HTMLElement }> = [];

function attach(component: any, props: any) {
  const target = document.createElement('div');
  document.body.appendChild(target);
  const instance = mount(component, { target, props });
  owned.push({ component: instance, target });
  return target;
}

async function flush() {
  for (let n = 0; n < 16; n++) {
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

const targetHost: HostItem = {
  id: 'target-01',
  name: 'target-01',
  host: '10.0.1.20',
  port: 22,
  username: 'targetuser',
  authMethod: 'password',
  protocol: 'SSH',
  os: 'Linux',
  group: 'test',
  latencyMs: 0,
  isFavorite: false,
  isDemo: false,
  status: 'offline',
};

const jumpHost: HostItem = {
  id: 'jump-01',
  name: 'jump-01',
  host: '192.168.1.50',
  port: 2222,
  username: 'jumpuser',
  authMethod: 'password',
  protocol: 'SSH',
  os: 'Linux',
  group: 'test',
  latencyMs: 0,
  isFavorite: false,
  isDemo: false,
  status: 'offline',
};

const demoHost: HostItem = {
  id: 'demo-01',
  name: 'demo-01',
  host: 'demo.local',
  port: 22,
  username: 'demouser',
  authMethod: 'password',
  protocol: 'SSH',
  os: 'Linux',
  group: 'test',
  latencyMs: 0,
  isFavorite: false,
  isDemo: true,
  status: 'offline',
};

const rdpHost: HostItem = {
  id: 'rdp-01',
  name: 'rdp-01',
  host: '10.0.1.30',
  port: 3389,
  username: 'rdpuser',
  authMethod: 'password',
  protocol: 'RDP',
  os: 'Windows',
  group: 'test',
  latencyMs: 0,
  isFavorite: false,
  isDemo: false,
  status: 'offline',
};

describe('Jump route form clarity and discoverability', () => {
  it('1. new modal: advanced closed, exactly one usable jump selector outside details, in document order after address/port and before username, direct option/help readable', async () => {
    vi.spyOn(client, 'getJumpLinks').mockResolvedValue([]);
    vi.spyOn(client, 'listHostGroups').mockResolvedValue([]);
    vi.spyOn(client, 'getHostCredentialStatus').mockResolvedValue({
      hostId: 'new-host',
      hasPassword: false,
      hasPrivateKey: false,
      hasPassphrase: false,
      keyPath: null,
    });

    const target = attach(ConnectionManager, {
      hosts: [jumpHost],
    });
    await flush();

    const addBtn = target.querySelector('[data-testid="btn-add-host"]') as HTMLButtonElement;
    expect(addBtn).not.toBeNull();
    addBtn.click();
    await flush();

    // Advanced disclosure is closed
    const advDetails = target.querySelector('[data-testid="advanced-settings-disclosure"]') as HTMLDetailsElement;
    expect(advDetails).not.toBeNull();
    expect(advDetails.open).toBe(false);

    // Exactly one jump selector in modal
    const jumpSelects = target.querySelectorAll('[data-testid="select-jump-host"]');
    expect(jumpSelects.length).toBe(1);

    const jumpSelect = jumpSelects[0] as HTMLSelectElement;
    // Jump selector is outside any <details> element
    expect(jumpSelect.closest('details')).toBeNull();
    expect(jumpSelect.disabled).toBe(false);

    // Document order check: after address and port, before username
    const hostInput = target.querySelector('[data-testid="input-host-address"]') as HTMLInputElement;
    const portInput = target.querySelector('[data-testid="input-host-port"]') as HTMLInputElement;
    const userInput = target.querySelector('[data-testid="input-host-username"]') as HTMLInputElement;
    expect(hostInput).not.toBeNull();
    expect(portInput).not.toBeNull();
    expect(userInput).not.toBeNull();

    expect(Boolean(hostInput.compareDocumentPosition(jumpSelect) & Node.DOCUMENT_POSITION_FOLLOWING)).toBe(true);
    expect(Boolean(portInput.compareDocumentPosition(jumpSelect) & Node.DOCUMENT_POSITION_FOLLOWING)).toBe(true);
    expect(Boolean(jumpSelect.compareDocumentPosition(userInput) & Node.DOCUMENT_POSITION_FOLLOWING)).toBe(true);

    // Direct option readable
    const options = Array.from(jumpSelect.options);
    const directOption = options.find((opt) => opt.value === '' && !opt.disabled);
    expect(directOption).not.toBeUndefined();
    expect(directOption?.textContent).toBe('直接连接（不使用跳板机）');
    expect(jumpSelect.value).toBe('');

    // Route help readable and linked via aria-describedby
    const helpId = jumpSelect.getAttribute('aria-describedby');
    expect(helpId).toBe('f-jump-help');
    const helpEl = target.querySelector(`#${helpId}`);
    expect(helpEl).not.toBeNull();
    expect(helpEl?.textContent).toContain('直连由本电脑直接访问');
    expect(helpEl?.textContent).toContain('最多 8 级 SSH 链');
    expect(helpEl?.textContent).toContain('每一级都会独立校验主机密钥');
    expect(helpEl?.textContent).toContain('首次使用请先单独连接每台跳板机并确认指纹。');

    // Advanced environment group note has truthful wording without direct connection claim
    const advSummary = target.querySelector('[data-testid="advanced-settings-summary"]') as HTMLElement;
    expect(advSummary).not.toBeNull();
    advSummary.click();
    await flush();

    const groupNote = target.querySelector('.group-label-row .group-note');
    expect(groupNote).not.toBeNull();
    expect(groupNote?.textContent).toContain('分组仅用于整理主机，不改变连接路径');
    expect(groupNote?.textContent).not.toContain('当前版本通过 SSH 协议直接建立连接');
  });

  it('2. edit modal: stored jump remains selected and visible without expanding advanced; candidates exclude self/demo/unsupported hosts', async () => {
    vi.spyOn(client, 'getJumpLinks').mockResolvedValue([
      { hostId: targetHost.id, jumpHostId: jumpHost.id },
    ]);
    vi.spyOn(client, 'listHostGroups').mockResolvedValue([]);
    vi.spyOn(client, 'getHostCredentialStatus').mockResolvedValue({
      hostId: targetHost.id,
      hasPassword: true,
      hasPrivateKey: false,
      hasPassphrase: false,
      keyPath: null,
    });

    const target = attach(ConnectionManager, {
      hosts: [targetHost, jumpHost, demoHost, rdpHost],
    });
    await flush();

    const targetItem = target.querySelector(`[data-testid="host-item-${targetHost.id}"]`) as HTMLElement;
    expect(targetItem).not.toBeNull();
    const editBtn = targetItem.querySelector('[data-testid="btn-edit-host"]') as HTMLButtonElement;
    expect(editBtn).not.toBeNull();
    editBtn.click();
    await flush();

    // Advanced disclosure is closed
    const advDetails = target.querySelector('[data-testid="advanced-settings-disclosure"]') as HTMLDetailsElement;
    expect(advDetails).not.toBeNull();
    expect(advDetails.open).toBe(false);

    // Stored jump selector is visible outside details
    const jumpSelect = target.querySelector('[data-testid="select-jump-host"]') as HTMLSelectElement;
    expect(jumpSelect).not.toBeNull();
    expect(jumpSelect.closest('details')).toBeNull();
    expect(jumpSelect.value).toBe(jumpHost.id);

    // Candidate options filtering:
    // Exclude self (targetHost.id), demo (demoHost.id), and unsupported protocol (rdpHost.id)
    const optionValues = Array.from(jumpSelect.options).map((opt) => opt.value);
    expect(optionValues).toContain(jumpHost.id);
    expect(optionValues).not.toContain(targetHost.id);
    expect(optionValues).not.toContain(demoHost.id);
    expect(optionValues).not.toContain(rdpHost.id);
  });

  it('3. loading and native read failure/retry remain visible outside closed advanced, rather than an extra misleading confirmed-direct status; settles retry state', async () => {
    let callCount = 0;
    let resolveFirst: (links: Array<{ hostId: string; jumpHostId: string }>) => void = () => {};
    let rejectFirst: (error: unknown) => void = () => {};
    const firstPromise = new Promise<Array<{ hostId: string; jumpHostId: string }>>((resolve, reject) => {
      resolveFirst = resolve;
      rejectFirst = reject;
    });

    let resolveRetry: (links: Array<{ hostId: string; jumpHostId: string }>) => void = () => {};
    const retryPromise = new Promise<Array<{ hostId: string; jumpHostId: string }>>((resolve) => {
      resolveRetry = resolve;
    });

    vi.spyOn(client, 'getJumpLinks').mockImplementation(async () => {
      callCount++;
      if (callCount === 1) {
        return firstPromise;
      }
      return retryPromise;
    });
    vi.spyOn(client, 'listHostGroups').mockResolvedValue([]);
    vi.spyOn(client, 'getHostCredentialStatus').mockResolvedValue({
      hostId: targetHost.id,
      hasPassword: true,
      hasPrivateKey: false,
      hasPassphrase: false,
      keyPath: null,
    });

    try {
      const target = attach(ConnectionManager, {
        hosts: [targetHost, jumpHost],
      });
      await flush();

      const editBtn = target.querySelector('[data-testid="btn-edit-host"]') as HTMLButtonElement;
      expect(editBtn).not.toBeNull();
      editBtn.click();
      await flush();

      // Advanced disclosure is closed
      const advDetails = target.querySelector('[data-testid="advanced-settings-disclosure"]') as HTMLDetailsElement;
      expect(advDetails).not.toBeNull();
      expect(advDetails.open).toBe(false);

      // Real loading notice and selector are outside details while first read is still pending
      const loadingNotice = target.querySelector('[data-testid="jump-links-loading"]');
      expect(loadingNotice).not.toBeNull();
      expect(loadingNotice?.closest('details')).toBeNull();
      expect(loadingNotice?.textContent).toContain('正在读取跳板机配置...');

      const jumpSelect = target.querySelector('[data-testid="select-jump-host"]') as HTMLSelectElement;
      expect(jumpSelect).not.toBeNull();
      expect(jumpSelect.closest('details')).toBeNull();

      // Actual selectedOptions[0] is disabled with unknown-not-loaded text (not merely finding an unused disabled option)
      expect(jumpSelect.selectedOptions.length).toBe(1);
      const pendingSelectedOption = jumpSelect.selectedOptions[0];
      expect(pendingSelectedOption).toBeDefined();
      expect(pendingSelectedOption!.disabled).toBe(true);
      expect(pendingSelectedOption!.textContent).toContain('跳板机配置未加载');
      expect(jumpSelect.value).toBe('');

      // Reject first read with the existing error and assert the existing visible error/retry state
      rejectFirst(new Error('网络超时：无法读取跳板配置'));
      await flush();

      // Advanced disclosure remains closed
      expect(advDetails.open).toBe(false);

      // Error block is visible outside closed advanced
      const errorBlock = target.querySelector('[data-testid="jump-links-load-error"]');
      expect(errorBlock).not.toBeNull();
      expect(errorBlock?.closest('details')).toBeNull();
      expect(errorBlock?.textContent).toContain('网络超时：无法读取跳板配置');

      // The jump select must NOT present an unresolved native read as a confirmed direct route
      expect(jumpSelect.closest('details')).toBeNull();
      const disabledUnloadedOption = Array.from(jumpSelect.options).find((opt) => opt.disabled && opt.value === '');
      expect(disabledUnloadedOption).not.toBeUndefined();
      expect(disabledUnloadedOption?.textContent).toContain('跳板机配置未加载');
      expect(jumpSelect.selectedOptions.length).toBe(1);
      expect(jumpSelect.selectedOptions[0]!.disabled).toBe(true);
      expect(jumpSelect.selectedOptions[0]!.textContent).toContain('跳板机配置未加载');

      // Retry button is visible outside details
      const retryBtn = target.querySelector('[data-testid="btn-retry-jump-links"]') as HTMLButtonElement;
      expect(retryBtn).not.toBeNull();
      expect(retryBtn.closest('details')).toBeNull();
      expect(retryBtn.disabled).toBe(false);
      expect(retryBtn.textContent).toContain('重试');

      // Click retry
      retryBtn.click();
      await flush();

      // After clicking real retry, BEFORE resolving it assert retry button disabled and shows 重试中; unresolved selected option remains unknown, no premature configured route
      expect(retryBtn.disabled).toBe(true);
      expect(retryBtn.textContent).toContain('重试中');
      expect(jumpSelect.selectedOptions.length).toBe(1);
      expect(jumpSelect.selectedOptions[0]!.disabled).toBe(true);
      expect(jumpSelect.selectedOptions[0]!.textContent).toContain('跳板机配置未加载');
      expect(jumpSelect.value).toBe('');

      // Resolve retry with target->jump mapping; retain assertions error removed and jump selected, and assert selected option is now that jump and enabled
      resolveRetry([{ hostId: targetHost.id, jumpHostId: jumpHost.id }]);
      await flush();

      // Error is gone, retry succeeded, populated jump host
      expect(target.querySelector('[data-testid="jump-links-load-error"]')).toBeNull();
      expect(jumpSelect.value).toBe(jumpHost.id);
      expect(jumpSelect.selectedOptions.length).toBe(1);
      const settledSelectedOption = jumpSelect.selectedOptions[0];
      expect(settledSelectedOption).toBeDefined();
      expect(settledSelectedOption!.value).toBe(jumpHost.id);
      expect(settledSelectedOption!.disabled).toBe(false);
    } finally {
      resolveFirst([]);
      resolveRetry([]);
      await flush();
    }
  });

  it('4. explicit user jump selection and direct clearing reach existing onSaveHost/setJumpLink correctly; unchanged selection does not write route', async () => {
    vi.spyOn(client, 'getJumpLinks').mockResolvedValue([
      { hostId: targetHost.id, jumpHostId: jumpHost.id },
    ]);
    vi.spyOn(client, 'listHostGroups').mockResolvedValue([]);
    vi.spyOn(client, 'getHostCredentialStatus').mockResolvedValue({
      hostId: targetHost.id,
      hasPassword: true,
      hasPrivateKey: false,
      hasPassphrase: false,
      keyPath: null,
    });
    const setSpy = vi.spyOn(client, 'setJumpLink').mockResolvedValue();
    const saveSpy = vi.fn().mockImplementation(async (hostData) => hostData);

    const target = attach(ConnectionManager, {
      hosts: [targetHost, jumpHost],
      onSaveHost: saveSpy,
    });
    await flush();

    // 4a. Unchanged selection: submit without changing jump selector
    const targetItem = target.querySelector(`[data-testid="host-item-${targetHost.id}"]`) as HTMLElement;
    expect(targetItem).not.toBeNull();
    const editBtn = targetItem.querySelector('[data-testid="btn-edit-host"]') as HTMLButtonElement;
    expect(editBtn).not.toBeNull();
    editBtn.click();
    await flush();

    const jumpSelect = target.querySelector('[data-testid="select-jump-host"]') as HTMLSelectElement;
    expect(jumpSelect.value).toBe(jumpHost.id);

    const form = target.querySelector('.modal-form') as HTMLFormElement;
    expect(form).not.toBeNull();
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    await flush();

    expect(saveSpy).toHaveBeenCalledTimes(1);
    expect(setSpy).not.toHaveBeenCalled();

    // 4b. Explicit direct clearing: change to direct ('') and submit
    editBtn.click();
    await flush();

    const reopenedSelect = target.querySelector('[data-testid="select-jump-host"]') as HTMLSelectElement;
    expect(reopenedSelect.value).toBe(jumpHost.id);

    reopenedSelect.value = '';
    reopenedSelect.dispatchEvent(new Event('change', { bubbles: true }));
    await flush();

    const formClear = target.querySelector('.modal-form') as HTMLFormElement;
    formClear.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    await flush();

    expect(setSpy).toHaveBeenCalledWith(targetHost.id, null);
    setSpy.mockClear();

    // 4c. Explicit user jump selection: select jump host and submit
    editBtn.click();
    await flush();

    const reopenedSelectAssign = target.querySelector('[data-testid="select-jump-host"]') as HTMLSelectElement;
    reopenedSelectAssign.value = jumpHost.id;
    reopenedSelectAssign.dispatchEvent(new Event('change', { bubbles: true }));
    await flush();

    const formAssign = target.querySelector('.modal-form') as HTMLFormElement;
    formAssign.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    await flush();

    expect(setSpy).toHaveBeenCalledWith(targetHost.id, jumpHost.id);
  });
});
