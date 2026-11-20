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
  host: '127.0.0.1',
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
  host: '127.0.0.1',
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

describe('GROK-04: Jump Host Form Load Failure and Routing Persistence', () => {
  it('preserves existing native routing when jump link read failed and user did not explicitly change it', async () => {
    vi.spyOn(client, 'getJumpLinks').mockRejectedValue(new Error('网络超时：无法读取跳板配置'));
    vi.spyOn(client, 'getHostCredentialStatus').mockResolvedValue({
      hostId: targetHost.id,
      hasPassword: true,
      hasPrivateKey: false,
      hasPassphrase: false,
      keyPath: null,
    });
    const setSpy = vi.spyOn(client, 'setJumpLink').mockResolvedValue();
    const saveSpy = vi.fn().mockResolvedValue(targetHost);

    const target = attach(ConnectionManager, {
      hosts: [targetHost, jumpHost],
      onSaveHost: saveSpy,
    });
    await flush();

    const editBtn = target.querySelector('[data-testid="btn-edit-host"]') as HTMLButtonElement;
    editBtn.click();
    await flush();

    const select = target.querySelector('[data-testid="select-jump-host"]') as HTMLSelectElement;
    expect(select).not.toBeNull();

    const errorNotice = target.querySelector('[data-testid="jump-links-load-error"]');
    expect(errorNotice).not.toBeNull();
    expect(errorNotice?.textContent).toContain('网络超时：无法读取跳板配置');

    const form = target.querySelector('.modal-form') as HTMLFormElement;
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    await flush();

    expect(saveSpy).toHaveBeenCalledTimes(1);
    expect(setSpy).not.toHaveBeenCalled();
  });

  it('allows retry after read failure and populates the jump link on recovery', async () => {
    let callCount = 0;
    vi.spyOn(client, 'getJumpLinks').mockImplementation(async () => {
      callCount++;
      if (callCount === 1) {
        throw new Error('首次读取失败');
      }
      return [{ hostId: targetHost.id, jumpHostId: jumpHost.id }];
    });
    vi.spyOn(client, 'getHostCredentialStatus').mockResolvedValue({
      hostId: targetHost.id,
      hasPassword: true,
      hasPrivateKey: false,
      hasPassphrase: false,
      keyPath: null,
    });
    const setSpy = vi.spyOn(client, 'setJumpLink').mockResolvedValue();
    const saveSpy = vi.fn().mockResolvedValue(targetHost);

    const target = attach(ConnectionManager, {
      hosts: [targetHost, jumpHost],
      onSaveHost: saveSpy,
    });
    await flush();

    const editBtn = target.querySelector('[data-testid="btn-edit-host"]') as HTMLButtonElement;
    editBtn.click();
    await flush();

    expect(target.querySelector('[data-testid="jump-links-load-error"]')).not.toBeNull();

    const retryBtn = target.querySelector('[data-testid="btn-retry-jump-links"]') as HTMLButtonElement;
    expect(retryBtn).not.toBeNull();
    retryBtn.click();
    await flush();

    expect(target.querySelector('[data-testid="jump-links-load-error"]')).toBeNull();

    const select = target.querySelector('[data-testid="select-jump-host"]') as HTMLSelectElement;
    expect(select.value).toBe(jumpHost.id);

    const form = target.querySelector('.modal-form') as HTMLFormElement;
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    await flush();

    expect(saveSpy).toHaveBeenCalledTimes(1);
    expect(setSpy).not.toHaveBeenCalled();
  });

  it('saves an explicit route clear when user explicitly changes jump selection to none', async () => {
    vi.spyOn(client, 'getJumpLinks').mockResolvedValue([
      { hostId: targetHost.id, jumpHostId: jumpHost.id },
    ]);
    vi.spyOn(client, 'getHostCredentialStatus').mockResolvedValue({
      hostId: targetHost.id,
      hasPassword: true,
      hasPrivateKey: false,
      hasPassphrase: false,
      keyPath: null,
    });
    const setSpy = vi.spyOn(client, 'setJumpLink').mockResolvedValue();
    const saveSpy = vi.fn().mockResolvedValue(targetHost);

    const target = attach(ConnectionManager, {
      hosts: [targetHost, jumpHost],
      onSaveHost: saveSpy,
    });
    await flush();

    const editBtn = target.querySelector('[data-testid="btn-edit-host"]') as HTMLButtonElement;
    editBtn.click();
    await flush();

    const select = target.querySelector('[data-testid="select-jump-host"]') as HTMLSelectElement;
    expect(select.value).toBe(jumpHost.id);

    select.value = '';
    select.dispatchEvent(new Event('change', { bubbles: true }));
    await flush();

    const form = target.querySelector('.modal-form') as HTMLFormElement;
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    await flush();

    expect(saveSpy).toHaveBeenCalledTimes(1);
    expect(setSpy).toHaveBeenCalledWith(targetHost.id, null);
  });

  it('saves an explicit route assignment when user selects a jump host', async () => {
    vi.spyOn(client, 'getJumpLinks').mockResolvedValue([]);
    vi.spyOn(client, 'getHostCredentialStatus').mockResolvedValue({
      hostId: targetHost.id,
      hasPassword: true,
      hasPrivateKey: false,
      hasPassphrase: false,
      keyPath: null,
    });
    const setSpy = vi.spyOn(client, 'setJumpLink').mockResolvedValue();
    const saveSpy = vi.fn().mockResolvedValue(targetHost);

    const target = attach(ConnectionManager, {
      hosts: [targetHost, jumpHost],
      onSaveHost: saveSpy,
    });
    await flush();

    const editBtn = target.querySelector('[data-testid="btn-edit-host"]') as HTMLButtonElement;
    editBtn.click();
    await flush();

    const select = target.querySelector('[data-testid="select-jump-host"]') as HTMLSelectElement;
    expect(select.value).toBe('');

    select.value = jumpHost.id;
    select.dispatchEvent(new Event('change', { bubbles: true }));
    await flush();

    const form = target.querySelector('.modal-form') as HTMLFormElement;
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    await flush();

    expect(saveSpy).toHaveBeenCalledTimes(1);
    expect(setSpy).toHaveBeenCalledWith(targetHost.id, jumpHost.id);
  });

  it('does not overwrite user choice if initial read resolves late after user already made a selection', async () => {
    let resolveLateRead: (val: any) => void;
    const lateReadPromise = new Promise((resolve) => {
      resolveLateRead = resolve;
    });

    vi.spyOn(client, 'getJumpLinks').mockImplementation(() => lateReadPromise as any);
    vi.spyOn(client, 'getHostCredentialStatus').mockResolvedValue({
      hostId: targetHost.id,
      hasPassword: true,
      hasPrivateKey: false,
      hasPassphrase: false,
      keyPath: null,
    });
    const setSpy = vi.spyOn(client, 'setJumpLink').mockResolvedValue();
    const saveSpy = vi.fn().mockResolvedValue(targetHost);

    const target = attach(ConnectionManager, {
      hosts: [targetHost, jumpHost],
      onSaveHost: saveSpy,
    });
    await flush();

    try {
      const editBtn = target.querySelector('[data-testid="btn-edit-host"]') as HTMLButtonElement;
      editBtn.click();
      await flush();

      const select = target.querySelector('[data-testid="select-jump-host"]') as HTMLSelectElement;
      select.value = jumpHost.id;
      select.dispatchEvent(new Event('change', { bubbles: true }));
      await flush();

      resolveLateRead!([]);
      await flush();

      expect(select.value).toBe(jumpHost.id);

      const form = target.querySelector('.modal-form') as HTMLFormElement;
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await flush();

      expect(setSpy).toHaveBeenCalledWith(targetHost.id, jumpHost.id);
    } finally {
      resolveLateRead!([]);
    }
  });

  it('does not display stale save error or lock submit when save is rejected after dialog close and reopen', async () => {
    let rejectSave: (err: Error) => void;
    const savePromise = new Promise<HostItem>((_, reject) => {
      rejectSave = reject;
    });

    vi.spyOn(client, 'getJumpLinks').mockResolvedValue([]);
    vi.spyOn(client, 'getHostCredentialStatus').mockResolvedValue({
      hostId: targetHost.id,
      hasPassword: true,
      hasPrivateKey: false,
      hasPassphrase: false,
      keyPath: null,
    });
    const saveSpy = vi.fn().mockImplementation(() => savePromise);

    const target = attach(ConnectionManager, {
      hosts: [targetHost, jumpHost],
      onSaveHost: saveSpy,
    });
    await flush();

    try {
      // 1. Open edit modal for targetHost
      const editBtn = target.querySelector('[data-testid="btn-edit-host"]') as HTMLButtonElement;
      editBtn.click();
      await flush();

      // 2. Submit the form
      const form = target.querySelector('.modal-form') as HTMLFormElement;
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await flush();
      expect(saveSpy).toHaveBeenCalledTimes(1);

      // 3. User closes modal while save is in flight
      const closeBtn = target.querySelector('[role="dialog"] button[aria-label="关闭对话框"]') as HTMLButtonElement;
      expect(closeBtn).not.toBeNull();
      closeBtn.click();
      await flush();

      // 4. User opens create modal
      const addBtn = target.querySelector('[data-testid="btn-add-host"]') as HTMLButtonElement;
      addBtn.click();
      await flush();

      // 5. Old save promise rejects
      rejectSave!(new Error('底层网络故障：保存超时'));
      await flush();

      // 6. The newly opened modal must NOT show the old save error
      const errorEl = target.querySelector('.form-error');
      expect(errorEl).toBeNull();

      // 7. The submit button in the new modal must NOT be stuck in submitting state
      const submitBtn = target.querySelector('button[type="submit"]') as HTMLButtonElement;
      expect(submitBtn.disabled).toBe(false);
    } finally {
      rejectSave!(new Error('teardown fallback'));
    }
  });

  it('does not save new password draft to old host or clear new draft when jump write was delayed across close/reopen', async () => {
    let resolveJumpWrite: () => void;
    const jumpWritePromise = new Promise<void>((resolve) => {
      resolveJumpWrite = resolve;
    });

    vi.spyOn(client, 'getJumpLinks').mockResolvedValue([]);
    vi.spyOn(client, 'getHostCredentialStatus').mockResolvedValue({
      hostId: targetHost.id,
      hasPassword: true,
      hasPrivateKey: false,
      hasPassphrase: false,
      keyPath: null,
    });
    const setSpy = vi.spyOn(client, 'setJumpLink').mockImplementation(() => jumpWritePromise);
    const credSpy = vi.spyOn(client, 'setHostCredentials').mockResolvedValue({
      hostId: targetHost.id,
      hasPassword: true,
      hasPrivateKey: false,
      hasPassphrase: false,
      keyPath: null,
    });
    const saveSpy = vi.fn().mockResolvedValue(targetHost);

    const target = attach(ConnectionManager, {
      hosts: [targetHost, jumpHost],
      onSaveHost: saveSpy,
    });
    await flush();

    try {
      // 1. Open edit modal for targetHost
      const editBtn = target.querySelector('[data-testid="btn-edit-host"]') as HTMLButtonElement;
      editBtn.click();
      await flush();

      // Select a jump host
      const select = target.querySelector('[data-testid="select-jump-host"]') as HTMLSelectElement;
      select.value = jumpHost.id;
      select.dispatchEvent(new Event('change', { bubbles: true }));
      await flush();

      // 2. Submit form
      const form = target.querySelector('.modal-form') as HTMLFormElement;
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await flush();

      expect(setSpy).toHaveBeenCalledWith(targetHost.id, jumpHost.id);

      // 3. While jump write is pending, close modal and open edit modal for jumpHost
      const closeBtn = target.querySelector('[role="dialog"] button[aria-label="关闭对话框"]') as HTMLButtonElement;
      expect(closeBtn).not.toBeNull();
      closeBtn.click();
      await flush();

      const editBtns = target.querySelectorAll('[data-testid="btn-edit-host"]');
      (editBtns[1] as HTMLButtonElement).click();
      await flush();

      // Type synthetic password into new modal draft
      const passInput = target.querySelector('input[type="password"]') as HTMLInputElement;
      expect(passInput).not.toBeNull();
      passInput.value = 'synthetic-new-password-123';
      passInput.dispatchEvent(new Event('input', { bubbles: true }));
      await flush();

      // 4. Jump write resolves
      resolveJumpWrite!();
      await flush();

      // 5. Old submission must NOT call setHostCredentials with the new modal's draft password for targetHost
      for (const call of credSpy.mock.calls) {
        expect(call[0].password).not.toBe('synthetic-new-password-123');
      }

      // 6. The new modal's draft password must NOT have been cleared
      expect(passInput.value).toBe('synthetic-new-password-123');
    } finally {
      resolveJumpWrite!();
    }
  });

  it('does not clear new draft credentials or clobber status when keyring resolves after close/reopen', async () => {
    let resolveKeyring: (val: any) => void;
    const keyringPromise = new Promise((resolve) => {
      resolveKeyring = resolve;
    });

    vi.spyOn(client, 'getJumpLinks').mockResolvedValue([]);
    vi.spyOn(client, 'getHostCredentialStatus').mockResolvedValue({
      hostId: targetHost.id,
      hasPassword: false,
      hasPrivateKey: false,
      hasPassphrase: false,
      keyPath: null,
    });
    vi.spyOn(client, 'setJumpLink').mockResolvedValue();
    const credSpy = vi.spyOn(client, 'setHostCredentials').mockImplementation(() => keyringPromise as any);
    const saveSpy = vi.fn().mockResolvedValue(targetHost);

    const target = attach(ConnectionManager, {
      hosts: [targetHost, jumpHost],
      onSaveHost: saveSpy,
    });
    await flush();

    try {
      // 1. Open edit modal for targetHost and type initial synthetic password
      const editBtn = target.querySelector('[data-testid="btn-edit-host"]') as HTMLButtonElement;
      editBtn.click();
      await flush();

      const passInput = target.querySelector('input[type="password"]') as HTMLInputElement;
      passInput.value = 'synthetic-initial-pass';
      passInput.dispatchEvent(new Event('input', { bubbles: true }));
      await flush();

      // 2. Submit form
      const form = target.querySelector('.modal-form') as HTMLFormElement;
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await flush();

      expect(credSpy).toHaveBeenCalledTimes(1);

      // 3. While keyring is pending, user closes modal and reopens edit modal
      const closeBtn = target.querySelector('[role="dialog"] button[aria-label="关闭对话框"]') as HTMLButtonElement;
      expect(closeBtn).not.toBeNull();
      closeBtn.click();
      await flush();

      editBtn.click();
      await flush();

      // Type a different synthetic password in the reopened modal
      const newPassInput = target.querySelector('input[type="password"]') as HTMLInputElement;
      newPassInput.value = 'synthetic-reopened-draft-456';
      newPassInput.dispatchEvent(new Event('input', { bubbles: true }));
      await flush();

      // 4. Old keyring call resolves
      resolveKeyring!({
        hostId: targetHost.id,
        hasPassword: true,
        hasPrivateKey: false,
        hasPassphrase: false,
        keyPath: null,
      });
      await flush();

      // 5. The new draft must NOT be cleared by the old submission
      expect(newPassInput.value).toBe('synthetic-reopened-draft-456');
    } finally {
      resolveKeyring!({
        hostId: targetHost.id,
        hasPassword: false,
        hasPrivateKey: false,
        hasPassphrase: false,
        keyPath: null,
      });
    }
  });

  it('does not overwrite confirmed route when late initial route read resolves with empty mapping', async () => {
    let resolveInitialRead: (val: any) => void;
    const initialReadPromise = new Promise((resolve) => {
      resolveInitialRead = resolve;
    });

    vi.spyOn(client, 'getJumpLinks').mockImplementation(() => initialReadPromise as any);
    vi.spyOn(client, 'getHostCredentialStatus').mockResolvedValue({
      hostId: targetHost.id,
      hasPassword: true,
      hasPrivateKey: false,
      hasPassphrase: false,
      keyPath: null,
    });
    const setSpy = vi.spyOn(client, 'setJumpLink').mockResolvedValue();
    const saveSpy = vi.fn().mockResolvedValue(targetHost);

    const target = attach(ConnectionManager, {
      hosts: [targetHost, jumpHost],
      onSaveHost: saveSpy,
    });
    await flush();

    try {
      // 1. Open edit modal while initial jump link read is still in flight
      const editBtn = target.querySelector('[data-testid="btn-edit-host"]') as HTMLButtonElement;
      editBtn.click();
      await flush();

      // Explicitly assign jumpHost
      const select = target.querySelector('[data-testid="select-jump-host"]') as HTMLSelectElement;
      select.value = jumpHost.id;
      select.dispatchEvent(new Event('change', { bubbles: true }));
      await flush();

      // 2. Submit form and confirm write
      const form = target.querySelector('.modal-form') as HTMLFormElement;
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await flush();

      expect(setSpy).toHaveBeenCalledWith(targetHost.id, jumpHost.id);

      // 3. Stale initial read now resolves with empty array
      resolveInitialRead!([]);
      await flush();

      // 4. Reopen modal: confirmed route must be retained, not overwritten by stale read
      editBtn.click();
      await flush();

      const reopenedSelect = target.querySelector('[data-testid="select-jump-host"]') as HTMLSelectElement;
      expect(reopenedSelect.value).toBe(jumpHost.id);
    } finally {
      resolveInitialRead!([]);
    }
  });

  it('does not treat partial jump map write as complete read and allows truthful recovery of other host routes without stale overwrite or implicit null write', async () => {
    const hostA: HostItem = {
      ...targetHost,
      id: 'host-a-01',
      name: 'host-a-01',
    };
    const hostB: HostItem = {
      id: 'host-b-02',
      name: 'host-b-02',
      host: '10.0.0.2',
      port: 22,
      username: 'ops-b',
      authMethod: 'password',
      protocol: 'SSH',
      os: 'Linux',
      group: 'test',
      latencyMs: 0,
      isFavorite: false,
      isDemo: false,
      status: 'offline',
    };

    let resolveInitialRead: (val: any) => void;
    const initialReadPromise = new Promise((resolve) => {
      resolveInitialRead = resolve;
    });

    let getJumpLinksCallCount = 0;
    let resolveFreshRead: (val: any) => void;
    const freshReadPromise = new Promise((resolve) => {
      resolveFreshRead = resolve;
    });

    vi.spyOn(client, 'getJumpLinks').mockImplementation(() => {
      getJumpLinksCallCount++;
      if (getJumpLinksCallCount === 1) {
        return initialReadPromise as any;
      }
      return freshReadPromise as any;
    });

    vi.spyOn(client, 'getHostCredentialStatus').mockImplementation(async (id: string) => ({
      hostId: id,
      hasPassword: true,
      hasPrivateKey: false,
      hasPassphrase: false,
      keyPath: null,
    }));

    const setSpy = vi.spyOn(client, 'setJumpLink').mockResolvedValue();
    const saveSpy = vi.fn().mockImplementation(async (hostData) => hostData);

    const target = attach(ConnectionManager, {
      hosts: [hostA, hostB, jumpHost],
      onSaveHost: saveSpy,
    });
    await flush();

    try {
      // 1. Initial route read is pending
      expect(getJumpLinksCallCount).toBe(1);

      // 2. Explicit confirmed route write for host A
      const hostAItem = target.querySelector('[data-testid="host-item-host-a-01"]') as HTMLElement;
      expect(hostAItem).not.toBeNull();
      const editBtnA = hostAItem.querySelector('[data-testid="btn-edit-host"]') as HTMLButtonElement;
      editBtnA.click();
      await flush();

      const selectA = target.querySelector('[data-testid="select-jump-host"]') as HTMLSelectElement;
      selectA.value = jumpHost.id;
      selectA.dispatchEvent(new Event('change', { bubbles: true }));
      await flush();

      const formA = target.querySelector('.modal-form') as HTMLFormElement;
      formA.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await flush();

      expect(setSpy).toHaveBeenCalledWith(hostA.id, jumpHost.id);
      setSpy.mockClear();

      // 3. Open host B whose saved route is unknown
      const hostBItem = target.querySelector('[data-testid="host-item-host-b-02"]') as HTMLElement;
      expect(hostBItem).not.toBeNull();
      const editBtnB = hostBItem.querySelector('[data-testid="btn-edit-host"]') as HTMLButtonElement;
      editBtnB.click();
      await flush();

      // UI stays truthful: does not falsely claim full map is loaded or silently label host B as direct/no-jump
      const selectB = target.querySelector('[data-testid="select-jump-host"]') as HTMLSelectElement;
      expect(selectB.value).toBe('');
      // Loading indicator from invalidated read is not permanently stuck
      expect(target.querySelector('[data-testid="jump-links-loading"]')).toBeNull();

      // Retry/load button is present and enabled
      const retryBtn = target.querySelector('[data-testid="btn-retry-jump-links"]') as HTMLButtonElement;
      expect(retryBtn).not.toBeNull();
      expect(retryBtn.disabled).toBe(false);

      // Saving host B without explicit jump change produces NO implicit null writes
      const formB = target.querySelector('.modal-form') as HTMLFormElement;
      formB.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await flush();
      expect(setSpy).not.toHaveBeenCalled();

      // Reopen host B and retry to recover B's configured route
      editBtnB.click();
      await flush();
      const retryBtnReopened = target.querySelector('[data-testid="btn-retry-jump-links"]') as HTMLButtonElement;
      expect(retryBtnReopened).not.toBeNull();
      retryBtnReopened.click();
      await flush();

      expect(getJumpLinksCallCount).toBe(2);

      // Fresh native read returns both host A and host B routes
      resolveFreshRead!([
        { hostId: hostA.id, jumpHostId: jumpHost.id },
        { hostId: hostB.id, jumpHostId: jumpHost.id },
      ]);
      await flush();

      // B's configured route is recovered
      const selectBRecovered = target.querySelector('[data-testid="select-jump-host"]') as HTMLSelectElement;
      expect(selectBRecovered.value).toBe(jumpHost.id);

      // 4. Stale old read finally settles with empty entries
      resolveInitialRead!([]);
      await flush();

      // Old read cannot overwrite host A
      const closeBtn = target.querySelector('[role="dialog"] button[aria-label="关闭对话框"]') as HTMLButtonElement;
      expect(closeBtn).not.toBeNull();
      closeBtn.click();
      await flush();

      editBtnA.click();
      await flush();
      const selectAReopened = target.querySelector('[data-testid="select-jump-host"]') as HTMLSelectElement;
      expect(selectAReopened.value).toBe(jumpHost.id);
    } finally {
      resolveInitialRead!([]);
      resolveFreshRead!([]);
    }
  });
});
