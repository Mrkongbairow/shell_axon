import { mount, tick, unmount } from 'svelte';
import { expect, it, vi } from 'vitest';
import App from '../App.svelte';
import ConnectionManager from '../components/ConnectionManager.svelte';
import * as client from '../services/tauriClient';

it.each(['TIL', 'Serial'] as const)('blocks %s before saving in an isolated profile, including form submission', async (protocol) => {
  const target = document.createElement('div');
  document.body.appendChild(target);
  const onSaveHost = vi.fn();
  const onConnectHost = vi.fn();
  const component = mount(ConnectionManager, {
    target, props: { hosts: [], onSaveHost, onConnectHost, isIsolatedTrial: true },
  });
  const field = <T extends HTMLElement>(id: string): T => target.querySelector<T>('[data-testid="' + id + '"]')!;
  try {
    field<HTMLButtonElement>('btn-add-host').click();
    await tick();
    const selector = field<HTMLSelectElement>('select-host-protocol');
    selector.value = protocol;
    selector.dispatchEvent(new Event('change', { bubbles: true }));
    await tick();
    const name = field<HTMLInputElement>('input-host-name');
    name.value = 'Local fixture';
    name.dispatchEvent(new Event('input', { bubbles: true }));
    if (protocol === 'Serial') {
      const address = field<HTMLInputElement>('input-host-address');
      address.value = 'COM3';
      address.dispatchEvent(new Event('input', { bubbles: true }));
    }
    await tick();
    expect(field('local-transport-notice').textContent).toContain('隔离试用');
    const submit = field<HTMLButtonElement>('btn-connect-host');
    const disabledBeforeSubmit = submit.disabled;
    target.querySelector('form.modal-form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    await tick();
    expect(onSaveHost).not.toHaveBeenCalled();
    expect(onConnectHost).not.toHaveBeenCalled();
    expect(disabledBeforeSubmit).toBe(true);
    selector.value = 'SSH';
    selector.dispatchEvent(new Event('change', { bubbles: true }));
    await tick();
    expect(submit.disabled).toBe(false);
    expect(field<HTMLInputElement>('input-host-name').value).toBe('Local fixture');
  } finally {
    try { await unmount(component); } finally { target.remove(); }
  }
});

it.each(['Serial', 'TIL'] as const)('does not save a hidden SSH credential draft for %s', async (protocol) => {
  const target = document.createElement('div');
  document.body.appendChild(target);
  const onSaveHost = vi.fn();
  const credentials = vi.spyOn(client, 'setHostCredentials').mockResolvedValue({
    hostId: 'synthetic-host', hasPassword: true, hasPrivateKey: false, hasPassphrase: false,
  });
  const component = mount(ConnectionManager, { target, props: { hosts: [], onSaveHost } });
  const field = <T extends HTMLElement>(id: string): T => target.querySelector<T>(`[data-testid="${id}"]`)!;
  const enter = (id: string, value: string) => {
    const input = field<HTMLInputElement>(id);
    input.value = value;
    input.dispatchEvent(new Event('input', { bubbles: true }));
  };
  try {
    await tick();
    field<HTMLButtonElement>('btn-add-host').click();
    await tick();
    field<HTMLInputElement>('auth-radio-password').click();
    await tick();
    enter('input-host-password', 'synthetic-draft-for-this-test');
    const selectProtocol = field<HTMLSelectElement>('select-host-protocol');
    selectProtocol.value = protocol;
    selectProtocol.dispatchEvent(new Event('change', { bubbles: true }));
    await tick();
    expect(field('input-host-password')).toBeNull();
    enter('input-host-name', 'Synthetic local terminal');
    if (protocol === 'Serial') enter('input-host-address', 'COM3');
    target.querySelector('form.modal-form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    await vi.waitFor(() => {
      expect(onSaveHost).toHaveBeenCalledWith(expect.objectContaining({ protocol, port: 0 }));
      expect(target.querySelector('[role="dialog"]')).toBeNull();
    });
    expect(credentials).not.toHaveBeenCalled();
  } finally {
    await unmount(component);
    target.remove();
    vi.restoreAllMocks();
  }
});

it('waits for the runtime profile and allows local connection only after a successful normal-mode retry', async () => {
  const target = document.createElement('div');
  document.body.appendChild(target);
  type Profile = Awaited<ReturnType<typeof client.getRuntimeProfileStatus>>;
  let fail!: (error: Error) => void;
  let finish!: (status: Profile) => void;
  let settleInitial!: (status: Profile) => void;
  const pending = new Promise<Profile>((resolve, reject) => { settleInitial = resolve; fail = reject; });
  const retry = new Promise<Profile>((resolve) => { finish = resolve; });
  const normal = {
    isIsolatedTrial: false, memoryOnlyCredentials: false, profileDir: null, dataDir: null,
    stagingDir: null, webview2Dir: null, sshAgentSupported: false,
  };
  const status = vi.spyOn(client, 'getRuntimeProfileStatus').mockReturnValueOnce(pending).mockReturnValueOnce(retry);
  vi.spyOn(client, 'listHosts').mockResolvedValue([]);
  vi.spyOn(client, 'listActiveSessions').mockResolvedValue([]);
  const connect = vi.spyOn(client, 'connectSession');
  const component = mount(App, { target });
  const button = (id: string) => target.querySelector<HTMLButtonElement>('[data-testid="' + id + '"]')!;
  try {
    await vi.waitFor(() => expect(status).toHaveBeenCalledOnce());
    button('btn-add-host').click();
    await tick();
    const select = target.querySelector<HTMLSelectElement>('[data-testid="select-host-protocol"]')!;
    select.value = 'TIL';
    select.dispatchEvent(new Event('change', { bubbles: true }));
    await tick();
    expect(button('btn-connect-host').disabled).toBe(true);
    fail(new Error('profile unavailable'));
    await vi.waitFor(() => expect(button('btn-retry-runtime-profile')).not.toBeNull());
    expect(button('btn-connect-host').disabled).toBe(true);
    button('btn-retry-runtime-profile').click();
    await tick();
    expect(status).toHaveBeenCalledTimes(2);
    expect(button('btn-connect-host').disabled).toBe(true);
    finish(normal);
    await vi.waitFor(() => expect(button('btn-connect-host').disabled).toBe(false));
    expect(button('btn-retry-runtime-profile')).toBeNull();
    expect(select.value).toBe('TIL');
    expect(connect).not.toHaveBeenCalled();
  } finally {
    settleInitial(normal);
    finish(normal);
    try { await unmount(component); } finally { target.remove(); vi.restoreAllMocks(); }
  }
});

it('does not submit a hidden password draft after switching to key auth', async () => {
  const target = document.createElement('div');
  document.body.appendChild(target);
  const onSaveHost = vi.fn();
  const credentials = vi.spyOn(client, 'setHostCredentials').mockResolvedValue({
    hostId: 'synthetic-host', hasPassword: true, hasPrivateKey: false, hasPassphrase: false,
  });
  const component = mount(ConnectionManager, { target, props: { hosts: [], onSaveHost } });
  const field = <T extends HTMLElement>(id: string): T => target.querySelector<T>(`[data-testid="${id}"]`)!;
  const enter = (id: string, value: string) => {
    const input = field<HTMLInputElement>(id);
    input.value = value;
    input.dispatchEvent(new Event('input', { bubbles: true }));
  };
  try {
    await tick();
    field<HTMLButtonElement>('btn-add-host').click();
    await tick();
    field<HTMLInputElement>('auth-radio-password').click();
    await tick();
    enter('input-host-password', `draft-${crypto.randomUUID()}`);
    field<HTMLInputElement>('auth-radio-key_file').click();
    await tick();
    enter('input-host-keypath', `C:\\keys\\${crypto.randomUUID()}`);
    enter('input-host-name', 'Synthetic SSH host');
    enter('input-host-address', 'ssh.example');
    target.querySelector('form.modal-form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    await vi.waitFor(() => expect(credentials).toHaveBeenCalledTimes(1));
    expect(credentials).toHaveBeenCalledWith(expect.objectContaining({
      password: null,
      privateKey: null,
      passphrase: null,
    }));
  } finally {
    await unmount(component);
    target.remove();
    vi.restoreAllMocks();
  }
});

it('does not submit a hidden private-key draft after switching to password auth', async () => {
  const target = document.createElement('div');
  document.body.appendChild(target);
  const onSaveHost = vi.fn();
  const password = `draft-${crypto.randomUUID()}`;
  const credentials = vi.spyOn(client, 'setHostCredentials').mockResolvedValue({
    hostId: 'synthetic-host', hasPassword: true, hasPrivateKey: false, hasPassphrase: false,
  });
  const component = mount(ConnectionManager, { target, props: { hosts: [], onSaveHost } });
  const field = <T extends HTMLElement>(id: string): T => target.querySelector<T>(`[data-testid="${id}"]`)!;
  const enter = (id: string, value: string) => {
    const input = field<HTMLInputElement>(id);
    input.value = value;
    input.dispatchEvent(new Event('input', { bubbles: true }));
  };
  try {
    await tick();
    field<HTMLButtonElement>('btn-add-host').click();
    await tick();
    field<HTMLInputElement>('auth-radio-key_file').click();
    await tick();
    enter('input-host-keypath', `C:\\keys\\${crypto.randomUUID()}`);
    enter('input-host-privkey', `key-${crypto.randomUUID()}`);
    field<HTMLInputElement>('auth-radio-password').click();
    await tick();
    enter('input-host-password', password);
    enter('input-host-name', 'Synthetic SSH host');
    enter('input-host-address', 'ssh.example');
    target.querySelector('form.modal-form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    await vi.waitFor(() => expect(credentials).toHaveBeenCalledTimes(1));
    expect(credentials).toHaveBeenCalledWith(expect.objectContaining({
      password,
      privateKey: null,
      passphrase: null,
      keyPath: null,
    }));
  } finally {
    await unmount(component);
    target.remove();
    vi.restoreAllMocks();
  }
});
