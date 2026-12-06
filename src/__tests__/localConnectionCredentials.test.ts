import { mount, tick, unmount } from 'svelte';
import { expect, it, vi } from 'vitest';
import ConnectionManager from '../components/ConnectionManager.svelte';
import * as client from '../services/tauriClient';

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
