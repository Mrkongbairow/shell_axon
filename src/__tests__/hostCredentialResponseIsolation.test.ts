import { mount, tick, unmount } from 'svelte';
import { expect, it, vi } from 'vitest';
import ConnectionManager from '../components/ConnectionManager.svelte';
import * as client from '../services/tauriClient';
import type { HostCredentialStatus, HostItem } from '../types/workspace';

function host(id: string, name: string): HostItem {
  return {
    id,
    name,
    host: `${id}.example`,
    port: 22,
    protocol: 'SSH',
    os: 'Linux',
    latencyMs: 1,
    username: 'ops',
    authMethod: 'key_file',
    group: 'Synthetic',
    status: 'online',
    isFavorite: false,
    notes: '',
  };
}

it('does not let a late credential response fill another host form', async () => {
  const first = host('credential-host-a', 'credential-host-a');
  const second = host('credential-host-b', 'credential-host-b');
  let resolveFirst!: (value: HostCredentialStatus) => void;
  let resolveSecond!: (value: HostCredentialStatus) => void;
  const firstStatus = new Promise<HostCredentialStatus>((resolve) => {
    resolveFirst = resolve;
  });
  const secondStatus = new Promise<HostCredentialStatus>((resolve) => {
    resolveSecond = resolve;
  });
  const status = vi
    .spyOn(client, 'getHostCredentialStatus')
    .mockImplementation((hostId) => (hostId === first.id ? firstStatus : secondStatus));

  const target = document.createElement('div');
  document.body.appendChild(target);
  const component = mount(ConnectionManager, {
    target,
    props: { hosts: [first, second], onSaveHost: vi.fn() },
  });
  const editButton = (hostId: string) =>
    target.querySelector<HTMLButtonElement>(
      `[data-testid="host-item-${hostId}"] [data-testid="btn-edit-host"]`
    )!;
  const keyPathField = () =>
    target.querySelector<HTMLInputElement>('[data-testid="input-host-keypath"]');

  try {
    await tick();
    editButton(first.id).click();
    await tick();
    expect(target.querySelector('[role="dialog"]')).not.toBeNull();

    target.querySelector<HTMLButtonElement>('[aria-label="关闭对话框"]')!.click();
    await tick();
    editButton(second.id).click();
    await tick();

    // B's own response arrives first and renders the empty key-path field.
    resolveSecond({
      hostId: second.id,
      hasPassword: false,
      hasPrivateKey: false,
      hasPassphrase: false,
      keyPath: null,
    });
    await Promise.resolve();
    await tick();
    await Promise.resolve();
    await tick();
    expect(keyPathField()?.value).toBe('');

    // A's response arrives after its editor was closed; it belongs to A and
    // must not fill B's field (which is saved with B on submit).
    const leakedPath = `C:\\synthetic\\${crypto.randomUUID()}.pem`;
    resolveFirst({
      hostId: first.id,
      hasPassword: false,
      hasPrivateKey: true,
      hasPassphrase: false,
      keyPath: leakedPath,
    });
    await Promise.resolve();
    await tick();
    await Promise.resolve();
    await tick();
    expect(keyPathField()?.value).toBe('');
  } finally {
    await unmount(component);
    target.remove();
    status.mockRestore();
  }
});
