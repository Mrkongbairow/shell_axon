import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const { invokeMock } = vi.hoisted(() => ({ invokeMock: vi.fn() }));

vi.mock('@tauri-apps/api/core', () => ({ invoke: invokeMock }));

import { confirmHostKeyTrust, saveHost, setHostCredentials } from '../services/tauriClient';

describe('saveHost native IPC payload', () => {
  beforeEach(() => {
    (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};
    invokeMock.mockReset();
    invokeMock.mockResolvedValue({
      id: 'host-1',
      name: 'host-1',
      host: '192.0.2.10',
      port: 22,
      protocol: 'SSH',
      username: 'root',
      auth_method: 'key_file',
      key_path: 'C:/keys/id_ed25519',
      group: '生产环境',
      os: 'Linux',
      notes: '',
      is_favorite: false,
      is_demo: false,
      latency_ms: 0,
    });
  });

  afterEach(() => {
    delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
  });

  it('sends each aliased Rust field exactly once', async () => {
    await saveHost({
      id: 'host-1',
      name: 'host-1',
      host: '192.0.2.10',
      keyPath: 'C:/keys/id_ed25519',
      isDemo: false,
      group: '生产环境',
    });

    expect(invokeMock).toHaveBeenCalledTimes(1);
    const [, payload] = invokeMock.mock.calls[0]!;
    expect(payload.host).toMatchObject({
      key_path: 'C:/keys/id_ed25519',
      is_demo: false,
    });
    expect(payload.host).not.toHaveProperty('keyPath');
    expect(payload.host).not.toHaveProperty('isDemo');
  });

  it('uses the Rust command argument name req for host credentials', async () => {
    const credentials = {
      hostId: 'host-1',
      password: 'temporary-password',
      privateKey: null,
      passphrase: null,
      keyPath: null,
      clearPassword: false,
      clearPrivateKey: false,
      clearPassphrase: false,
    };
    invokeMock.mockResolvedValueOnce({
      hostId: 'host-1',
      hasPassword: true,
      hasPrivateKey: false,
      hasPassphrase: false,
      keyPath: null,
    });

    await setHostCredentials(credentials);

    expect(invokeMock).toHaveBeenCalledWith('set_host_credentials', { req: credentials });
    expect(invokeMock.mock.calls[0]?.[1]).not.toHaveProperty('payload');
  });

  it('uses the camelCase nested field required by the host-key trust request', async () => {
    invokeMock.mockResolvedValueOnce(true);

    await confirmHostKeyTrust('challenge-1');

    expect(invokeMock).toHaveBeenCalledWith('confirm_host_key_trust', {
      req: { challengeId: 'challenge-1' },
    });
    expect(invokeMock.mock.calls[0]?.[1]?.req).not.toHaveProperty('challenge_id');
  });
});
