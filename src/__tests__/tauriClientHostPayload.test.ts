import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const { invokeMock } = vi.hoisted(() => ({ invokeMock: vi.fn() }));

vi.mock('@tauri-apps/api/core', () => ({ invoke: invokeMock }));

import {
  closeSession,
  confirmHostKeyTrust,
  connectSession,
  deleteHost,
  getHostCredentialStatus,
  getTerminalBuffer,
  saveHost,
  sendTerminalInput,
  setHostCredentials,
} from '../services/tauriClient';

describe('browser preview host state', () => {
  it('separates demo terminals opened in the same millisecond and retires a closed buffer', async () => {
    const clock = vi.spyOn(Date, 'now').mockReturnValue(1712345678000);
    const hostIds = ['preview-a', 'preview-b'];
    const sessions: string[] = [];
    try {
      for (const id of hostIds) {
        await saveHost({ id, name: id, host: 'example', protocol: 'SSH', isDemo: true });
        sessions.push((await connectSession(id)).sessionId);
      }
      const first = sessions[0]!;
      const second = sessions[1]!;
      expect(first).not.toBe(second);
      await sendTerminalInput(first, 'help');
      expect((await getTerminalBuffer(first)).lines.length).toBeGreaterThan(0);
      expect((await getTerminalBuffer(second)).lines).toEqual([]);
      await closeSession(first);
      expect((await getTerminalBuffer(first)).lines).toEqual([]);
    } finally {
      clock.mockRestore();
      for (const id of sessions) await closeSession(id);
      for (const id of hostIds) await deleteHost(id);
    }
  });

  it('shows password availability only for the original endpoint after reopening a profile', async () => {
    const profile = {
      id: 'preview-endpoint-test', name: 'preview', host: 'node.example',
      port: 22, username: 'ops', protocol: 'SSH' as const,
    };
    const status = () => getHostCredentialStatus(profile.id);
    await saveHost(profile);
    try {
      const updated = await setHostCredentials({ hostId: profile.id, password: 'synthetic' });
      expect(updated.hasPassword).toBe(true);
      expect(updated).not.toHaveProperty('password');
      await saveHost({ ...profile, host: 'NODE.example', name: 'renamed' });
      expect((await status()).hasPassword).toBe(true);
      for (const change of [{ protocol: 'RDP' as const }, { username: 'Ops' }, { port: 2200 }, { host: 'other.example' }]) {
        await saveHost({ ...profile, ...change });
        expect((await status()).hasPassword).toBe(false);
      }
      await saveHost(profile);
      expect((await status()).hasPassword).toBe(true);
      await setHostCredentials({ hostId: profile.id, clearPassword: true });
      expect((await status()).hasPassword).toBe(false);
    } finally {
      await deleteHost(profile.id);
    }
  });

  it.each([['Serial', '串口'], ['TIL', '本地终端'], ['SSH', '真实 SSH']] as const)(
    'explains why %s is unavailable without inventing a credential error',
    async (protocol, label) => {
      const id = 'preview-' + protocol;
      await saveHost({ id, name: id, host: 'example', protocol, isDemo: protocol !== 'SSH' });
      let sessionId: string | undefined;
      try {
        const result = await connectSession(id, protocol === 'TIL');
        sessionId = result.sessionId;
        expect(result.status).toBe('error');
        expect(result.isDemo).toBe(false);
        expect(result.errorMessage).toContain('浏览器预览');
        expect(result.errorMessage).toContain(label);
        expect(result.errorMessage).not.toContain('私钥');
      } finally {
        if (sessionId) await closeSession(sessionId);
        await deleteHost(id);
      }
    }
  );
});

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
