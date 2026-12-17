import { mount, tick, unmount } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import App from '../App.svelte';
import * as client from '../services/tauriClient';
import type { HostItem, RuntimeProfileStatus, SessionInfo } from '../types/workspace';

const normal: RuntimeProfileStatus = {
  isIsolatedTrial: false, memoryOnlyCredentials: false, sshAgentSupported: true,
  profileDir: null, dataDir: null, webview2Dir: null, stagingDir: null,
};
const isolated = { ...normal, isIsolatedTrial: true, memoryOnlyCredentials: true, sshAgentSupported: false };
const passwordHost: HostItem = {
  id: 'ssh', name: 'SSH', host: 'fixture.invalid', port: 22, protocol: 'SSH', authMethod: 'password',
  isDemo: false, group: '', isFavorite: false, os: 'Linux', latencyMs: 0,
};
const local: HostItem = { ...passwordHost, id: 'saved', name: 'Local', protocol: 'TIL', host: 'local', port: 0 };
const serial: HostItem = { ...local, protocol: 'Serial', host: 'COM3' };
const agent: HostItem = { ...passwordHost, id: 'saved', authMethod: 'agent' };

describe('Restored workspace connection controls', () => {
  let target: HTMLDivElement;
  let app: ReturnType<typeof mount> | undefined;
  const button = (id: string) => target.querySelector<HTMLButtonElement>('[data-testid="' + id + '"]');

  afterEach(async () => {
    try {
      if (app) await unmount(app);
    } finally {
      app = undefined;
      target?.remove();
      vi.restoreAllMocks();
    }
  });

  async function restore(host: HostItem, active = false) {
    target = document.createElement('div');
    document.body.appendChild(target);
    const session: SessionInfo = {
      sessionId: 'existing', hostId: host.id, hostName: host.name, status: 'connected',
      isDemo: false, lastActivityUtc: 1, generation: 1,
    };
    vi.spyOn(client, 'listHosts').mockResolvedValue([host, passwordHost]);
    vi.spyOn(client, 'listActiveSessions').mockResolvedValue(active ? [session] : []);
    vi.spyOn(client, 'getWorkspaceLayout').mockResolvedValue({
      ...client.DEFAULT_WORKSPACE_LAYOUT, openHostIds: [host.id, passwordHost.id], activeHostId: host.id,
    });
    vi.spyOn(client, 'saveWorkspaceLayout').mockImplementation(async layout => layout);
    const dial = vi.spyOn(client, 'connectSession').mockRejectedValue(new Error('fixture unavailable'));
    const close = vi.spyOn(client, 'closeSession').mockRejectedValue(new Error('unexpected close'));
    const cancel = vi.spyOn(client, 'cancelRdpConnect').mockResolvedValue(undefined);
    app = mount(App, { target });
    await vi.waitFor(() => expect(button('tab-saved')).not.toBeNull());
    return { dial, close, cancel };
  }

  it.each([local, serial, agent])('denies isolated $protocol ($authMethod) without affecting SSH password tabs', async host => {
    vi.spyOn(client, 'getRuntimeProfileStatus').mockResolvedValue(isolated);
    const { dial, cancel, close } = await restore(host);
    const reconnect = button('btn-reconnect-session')!;
    expect(reconnect.disabled).toBe(true);
    expect(reconnect.title).toContain(host === agent ? 'SSH Agent' : '隔离试用');
    expect(button('terminal-connection-blocked')?.textContent).toContain(reconnect.title);
    expect(button('btn-terminal-connect')).toBeNull();
    expect(button('btn-terminal-retry-profile')).toBeNull();
    button('tab-ssh')!.click();
    await tick();
    expect(reconnect.disabled).toBe(false);
    expect(button('btn-terminal-connect')).not.toBeNull();
    button('tab-saved')!.click();
    await tick();
    expect(reconnect.disabled).toBe(true);
    expect(dial).not.toHaveBeenCalled();
    expect(cancel).not.toHaveBeenCalled();
    expect(close).not.toHaveBeenCalled();
  });

  it('guards the reconnect handler before teardown even if a disabled button is re-enabled', async () => {
    vi.spyOn(client, 'getRuntimeProfileStatus').mockResolvedValue(isolated);
    const { dial, close, cancel } = await restore(local, true);
    await vi.waitFor(() => expect(button('btn-reconnect-session')?.textContent).toContain('重连'));
    const reconnect = button('btn-reconnect-session')!;
    expect(reconnect.disabled).toBe(true);
    reconnect.disabled = false;
    reconnect.click();
    await tick();
    expect(cancel).not.toHaveBeenCalled();
    expect(close).not.toHaveBeenCalled();
    expect(dial).not.toHaveBeenCalled();
  });

  it.each([local, serial])('retries the profile before enabling $protocol and reports a failed explicit dial', async host => {
    let finish!: (value: RuntimeProfileStatus) => void;
    const retry = new Promise<RuntimeProfileStatus>(resolve => { finish = resolve; });
    const profile = vi.spyOn(client, 'getRuntimeProfileStatus')
      .mockRejectedValueOnce(new Error('')).mockReturnValueOnce(retry);
    try {
      const { dial } = await restore(host);
      const reconnect = button('btn-reconnect-session')!;
      expect(reconnect.disabled).toBe(true);
      expect(button('terminal-connection-blocked')?.textContent).toContain('无法确认运行模式');
      button('btn-terminal-retry-profile')!.click();
      await tick();
      expect(profile).toHaveBeenCalledTimes(2);
      expect(button('btn-terminal-retry-profile')).toBeNull();
      expect(button('terminal-connection-blocked')?.textContent).toContain('正在确认运行模式');
      expect(reconnect.disabled).toBe(true);
      finish(normal);
      await vi.waitFor(() => expect(reconnect.disabled).toBe(false));
      expect(dial).not.toHaveBeenCalled();
      button('btn-terminal-connect')!.click();
      await vi.waitFor(() => expect(button('terminal-error-state')?.textContent).toContain('fixture unavailable'));
      expect(dial.mock.calls).toEqual([host.protocol === 'TIL' ? [host.id, true] : [host.id]]);
    } finally {
      finish(normal);
    }
  });
});
