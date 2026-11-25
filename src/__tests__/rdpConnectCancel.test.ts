import { expect, it, vi } from 'vitest';
import {
  cancelRdpConnect,
  connectRdpSession,
  releaseRdpFrames,
} from '../services/tauriClient';

const ipc = vi.hoisted(() => ({
  invoke: vi.fn(),
}));

vi.mock('@tauri-apps/api/core', () => ({
  Channel: class {
    onmessage = (_bytes: ArrayBuffer) => {};
  },
  invoke: ipc.invoke,
}));

it('rejects a late RDP connect result after the tab released its frames', async () => {
  vi.stubGlobal('__TAURI_INTERNALS__', {});
  let resolveConnect!: (value: unknown) => void;
  const connected = new Promise((resolve) => {
    resolveConnect = resolve;
  });
  ipc.invoke.mockImplementation((command: string) => {
    if (command === 'cancel_rdp_connect') return Promise.resolve(true);
    if (command === 'connect_rdp_session') return connected;
    return Promise.reject(new Error(`unexpected command ${command}`));
  });

  try {
    const pending = connectRdpSession('rdp-host', 800, 600);
    await vi.waitFor(() =>
      expect(ipc.invoke).toHaveBeenCalledWith(
        'connect_rdp_session',
        expect.objectContaining({ hostId: 'rdp-host' })
      )
    );

    releaseRdpFrames('rdp-host');
    await cancelRdpConnect('rdp-host');
    expect(ipc.invoke).toHaveBeenCalledWith('cancel_rdp_connect', { hostId: 'rdp-host' });

    resolveConnect({
      sessionId: 'sess-late',
      hostId: 'rdp-host',
      status: 'connected',
      generation: 1,
    });
    await expect(pending).rejects.toThrow('RDP 连接已取消');
  } finally {
    releaseRdpFrames('rdp-host');
    vi.unstubAllGlobals();
    ipc.invoke.mockReset();
  }
});
