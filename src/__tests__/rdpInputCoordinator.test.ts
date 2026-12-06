import { beforeEach, expect, it, vi } from 'vitest';
import {
  enqueueRdpInput,
  resetRdpInputCoordinator,
  type RdpInputOwner,
} from '../services/rdpInputCoordinator';

const ipc = vi.hoisted(() => vi.fn());

vi.mock('@tauri-apps/api/core', () => ({ invoke: ipc }));

function owner(): RdpInputOwner {
  return {
    sessionId: 'rdp-session',
    generation: 1,
    pending: [],
    held: new Map(),
    dispatched: new Map(),
    animationFrame: 0,
    sending: null,
    retired: false,
  };
}

beforeEach(() => {
  resetRdpInputCoordinator();
  ipc.mockReset();
  vi.stubGlobal('__TAURI_INTERNALS__', {});
});

it('drops a queued batch once its viewer retired', async () => {
  let releaseFirst!: () => void;
  const firstSend = new Promise<void>((resolve) => {
    releaseFirst = resolve;
  });
  ipc.mockImplementationOnce(() => firstSend).mockResolvedValue(undefined);
  const input = owner();

  const first = enqueueRdpInput(input, [{ kind: 'pointerMove', x: 1, y: 1 }]);
  await vi.waitFor(() => expect(ipc).toHaveBeenCalledTimes(1));
  const queued = enqueueRdpInput(input, [
    { kind: 'key', code: 'KeyA', pressed: true },
  ]);

  input.retired = true;
  releaseFirst();

  await expect(first).resolves.toBe(true);
  await expect(queued).resolves.toBe(false);
  expect(ipc).toHaveBeenCalledTimes(1);
});

it('still sends the final releases of a retired viewer', async () => {
  ipc.mockResolvedValue(undefined);
  const input = owner();
  input.retired = true;

  await expect(
    enqueueRdpInput(input, [{ kind: 'key', code: 'KeyA', pressed: false }], true)
  ).resolves.toBe(true);
  expect(ipc).toHaveBeenCalledWith('send_rdp_input', expect.objectContaining({
    sessionId: 'rdp-session',
    generation: 1,
    events: [{ kind: 'key', code: 'KeyA', pressed: false }],
  }));
});
