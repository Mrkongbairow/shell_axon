import { mount, tick, unmount } from 'svelte';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import RdpViewer from '../components/RdpViewer.svelte';
import { connectRdpSession, releaseRdpFrames } from '../services/tauriClient';
import type { HostItem } from '../types/workspace';

const ipc = vi.hoisted(() => ({
  delivery: null as null | ((bytes: ArrayBuffer) => void),
}));

vi.mock('@tauri-apps/api/core', () => ({
  Channel: class {
    onmessage = (_bytes: ArrayBuffer) => {};
  },
  invoke: async (command: string, args: { frameChannel: { onmessage: (bytes: ArrayBuffer) => void } }) => {
    if (command !== 'connect_rdp_session') throw new Error(`Unexpected call ${command}`);
    ipc.delivery = (bytes) => args.frameChannel.onmessage(bytes);
    return { sessionId: 'rdp-session', hostId: 'rdp-test-host', status: 'connected', generation: 1 };
  },
}));

const host = { id: 'rdp-test-host', protocol: 'RDP' } as HostItem;
const putImageData = vi.fn();
let target: HTMLDivElement;
let viewer: ReturnType<typeof mount> | undefined;

beforeEach(() => {
  ipc.delivery = null;
  putImageData.mockReset();
  vi.stubGlobal('__TAURI_INTERNALS__', {});
  vi.stubGlobal('ImageData', class {
    constructor(
      readonly data: Uint8ClampedArray,
      readonly width: number,
      readonly height: number,
    ) {}
  });
  vi.spyOn(HTMLCanvasElement.prototype, 'getContext')
    .mockReturnValue({ putImageData } as unknown as CanvasRenderingContext2D);
  target = document.createElement('div');
  document.body.appendChild(target);
});

afterEach(async () => {
  if (viewer) await unmount(viewer);
  viewer = undefined;
  releaseRdpFrames(host.id);
  target.remove();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

function sendSampleFrame(x = 0, pixel = [20, 100, 200, 255]) {
  const bytes = new ArrayBuffer(24);
  const header = new DataView(bytes);
  header.setUint16(4, x, true);
  header.setUint16(8, 1, true);
  header.setUint16(10, 1, true);
  header.setUint16(12, 800, true);
  header.setUint16(14, 600, true);
  new Uint8Array(bytes).set(pixel, 20);
  expect(ipc.delivery).toBeTypeOf('function');
  ipc.delivery!(bytes);
}

it('paints a frame if the stream exists when the viewer mounts', async () => {
  const session = await connectRdpSession(host.id, 800, 600, 1);
  viewer = mount(RdpViewer, { target, props: { activeHost: host, activeSession: session } });
  await tick();
  sendSampleFrame();
  expect(putImageData).toHaveBeenCalledTimes(1);
});

it('paints a frame when the viewer mounts before the native connection returns', async () => {
  viewer = mount(RdpViewer, { target, props: { activeHost: host, activeSession: null } });
  await tick();
  expect(target.querySelector('[data-testid="rdp-waiting"]')).not.toBeNull();
  const session = await connectRdpSession(host.id, 800, 600, 1);
  expect(session.status).toBe('connected');
  sendSampleFrame();
  await tick();
  expect(putImageData).toHaveBeenCalledTimes(1);
});

it('replays all accumulated damage when the desktop tab is reopened', async () => {
  const session = await connectRdpSession(host.id, 800, 600, 1);
  sendSampleFrame(0, [20, 100, 200, 255]);
  sendSampleFrame(1, [40, 120, 220, 255]);
  viewer = mount(RdpViewer, { target, props: { activeHost: host, activeSession: session } });
  await tick();
  const image = putImageData.mock.calls[0]?.[0];
  expect(image).toMatchObject({ width: 800, height: 600 });
  expect(Array.from(image.data.slice(0, 8))).toEqual([20, 100, 200, 255, 40, 120, 220, 255]);
});
