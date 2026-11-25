import { mount, tick, unmount, flushSync } from 'svelte';
import { createSubscriber } from 'svelte/reactivity';
import { expect, it, vi } from 'vitest';
import RdpViewer from '../components/RdpViewer.svelte';
import type { HostItem, SessionInfo } from '../types/workspace';

const invokes = vi.hoisted(() => vi.fn().mockResolvedValue(undefined));
vi.mock('@tauri-apps/api/core', () => ({ invoke: invokes }));

const first = { id: 'first-desktop', protocol: 'RDP' } as HostItem;
const second = { id: 'second-desktop', protocol: 'RDP' } as HostItem;
function sessionFor(hostId: string, generation: number): SessionInfo {
  return {
    hostId, generation, sessionId: `session-${hostId}`, hostName: hostId,
    status: 'connected', connectedAtUtc: 1, lastActivityUtc: 1, errorMessage: null, isDemo: false,
  };
}

it.each(['queued', 'dispatched'] as const)('keeps %s keys bound to their original RDP desktop', async (state) => {
  let currentHost = first;
  let currentSession = sessionFor(first.id, 1);
  let notify: (() => void) | undefined;
  let frame: FrameRequestCallback | undefined;
  const subscribe = createSubscriber((update) => { notify = update; });
  vi.stubGlobal('__TAURI_INTERNALS__', {});
  vi.stubGlobal('requestAnimationFrame', (callback: FrameRequestCallback) => {
    frame = callback;
    return 1;
  });
  vi.stubGlobal('cancelAnimationFrame', () => { frame = undefined; });
  invokes.mockClear();
  const target = document.createElement('div');
  document.body.appendChild(target);
  const viewer = mount(RdpViewer, {
    target,
    props: {
      get activeHost() { subscribe(); return currentHost; },
      get activeSession() { subscribe(); return currentSession; },
    },
  });
  try {
    await tick();
    target.querySelector('canvas')!.dispatchEvent(new KeyboardEvent('keydown', {
      code: 'KeyA', key: 'a', cancelable: true, bubbles: true,
    }));
    expect(frame).toBeTypeOf('function');
    if (state === 'dispatched') {
      frame!(0);
      frame = undefined;
      await vi.dynamicImportSettled();
      expect(invokes).toHaveBeenCalledWith('send_rdp_input', expect.objectContaining({
        sessionId: currentSession.sessionId,
        generation: 1,
        events: [{ kind: 'key', code: 'KeyA', pressed: true }],
      }));
    }
    currentHost = second;
    currentSession = sessionFor(second.id, 2);
    expect(notify).toBeTypeOf('function');
    notify!();
    await tick();
    frame?.(0);
    await vi.dynamicImportSettled();
    await tick();
    expect(invokes).not.toHaveBeenCalledWith('send_rdp_input', expect.objectContaining({
      sessionId: currentSession.sessionId,
    }));
    if (state === 'queued') {
      expect(invokes).not.toHaveBeenCalled();
    } else {
      await vi.waitFor(() => expect(invokes).toHaveBeenCalledTimes(2));
      expect(invokes).toHaveBeenLastCalledWith('send_rdp_input', expect.objectContaining({
        sessionId: sessionFor(first.id, 1).sessionId,
        generation: 1,
        events: [{ kind: 'key', code: 'KeyA', pressed: false }],
      }));
    }
  } finally {
    await unmount(viewer);
    target.remove();
    vi.unstubAllGlobals();
  }
});

it('does not let a stale release race a quick switch back to the same desktop', async () => {
  let currentHost = first;
  let currentSession = sessionFor(first.id, 1);
  let notify: (() => void) | undefined;
  let frame: FrameRequestCallback | undefined;
  const subscribe = createSubscriber((update) => { notify = update; });
  vi.stubGlobal('__TAURI_INTERNALS__', {});
  vi.stubGlobal('requestAnimationFrame', (callback: FrameRequestCallback) => {
    frame = callback;
    return 1;
  });
  vi.stubGlobal('cancelAnimationFrame', () => { frame = undefined; });
  invokes.mockClear();
  const target = document.createElement('div');
  document.body.appendChild(target);
  const viewer = mount(RdpViewer, {
    target,
    props: {
      get activeHost() { subscribe(); return currentHost; },
      get activeSession() { subscribe(); return currentSession; },
    },
  });
  try {
    await tick();
    target.querySelector('canvas')!.dispatchEvent(new KeyboardEvent('keydown', {
      code: 'KeyA', key: 'a', cancelable: true, bubbles: true,
    }));
    expect(frame).toBeTypeOf('function');
    frame!(0);
    frame = undefined;
    await vi.dynamicImportSettled();
    expect(invokes).toHaveBeenCalledTimes(1);

    // Switch away and back before the old owner's release microtask can run.
    currentHost = second;
    currentSession = sessionFor(second.id, 2);
    notify!();
    flushSync();
    currentHost = first;
    currentSession = sessionFor(first.id, 1);
    notify!();
    flushSync();
    await vi.dynamicImportSettled();
    await tick();

    const releases = invokes.mock.calls.filter((call) =>
      call[0] === 'send_rdp_input' &&
      Array.isArray(call[1]?.events) &&
      call[1].events.some((event: { pressed?: boolean }) => event.pressed === false)
    );
    expect(releases).toHaveLength(0);
  } finally {
    await unmount(viewer);
    target.remove();
    vi.unstubAllGlobals();
  }
});
