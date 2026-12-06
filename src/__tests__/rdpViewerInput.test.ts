import { mount, tick, unmount, flushSync } from 'svelte';
import { createSubscriber } from 'svelte/reactivity';
import { beforeEach, expect, it, vi } from 'vitest';
import RdpViewer from '../components/RdpViewer.svelte';
import { resetRdpInputCoordinator } from '../services/rdpInputCoordinator';
import type { HostItem, SessionInfo } from '../types/workspace';

const invokes = vi.hoisted(() => vi.fn().mockResolvedValue(undefined));
vi.mock('@tauri-apps/api/core', () => ({ invoke: invokes }));

beforeEach(() => resetRdpInputCoordinator());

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

    // The replacement owner must re-press the key that is still physically
    // held; otherwise suppressing the old release would leave it stuck.
    await vi.waitFor(() => {
      const presses = invokes.mock.calls.filter((call) =>
        call[0] === 'send_rdp_input' &&
        call[1]?.sessionId === sessionFor(first.id, 1).sessionId &&
        Array.isArray(call[1]?.events) &&
        call[1].events.some((event: { code?: string; pressed?: boolean }) =>
          event.code === 'KeyA' && event.pressed === true
        )
      );
      expect(presses).toHaveLength(2);
    });
  } finally {
    await unmount(viewer);
    target.remove();
    vi.unstubAllGlobals();
  }
});

it('does not replay a queued key that never reached the native session', async () => {
  let currentHost = first;
  let currentSession = sessionFor(first.id, 1);
  let notify: (() => void) | undefined;
  const subscribe = createSubscriber((update) => { notify = update; });
  vi.stubGlobal('__TAURI_INTERNALS__', {});
  let frame: FrameRequestCallback | undefined;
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
    // The press is still queued in an animation frame; the session never saw it.
    expect(frame).toBeTypeOf('function');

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

    expect(invokes).not.toHaveBeenCalled();
  } finally {
    await unmount(viewer);
    target.remove();
    vi.unstubAllGlobals();
  }
});

it('re-presses a still-held key when the viewer component is rebuilt', async () => {
  let frame: FrameRequestCallback | undefined;
  vi.stubGlobal('__TAURI_INTERNALS__', {});
  vi.stubGlobal('requestAnimationFrame', (callback: FrameRequestCallback) => {
    frame = callback;
    return 1;
  });
  vi.stubGlobal('cancelAnimationFrame', () => { frame = undefined; });
  invokes.mockClear();
  const session = sessionFor(first.id, 1);
  const firstTarget = document.createElement('div');
  const secondTarget = document.createElement('div');
  document.body.appendChild(firstTarget);
  document.body.appendChild(secondTarget);
  const firstViewer = mount(RdpViewer, {
    target: firstTarget,
    props: { activeHost: first, activeSession: session },
  });
  let secondViewer: ReturnType<typeof mount> | undefined;
  try {
    await tick();
    firstTarget.querySelector('canvas')!.dispatchEvent(new KeyboardEvent('keydown', {
      code: 'ControlLeft', key: 'Control', cancelable: true, bubbles: true,
    }));
    frame!(0);
    frame = undefined;
    await vi.dynamicImportSettled();
    expect(invokes).toHaveBeenCalledTimes(1);

    // The rebuilt viewer registers for the same desktop and inherits the held
    // Ctrl press without waiting for the old component to release it.
    secondViewer = mount(RdpViewer, {
      target: secondTarget,
      props: { activeHost: first, activeSession: session },
    });
    await tick();
    await vi.waitFor(() => expect(invokes).toHaveBeenCalledTimes(2));
    expect(invokes).toHaveBeenLastCalledWith('send_rdp_input', expect.objectContaining({
      sessionId: session.sessionId,
      generation: 1,
      events: [{ kind: 'key', code: 'ControlLeft', pressed: true }],
    }));

    await unmount(firstViewer);
    await vi.dynamicImportSettled();
    const releases = invokes.mock.calls.filter((call) =>
      call[0] === 'send_rdp_input' &&
      Array.isArray(call[1]?.events) &&
      call[1].events.some((event: { pressed?: boolean }) => event.pressed === false)
    );
    expect(releases).toHaveLength(0);
  } finally {
    if (secondViewer) await unmount(secondViewer);
    firstTarget.remove();
    secondTarget.remove();
    vi.unstubAllGlobals();
  }
});
