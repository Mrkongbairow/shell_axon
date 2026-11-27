/**
 * RDP desktop renderer.
 *
 * Native sends damage rectangles as raw bytes over a Tauri channel:
 *   u32 sequence | u16 x | u16 y | u16 w | u16 h | u16 desktopW | u16 desktopH
 *   | u16 flags | u16 reserved | RGBA rows (tightly packed)
 *
 * The renderer only ever calls putImageData with a validated, length-checked
 * rectangle. Pixels are treated as untrusted data, not as text or markup.
 */
<script lang="ts">
  import type { HostItem, RdpInputEvent, SessionInfo } from '../types/workspace';
  import { subscribeRdpFrames } from '../services/tauriClient';
  import type { RdpFrame } from '../services/tauriClient';
  import {
    RDP_INPUT_BATCH_SIZE,
    adoptRdpInputOwner,
    enqueueRdpInput,
    pressedRdpInputId,
    registerRdpInputOwner,
    releaseRdpInputOwner,
  } from '../services/rdpInputCoordinator';
  import type { RdpInputOwner } from '../services/rdpInputCoordinator';

  interface Props {
    activeHost?: HostItem | null;
    activeSession?: SessionInfo | null;
  }

  let { activeHost, activeSession }: Props = $props();

  let canvasEl = $state<HTMLCanvasElement | null>(null);
  let hasFrame = $state(false);
  let errorMessage = $state<string | null>(null);
  let aspectRatio = $state('4 / 3');

  const connectedSession = $derived(activeSession?.status === 'connected' && activeSession.hostId === activeHost?.id
    ? activeSession : null);
  const sessionId = $derived(connectedSession?.sessionId);
  const generation = $derived(connectedSession?.generation);
  let input: RdpInputOwner | null = null;

  function handleFrame(canvas: HTMLCanvasElement, frame: RdpFrame | null): void {
    if (!frame) {
      canvas.width = 0;
      canvas.height = 0;
      hasFrame = false;
      return;
    }
    const { x, y, width, height, desktopWidth, desktopHeight, pixels } = frame;
    if (canvas.width !== desktopWidth || canvas.height !== desktopHeight) {
      canvas.width = desktopWidth;
      canvas.height = desktopHeight;
      aspectRatio = `${desktopWidth} / ${desktopHeight}`;
    }
    const context = canvas.getContext('2d');
    if (!context) return;

    context.putImageData(new ImageData(pixels, width, height), x, y);
    hasFrame = true;
  }

  $effect(() => {
    const hostId = activeHost?.id;
    const canvas = canvasEl;
    if (!hostId || !canvas) return;
    handleFrame(canvas, null);
    return subscribeRdpFrames(hostId, (frame) => handleFrame(canvas, frame));
  });

  $effect(() => {
    const id = sessionId;
    const epoch = generation;
    errorMessage = null;
    if (!id || !epoch) return;
    const owner: RdpInputOwner = {
      sessionId: id,
      generation: epoch,
      pending: [],
      held: new Map(),
      dispatched: new Map(),
      animationFrame: 0,
      sending: null,
      retired: false,
    };
    input = owner;
    // Hand over the pressed state of a viewer that was switched away a moment
    // ago. Registering first suppresses that viewer's now-stale releases.
    const previous = registerRdpInputOwner(owner);
    if (previous && previous !== owner) {
      const adopted = adoptRdpInputOwner(previous, owner);
      void adopted.then(
        () => {
          if (owner.sending === adopted) owner.sending = null;
          if (isCurrent(owner)) scheduleInput(owner);
        },
        (error) => {
          if (owner.sending === adopted) owner.sending = null;
          if (isCurrent(owner)) {
            errorMessage = error instanceof Error ? error.message : String(error);
            scheduleInput(owner);
          }
        }
      );
    }
    return () => {
      input = null;
      owner.retired = true;
      if (owner.animationFrame) cancelAnimationFrame(owner.animationFrame);
      owner.pending.length = 0;
      // If a replacement owner exists it adopted the held keys instead; the
      // coordinator suppresses this release so it cannot break new input.
      void releaseRdpInputOwner(owner).catch(() => {});
    };
  });

  function isCurrent(owner: RdpInputOwner): boolean {
    return input === owner && owner.sessionId === sessionId && owner.generation === generation;
  }

  function queueEvent(event: RdpInputEvent): void {
    const owner = input;
    if (!owner || !isCurrent(owner)) return;
    if (event.kind === 'key' || event.kind === 'pointerButton') {
      const id = pressedRdpInputId(event);
      if (event.pressed) owner.held.set(id, event);
      else if (!owner.held.delete(id)) return;
    }
    const pending = owner.pending;
    if (
      event.kind === 'pointerMove' &&
      pending[pending.length - 1]?.kind === 'pointerMove'
    ) {
      pending[pending.length - 1] = event;
    } else {
      pending.push(event);
    }
    scheduleInput(owner);
  }

  function scheduleInput(owner: RdpInputOwner): void {
    if (!isCurrent(owner) || owner.animationFrame || owner.sending || !owner.pending.length) return;
    owner.animationFrame = requestAnimationFrame(() => {
      owner.animationFrame = 0;
      void flushInput(owner);
    });
  }

  async function flushInput(owner: RdpInputOwner): Promise<void> {
    if (!isCurrent(owner)) return;
    const events = owner.pending.splice(0, RDP_INPUT_BATCH_SIZE);
    const delivered = new Map(owner.dispatched);
    for (const event of events) {
      if (event.kind === 'key' || event.kind === 'pointerButton') {
        const id = pressedRdpInputId(event);
        if (event.pressed) {
          delivered.set(id, event);
        } else {
          delivered.delete(id);
        }
      }
    }
    const sending = enqueueRdpInput(owner, events);
    owner.sending = sending;
    try {
      // A retired owner's queued batch is skipped; only record it as
      // dispatched when it actually reached native.
      if (await sending) owner.dispatched = delivered;
      if (isCurrent(owner)) errorMessage = null;
    } catch (error) {
      if (isCurrent(owner)) errorMessage = error instanceof Error ? error.message : String(error);
    } finally {
      owner.sending = null;
      scheduleInput(owner);
    }
  }

  function toDesktopPoint(event: MouseEvent): { x: number; y: number } | null {
    const canvas = canvasEl;
    if (!canvas || canvas.width === 0 || canvas.height === 0) return null;
    const rect = canvas.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return null;
    const x = Math.floor(((event.clientX - rect.left) / rect.width) * canvas.width);
    const y = Math.floor(((event.clientY - rect.top) / rect.height) * canvas.height);
    if (x < 0 || y < 0 || x >= canvas.width || y >= canvas.height) return null;
    return { x, y };
  }

  function handlePointerMove(event: MouseEvent): void {
    const point = toDesktopPoint(event);
    if (point) queueEvent({ kind: 'pointerMove', x: point.x, y: point.y });
  }

  function handlePointerDown(event: MouseEvent): void {
    event.preventDefault();
    canvasEl?.focus();
    const point = toDesktopPoint(event);
    if (point) queueEvent({ kind: 'pointerMove', x: point.x, y: point.y });
    const button =
      event.button === 0
        ? 'left'
        : event.button === 1
          ? 'middle'
          : event.button === 2
            ? 'right'
            : event.button === 3
              ? 'x1'
              : event.button === 4
                ? 'x2'
                : null;
    if (button) queueEvent({ kind: 'pointerButton', button, pressed: true });
  }

  function handlePointerUp(event: MouseEvent): void {
    event.preventDefault();
    const button =
      event.button === 0
        ? 'left'
        : event.button === 1
          ? 'middle'
          : event.button === 2
            ? 'right'
            : event.button === 3
              ? 'x1'
              : event.button === 4
                ? 'x2'
                : null;
    if (button) queueEvent({ kind: 'pointerButton', button, pressed: false });
  }

  function handleWheel(event: WheelEvent): void {
    event.preventDefault();
    if (event.deltaY === 0) return;
    const units = Math.sign(event.deltaY) * 120;
    queueEvent({ kind: 'wheel', vertical: true, units });
  }

  function handleKeyDown(event: KeyboardEvent): void {
    // Leave browser-level reload/devtools available; everything else drives the
    // remote desktop while the canvas has focus.
    if (event.key === 'F5' || (event.ctrlKey && event.shiftKey && event.code === 'KeyI')) {
      return;
    }
    event.preventDefault();
    if (event.repeat) return;
    queueEvent({ kind: 'key', code: event.code, pressed: true });
  }

  function handleKeyUp(event: KeyboardEvent): void {
    event.preventDefault();
    queueEvent({ kind: 'key', code: event.code, pressed: false });
  }

  function handleBlur(): void {
    for (const event of input?.held.values() ?? []) {
      queueEvent({ ...event, pressed: false });
    }
  }
</script>

<div class="rdp-stage" data-testid="rdp-stage">
  <canvas
    bind:this={canvasEl}
    class="rdp-canvas"
    style:aspect-ratio={aspectRatio}
    tabindex="0"
    aria-label="远程桌面画面"
    data-testid="rdp-canvas"
    onpointermove={handlePointerMove}
    onpointerdown={handlePointerDown}
    onpointerup={handlePointerUp}
    onpointerleave={handleBlur}
    onwheel={handleWheel}
    onkeydown={handleKeyDown}
    onkeyup={handleKeyUp}
    onblur={handleBlur}
    oncontextmenu={(event) => event.preventDefault()}
  ></canvas>

  {#if !hasFrame}
    <div class="rdp-waiting" data-testid="rdp-waiting">正在等待远程桌面画面…</div>
  {/if}
  {#if errorMessage}
    <div class="rdp-error" role="alert" data-testid="rdp-input-error">{errorMessage}</div>
  {/if}
</div>

<style>
  .rdp-stage {
    position: relative;
    display: flex;
    align-items: center;
    justify-content: center;
    flex: 1;
    min-height: 0;
    width: 100%;
    background: #000;
    overflow: hidden;
  }

  .rdp-canvas {
    max-width: 100%;
    max-height: 100%;
    display: block;
    background: #000;
    image-rendering: pixelated;
    cursor: default;
    outline: none;
  }

  .rdp-canvas:focus-visible {
    outline: 1px solid #4c8dff;
  }

  .rdp-waiting,
  .rdp-error {
    position: absolute;
    left: 50%;
    transform: translateX(-50%);
    padding: 8px 14px;
    border-radius: 6px;
    font-size: 12px;
    pointer-events: none;
  }

  .rdp-waiting {
    top: 50%;
    transform: translate(-50%, -50%);
    color: #9aa4b2;
    background: rgba(0, 0, 0, 0.55);
  }

  .rdp-error {
    bottom: 12px;
    color: #ffb4b4;
    background: rgba(60, 0, 0, 0.75);
  }
</style>
