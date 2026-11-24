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
  import { onDestroy } from 'svelte';
  import type { HostItem, SessionInfo } from '../types/workspace';
  import { sendRdpInput, subscribeRdpFrames } from '../services/tauriClient';
  import type { RdpInputEvent } from '../types/workspace';

  interface Props {
    activeHost?: HostItem | null;
    activeSession?: SessionInfo | null;
  }

  let { activeHost, activeSession }: Props = $props();

  const FRAME_HEADER_BYTES = 20;
  const MAX_INPUT_BATCH = 64;

  let canvasEl = $state<HTMLCanvasElement | null>(null);
  let hasFrame = $state(false);
  let errorMessage = $state<string | null>(null);
  let aspectRatio = $state('4 / 3');

  let pendingEvents: RdpInputEvent[] = [];
  let animationFrame = 0;
  const pressedCodes = new Set<string>();

  function handleFrame(buffer: ArrayBuffer): void {
    if (buffer.byteLength < FRAME_HEADER_BYTES) return;
    const view = new DataView(buffer);
    const x = view.getUint16(4, true);
    const y = view.getUint16(6, true);
    const width = view.getUint16(8, true);
    const height = view.getUint16(10, true);
    const desktopWidth = view.getUint16(12, true);
    const desktopHeight = view.getUint16(14, true);

    if (
      width === 0 ||
      height === 0 ||
      desktopWidth === 0 ||
      desktopHeight === 0 ||
      x + width > desktopWidth ||
      y + height > desktopHeight
    ) {
      return;
    }
    const expectedBytes = width * height * 4;
    if (buffer.byteLength !== FRAME_HEADER_BYTES + expectedBytes) return;

    const canvas = canvasEl;
    if (!canvas) return;
    if (canvas.width !== desktopWidth || canvas.height !== desktopHeight) {
      canvas.width = desktopWidth;
      canvas.height = desktopHeight;
      aspectRatio = `${desktopWidth} / ${desktopHeight}`;
    }
    const context = canvas.getContext('2d');
    if (!context) return;

    const pixels = new Uint8ClampedArray(buffer, FRAME_HEADER_BYTES, expectedBytes);
    context.putImageData(new ImageData(pixels, width, height), x, y);
    hasFrame = true;
  }

  $effect(() => {
    const hostId = activeHost?.id;
    if (!hostId) return;
    hasFrame = false;
    errorMessage = null;
    return subscribeRdpFrames(hostId, handleFrame);
  });

  onDestroy(() => {
    if (animationFrame) {
      cancelAnimationFrame(animationFrame);
      animationFrame = 0;
    }
    pendingEvents = [];
  });

  function queueEvent(event: RdpInputEvent): void {
    if (
      event.kind === 'pointerMove' &&
      pendingEvents.length > 0 &&
      pendingEvents[pendingEvents.length - 1]?.kind === 'pointerMove'
    ) {
      pendingEvents[pendingEvents.length - 1] = event;
    } else {
      pendingEvents.push(event);
    }
    if (!animationFrame) {
      animationFrame = requestAnimationFrame(() => {
        animationFrame = 0;
        void flushInput();
      });
    }
  }

  async function flushInput(): Promise<void> {
    const session = activeSession;
    if (!session || session.status !== 'connected') {
      pendingEvents = [];
      return;
    }
    const events = pendingEvents.splice(0, MAX_INPUT_BATCH);
    if (events.length === 0) return;
    try {
      await sendRdpInput(session.sessionId, session.generation, events);
      errorMessage = null;
    } catch (error) {
      errorMessage = error instanceof Error ? error.message : String(error);
    }
    if (pendingEvents.length > 0 && !animationFrame) {
      animationFrame = requestAnimationFrame(() => {
        animationFrame = 0;
        void flushInput();
      });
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
    pressedCodes.add(event.code);
    queueEvent({ kind: 'key', code: event.code, pressed: true });
  }

  function handleKeyUp(event: KeyboardEvent): void {
    event.preventDefault();
    if (!pressedCodes.delete(event.code)) return;
    queueEvent({ kind: 'key', code: event.code, pressed: false });
  }

  function releasePressedKeys(): void {
    for (const code of pressedCodes) {
      queueEvent({ kind: 'key', code, pressed: false });
    }
    pressedCodes.clear();
  }

  function handleBlur(): void {
    releasePressedKeys();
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
