<script lang="ts">
  import { onDestroy } from 'svelte';

  interface Props {
    orientation: 'vertical' | 'horizontal';
    expandDirection: 'right' | 'left' | 'up';
    currentSize: number;
    displayedSize?: number;
    min: number;
    max: number;
    disabled?: boolean;
    ariaLabel: string;
    ariaControls?: string;
    testId?: string;
    onResizeStart?: () => void;
    onResizeMove?: (previewSize: number) => void;
    onResizeCommit?: (finalSize: number) => void;
    onResizeCancel?: () => void;
  }

  let {
    orientation,
    expandDirection,
    currentSize,
    displayedSize,
    min,
    max,
    disabled = false,
    ariaLabel,
    ariaControls,
    testId,
    onResizeStart,
    onResizeMove,
    onResizeCommit,
    onResizeCancel,
  }: Props = $props();

  let handleEl: HTMLDivElement | null = $state(null);
  let isDragging = $state(false);
  let activePointerId: number | null = null;
  let startX = 0;
  let startY = 0;
  let startSize = 0;
  let lastPreviewSize = 0;
  let hasMoved = false;

  let previousCursor: string | null = null;
  let previousUserSelect: string | null = null;
  let ownsBodyOverrides = false;

  function captureBodyOverrides(newCursor: string) {
    if (typeof document === 'undefined') return;
    if (!ownsBodyOverrides) {
      previousCursor = document.body.style.cursor;
      previousUserSelect = document.body.style.userSelect;
      ownsBodyOverrides = true;
    }
    document.body.style.cursor = newCursor;
    document.body.style.userSelect = 'none';
  }

  function releaseBodyOverrides() {
    if (typeof document === 'undefined') return;
    if (ownsBodyOverrides) {
      document.body.style.cursor = previousCursor ?? '';
      document.body.style.userSelect = previousUserSelect ?? '';
      previousCursor = null;
      previousUserSelect = null;
      ownsBodyOverrides = false;
    }
  }

  function releasePointerCapture() {
    const pId = activePointerId;
    activePointerId = null;
    if (pId !== null && handleEl) {
      try {
        if (handleEl.hasPointerCapture(pId)) {
          handleEl.releasePointerCapture(pId);
        }
      } catch {
        // Safe fallback in test environments or disconnected DOM
      }
    }
  }

  function handleWindowKeyDown(e: KeyboardEvent) {
    if (isDragging && e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      cancelDrag();
    }
  }

  function cancelDrag() {
    if (!isDragging) return;
    isDragging = false;
    releasePointerCapture();
    releaseBodyOverrides();
    window.removeEventListener('keydown', handleWindowKeyDown, true);
    hasMoved = false;
    onResizeCancel?.();
  }

  function finishDrag(commit: boolean) {
    if (!isDragging) return;
    const finalSize = lastPreviewSize;
    const didMove = hasMoved;

    isDragging = false;
    releasePointerCapture();
    releaseBodyOverrides();
    window.removeEventListener('keydown', handleWindowKeyDown, true);
    hasMoved = false;

    if (commit && didMove) {
      onResizeCommit?.(finalSize);
    } else {
      onResizeCancel?.();
    }
  }

  function handlePointerDown(e: PointerEvent) {
    if (disabled) return;
    // Single gesture ownership: reject repeated pointerdown during active gesture
    if (isDragging) return;
    // Primary pointer button only
    if (e.button !== 0) return;
    if (e.isPrimary === false) return;

    e.preventDefault();
    activePointerId = e.pointerId;
    startX = e.clientX;
    startY = e.clientY;
    startSize = currentSize;
    lastPreviewSize = currentSize;
    hasMoved = false;
    isDragging = true;

    try {
      handleEl?.setPointerCapture(e.pointerId);
    } catch {
      // jsdom fallback
    }

    captureBodyOverrides(orientation === 'vertical' ? 'col-resize' : 'row-resize');

    window.addEventListener('keydown', handleWindowKeyDown, true);
    onResizeStart?.();
  }

  function handlePointerMove(e: PointerEvent) {
    if (!isDragging || e.pointerId !== activePointerId) return;

    let delta = 0;
    if (expandDirection === 'right') {
      delta = e.clientX - startX;
    } else if (expandDirection === 'left') {
      delta = startX - e.clientX;
    } else if (expandDirection === 'up') {
      delta = startY - e.clientY;
    }

    if (delta !== 0) {
      hasMoved = true;
    }

    const nextRaw = startSize + delta;
    const nextClamped = Math.max(min, Math.min(max, Math.round(nextRaw)));
    lastPreviewSize = nextClamped;
    onResizeMove?.(nextClamped);
  }

  function handlePointerUp(e: PointerEvent) {
    if (!isDragging || e.pointerId !== activePointerId) return;
    finishDrag(true);
  }

  function handlePointerCancel(e: PointerEvent) {
    if (!isDragging || e.pointerId !== activePointerId) return;
    cancelDrag();
  }

  function handleLostPointerCapture(e: PointerEvent) {
    if (isDragging && e.pointerId === activePointerId) {
      cancelDrag();
    }
  }

  function handleKeyDown(e: KeyboardEvent) {
    if (disabled) return;

    // Define keyboard behavior during dragging: prevent conflicting mutations, Escape cancels
    if (isDragging) {
      if (e.key === 'Escape') {
        e.preventDefault();
        cancelDrag();
      } else {
        e.preventDefault();
      }
      return;
    }

    const step = e.shiftKey ? 20 : 10;
    let nextVal: number | null = null;

    if (orientation === 'vertical') {
      if (expandDirection === 'right') {
        if (e.key === 'ArrowRight') nextVal = currentSize + step;
        else if (e.key === 'ArrowLeft') nextVal = currentSize - step;
      } else if (expandDirection === 'left') {
        if (e.key === 'ArrowLeft') nextVal = currentSize + step;
        else if (e.key === 'ArrowRight') nextVal = currentSize - step;
      }
    } else if (orientation === 'horizontal') {
      if (expandDirection === 'up') {
        if (e.key === 'ArrowUp') nextVal = currentSize + step;
        else if (e.key === 'ArrowDown') nextVal = currentSize - step;
      }
    }

    if (e.key === 'Home') {
      nextVal = min;
    } else if (e.key === 'End') {
      nextVal = max;
    }

    if (nextVal !== null) {
      e.preventDefault();
      const clamped = Math.max(min, Math.min(max, Math.round(nextVal)));
      if (clamped !== currentSize) {
        onResizeMove?.(clamped);
        onResizeCommit?.(clamped);
      }
    }
  }

  $effect(() => {
    return () => {
      cancelDrag();
    };
  });

  onDestroy(() => {
    cancelDrag();
  });
</script>

<!-- svelte-ignore a11y_no_noninteractive_tabindex, a11y_no_noninteractive_element_interactions -->
<div
  bind:this={handleEl}
  role="separator"
  aria-orientation={orientation}
  aria-valuenow={Math.max(min, Math.min(max, Math.round(currentSize)))}
  aria-valuemin={min}
  aria-valuemax={max}
  aria-label={ariaLabel}
  aria-controls={ariaControls}
  aria-disabled={disabled ? 'true' : undefined}
  tabindex={disabled ? -1 : 0}
  class="resize-handle {orientation}"
  class:dragging={isDragging}
  class:disabled
  data-testid={testId}
  onpointerdown={handlePointerDown}
  onpointermove={handlePointerMove}
  onpointerup={handlePointerUp}
  onpointercancel={handlePointerCancel}
  onlostpointercapture={handleLostPointerCapture}
  onkeydown={handleKeyDown}
></div>

<style>
  .resize-handle {
    position: relative;
    z-index: 20;
    flex-shrink: 0;
    background: transparent;
    transition: background-color 0.15s ease;
    user-select: none;
    touch-action: none;
  }

  .resize-handle.vertical {
    width: 5px;
    margin: 0 -2px;
    cursor: col-resize;
  }

  .resize-handle.horizontal {
    height: 5px;
    margin: -2px 0;
    cursor: row-resize;
  }

  .resize-handle:hover,
  .resize-handle:focus-visible,
  .resize-handle.dragging {
    background-color: var(--accent-blue, #3b82f6);
    outline: none;
  }

  .resize-handle.disabled {
    cursor: default;
    pointer-events: none;
    opacity: 0.5;
  }
</style>
