<script lang="ts">
  import { onMount } from 'svelte';
  import { dialogFocus } from '../services/dialogFocus';
  import {
    filterPaletteItems,
    type PaletteAction,
    type PaletteItem,
  } from '../services/commandPalette';

  interface Props {
    items: PaletteItem[];
    onPick: (action: PaletteAction) => void;
    onClose: () => void;
  }

  let { items, onPick, onClose }: Props = $props();

  let query = $state('');
  let selected = $state(0);
  let inputEl = $state<HTMLInputElement | null>(null);

  const visible = $derived(filterPaletteItems(items, query));
  const selectedIndex = $derived(
    visible.length === 0 ? 0 : Math.min(selected, visible.length - 1),
  );

  $effect(() => {
    query;
    selected = 0;
  });

  onMount(() => {
    inputEl?.focus();
  });

  function pick(item: PaletteItem | undefined) {
    if (!item) return;
    onPick(item.action);
  }

  function onKeydown(event: KeyboardEvent) {
    if (event.isComposing || event.keyCode === 229 || event.key === 'Process') {
      return;
    }
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      onClose();
      return;
    }
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      if (visible.length === 0) return;
      inputEl?.focus();
      selected = (selectedIndex + 1) % visible.length;
      return;
    }
    if (event.key === 'ArrowUp') {
      event.preventDefault();
      if (visible.length === 0) return;
      inputEl?.focus();
      selected = (selectedIndex - 1 + visible.length) % visible.length;
      return;
    }
    if (event.key === 'Enter') {
      event.preventDefault();
      pick(visible[selectedIndex]);
    }
  }
</script>

<div class="palette-backdrop" data-testid="command-palette" role="presentation" onclick={onClose}>
  <div
    class="palette"
    use:dialogFocus
    role="dialog"
    aria-modal="true"
    aria-label="命令面板"
    tabindex="-1"
    onclick={(event) => event.stopPropagation()}
    onkeydown={onKeydown}
  >
    <input
      bind:this={inputEl}
      bind:value={query}
      type="text"
      aria-label="搜索主机或工作区命令"
      placeholder="搜索主机或工作区命令"
      data-testid="command-palette-input"
    />
    <div class="palette-list" role="listbox" aria-label="匹配结果">
      {#if visible.length === 0}
        <p class="palette-empty">没有匹配项</p>
      {:else}
        {#each visible as item, index (item.id)}
          <button
            type="button"
            role="option"
            aria-selected={index === selectedIndex}
            class:selected={index === selectedIndex}
            data-testid="command-palette-item"
            data-palette-id={item.id}
            onfocus={() => (selected = index)}
            onclick={() => pick(item)}
          >
            <span class="palette-label">{item.label}</span>
            <span class="palette-detail">{item.group} · {item.detail}</span>
          </button>
        {/each}
      {/if}
    </div>
    <p class="palette-hint">方向键选择，Enter 打开，Esc 关闭。这里不会连接主机，也不会执行远程命令。</p>
  </div>
</div>

<style>
  .palette-backdrop {
    position: fixed;
    inset: 0;
    z-index: 1600;
    background: rgba(5, 7, 10, 0.62);
    display: flex;
    justify-content: center;
    padding-top: 12vh;
  }

  .palette {
    width: min(560px, calc(100vw - 32px));
    max-height: min(480px, 70vh);
    display: flex;
    flex-direction: column;
    background: var(--bg-surface, #18202d);
    border: 1px solid var(--border-default, #253347);
    border-radius: 8px;
    overflow: hidden;
  }

  input {
    border: 0;
    border-bottom: 1px solid var(--border-subtle, #1c2636);
    background: transparent;
    color: var(--text-primary, #f8fafc);
    font-size: 14px;
    padding: 12px 14px;
    outline: none;
  }

  .palette-list {
    overflow: auto;
    padding: 6px;
  }

  button {
    width: 100%;
    text-align: left;
    border: 0;
    background: transparent;
    color: var(--text-primary, #f8fafc);
    border-radius: 6px;
    padding: 8px 10px;
    cursor: pointer;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  button.selected,
  button:hover {
    background: var(--bg-surface-hover, #242f40);
  }

  .palette-label {
    font-size: 13px;
  }

  .palette-detail,
  .palette-empty,
  .palette-hint {
    color: var(--text-muted, #64748b);
    font-size: 11px;
  }

  .palette-empty,
  .palette-hint {
    margin: 0;
    padding: 8px 10px;
  }

  .palette-hint {
    border-top: 1px solid var(--border-subtle, #1c2636);
  }
</style>
