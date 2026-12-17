<script lang="ts">
  import { onMount } from 'svelte';
  import { Channel, invoke } from '@tauri-apps/api/core';
  import { Terminal } from '@xterm/xterm';
  import { FitAddon } from '@xterm/addon-fit';
  import {
    DEFAULT_TERMINAL_FONT_SIZE,
    DEFAULT_TERMINAL_SCROLLBACK,
    validateTerminalFontSize,
    validateTerminalScrollback,
  } from '../services/terminalPreferences';

  type TerminalEvent =
    | { kind: 'output'; data_base64: string }
    | { kind: 'preferences'; font_size: number; scrollback: number }
    | { kind: 'state'; event: { state: string; errorMessage?: string | null; exitStatus?: number | null } };

  let container: HTMLDivElement;
  let status = $state('正在打开本地终端…');
  let active = $state(false);
  let inputError = $state('');
  let resizeError = $state('');
  const warning = $derived(active && (inputError || resizeError));
  let clearScreen: (() => void) | undefined;

  onMount(() => {
    const term = new Terminal({
      disableStdin: true,
      fontSize: DEFAULT_TERMINAL_FONT_SIZE,
      scrollback: DEFAULT_TERMINAL_SCROLLBACK,
      theme: { background: '#11161c', foreground: '#d9e3ec', cursor: '#8ee6cc' },
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(container);

    let attached = false;
    let connected = false;
    let ended = false;
    let disposed = false;
    let inputRevision = 0;
    let resizeRevision = 0;
    const finish = (message: string) => {
      if (disposed || ended) return;
      ended = true;
      active = false;
      term.options.disableStdin = true;
      status = message;
    };
    const resize = () => {
      if (disposed) return;
      fit.fit();
      if (active) {
        const revision = ++resizeRevision;
        void invoke('resize_local_terminal', { cols: term.cols, rows: term.rows }).then(
          () => { if (active && revision === resizeRevision) resizeError = ''; },
          (error) => { if (active && revision === resizeRevision) resizeError = `调整终端大小失败，${error}`; }
        );
      }
    };
    const activate = () => {
      if (active || disposed || ended || !attached || !connected) return;
      active = true;
      status = '已连接';
      term.options.disableStdin = false;
      resize();
      term.focus();
    };
    const observer = new ResizeObserver(resize);
    observer.observe(container);
    const input = term.onData((data) => {
      if (!active) return;
      const revision = ++inputRevision;
      void invoke('write_local_terminal', { input: data }).then(
        () => { if (active && revision === inputRevision) inputError = ''; },
        (error) => { if (active && revision === inputRevision) inputError = `输入未送达，${error}`; }
      );
    });
    clearScreen = () => {
      if (!active) return;
      term.clear();
      term.focus();
    };

    // This channel is scoped to the invoking window. Workspace event broadcasts
    // never carry local terminal output into this terminal.
    const events = new Channel<TerminalEvent>((message) => {
      if (disposed || ended) return;
      if (message.kind === 'output') {
        term.write(Uint8Array.from(atob(message.data_base64), (char) => char.charCodeAt(0)));
      } else if (message.kind === 'preferences') {
        term.options.fontSize = validateTerminalFontSize(message.font_size);
        term.options.scrollback = validateTerminalScrollback(message.scrollback);
        resize();
      } else if (message.event.state === 'connected') {
        connected = true;
        activate();
      } else if (message.event.state !== 'connecting') {
        const { errorMessage, exitStatus } = message.event;
        finish(errorMessage || (exitStatus != null ? `已退出（退出码 ${exitStatus}）` : '本地终端已结束'));
      }
    });
    void invoke('attach_local_terminal', { events }).then(() => {
      attached = true;
      activate();
    }).catch((error) => finish(String(error)));

    return () => {
      disposed = true;
      active = false;
      clearScreen = undefined;
      observer.disconnect();
      input.dispose();
      term.dispose();
    };
  });
</script>

<main>
  <header>
    <strong>本地 Shell</strong>
    <span role="status" class:active class:warning={Boolean(warning)}>{warning || status}</span>
    <button type="button" disabled={!active} onclick={() => clearScreen?.()} aria-label="清空终端">清屏</button>
  </header>
  <div class="terminal" bind:this={container} role="region" aria-label="本地终端"></div>
</main>

<style>
  main {
    display: grid;
    grid-template-rows: auto minmax(0, 1fr);
    height: 100dvh;
    background: #11161c;
    color: var(--text-primary);
  }

  header {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 7px 14px;
    background: var(--bg-panel);
    border-bottom: 1px solid var(--border-subtle);
  }

  span {
    flex: 1;
    color: var(--text-secondary);
    overflow-wrap: anywhere;
    user-select: text;
    font-size: 12px;
  }

  span.active { color: var(--accent-teal); }
  span.warning { color: var(--status-danger); }

  button {
    padding: 4px 8px;
    border-radius: var(--radius-sm);
    color: var(--text-secondary);
  }

  button:hover:not(:disabled) { background: var(--bg-surface-hover); }
  button:disabled {
    cursor: default;
    opacity: 0.5;
  }

  .terminal {
    padding: 8px 12px;
    overflow: hidden;
  }
</style>
