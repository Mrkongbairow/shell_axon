<script lang="ts">
  import { onMount, onDestroy } from 'svelte';
  import type { HostItem, SessionInfo, TerminalLine, TerminalOutputEvent, TerminalStateEvent } from '../types/workspace';
  import {
    sendTerminalInput,
    getTerminalBuffer,
    clearTerminal,
    resizeTerminal,
    confirmHostKeyTrust,
    listenTerminalOutput,
    listenTerminalState,
  } from '../services/tauriClient';
  import { createTerminalAdapter, type ITerminalAdapter } from '../services/terminalAdapter';

  interface Props {
    activeHost?: HostItem | null;
    activeSession?: SessionInfo | null;
    onSendAiPrompt?: (prompt: string) => void;
    onExplainError?: (errorSnippet: string) => void;
    onReconnect?: () => void;
    showDemoLog?: boolean;
    onCollapseDemoLog?: () => void;
  }

  let {
    activeHost,
    activeSession,
    onSendAiPrompt,
    onExplainError,
    onReconnect,
    showDemoLog = true,
    onCollapseDemoLog,
  }: Props = $props();

  let commandInput = $state('');
  let aiPromptText = $state('');
  let terminalLines = $state<TerminalLine[]>([]);
  let activePrompt = $state('');
  let isExecuting = $state(false);
  let trustingHost = $state(false);
  let trustConfirmed = $state(false);
  let trustError = $state<string | null>(null);
  let terminalScrollEl = $state<HTMLElement | null>(null);
  let xtermContainerEl = $state<HTMLDivElement | null>(null);

  // Real-time lifecycle state tracked from session or event bridge
  let runtimeState = $state<string>('disconnected');
  let runtimeErrorMessage = $state<string | null>(null);
  let runtimeExitStatus = $state<number | null>(null);

  // Per-session adapter and container tracking for multi-session buffer isolation
  interface SessionTabEntry {
    sessionId: string;
    adapter: ITerminalAdapter;
    domEl: HTMLDivElement;
    generation: number;
  }

  interface PendingTerminalChunk {
    generation: number;
    sequence: number;
    bytes: Uint8Array;
  }

  interface PendingTerminalBuffer {
    generation: number;
    byteLength: number;
    chunks: PendingTerminalChunk[];
  }

  // A real SSH server can print its prompt before start_terminal_session returns
  // and before the session-specific xterm layer exists. Keep that short race
  // lossless, but cap it so a noisy or hostile server cannot grow renderer
  // memory without bound while a tab is still being created.
  const MAX_PENDING_TERMINAL_BYTES = 256 * 1024;
  const MAX_PENDING_TERMINAL_CHUNKS = 256;
  const MAX_PENDING_TERMINAL_SESSIONS = 16;
  const MAX_PENDING_TERMINAL_TOTAL_BYTES = 512 * 1024;
  const sessionTabs = new Map<string, SessionTabEntry>();
  const pendingTerminalOutput = new Map<string, PendingTerminalBuffer>();

  let unlistenOutputFn: (() => void) | null = null;
  let unlistenStateFn: (() => void) | null = null;
  let resizeObserver: ResizeObserver | null = null;

  const pendingChallenge = $derived(activeSession?.pendingHostKeyChallenge || null);

  async function handleTrustChallenge(challengeId: string) {
    if (trustingHost) return;
    trustingHost = true;
    trustError = null;
    try {
      await confirmHostKeyTrust(challengeId);
      trustConfirmed = true;
    } catch (e) {
      trustError = e instanceof Error ? e.message : String(e);
      console.error('Failed to confirm host key trust:', e);
    } finally {
      trustingHost = false;
    }
  }

  // Setup Tauri event listeners on mount
  onMount(async () => {
    unlistenOutputFn = await listenTerminalOutput(handleTerminalOutputEvent);
    unlistenStateFn = await listenTerminalState(handleTerminalStateEvent);

    if (xtermContainerEl && typeof ResizeObserver !== 'undefined') {
      resizeObserver = new ResizeObserver(() => {
        if (activeSession) {
          const entry = sessionTabs.get(activeSession.sessionId);
          entry?.adapter.fit();
        }
      });
      resizeObserver.observe(xtermContainerEl);
    }
  });

  onDestroy(() => {
    if (unlistenOutputFn) {
      unlistenOutputFn();
      unlistenOutputFn = null;
    }
    if (unlistenStateFn) {
      unlistenStateFn();
      unlistenStateFn = null;
    }
    if (resizeObserver) {
      resizeObserver.disconnect();
      resizeObserver = null;
    }
    for (const entry of sessionTabs.values()) {
      entry.adapter.dispose();
      entry.domEl.remove();
    }
    sessionTabs.clear();
    pendingTerminalOutput.clear();
  });

  function decodeTerminalOutput(event: TerminalOutputEvent): Uint8Array {
    // Decode base64 bytes to Uint8Array for binary-safe stream writing
    try {
      const binary = atob(event.dataBase64);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
      }
      return bytes;
    } catch {
      return new TextEncoder().encode(event.text);
    }
  }

  function queuePendingTerminalOutput(event: TerminalOutputEvent, bytes: Uint8Array) {
    const existing = pendingTerminalOutput.get(event.sessionId);
    if (existing && event.generation < existing.generation) return;

    const buffer =
      existing && existing.generation === event.generation
        ? existing
        : { generation: event.generation, byteLength: 0, chunks: [] };

    buffer.chunks.push({
      generation: event.generation,
      sequence: event.sequence,
      bytes,
    });
    buffer.byteLength += bytes.byteLength;

    while (
      buffer.chunks.length > MAX_PENDING_TERMINAL_CHUNKS ||
      buffer.byteLength > MAX_PENDING_TERMINAL_BYTES
    ) {
      const dropped = buffer.chunks.shift();
      if (!dropped) break;
      buffer.byteLength -= dropped.bytes.byteLength;
    }

    // Refresh insertion order so pruning removes the least recently updated
    // unknown session first.
    pendingTerminalOutput.delete(event.sessionId);
    pendingTerminalOutput.set(event.sessionId, buffer);

    const pendingTotalBytes = () =>
      Array.from(pendingTerminalOutput.values()).reduce(
        (total, current) => total + current.byteLength,
        0
      );
    while (
      pendingTerminalOutput.size > MAX_PENDING_TERMINAL_SESSIONS ||
      pendingTotalBytes() > MAX_PENDING_TERMINAL_TOTAL_BYTES
    ) {
      const oldestSessionId = pendingTerminalOutput.keys().next().value;
      if (typeof oldestSessionId !== 'string') break;
      pendingTerminalOutput.delete(oldestSessionId);
    }
  }

  function flushPendingTerminalOutput(entry: SessionTabEntry) {
    const pending = pendingTerminalOutput.get(entry.sessionId);
    if (!pending) return;
    pendingTerminalOutput.delete(entry.sessionId);

    if (pending.generation < entry.generation) return;
    entry.generation = pending.generation;
    pending.chunks
      .sort((left, right) => left.sequence - right.sequence)
      .forEach((chunk) => entry.adapter.write(chunk.bytes));
  }

  function handleTerminalOutputEvent(event: TerminalOutputEvent) {
    const bytes = decodeTerminalOutput(event);
    const entry = sessionTabs.get(event.sessionId);
    if (!entry) {
      queuePendingTerminalOutput(event, bytes);
      return;
    }

    // Stale generation guard
    if (event.generation < entry.generation) {
      return;
    }
    entry.generation = event.generation;
    entry.adapter.write(bytes);
  }

  function handleTerminalStateEvent(event: TerminalStateEvent) {
    const entry = sessionTabs.get(event.sessionId);
    if (entry) {
      if (event.generation < entry.generation) {
        return;
      }
      entry.generation = event.generation;
    }

    if (activeSession && activeSession.sessionId === event.sessionId) {
      runtimeState = event.state;
      runtimeErrorMessage = event.errorMessage ?? null;
      runtimeExitStatus = event.exitStatus ?? null;
    }
  }

  // Session change synchronization
  $effect(() => {
    if (activeSession) {
      runtimeState = activeSession.status;
      runtimeErrorMessage = activeSession.errorMessage ?? null;

      if (activeHost?.isDemo === true) {
        loadDemoBuffer(activeSession.sessionId);
      } else {
        activePrompt = '';
        terminalLines = [];
        ensureSessionAdapter(activeSession.sessionId);
      }
    }
  });

  function ensureSessionAdapter(sessionId: string) {
    if (!xtermContainerEl) return;

    // Hide all session elements first
    for (const entry of sessionTabs.values()) {
      entry.domEl.style.display = 'none';
    }

    let entry = sessionTabs.get(sessionId);
    if (!entry) {
      const domEl = document.createElement('div');
      domEl.className = 'xterm-session-layer';
      domEl.dataset.sessionId = sessionId;
      xtermContainerEl.appendChild(domEl);

      const adapter = createTerminalAdapter();
      adapter.open(domEl);

      // Route keyboard input directly to the active session
      adapter.onData((data: string) => {
        if (activeSession?.sessionId === sessionId) {
          sendTerminalInput(sessionId, data).catch((err) => {
            console.error('Error sending terminal input:', err);
          });
        }
      });

      // Route resize events to the active session
      adapter.onResize(({ cols, rows }) => {
        if (activeSession?.sessionId === sessionId) {
          resizeTerminal(sessionId, cols, rows).catch(() => {});
        }
      });

      entry = {
        sessionId,
        adapter,
        domEl,
        generation: 0,
      };
      sessionTabs.set(sessionId, entry);
      flushPendingTerminalOutput(entry);
    }

    // Show and activate the active session's terminal
    entry.domEl.style.display = 'block';
    entry.adapter.fit();
    entry.adapter.focus();
  }

  async function loadDemoBuffer(sessionId: string) {
    try {
      const chunk = await getTerminalBuffer(sessionId);
      terminalLines = chunk.lines;
      activePrompt = chunk.activePrompt;
      scrollToBottom();
    } catch {
      // Buffer fallback
    }
  }

  function scrollToBottom() {
    setTimeout(() => {
      if (terminalScrollEl) {
        terminalScrollEl.scrollTop = terminalScrollEl.scrollHeight;
      }
    }, 20);
  }

  async function handleCommandSubmit(e: Event) {
    e.preventDefault();
    const cmd = commandInput.trim();
    if (!cmd || isExecuting) return;

    if (!activeSession) return;
    const sessionId = activeSession.sessionId;
    commandInput = '';
    isExecuting = true;

    try {
      if (activeHost?.isDemo === true) {
        const chunk = await sendTerminalInput(sessionId, cmd);
        terminalLines = chunk.lines;
        activePrompt = chunk.activePrompt;
        scrollToBottom();
      } else {
        // Real SSH session: route command to PTY actor with enter
        await sendTerminalInput(sessionId, `${cmd}\r`);
        const entry = sessionTabs.get(sessionId);
        entry?.adapter.focus();
      }
    } catch (err) {
      const errorMsg = `错误: ${err instanceof Error ? err.message : String(err)}`;
      if (activeHost?.isDemo === true) {
        terminalLines = [
          ...terminalLines,
          {
            lineType: 'error',
            content: errorMsg,
            timestampUtc: Date.now(),
          },
        ];
        scrollToBottom();
      } else {
        const entry = sessionTabs.get(sessionId);
        entry?.adapter.write(`\r\n\x1b[31m${errorMsg}\x1b[0m\r\n`);
      }
    } finally {
      isExecuting = false;
    }
  }

  async function handleClear() {
    if (!activeSession) return;
    const sessionId = activeSession.sessionId;
    await clearTerminal(sessionId);
    terminalLines = [];
    const entry = sessionTabs.get(sessionId);
    entry?.adapter.clear();
  }

  function handleAiPromptSubmit(e: Event) {
    e.preventDefault();
    const text = aiPromptText.trim();
    if (!text) return;
    onSendAiPrompt?.(text);
    aiPromptText = '';
  }

  function handleExplain(msg: string) {
    onExplainError?.(msg);
  }

  export function prefillCommand(cmd: string) {
    // Strips/rejects CR/LF/NUL and bounds the length. It never appends a newline,
    // so the command is never submitted on the user's behalf.
    const sanitized = cmd.replace(/[\r\n\0]/g, '').trim().slice(0, 1024);
    if (!sanitized) return;

    // A real session has exactly one input surface: the terminal itself. Sending
    // the text as typed input (no trailing newline) makes the remote echo it onto
    // the prompt, and the user decides when to press Enter. Writing it into a
    // second box instead would leave the user facing two inputs that both look
    // executable.
    if (activeSession && activeHost?.isDemo !== true) {
      const entry = sessionTabs.get(activeSession.sessionId);
      void sendTerminalInput(activeSession.sessionId, sanitized).catch(() => {
        // A failed prefill is not worth interrupting the user for; the terminal
        // shows the error if the session is actually broken.
      });
      entry?.adapter.focus();
      return;
    }

    // The demo view has no interactive terminal surface, so its dock is the input.
    commandInput = sanitized;
  }

  export function getActiveAdapter(): ITerminalAdapter | undefined {
    if (!activeSession) return undefined;
    return sessionTabs.get(activeSession.sessionId)?.adapter;
  }

  const effectiveState = $derived(runtimeState || activeSession?.status || 'disconnected');
  const effectiveError = $derived(runtimeErrorMessage || activeSession?.errorMessage || null);
</script>

<div class="terminal-panel" aria-label="终端控制面板">
  <div class="panes-container">
    <!-- Left Pane: Interactive Terminal -->
    <div class="terminal-pane left-pane">
      <div class="pane-header">
        <div class="pane-tab">
          <span
            class="status-indicator-dot"
            class:connected={effectiveState === 'connected'}
            class:connecting={effectiveState === 'connecting'}
            class:error={effectiveState === 'error'}
          ></span>
          <span>终端{activeHost?.name ? ` · ${activeHost.name}` : ''}</span>
          {#if activeHost?.isDemo === true}
            <span class="demo-sandbox-badge" data-testid="demo-sandbox-indicator">Demo 沙箱模拟</span>
          {:else}
            <span class="real-ssh-badge" data-testid="real-ssh-indicator">Real SSH</span>
          {/if}
        </div>
        <div class="header-actions">
          <button class="pane-action" title="清屏" aria-label="清空终端" disabled={!activeSession} onclick={handleClear}>
            <svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2">
              <polyline points="3 6 5 6 21 6" />
              <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" />
            </svg>
          </button>
        </div>
      </div>

      <!-- Honest Status Banners for Real Connection Lifecycle -->
      {#if effectiveState === 'connecting'}
        <div class="terminal-status-overlay connecting" data-testid="terminal-connecting-state">
          <div class="status-msg">
            <span class="spinner"></span>
            正在建立安全 SSH 连接 ({activeHost?.host ?? 'remote'}:{activeHost?.port ?? 22})...
          </div>
        </div>
      {:else if effectiveState === 'first_trust_required' || (effectiveState === 'error' && pendingChallenge)}
        <div class="terminal-status-overlay trust-prompt" data-testid="terminal-trust-prompt">
          <div class="trust-title">首次连接未信任主机</div>
          {#if trustConfirmed}
            <div class="trust-desc" data-testid="trust-confirmed-msg">
              已成功信任该主机公钥指纹。请点击重新连接以建立安全会话。
            </div>
            {#if onReconnect}
              <div class="trust-action-row">
                <button
                  type="button"
                  class="btn-reconnect"
                  data-testid="btn-terminal-reconnect"
                  onclick={() => { trustConfirmed = false; onReconnect(); }}
                >
                  重新连接
                </button>
              </div>
            {/if}
          {:else}
            <div class="trust-desc">
              主机指纹 [{pendingChallenge?.fingerprint ?? '未知'}] ({pendingChallenge?.keyType ?? '未知'})
            </div>
            {#if trustError}
              <div class="trust-error" data-testid="trust-error-msg">{trustError}</div>
            {/if}
            {#if pendingChallenge}
              <div class="trust-action-row">
                <button
                  type="button"
                  class="btn-trust-fingerprint"
                  disabled={trustingHost}
                  onclick={() => handleTrustChallenge(pendingChallenge.challengeId)}
                  data-testid="btn-trust-host-key"
                >
                  {trustingHost ? '正在确认信任...' : `信任此主机指纹 (${pendingChallenge.keyType})`}
                </button>
              </div>
            {/if}
          {/if}
        </div>
      {:else if effectiveState === 'host_key_changed'}
        <div class="terminal-status-overlay error" data-testid="terminal-hostkey-changed">
          <div class="status-msg-error">
            警告: 主机密钥已变更！可能存在中间人攻击或远程主机已被重新安装。
          </div>
        </div>
      {:else if effectiveState === 'error' && effectiveError}
        <div class="terminal-status-overlay error" data-testid="terminal-error-state">
          <div class="status-msg-error">{effectiveError}</div>
          {#if onReconnect}
            <button type="button" class="btn-reconnect" data-testid="btn-terminal-reconnect" onclick={onReconnect}>
              重新连接
            </button>
          {/if}
        </div>
      {:else if effectiveState === 'disconnected' && activeHost?.isDemo !== true}
        <div class="terminal-status-overlay disconnected" data-testid="terminal-disconnected-state">
          <div class="status-msg">终端连接已断开</div>
          {#if onReconnect}
            <button type="button" class="btn-reconnect" data-testid="btn-terminal-reconnect" onclick={onReconnect}>
              重新连接
            </button>
          {/if}
        </div>
      {/if}

      <!-- Real xterm.js Display Container (Active for real sessions) -->
      <div
        class="xterm-host-container"
        class:hidden={activeHost?.isDemo === true}
        bind:this={xtermContainerEl}
        data-testid="xterm-screen-container"
      ></div>

      <!-- Demo Simulation Terminal View (Active only for demo hosts) -->
      {#if activeHost?.isDemo === true}
        <div
          class="pane-body terminal-view"
          role="region"
          aria-label="交互式终端输出"
          bind:this={terminalScrollEl}
        >
          {#each terminalLines as line, idx (idx)}
            {#if line.lineType === 'input'}
              <div class="cmd-line">
                <span class="cmd">{line.content}</span>
              </div>
            {:else if line.lineType === 'output'}
              <div class="output success">{line.content}</div>
            {:else if line.lineType === 'error'}
              <div class="output error">
                <div>{line.content}</div>
              </div>
            {:else}
              <div class="output system">{line.content}</div>
            {/if}
          {/each}
        </div>
      {/if}

      <!--
        Command input dock.

        A real session has exactly one input surface: the terminal above. Offering a
        second box that also executes would leave the user unsure which one is "the"
        terminal, and the box would hide the shell's own line editing and echo.

        The demo view has no interactive terminal surface, so its dock is the input.
      -->
      {#if activeHost?.isDemo === true}
        <div class="command-input-dock">
          <form class="cmd-line current-line" onsubmit={handleCommandSubmit}>
            {#if activePrompt}
              <span class="prompt">{activePrompt}</span>
            {/if}
            <input
              type="text"
              class="terminal-inline-input"
              bind:value={commandInput}
              placeholder={isExecuting ? "执行中..." : (!activeSession ? "无活动会话" : "输入命令 (例如: help, systemctl is-active app, clear)...")}
              disabled={isExecuting || !activeSession}
              aria-label="演示终端命令输入"
              data-testid="input-terminal-cmd"
            />
            {#if isExecuting}
              <span class="spinner"></span>
            {:else}
              <span class="cursor">█</span>
            {/if}
          </form>
        </div>
      {:else}
        <div class="command-input-dock terminal-hint-dock" data-testid="terminal-input-hint">
          <span class="terminal-hint">
            请直接在上方终端中输入。填入终端只会把命令放到提示符处，需由你按 Enter 执行。
          </span>
        </div>
      {/if}
    </div>

    <!-- Right Pane: Demo Log Viewer Showcase (Strictly gated behind activeHost.isDemo === true) -->
    {#if activeHost?.isDemo === true && showDemoLog}
      <div class="terminal-pane right-pane" data-testid="demo-log-viewer">
        <div class="pane-header">
          <div class="pane-tab">
            <span>Demo 模拟 · 日志监控 (/var/log/nginx/error.log)</span>
          </div>
          <div class="header-actions">
            <span class="log-tag">Demo 样本</span>
            <button
              class="pane-action"
              title="隐藏日志分屏"
              aria-label="隐藏日志分屏"
              onclick={onCollapseDemoLog}
              data-testid="btn-collapse-demo-log"
            >
              <svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2">
                <polyline points="9 18 15 12 9 6" />
              </svg>
            </button>
          </div>
        </div>

        <div class="pane-body log-view" role="region" aria-label="日志流监控">
          <div class="log-cmd">$ tail -f /var/log/nginx/error.log</div>

          <div class="log-entry error">
            <span class="log-time">09:41:02</span>
            <span class="log-level">[error]</span>
            <span class="log-msg">connect() failed to upstream: http://127.0.0.1:3000</span>
            <button
              class="badge-action"
              onclick={() => handleExplain('connect() failed to upstream: http://127.0.0.1:3000')}
            >
              解释报错 &#8599;
            </button>
          </div>

          <div class="log-entry error">
            <span class="log-time">09:41:05</span>
            <span class="log-level">[error]</span>
            <span class="log-msg">GET /api/health 502 Bad Gateway</span>
            <button
              class="badge-action"
              onclick={() => handleExplain('GET /api/health 502 Bad Gateway')}
            >
              解释报错 &#8599;
            </button>
          </div>

          <div class="log-entry error">
            <span class="log-time">09:41:12</span>
            <span class="log-level">[error]</span>
            <span class="log-msg">GET /api/users 502 Bad Gateway</span>
          </div>

          <div class="log-entry info">
            <span class="log-time">09:41:15</span>
            <span class="log-level info">[info]</span>
            <span class="log-msg">worker process 18320 connected to security broker</span>
          </div>
        </div>
      </div>
    {/if}
  </div>

  <!-- Bottom AI Command Generation Prompt Bar -->
  <form class="terminal-ai-bar" onsubmit={handleAiPromptSubmit}>
    <div class="sparkle-icon">
      <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2">
        <path d="M12 2l2.4 7.2L22 12l-7.6 2.8L12 22l-2.4-7.2L2 12l7.6-2.8z" />
      </svg>
    </div>
    <input
      type="text"
      placeholder="描述操作需求 (如「启动上游应用服务」或「排查 502」)，AI 提出受控提议..."
      bind:value={aiPromptText}
      aria-label="AI 生成命令输入框"
      data-testid="input-ai-terminal-prompt"
    />
    <kbd class="shortcut">Ctrl J</kbd>
    <button type="submit" class="send-btn" title="向 AI 提问" aria-label="生成命令">
      <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2">
        <line x1="22" y1="2" x2="11" y2="13" />
        <polygon points="22 2 15 22 11 13 2 9 22 2" />
      </svg>
    </button>
  </form>
</div>

<style>
  .terminal-panel {
    display: flex;
    flex-direction: column;
    flex: 1;
    min-height: 220px;
    background: var(--bg-terminal);
    border-bottom: 1px solid var(--border-subtle);
  }

  .panes-container {
    display: flex;
    flex: 1;
    min-height: 0;
  }

  .terminal-pane {
    flex: 1;
    display: flex;
    flex-direction: column;
    min-width: 0;
    position: relative;
  }

  .left-pane:not(:last-child) {
    border-right: 1px solid var(--border-subtle);
  }

  .pane-header {
    height: 28px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 8px;
    background: var(--bg-panel);
    border-bottom: 1px solid var(--border-subtle);
  }

  .pane-tab {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 11px;
    color: var(--text-secondary);
    font-family: var(--font-mono);
  }

  .status-indicator-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--text-muted);
  }

  .status-indicator-dot.connected {
    background: var(--status-green);
    box-shadow: 0 0 6px rgba(16, 185, 129, 0.4);
  }

  .status-indicator-dot.connecting {
    background: #60a5fa;
    box-shadow: 0 0 6px rgba(96, 165, 250, 0.4);
  }

  .status-indicator-dot.error {
    background: var(--status-red);
    box-shadow: 0 0 6px rgba(239, 68, 68, 0.4);
  }

  .demo-sandbox-badge {
    font-size: 10px;
    background: rgba(234, 179, 8, 0.15);
    border: 1px solid rgba(234, 179, 8, 0.4);
    color: #eab308;
    padding: 1px 6px;
    border-radius: 3px;
    font-weight: 600;
  }

  .real-ssh-badge {
    font-size: 10px;
    background: rgba(16, 185, 129, 0.15);
    border: 1px solid rgba(16, 185, 129, 0.4);
    color: #10b981;
    padding: 1px 6px;
    border-radius: 3px;
    font-weight: 600;
  }

  .log-tag {
    font-size: 10px;
    color: var(--text-muted);
    background: var(--bg-surface);
    padding: 1px 5px;
    border-radius: 2px;
  }

  .header-actions {
    display: flex;
    align-items: center;
    gap: 4px;
  }

  .pane-action {
    width: 20px;
    height: 20px;
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--text-muted);
    border-radius: var(--radius-sm);
  }

  .pane-action:hover {
    background: var(--bg-surface-hover);
    color: var(--text-primary);
  }

  .terminal-status-overlay {
    padding: 8px 12px;
    margin: 8px 8px 0 8px;
    border-radius: var(--radius-sm);
    font-family: var(--font-mono);
    font-size: 11px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .terminal-status-overlay.connecting {
    background: rgba(59, 130, 246, 0.15);
    border: 1px solid rgba(59, 130, 246, 0.3);
    color: #93c5fd;
  }

  .terminal-status-overlay.trust-prompt {
    background: rgba(245, 158, 11, 0.15);
    border: 1px solid rgba(245, 158, 11, 0.4);
    color: #fcd34d;
  }

  .trust-title {
    font-weight: 600;
    color: #f59e0b;
  }

  .trust-desc {
    color: #fde68a;
  }

  .terminal-status-overlay.error {
    background: rgba(239, 68, 68, 0.15);
    border: 1px solid rgba(239, 68, 68, 0.3);
    color: #fca5a5;
  }

  .terminal-status-overlay.disconnected {
    background: rgba(100, 116, 139, 0.15);
    border: 1px solid rgba(100, 116, 139, 0.3);
    color: #94a3b8;
  }

  .status-msg {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .status-msg-error {
    word-break: break-word;
  }

  .btn-reconnect {
    align-self: flex-start;
    padding: 3px 8px;
    background: var(--bg-surface-elevated);
    border: 1px solid var(--border-subtle);
    color: var(--text-primary);
    border-radius: var(--radius-sm);
    cursor: pointer;
    font-size: 11px;
  }

  .btn-reconnect:hover {
    background: var(--bg-surface-hover);
  }

  .xterm-host-container {
    flex: 1;
    position: relative;
    width: 100%;
    min-height: 160px;
    background: #0c0e14;
    overflow: hidden;
  }

  :global(.xterm-session-layer) {
    position: absolute;
    top: 0;
    left: 0;
    right: 0;
    bottom: 0;
    width: 100%;
    height: 100%;
    padding: 6px;
    box-sizing: border-box;
  }

  :global(.xterm-mock-screen) {
    width: 100%;
    height: 100%;
    font-family: var(--font-mono);
    font-size: 12px;
    color: #e6edf3;
    background: transparent;
    white-space: pre-wrap;
    word-break: break-all;
    outline: none;
    overflow-y: auto;
  }

  .pane-body {
    flex: 1;
    padding: 12px;
    overflow-y: auto;
    font-family: var(--font-mono);
    font-size: 12px;
    line-height: 1.6;
  }

  .terminal-hint-dock {
    display: flex;
    align-items: center;
    padding: 6px 12px;
  }

  .terminal-hint {
    font-size: 11px;
    color: var(--text-muted);
  }

  .command-input-dock {
    padding: 6px 12px;
    background: var(--bg-panel);
    border-top: 1px solid var(--border-subtle);
  }

  .cmd-line {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .current-line {
    margin-top: 0;
  }

  .prompt {
    color: var(--accent-teal);
    font-weight: 500;
    white-space: nowrap;
  }

  .terminal-inline-input {
    flex: 1;
    background: transparent;
    border: none;
    outline: none;
    color: var(--text-primary);
    font-family: var(--font-mono);
    font-size: 12px;
    padding: 0;
  }

  .cmd {
    color: var(--text-primary);
  }

  .output {
    margin-bottom: 6px;
    white-space: pre-wrap;
    word-break: break-word;
  }

  .output.success {
    color: var(--accent-teal);
  }

  .output.error {
    color: var(--status-red);
  }

  .trust-action-row {
    margin-top: 6px;
  }

  .btn-trust-fingerprint {
    padding: 5px 10px;
    background: rgba(16, 185, 129, 0.2);
    border: 1px solid var(--status-green, #10b981);
    color: var(--status-green, #10b981);
    font-weight: 600;
    font-size: 11px;
    border-radius: var(--radius-sm);
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    transition: all 0.15s ease;
  }

  .btn-trust-fingerprint:hover:not(:disabled) {
    background: var(--status-green, #10b981);
    color: #000;
  }

  .btn-trust-fingerprint:disabled {
    opacity: 0.6;
    cursor: not-allowed;
  }

  .output.system {
    color: var(--text-muted);
    font-style: italic;
  }

  .cursor {
    color: var(--accent-teal);
    animation: blink 1s step-end infinite;
  }

  .spinner {
    width: 10px;
    height: 10px;
    border: 2px solid var(--text-muted);
    border-top-color: var(--accent-teal);
    border-radius: 50%;
    animation: spin 0.8s linear infinite;
  }

  @keyframes blink {
    50% {
      opacity: 0;
    }
  }

  @keyframes spin {
    to {
      transform: rotate(360deg);
    }
  }

  .log-cmd {
    color: var(--text-muted);
    margin-bottom: 8px;
  }

  .log-entry {
    display: flex;
    align-items: center;
    gap: 6px;
    margin-bottom: 4px;
    font-size: 11px;
  }

  .log-time {
    color: var(--text-muted);
  }

  .log-level {
    color: var(--status-red);
    font-weight: 600;
  }

  .log-level.info {
    color: var(--accent-teal);
  }

  .log-msg {
    color: #e2e8f0;
  }

  .badge-action {
    font-size: 10px;
    padding: 1px 6px;
    background: var(--accent-purple-soft);
    color: var(--accent-purple);
    border-radius: var(--radius-sm);
    cursor: pointer;
    margin-left: 4px;
    border: 1px solid rgba(139, 92, 246, 0.3);
  }

  .badge-action:hover {
    background: var(--accent-purple);
    color: #fff;
  }

  .terminal-ai-bar {
    height: 36px;
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 0 12px;
    background: var(--bg-panel);
    border-top: 1px solid var(--border-subtle);
  }

  .sparkle-icon {
    color: var(--accent-purple);
    display: flex;
    align-items: center;
  }

  .terminal-ai-bar input {
    flex: 1;
    background: transparent;
    border: none;
    font-size: 12px;
    color: var(--text-primary);
  }

  .terminal-ai-bar input:focus {
    outline: none;
  }

  .send-btn {
    width: 24px;
    height: 24px;
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--text-secondary);
    border-radius: var(--radius-sm);
  }

  .send-btn:hover {
    background: var(--accent-teal-soft);
    color: var(--accent-teal);
  }

  .shortcut {
    font-family: var(--font-mono);
    font-size: 10px;
    padding: 1px 5px;
    background: var(--bg-surface-elevated);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    color: var(--text-muted);
  }

  .hidden {
    display: none !important;
  }

  @media (max-width: 1250px) {
    .right-pane { display: none; }
    .left-pane:not(:last-child) { border-right: 0; }
  }
</style>
