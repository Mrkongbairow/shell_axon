<script lang="ts">
  import { onMount, onDestroy, tick } from 'svelte';
  import type { HostItem, SessionInfo, TerminalLine, TerminalOutputEvent, TerminalStateEvent, HostLifecycleSummary, RemoteLogContextAttachment } from '../types/workspace';
  import {
    sendTerminalInput,
    getTerminalBuffer,
    clearTerminal,
    resizeTerminal,
    confirmHostKeyTrust,
    listenTerminalOutput,
    listenTerminalState,
    sanitizeLifecycleReason,
  } from '../services/tauriClient';
  import { describeDisconnectReason } from '../services/connectionPresentation';
  import { createTerminalAdapter, type ITerminalAdapter } from '../services/terminalAdapter';
  import {
    resolveTerminalPreferences,
    DEFAULT_TERMINAL_PREFERENCES,
    type TerminalPreferences,
  } from '../services/terminalPreferences';
  import RemoteLogPanel from './RemoteLogPanel.svelte';
  import RdpViewer from './RdpViewer.svelte';

  interface Props {
    activeHost?: HostItem | null;
    activeSession?: SessionInfo | null;
    workspaceSessions?: Record<string, SessionInfo>;
    activeLifecycle?: HostLifecycleSummary | null;
    pendingConnect?: boolean;
    onSendAiPrompt?: (prompt: string) => void;
    onExplainError?: (errorSnippet: string) => void;
    onReconnect?: () => void;
    reconnectBlock?: string | null;
    onRetryProfile?: () => void;
    showDemoLog?: boolean;
    onCollapseDemoLog?: () => void;
    onStageLogContext?: (attachment: RemoteLogContextAttachment) => void;
    terminalPreferences?: TerminalPreferences;
  }

  let {
    activeHost,
    activeSession: selectedSession,
    workspaceSessions,
    activeLifecycle,
    pendingConnect = false,
    onSendAiPrompt,
    onExplainError,
    onReconnect,
    reconnectBlock,
    onRetryProfile,
    showDemoLog = true,
    onCollapseDemoLog,
    onStageLogContext,
    terminalPreferences = DEFAULT_TERMINAL_PREFERENCES,
  }: Props = $props();

  let effectivePreferences = $derived(resolveTerminalPreferences(terminalPreferences));

  let commandInput = $state('');
  let aiPromptText = $state('');
  let terminalLines = $state<TerminalLine[]>([]);
  let activePrompt = $state('');
  let isExecuting = $state(false);
  // Invalidate delayed demo reads, command results and clears, including a
  // round trip away from and back to the same tab.
  let viewRevision = 0;
  let clearFailed = $state(false);
  let trustResult = $state<{ key: string; status: 'pending' | 'confirmed' | 'error'; error?: string } | null>(null);
  let terminalScrollEl = $state<HTMLElement | null>(null);
  let xtermContainerEl = $state<HTMLDivElement | null>(null);
  let isRemoteLogOpen = $state(false);

  // Real-time lifecycle state tracked from session or event bridge
  let runtimeState = $state<string>('idle');
  let runtimeErrorMessage = $state<string | null>(null);
  let runtimeExitStatus = $state<number | null>(null);
  let runtimeHasEof = $state(false);
  let currentGeneration = $state(0);
  let currentSequence = $state(0);
  let trackedSessionId = $state<string | null>(null);
  let trackedHostId = $state<string | null>(null);
  let trackedGeneration = $state<number>(0);
  let trackedStatus = $state<string>('');

  // Per-session adapter and container tracking for multi-session buffer isolation
  interface SessionTabEntry {
    hostId: string;
    sessionId: string;
    adapter: ITerminalAdapter;
    domEl: HTMLDivElement;
    generation: number;
    clearedGeneration?: number;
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

  const activeSession = $derived(selectedSession?.hostId === activeHost?.id ? selectedSession : null);
  const pendingChallenge = $derived(activeSession?.pendingHostKeyChallenge || null);
  const challengeKey = $derived(pendingChallenge && activeSession
    ? JSON.stringify([activeSession.hostId, activeSession.sessionId, activeSession.generation, pendingChallenge.challengeId])
    : null);
  const currentTrust = $derived(trustResult?.key === challengeKey ? trustResult : null);
  const trustingHost = $derived(currentTrust?.status === 'pending');
  const isRdpHost = $derived(activeHost?.protocol === 'RDP');
  const isLocalShell = $derived(activeHost?.protocol === 'TIL');
  const isSshHost = $derived(activeHost?.protocol === 'SSH');
  const isDemoSession = $derived(isSshHost && activeHost?.isDemo === true && activeSession?.isDemo === true);
  const usesWorkspacePty = $derived(
    (isSshHost || activeHost?.protocol === 'Serial') && !activeHost?.isDemo && !activeSession?.isDemo
  );
  const showRemoteLogs = $derived(isSshHost && !activeHost?.isDemo && !activeSession?.isDemo);

  async function handleTrustChallenge(challengeId: string) {
    const key = challengeKey;
    if (!key || trustingHost || pendingChallenge?.challengeId !== challengeId) return;
    trustResult = { key, status: 'pending' };
    try {
      const accepted = await confirmHostKeyTrust(challengeId);
      if (trustResult?.key !== key) return;
      trustResult = accepted ? { key, status: 'confirmed' } : { key, status: 'error', error: '主机指纹未获确认' };
    } catch (e) {
      if (trustResult?.key !== key) return;
      const rawError = e instanceof Error ? e.message : String(e);
      trustResult = { key, status: 'error', error: sanitizeLifecycleReason(rawError) || '确认主机信任失败' };
    }
  }

  onMount(() => {
    let disposed = false;
    const releases: Array<() => void> = [];
    const register = (release: () => void) => {
      if (disposed) release();
      else releases.push(release);
    };
    void listenTerminalOutput((event) => {
      if (!disposed) handleTerminalOutputEvent(event);
    }).then(register);
    void listenTerminalState((event) => {
      if (!disposed) handleTerminalStateEvent(event);
    }).then(register);
    if (xtermContainerEl && typeof ResizeObserver !== 'undefined') {
      const observer = new ResizeObserver(() => {
        if (!disposed && usesWorkspacePty && activeSession) {
          sessionTabs.get(activeSession.sessionId)?.adapter.fit();
        }
      });
      observer.observe(xtermContainerEl);
      releases.push(() => observer.disconnect());
    }
    return () => {
      disposed = true;
      for (const release of releases) release();
    };
  });

  function releaseTab(entry: SessionTabEntry) {
    sessionTabs.delete(entry.sessionId);
    pendingTerminalOutput.delete(entry.sessionId);
    entry.adapter.dispose();
    entry.domEl.remove();
  }

  // Keep background renderers alive while their native sessions exist. A
  // closed/replaced session must not accumulate an off-screen xterm forever.
  $effect(() => {
    if (!workspaceSessions) return;
    for (const entry of sessionTabs.values()) {
      if (workspaceSessions[entry.hostId]?.sessionId !== entry.sessionId) releaseTab(entry);
    }
  });

  onDestroy(() => {
    viewRevision++;
    for (const entry of sessionTabs.values()) releaseTab(entry);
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
    // Exact session check: event must belong to the activeSession!
    // Host A lifecycle data must never appear on host B.
    if (!activeSession || activeSession.sessionId !== event.sessionId) {
      return;
    }

    // Guard: ignore future events (event.generation > activeSession.generation)
    // and older events:
    // When disconnected: allow generation activeSession.generation or activeSession.generation - 1.
    // When not disconnected: allow only activeSession.generation.
    const minAcceptableGen =
      activeSession.status === 'disconnected'
        ? Math.max(0, activeSession.generation - 1)
        : activeSession.generation;
    if (event.generation < minAcceptableGen || event.generation > activeSession.generation) {
      return;
    }

    const entry = sessionTabs.get(event.sessionId);
    if (entry) {
      if (event.generation < entry.generation) {
        return;
      }
      entry.generation = event.generation;
    }

    // Monotonic generation and sequence check
    if (event.generation < currentGeneration) {
      return;
    }
    if (event.generation === currentGeneration && event.sequence <= currentSequence) {
      // Out-of-order or duplicate same-generation events must not overwrite newer state
      return;
    }

    // Guard: an event saying connected/connecting cannot reactivate an authoritatively disconnected or error session
    if (
      (activeSession.status === 'disconnected' || activeSession.status === 'error') &&
      (event.state === 'connected' || event.state === 'connecting')
    ) {
      return;
    }

    currentGeneration = event.generation;
    currentSequence = event.sequence;
    runtimeState = event.state;
    runtimeErrorMessage = sanitizeLifecycleReason(event.errorMessage) || null;
    if (event.exitStatus !== undefined && event.exitStatus !== null) {
      runtimeExitStatus = event.exitStatus;
    }
    if (event.state === 'eof') {
      runtimeHasEof = true;
    }
  }

  // Session change synchronization
  $effect(() => {
    const curHostId = activeHost?.id ?? null;
    const curSessionId = activeSession?.sessionId ?? null;
    const curGen = activeSession?.generation ?? 0;
    const curStatus = activeSession?.status ?? '';

    const isHostOrSessionSwitch = curHostId !== trackedHostId || curSessionId !== trackedSessionId;
    const isNewConnection = (curStatus === 'connecting' && trackedStatus !== 'connecting') ||
      (curStatus === 'connected' && curGen > trackedGeneration);

    if (isHostOrSessionSwitch || isNewConnection) {
      trackedHostId = curHostId;
      trackedSessionId = curSessionId;
      trackedGeneration = curGen;
      trackedStatus = curStatus;

      // Clear/reset old exit code and reason when the active host/session changes or reconnect begins
      runtimeExitStatus = null;
      runtimeErrorMessage = null;
      runtimeHasEof = false;
      currentSequence = 0;
      currentGeneration = curGen;
      runtimeState = activeSession?.status || (pendingConnect ? 'connecting' : (activeHost ? 'idle' : 'no_host'));

      for (const entry of sessionTabs.values()) entry.domEl.style.display = 'none';
      viewRevision++;
      isExecuting = false;
      clearFailed = false;
      activePrompt = '';
      terminalLines = [];
      if (isHostOrSessionSwitch) commandInput = '';
      if (activeSession && activeHost) {
        runtimeErrorMessage = sanitizeLifecycleReason(activeSession.errorMessage) || null;

        if (isDemoSession) {
          loadDemoBuffer(activeSession.sessionId);
        } else if (usesWorkspacePty) {
          ensureSessionAdapter(activeHost.id, activeSession.sessionId);
        }
      }
    } else {
      // Status transition within the same session (e.g. connected -> disconnected after PTY exit).
      // Keep exitStatus/reason intact so user feedback is not wiped out when manager advances generation.
      trackedHostId = curHostId;
      trackedSessionId = curSessionId;
      trackedGeneration = curGen;
      trackedStatus = curStatus;

      if (curStatus === 'error') {
        runtimeState = 'error';
        const sanitizedErr = sanitizeLifecycleReason(activeSession?.errorMessage);
        runtimeErrorMessage = sanitizedErr || null;
      } else if (curStatus === 'disconnected') {
        if (runtimeState === 'connected' || runtimeState === 'connecting') {
          // If no terminal exit/eof event was received, transition runtimeState to disconnected
          if (runtimeExitStatus !== null) {
            runtimeState = 'exit';
          } else if (runtimeHasEof) {
            runtimeState = 'eof';
          } else {
            runtimeState = 'disconnected';
          }
        }
        if (activeSession?.errorMessage && !runtimeErrorMessage) {
          runtimeErrorMessage = sanitizeLifecycleReason(activeSession.errorMessage) || null;
        }
      } else if (!activeSession) {
        runtimeState = pendingConnect ? 'connecting' : (activeHost ? 'idle' : 'no_host');
      }
    }
  });

  // Authoritative lifecycle summary sync from App
  $effect(() => {
    if (activeLifecycle && activeSession) {
      // Guard: activeLifecycle must match exact host and active sessionId
      if (activeLifecycle.hostId && activeHost?.id && activeLifecycle.hostId !== activeHost.id) {
        return;
      }
      if (activeLifecycle.sessionId !== activeSession.sessionId) {
        return;
      }

      // Guard: dropped event resilience - stale connected/connecting summary cannot reactivate a disconnected or error session
      if (
        (activeSession.status === 'disconnected' || activeSession.status === 'error') &&
        (activeLifecycle.state === 'connected' ||
          activeLifecycle.state === 'connecting' ||
          activeLifecycle.kind === 'connected' ||
          activeLifecycle.kind === 'connecting')
      ) {
        return;
      }

      // Guard: compatible generation.
      // When disconnected: allow activeSession.generation or legitimate just-closed activeSession.generation - 1.
      // Never allow G-2 or older, and never allow future generation > activeSession.generation.
      // When not disconnected: allow only activeSession.generation.
      const isCompatibleGen =
        activeSession.status === 'disconnected'
          ? (activeLifecycle.generation === activeSession.generation ||
             activeLifecycle.generation === activeSession.generation - 1)
          : (activeLifecycle.generation === activeSession.generation);

      if (!isCompatibleGen) {
        return;
      }

      const isCurrentOrJustClosedGen =
        activeLifecycle.generation === currentGeneration ||
        (activeSession.status === 'disconnected' && activeLifecycle.generation >= currentGeneration - 1);
      if (
        activeLifecycle.generation > currentGeneration ||
        (isCurrentOrJustClosedGen && activeLifecycle.sequence >= currentSequence)
      ) {
        currentGeneration = activeLifecycle.generation;
        currentSequence = activeLifecycle.sequence;
        runtimeState = activeLifecycle.state;
        if (activeLifecycle.exitStatus !== null) {
          runtimeExitStatus = activeLifecycle.exitStatus;
        }
        if (activeLifecycle.errorMessage) {
          runtimeErrorMessage = sanitizeLifecycleReason(activeLifecycle.errorMessage) || null;
        }
        if (activeLifecycle.kind === 'eof' || activeLifecycle.state === 'eof') {
          runtimeHasEof = true;
        }
      }
    }
  });

  $effect(() => {
    const prefs = effectivePreferences;
    for (const [sessionId, entry] of sessionTabs.entries()) {
      entry.adapter.updateOptions({
        fontSize: prefs.fontSize,
        scrollback: prefs.scrollback,
      });
      if (activeSession?.sessionId === sessionId && entry.domEl.style.display !== 'none') {
        entry.adapter.fit();
      }
    }
  });

  function canRouteInput(sessionId: string) {
    return usesWorkspacePty && activeSession?.sessionId === sessionId &&
      activeSession.status === 'connected' && effectiveState === 'connected';
  }

  function ensureSessionAdapter(hostId: string, sessionId: string) {
    if (!xtermContainerEl) return;

    let entry = sessionTabs.get(sessionId);
    if (!entry) {
      const domEl = document.createElement('div');
      domEl.className = 'xterm-session-layer';
      domEl.dataset.sessionId = sessionId;
      xtermContainerEl.appendChild(domEl);

      const adapter = createTerminalAdapter({
        fontSize: effectivePreferences.fontSize,
        scrollback: effectivePreferences.scrollback,
      });
      adapter.open(domEl);

      // Route keyboard input directly to the active session
      adapter.onData((data: string) => {
        if (canRouteInput(sessionId)) {
          sendTerminalInput(sessionId, data).catch((err) => {
            console.error('Error sending terminal input:', err);
          });
        }
      });

      // Route resize events to the active session
      adapter.onResize(({ cols, rows }) => {
        if (canRouteInput(sessionId)) {
          resizeTerminal(sessionId, cols, rows).catch(() => {});
        }
      });

      entry = {
        hostId,
        sessionId,
        adapter,
        domEl,
        generation: activeSession?.generation ?? 0,
      };
      sessionTabs.set(sessionId, entry);
      flushPendingTerminalOutput(entry);
    }

    if (activeSession?.status === 'connected') {
      entry.generation = Math.max(entry.generation, activeSession.generation);
    }
    // Clearing the visible terminal leaves the native output history intact.
    // An empty screen in that generation is therefore an intentional state.
    if (entry.clearedGeneration !== entry.generation && entry.adapter.getBufferText().trim() === '') {
      void bootstrapSessionBuffer(entry);
    }

    // Show and activate the active session's terminal
    entry.domEl.style.display = 'block';
    entry.adapter.fit();
    entry.adapter.focus();
  }

  async function bootstrapSessionBuffer(entry: SessionTabEntry) {
    const { sessionId, generation } = entry;
    try {
      const chunk = await getTerminalBuffer(sessionId);
      if (sessionTabs.get(sessionId) !== entry || generation !== entry.generation ||
          entry.clearedGeneration === generation || chunk.sessionId !== sessionId) return;
      if (entry.adapter.getBufferText().trim() === '' && chunk.lines && chunk.lines.length > 0) {
        for (const line of chunk.lines) {
          entry.adapter.write(line.content + '\r\n');
        }
      }
    } catch {
      // Buffer fallback
    }
  }

  async function loadDemoBuffer(sessionId: string) {
    const revision = viewRevision;
    try {
      const chunk = await getTerminalBuffer(sessionId);
      if (revision !== viewRevision || !isDemoSession || activeSession?.sessionId !== sessionId ||
          chunk.sessionId !== sessionId) return;
      terminalLines = chunk.lines;
      activePrompt = chunk.activePrompt;
      scrollToBottom();
    } catch {
      // Buffer fallback
    }
  }

  function scrollToBottom() {
    const revision = viewRevision;
    void tick().then(() => {
      if (revision === viewRevision && terminalScrollEl) {
        terminalScrollEl.scrollTop = terminalScrollEl.scrollHeight;
      }
    });
  }

  async function handleCommandSubmit(e: Event) {
    e.preventDefault();
    const cmd = commandInput.trim();
    if (!cmd || isExecuting || !canSubmitDemo || !activeSession) return;
    const sessionId = activeSession.sessionId;
    const revision = ++viewRevision;
    commandInput = '';
    isExecuting = true;

    try {
      const chunk = await sendTerminalInput(sessionId, cmd);
      if (revision !== viewRevision || !isDemoSession || activeSession?.sessionId !== sessionId ||
          chunk.sessionId !== sessionId) return;
      terminalLines = chunk.lines;
      activePrompt = chunk.activePrompt;
      scrollToBottom();
    } catch (err) {
      if (revision !== viewRevision || !isDemoSession || activeSession?.sessionId !== sessionId) return;
      const rawError = err instanceof Error ? err.message : String(err);
      const sanitized = sanitizeLifecycleReason(rawError) || '未知错误';
      terminalLines = [
        ...terminalLines,
        { lineType: 'error', content: `错误: ${sanitized}`, timestampUtc: Date.now() },
      ];
      scrollToBottom();
    } finally {
      if (revision === viewRevision) isExecuting = false;
    }
  }

  async function handleClear() {
    if (!activeSession || !canClear) return;
    const sessionId = activeSession.sessionId;
    const entry = sessionTabs.get(sessionId);
    const generation = entry?.generation;
    const revision = ++viewRevision;
    clearFailed = false;
    try {
      await clearTerminal(sessionId);
    } catch {
      if (viewRevision === revision) clearFailed = true;
      return;
    }
    if (entry && entry === sessionTabs.get(sessionId) && entry.generation === generation) {
      entry.clearedGeneration = generation;
      entry.adapter.clear();
    } else if (!entry && viewRevision === revision && isDemoSession) {
      terminalLines = [];
    }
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
    if (!isSshHost || !activeSession || effectiveState !== 'connected') return;
    // Strips/rejects CR/LF/NUL and bounds the length. It never appends a newline,
    // so the command is never submitted on the user's behalf.
    const sanitized = cmd.replace(/[\r\n\0]/g, '').trim().slice(0, 1024);
    if (!sanitized) return;

    // A real session has exactly one input surface: the terminal itself. Sending
    // the text as typed input (no trailing newline) makes the remote echo it onto
    // the prompt, and the user decides when to press Enter. Writing it into a
    // second box instead would leave the user facing two inputs that both look
    // executable.
    if (activeHost?.isDemo !== true) {
      if (!canRouteInput(activeSession.sessionId)) return;
      const entry = sessionTabs.get(activeSession.sessionId);
      void sendTerminalInput(activeSession.sessionId, sanitized).catch(() => {
        // A failed prefill is not worth interrupting the user for; the terminal
        // shows the error if the session is actually broken.
      });
      entry?.adapter.focus();
      return;
    }

    // The demo view has no interactive terminal surface, so its dock is the input.
    if (canSubmitDemo) commandInput = sanitized;
  }

  export function getActiveAdapter(): ITerminalAdapter | undefined {
    if (!activeSession) return undefined;
    return sessionTabs.get(activeSession.sessionId)?.adapter;
  }

  export function getSessionAdapter(sessionId: string): ITerminalAdapter | undefined {
    return sessionTabs.get(sessionId)?.adapter;
  }

  const isLifecycleCompatible = $derived.by(() => {
    if (!activeLifecycle || !activeSession) return false;
    if (activeLifecycle.hostId && activeHost?.id && activeLifecycle.hostId !== activeHost.id) return false;
    if (activeLifecycle.sessionId !== activeSession.sessionId) return false;
    if (activeSession.status === 'disconnected') {
      return (
        activeLifecycle.generation === activeSession.generation ||
        activeLifecycle.generation === activeSession.generation - 1
      );
    }
    return activeLifecycle.generation === activeSession.generation;
  });

  const effectiveLifecycle = $derived(isLifecycleCompatible ? activeLifecycle : null);

  const preSessionError = $derived.by<HostLifecycleSummary | null>(() => {
    if (activeSession) return null;
    if (!activeHost?.id || !activeLifecycle) return null;
    if (activeLifecycle.hostId !== activeHost.id) return null;
    if (
      activeLifecycle.sessionId === '' &&
      activeLifecycle.generation === 0 &&
      activeLifecycle.sequence === 0 &&
      activeLifecycle.state === 'error' &&
      activeLifecycle.kind === 'error'
    ) {
      return activeLifecycle;
    }
    return null;
  });

  const effectiveState = $derived.by(() => {
    if (!activeHost) return 'no_host';
    if (pendingConnect) return 'connecting';
    if (!activeSession) {
      if (preSessionError) return 'error';
      return 'idle';
    }
    if (activeSession.status === 'error') return 'error';
    if (activeSession.status === 'disconnected') {
      if (runtimeState === 'exit' || runtimeState === 'eof') {
        return runtimeState;
      }
      if (effectiveLifecycle?.state === 'exit' || effectiveLifecycle?.state === 'eof') {
        return effectiveLifecycle.state;
      }
      if (effectiveLifecycle?.kind === 'clean_exit' || effectiveLifecycle?.kind === 'nonzero_exit') {
        return 'exit';
      }
      if (effectiveLifecycle?.kind === 'eof') {
        return 'eof';
      }
      return 'disconnected';
    }
    // activeSession.status is 'connecting' or 'connected'
    if (effectiveLifecycle?.state === 'error') {
      return 'error';
    }
    if (runtimeState === 'first_trust_required' || runtimeState === 'host_key_changed') {
      return runtimeState;
    }
    if (
      runtimeState === 'error' ||
      runtimeState === 'exit' ||
      runtimeState === 'eof' ||
      runtimeState === 'disconnected'
    ) {
      return runtimeState;
    }
    return activeSession.status || runtimeState;
  });

  const canSubmitDemo = $derived(isDemoSession && effectiveState === 'connected');
  const canClear = $derived(Boolean(activeSession) && (usesWorkspacePty || (isDemoSession && !isExecuting)));

  const effectiveError = $derived.by(() => {
    if (!activeSession) {
      return preSessionError?.errorMessage || null;
    }
    if (activeSession.status === 'error' && activeSession.errorMessage) {
      return activeSession.errorMessage;
    }
    if (effectiveLifecycle?.state === 'error' && effectiveLifecycle.errorMessage) {
      return effectiveLifecycle.errorMessage;
    }
    if (effectiveLifecycle?.kind === 'abnormal_disconnect' && effectiveLifecycle.errorMessage) {
      return effectiveLifecycle.errorMessage;
    }
    return runtimeErrorMessage || activeSession.errorMessage || null;
  });

  const sanitizedReason = $derived(sanitizeLifecycleReason(effectiveError));
  const disconnectPresentation = $derived(describeDisconnectReason(sanitizedReason));
  const effectiveExitStatus = $derived(
    runtimeExitStatus !== null
      ? runtimeExitStatus
      : (effectiveLifecycle?.exitStatus !== null && effectiveLifecycle?.exitStatus !== undefined
          ? effectiveLifecycle.exitStatus
          : null)
  );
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
            class:clean-exit={effectiveExitStatus === 0 && !sanitizedReason && (effectiveState === 'exit' || effectiveState === 'disconnected')}
            class:error={effectiveState === 'error' || (effectiveExitStatus !== null && effectiveExitStatus > 0) || (effectiveState === 'disconnected' && Boolean(sanitizedReason))}
            class:idle={effectiveState === 'idle' || effectiveState === 'no_host'}
          ></span>
          <span>终端{activeHost?.name ? ` · ${activeHost.name}` : ''}</span>
          {#if activeHost}
            {#if activeHost.isDemo === true}
              <span class="demo-sandbox-badge" data-testid="demo-sandbox-indicator">Demo 沙箱模拟</span>
            {:else if isSshHost}
              <span class="real-ssh-badge" data-testid="real-ssh-indicator">Real SSH</span>
            {:else}
              <span class="transport-badge">{isLocalShell ? '本地 Shell' : isRdpHost ? 'RDP 远程桌面' : '串口'}</span>
            {/if}
          {/if}
        </div>
        <div class="header-actions">
          {#if !isRdpHost && !isLocalShell}
            {#if clearFailed}<span role="status">清屏失败，请重试</span>{/if}
            <button class="pane-action" title="清屏" aria-label="清空终端" disabled={!canClear} onclick={handleClear}>
              <svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2">
                <polyline points="3 6 5 6 21 6" />
                <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" />
              </svg>
            </button>
          {/if}
          {#if showRemoteLogs}
            <button
              class="pane-action"
              class:active={isRemoteLogOpen}
              title={isRemoteLogOpen ? "隐藏远端日志" : "查看远端日志"}
              aria-label="切换远端日志分屏"
              data-testid="btn-toggle-remote-log"
              onclick={() => (isRemoteLogOpen = !isRemoteLogOpen)}
            >
              <svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2">
                <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
                <polyline points="14 2 14 8 20 8" />
                <line x1="16" y1="13" x2="8" y2="13" />
                <line x1="16" y1="17" x2="8" y2="17" />
                <polyline points="10 9 9 9 8 9" />
              </svg>
            </button>
          {/if}
        </div>
      </div>

      <!-- Honest Status Banners for Real Connection Lifecycle -->
      {#if effectiveState === 'no_host'}
        <div class="terminal-status-overlay no-host" data-testid="terminal-no-host-state">
          <div class="status-msg">未选择主机</div>
          <div class="status-submsg">从左侧连接管理中选择或新建主机以开始操作</div>
        </div>
      {:else if effectiveState === 'connecting'}
        <div class="terminal-status-overlay connecting" data-testid="terminal-connecting-state">
          <div class="status-msg">
            <span class="spinner"></span>
            {#if isLocalShell}
              正在打开本地终端，请在系统窗口确认…
            {:else if isRdpHost}
              正在连接远程桌面 ({activeHost?.host}:{activeHost?.port})…
            {:else if activeHost?.protocol === 'Serial'}
              正在打开串口 {activeHost.host}…
            {:else}
              正在建立安全 SSH 连接 ({activeHost?.host ?? 'remote'}:{activeHost?.port ?? 22})...
            {/if}
          </div>
        </div>
      {:else if reconnectBlock && effectiveState !== 'connected'}
        <div class="terminal-status-overlay idle" data-testid="terminal-connection-blocked" role="status">
          <div class="status-msg">{reconnectBlock}</div>
          {#if onRetryProfile}
            <button type="button" class="btn-reconnect" data-testid="btn-terminal-retry-profile" onclick={onRetryProfile}>
              重新读取运行模式
            </button>
          {/if}
        </div>
      {:else if effectiveState === 'idle'}
        <div class="terminal-status-overlay idle" data-testid="terminal-idle-state">
          <div class="status-msg">终端尚未连接</div>
          {#if onReconnect}
            <button
              type="button"
              class="btn-reconnect btn-connect"
              data-testid="btn-terminal-connect"
              onclick={() => onReconnect?.()}
            >
              连接
            </button>
          {/if}
        </div>
      {:else if effectiveState === 'first_trust_required' || (effectiveState === 'error' && pendingChallenge)}
        <div class="terminal-status-overlay trust-prompt" data-testid="terminal-trust-prompt">
          <div class="trust-title">首次连接未信任主机</div>
          {#if currentTrust?.status === 'confirmed'}
            <div class="trust-desc" data-testid="trust-confirmed-msg">
              已成功信任该主机公钥指纹。请点击重新连接以建立安全会话。
            </div>
            {#if onReconnect}
              <div class="trust-action-row">
                <button
                  type="button"
                  class="btn-reconnect"
                  data-testid="btn-terminal-reconnect"
                  onclick={() => { trustResult = null; onReconnect(); }}
                >
                  重新连接
                </button>
              </div>
            {/if}
          {:else}
            <div class="trust-desc">
              主机指纹 [{pendingChallenge?.fingerprint ?? '未知'}] ({pendingChallenge?.keyType ?? '未知'})
            </div>
            {#if currentTrust?.error}
              <div class="trust-error" data-testid="trust-error-msg">{currentTrust.error}</div>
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
      {:else if effectiveState === 'error'}
        <div class="terminal-status-overlay error" data-testid="terminal-error-state">
          <div class="status-msg-error">{sanitizedReason || '连接发生错误'}</div>
          <button
            type="button"
            class="btn-reconnect"
            data-testid="btn-terminal-reconnect"
            disabled={!onReconnect}
            onclick={() => onReconnect?.()}
          >
            重新连接
          </button>
        </div>
      {:else if effectiveExitStatus === 0 && !sanitizedReason && (effectiveState === 'exit' || effectiveState === 'disconnected')}
        <div class="terminal-status-overlay clean-exit" data-testid="terminal-clean-exit-state">
          <div class="status-msg-clean-exit">{isLocalShell ? '本地 Shell' : '远程进程'}已正常退出 (退出码 0)</div>
          <button
            type="button"
            class="btn-reconnect"
            data-testid="btn-terminal-reconnect"
            disabled={!onReconnect}
            onclick={() => onReconnect?.()}
          >
            重新连接
          </button>
        </div>
      {:else if effectiveExitStatus !== null && effectiveExitStatus > 0 && !sanitizedReason && (effectiveState === 'exit' || effectiveState === 'disconnected')}
        <div class="terminal-status-overlay nonzero-exit" data-testid="terminal-nonzero-exit-state">
          <div class="status-msg-error">{isLocalShell ? '本地 Shell' : '远程进程'}异常退出 (退出码 {effectiveExitStatus})</div>
          <button
            type="button"
            class="btn-reconnect"
            data-testid="btn-terminal-reconnect"
            disabled={!onReconnect}
            onclick={() => onReconnect?.()}
          >
            重新连接
          </button>
        </div>
      {:else if effectiveState === 'eof' || (runtimeHasEof && effectiveState === 'disconnected' && !sanitizedReason && effectiveExitStatus === null)}
        <div class="terminal-status-overlay eof" data-testid="terminal-eof-state">
          <div class="status-msg-eof">
            远程通道已收到 EOF 结束符{effectiveExitStatus !== null ? ` (退出码 ${effectiveExitStatus})` : ' (无退出码)'}
          </div>
          <button
            type="button"
            class="btn-reconnect"
            data-testid="btn-terminal-reconnect"
            disabled={!onReconnect}
            onclick={() => onReconnect?.()}
          >
            重新连接
          </button>
        </div>
      {:else if (effectiveState === 'disconnected' && Boolean(sanitizedReason)) || (effectiveState === 'disconnected' && effectiveLifecycle?.kind === 'abnormal_disconnect')}
        <div class="terminal-status-overlay abnormal-disconnect" data-testid="terminal-abnormal-disconnect-state">
          <div class="status-msg-error" data-testid="terminal-disconnect-heading">{disconnectPresentation.heading}</div>
          {#if disconnectPresentation.technicalDetail}
            <div class="status-technical-detail" data-testid="terminal-technical-detail">技术原因: {disconnectPresentation.technicalDetail}</div>
          {/if}
          <button
            type="button"
            class="btn-reconnect"
            data-testid="btn-terminal-reconnect"
            disabled={!onReconnect}
            onclick={() => onReconnect?.()}
          >
            重新连接
          </button>
        </div>
      {:else if effectiveState === 'disconnected' && activeHost?.isDemo !== true}
        <div class="terminal-status-overlay disconnected" data-testid="terminal-disconnected-state">
          <div class="status-msg">终端连接已断开</div>
          <button
            type="button"
            class="btn-reconnect"
            data-testid="btn-terminal-reconnect"
            disabled={!onReconnect}
            onclick={() => onReconnect?.()}
          >
            重新连接
          </button>
        </div>
      {/if}

      <!-- Keep the xterm parent mounted while another transport is visible.
           Its session layers receive background output without losing scrollback. -->
      <div
        class="xterm-host-container"
        class:hidden={!usesWorkspacePty || !activeSession}
        bind:this={xtermContainerEl}
        data-testid="xterm-screen-container"
      ></div>
      {#if isRdpHost}
        <RdpViewer {activeHost} {activeSession} />
      {:else if isLocalShell}
        <div class="pane-body terminal-view" role="status">
          {#if effectiveState === 'connected'}
            本地终端已在独立窗口打开。请在该窗口输入命令，关闭窗口即结束会话。
          {:else if effectiveState === 'idle'}
            连接后，经系统确认在独立窗口打开本地 Shell。
          {/if}
        </div>
      {/if}

      <!-- Demo Simulation Terminal View (Active only for demo hosts) -->
      {#if activeHost?.isDemo === true}
        <div
          class="pane-body terminal-view"
          role="region"
          aria-label="交互式终端输出"
          bind:this={terminalScrollEl}
          style:font-size="{effectivePreferences.fontSize}px"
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
              disabled={isExecuting || !canSubmitDemo}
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
      {:else if !isLocalShell}
        <div class="command-input-dock terminal-hint-dock" data-testid="terminal-input-hint">
          <span class="terminal-hint">
            {#if isRdpHost}
              远程桌面画布会捕获键盘与鼠标输入；点击画布获取输入焦点。
            {:else if activeHost?.protocol === 'Serial'}
              请在上方终端中输入，内容会直接发送到串口设备。
            {:else}
              请直接在上方终端中输入。填入终端只会把命令放到提示符处，需由你按 Enter 执行。
            {/if}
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

    {#if activeHost && showRemoteLogs && isRemoteLogOpen}
      <div class="terminal-pane right-pane real-log-pane" data-testid="real-remote-log-viewer">
        <RemoteLogPanel
          {activeHost}
          {activeSession}
          onCollapse={() => (isRemoteLogOpen = false)}
          {onStageLogContext}
        />
      </div>
    {/if}
  </div>

  <!-- Bottom AI Command Generation Prompt Bar (terminal sessions only) -->
  {#if !isRdpHost && !isLocalShell}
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
      <button type="submit" class="send-btn" title="向 AI 提问" aria-label="生成命令">
        <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2">
          <line x1="22" y1="2" x2="11" y2="13" />
          <polygon points="22 2 15 22 11 13 2 9 22 2" />
        </svg>
      </button>
    </form>
  {/if}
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

  .transport-badge {
    color: var(--text-secondary);
    border: 1px solid var(--border-subtle);
    padding: 1px 6px;
    border-radius: 3px;
    white-space: nowrap;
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

  .pane-action.active {
    background: var(--accent-teal-soft);
    color: var(--accent-teal);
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

  .terminal-status-overlay.idle,
  .terminal-status-overlay.no-host {
    background: rgba(100, 116, 139, 0.1);
    border: 1px solid rgba(100, 116, 139, 0.2);
    color: var(--text-secondary, #94a3b8);
  }

  .status-submsg {
    color: var(--text-muted, #64748b);
    font-size: 11px;
  }

  .terminal-status-overlay.disconnected {
    background: rgba(100, 116, 139, 0.15);
    border: 1px solid rgba(100, 116, 139, 0.3);
    color: #94a3b8;
  }

  .terminal-status-overlay.clean-exit {
    background: rgba(16, 185, 129, 0.15);
    border: 1px solid rgba(16, 185, 129, 0.3);
    color: #6ee7b7;
  }

  .terminal-status-overlay.nonzero-exit {
    background: rgba(239, 68, 68, 0.15);
    border: 1px solid rgba(239, 68, 68, 0.4);
    color: #fca5a5;
  }

  .terminal-status-overlay.eof {
    background: rgba(139, 92, 246, 0.15);
    border: 1px solid rgba(139, 92, 246, 0.35);
    color: #c4b5fd;
  }

  .terminal-status-overlay.abnormal-disconnect {
    background: rgba(239, 68, 68, 0.15);
    border: 1px solid rgba(239, 68, 68, 0.4);
    color: #fca5a5;
  }

  .status-msg {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .status-msg-clean-exit {
    color: #6ee7b7;
    font-weight: 500;
  }

  .status-msg-eof {
    color: #c4b5fd;
    font-weight: 500;
  }

  .status-msg-error {
    word-break: break-word;
  }

  .status-technical-detail {
    font-size: 11px;
    font-family: var(--font-mono, monospace);
    color: var(--text-muted, #94a3b8);
    word-break: break-all;
  }

  .btn-reconnect,
  .btn-connect {
    align-self: flex-start;
    padding: 3px 8px;
    background: var(--bg-surface-elevated);
    border: 1px solid var(--border-subtle);
    color: var(--text-primary);
    border-radius: var(--radius-sm);
    cursor: pointer;
    font-size: 11px;
  }

  .btn-reconnect:hover,
  .btn-connect:hover {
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

  .hidden {
    display: none !important;
  }

  @media (max-width: 1250px) {
    .right-pane { display: none; }
    .left-pane:not(:last-child) { border-right: 0; }
  }
</style>
