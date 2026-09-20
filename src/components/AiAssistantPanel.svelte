<script lang="ts">
  import { onMount, onDestroy } from 'svelte';
  import type {
    AiChatMessage,
    HostItem,
    ProposedOperation,
    AiProviderConfig,
    AppSettings,
    AiTokenEvent,
    AiStateEvent,
    SessionInfo,
  } from '../types/workspace';
  import type { DemoEvaluationResult, SecurityPolicySummary } from '../types/security';
import type { AiContextPreview } from '../services/tauriClient';
import type { ConversationSummary } from '../services/tauriClient';
  import {
    sendAiChatMessage,
    clearAiConversation,
    createAiConversation,
    deleteAiConversation,
    getAiConversation,
    listAiConversations,
    previewAiContext,
    listenAiToken,
    listenAiState,
    cancelAiRequest,
    listAiProviders,
    getAppSettings,
    getSecurityPolicySummary,
    evaluateDemoProposal,
    evaluateOperationProposal,
  } from '../services/tauriClient';

  interface Props {
    messages?: AiChatMessage[];
    activeHost?: HostItem | null;
    activeSession?: SessionInfo | null;
    onReviewOperation?: (operation: ProposedOperation) => void;
    onCollapse?: () => void;
  }

  let {
    messages = [],
    activeHost = null,
    activeSession = null,
    onReviewOperation,
    onCollapse,
  }: Props = $props();

  let inputMessage = $state('');
  let copyFeedback = $state(false);
  let isSending = $state(false);
  let localMessages = $state<AiChatMessage[]>([]);
  let activeError = $state<string | null>(null);
  let lastPrompt = $state('');
  let activeRequestId = $state<string | null>(null);
  let policySummary = $state<SecurityPolicySummary | null>(null);

  /** Conversations belonging to the selected host. */
  let conversations = $state<ConversationSummary[]>([]);
  /** Currently open conversation, or null while none is available. */
  let activeConversationId = $state<string | null>(null);
  /** Surfaced when history could not be read, instead of showing an empty chat. */
  let conversationError = $state<string | null>(null);
  /**
   * True once the active conversation and its history have finished loading.
   *
   * A prompt handed in before this point (see `sendPrompt`) is held back rather
   * than dispatched: sending while the history load is still in flight lets that
   * load overwrite the optimistic user message, which reads to the user as "my
   * message vanished".
   */
  let conversationReady = $state(false);
  /** Prompt received before the panel was ready to dispatch it. */
  let deferredPrompt = $state<string | null>(null);

  // Provider resolution
  let providers = $state<AiProviderConfig[]>([]);
  let appSettings = $state<AppSettings | null>(null);
  let activeProvider = $derived.by(() => {
    const defaultId = appSettings?.defaultAiProviderId;
    const found =
      (defaultId ? providers.find((p) => p.id === defaultId) : null) ??
      providers.find((p) => p.isDefault) ??
      (providers.length > 0 ? providers[0] : null);

    if (found) {
      const modelVal = found.model?.trim();
      return {
        name: found.name || 'AI 助手',
        model: modelVal ? modelVal : 'default',
      };
    }
    return {
      name: 'AI 助手',
      model: 'default',
    };
  });

  // Context management state
  let includeTerminal = $state(true);
  let includeLogs = $state(true);
  let isContextModalOpen = $state(false);
  let aiContextPreview = $state<AiContextPreview | null>(null);
  let contextPreviewError = $state<string | null>(null);
  let isPreviewingContext = $state(false);

  // Sequence tracking per request
  const requestSeqs = new Map<string, number>();

  let unlistenToken: (() => void) | null = null;
  let unlistenState: (() => void) | null = null;

  onMount(async () => {
    try {
      providers = await listAiProviders();
      appSettings = await getAppSettings();
      policySummary = await getSecurityPolicySummary();
    } catch {
      // Non-critical fallback
    }

    try {
      unlistenToken = await listenAiToken(handleAiToken);
      unlistenState = await listenAiState(handleAiState);
    } catch (e) {
      console.error('Failed to attach AI streaming event listeners', e);
    }
  });

  onDestroy(() => {
    if (unlistenToken) {
      unlistenToken();
      unlistenToken = null;
    }
    if (unlistenState) {
      unlistenState();
      unlistenState = null;
    }
  });

  $effect(() => {
    if (messages.length > 0 && localMessages.length === 0) {
      localMessages = [...messages];
    }
  });

  // ---------------------------------------------------------------------------
  // Conversation lifecycle (host-scoped)
  // ---------------------------------------------------------------------------

  /**
   * Loads the conversation list for the selected host.
   *
   * Conversations belong to a host, so switching hosts must switch history rather
   * than sharing one global list. With no conversation for the host yet, one is
   * created so the user can start typing immediately.
   */
  async function loadConversationsForHost() {
    const hostId = activeHost?.id ?? '';
    conversationError = null;
    try {
      let list = await listAiConversations(hostId);
      if (list.length === 0) {
        await createAiConversation(hostId);
        list = await listAiConversations(hostId);
      }
      conversations = list;
      const stillPresent = list.some((c) => c.id === activeConversationId);
      if (!stillPresent) {
        activeConversationId = list[0]?.id ?? null;
      }
      // Nothing to load (the store returned no conversation): the panel is still
      // ready, so a deferred prompt is never stranded forever.
      if (!activeConversationId) conversationReady = true;
    } catch (err) {
      conversationError = err instanceof Error ? err.message : String(err);
      conversations = [];
      activeConversationId = null;
      // Ready even on failure: a deferred prompt must be dispatched (and its
      // error surfaced) rather than silently held.
      conversationReady = true;
    }
  }

  /** Loads the messages of the active conversation. */
  async function loadActiveConversationMessages() {
    if (!activeConversationId) {
      localMessages = [];
      return;
    }
    try {
      const conversation = await getAiConversation(activeConversationId);
      localMessages = conversation ? [...conversation.messages] : [];
    } catch (err) {
      conversationError = err instanceof Error ? err.message : String(err);
      localMessages = [];
    } finally {
      // History is now authoritative for this conversation, so a queued prompt
      // can be dispatched without being overwritten by this load.
      conversationReady = true;
    }
  }

  $effect(() => {
    // Re-run when the host changes.
    const hostId = activeHost?.id ?? '';
    void hostId;
    // The new host's conversation and history are not loaded yet: hold back any
    // prompt until they are, so it is never bound to the previous host's chat.
    conversationReady = false;
    void loadConversationsForHost();
  });

  $effect(() => {
    // Re-run when the selected conversation changes.
    const conversationId = activeConversationId;
    void conversationId;
    void loadActiveConversationMessages();
  });

  $effect(() => {
    // Deliver a prompt that arrived before the panel was ready. Re-runs when the
    // queued prompt or the readiness flag changes, so the hand-off is
    // deterministic with no polling or `await tick()`.
    const queued = deferredPrompt;
    if (queued === null || !conversationReady) return;
    deferredPrompt = null;
    inputMessage = queued;
    void handleSend();
  });

  async function handleNewConversation() {
    const hostId = activeHost?.id ?? '';
    try {
      const created = await createAiConversation(hostId);
      await loadConversationsForHost();
      activeConversationId = created.id;
    } catch (err) {
      conversationError = err instanceof Error ? err.message : String(err);
    }
  }

  /** Deletes the active conversation. Not recoverable. */
  async function handleDeleteConversation() {
    if (!activeConversationId) return;
    const target = activeConversationId;
    try {
      await deleteAiConversation(target);
      activeConversationId = null;
      await loadConversationsForHost();
    } catch (err) {
      conversationError = err instanceof Error ? err.message : String(err);
    }
  }

  function updateMessageById(
    id: string,
    updater: (existing: AiChatMessage) => AiChatMessage
  ): boolean {
    const idx = localMessages.findIndex((m) => m.id === id);
    if (idx < 0) return false;
    const existing = localMessages[idx];
    if (!existing) return false;
    const updated = updater(existing);
    const updatedList = [...localMessages];
    updatedList[idx] = updated;
    localMessages = updatedList;
    return true;
  }

  function handleAiToken(event: AiTokenEvent) {
    if (activeRequestId && event.requestId !== activeRequestId) {
      return;
    }

    const lastSeq = requestSeqs.get(event.requestId) ?? -1;
    if (event.sequence <= lastSeq) {
      // Discard duplicate or stale sequence token
      return;
    }
    requestSeqs.set(event.requestId, event.sequence);

    if (!activeRequestId) {
      activeRequestId = event.requestId;
      isSending = true;
    }

    const streamId = `msg-stream-${event.requestId}`;
    const updated = updateMessageById(streamId, (existing) => ({
      ...existing,
      content: existing.content + event.delta,
    }));
    if (!updated) {
      localMessages = [
        ...localMessages,
        {
          id: streamId,
          role: 'assistant',
          content: event.delta,
          createdAtUtc: Math.floor(Date.now() / 1000),
        },
      ];
    }
  }

  function handleAiState(event: AiStateEvent) {
    if (activeRequestId && event.requestId !== activeRequestId) {
      return;
    }

    if (event.state === 'started' || event.state === 'streaming') {
      isSending = true;
    } else if (event.state === 'completed') {
      isSending = false;
      if (event.proposal) {
        const streamId = `msg-stream-${event.requestId}`;
        const proposal = event.proposal;
        updateMessageById(streamId, (existing) => ({
          ...existing,
          proposedOperation: proposal,
        }));
      }
      activeRequestId = null;
    } else if (event.state === 'cancelled') {
      isSending = false;
      const streamId = `msg-stream-${event.requestId}`;
      updateMessageById(streamId, (existing) => {
        if (existing.content.includes('[已中断生成]')) {
          return existing;
        }
        return {
          ...existing,
          content: existing.content
            ? `${existing.content}\n[已中断生成]`
            : '[已中断生成]',
        };
      });
      activeRequestId = null;
    } else if (event.state === 'error') {
      isSending = false;
      activeError = event.error || 'AI 诊断请求失败';
      activeRequestId = null;
    }
  }

  function handleCopy(cmd: string) {
    navigator.clipboard?.writeText(cmd);
    copyFeedback = true;
    setTimeout(() => {
      copyFeedback = false;
    }, 1500);
  }

  async function handleStop() {
    const reqId = activeRequestId;
    if (reqId) {
      try {
        await cancelAiRequest(reqId);
      } catch {
        // Fallback
      }
      const streamId = `msg-stream-${reqId}`;
      updateMessageById(streamId, (existing) => {
        if (existing.content.includes('[已中断生成]')) {
          return existing;
        }
        return {
          ...existing,
          content: existing.content
            ? `${existing.content}\n[已中断生成]`
            : '[已中断生成]',
        };
      });
    }
    isSending = false;
    activeRequestId = null;
  }

  function handleRetry() {
    if (lastPrompt && !isSending) {
      activeError = null;
      inputMessage = lastPrompt;
      handleSend();
    }
  }

  async function handleSend(e?: Event) {
    e?.preventDefault();
    const prompt = inputMessage.trim();
    if (!prompt || isSending) return;

    activeError = null;
    lastPrompt = prompt;
    inputMessage = '';
    isSending = true;

    const reqId = `req-${Date.now()}-${Math.random().toString(36).substring(2, 7)}`;
    activeRequestId = reqId;
    requestSeqs.set(reqId, -1);

    // Optimistic user message
    const userMsg: AiChatMessage = {
      id: `msg-user-${Date.now()}`,
      role: 'user',
      content: prompt,
      createdAtUtc: Math.floor(Date.now() / 1000),
    };
    localMessages = [...localMessages, userMsg];

    const isDemoHost = Boolean(activeHost?.isDemo);
    let reqHostId: string | undefined = undefined;
    let reqSessionId: string | undefined = undefined;
    let reqIncludeTerminal = false;

    if (isDemoHost) {
      reqHostId = activeHost?.id;
      reqSessionId = activeSession?.sessionId;
      reqIncludeTerminal = includeTerminal;
    } else if (activeHost && activeSession && activeSession.status === 'connected' && !activeSession.isDemo) {
      reqHostId = activeHost.id;
      reqSessionId = activeSession.sessionId;
      reqIncludeTerminal = includeTerminal;
    } else {
      reqHostId = undefined;
      reqSessionId = undefined;
      reqIncludeTerminal = false;
    }

    try {
      const assistantMsg = await sendAiChatMessage({
        prompt,
        hostId: reqHostId,
        sessionId: reqSessionId,
        includeTerminalBuffer: reqIncludeTerminal,
        includeNginxLog: isDemoHost ? includeLogs : false,
        requestId: reqId,
        // Bind the exchange to the open conversation, so a reply can never be
        // recorded into another host's history.
        conversationId: activeConversationId ?? undefined,
        isDemo: isDemoHost,
      });

      // If streaming message was already appended/updated, consolidate with final metadata
      const streamId = `msg-stream-${reqId}`;
      const updated = updateMessageById(streamId, (existing) => ({
        ...assistantMsg,
        content: assistantMsg.content || existing.content,
      }));
      if (!updated) {
        localMessages = [...localMessages, assistantMsg];
      }
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      activeError = errMsg;
      localMessages = [
        ...localMessages,
        {
          id: `msg-err-${Date.now()}`,
          role: 'assistant',
          content: `AI 助手处理错误: ${errMsg}`,
          createdAtUtc: Math.floor(Date.now() / 1000),
        },
      ];
    } finally {
      isSending = false;
      activeRequestId = null;
    }
  }

  /**
   * Clears the open conversation's messages.
   *
   * Clears only this host's conversation, and only the active one. Not
   * recoverable — the button is labelled accordingly.
   */
  async function handleClearChat() {
    if (!activeConversationId) return;
    try {
      await clearAiConversation(activeConversationId);
      localMessages = [];
      await loadConversationsForHost();
    } catch (err) {
      conversationError = err instanceof Error ? err.message : String(err);
    }
  }

  /**
   * Loads the exact context that a request would dispatch.
   *
   * The preview is produced by the native layer from the session's real, bounded
   * terminal output and the real redaction pipeline. It deliberately does not
   * fall back to a sample: showing invented text would train the user to trust a
   * preview that says nothing about what is actually leaving the machine.
   */
  async function refreshAiContextPreview() {
    isPreviewingContext = true;
    contextPreviewError = null;
    aiContextPreview = null;
    try {
      if (!activeHost || !activeSession) {
        contextPreviewError = '尚未选择主机与会话，无法生成上下文预览。';
        return;
      }
      if (activeSession.isDemo) {
        contextPreviewError = '演示会话不产生真实 AI 上下文，请连接真实主机后查看。';
        return;
      }
      if (activeSession.status !== 'connected') {
        contextPreviewError = '会话未连接，无法读取真实终端输出。';
        return;
      }
      aiContextPreview = await previewAiContext({
        hostId: activeHost.id,
        sessionId: activeSession.sessionId,
        prompt: lastPrompt,
        includeTerminalBuffer: includeTerminal,
      });
    } catch (err) {
      contextPreviewError = err instanceof Error ? err.message : String(err);
    } finally {
      isPreviewingContext = false;
    }
  }

  function openContextModal() {
    isContextModalOpen = true;
    void refreshAiContextPreview();
  }

  function setIncludeTerminal(value: boolean) {
    includeTerminal = value;
    if (isContextModalOpen) void refreshAiContextPreview();
  }

  function setIncludeLogs(value: boolean) {
    includeLogs = value;
    if (isContextModalOpen) void refreshAiContextPreview();
  }

  async function handleReviewClick(op: ProposedOperation) {
    if (op.proposalId && op.digest) {
      onReviewOperation?.(op);
      return;
    }

    const targetSessionId = (op.sessionId || activeSession?.sessionId)?.trim();
    const targetHostId = (op.hostId || activeSession?.hostId || activeHost?.id)?.trim();

    if (!targetSessionId) {
      activeError = '未找到可用的活动会话，无法生成操作提议进行审查';
      return;
    }

    if (!op.capabilityType || !op.target || !op.target.trim()) {
      activeError = '操作提议缺少必要元数据 (capabilityType / target)，无法发起审查';
      return;
    }

    if (op.capabilityType === 'service_control') {
      const act = op.action?.trim();
      if (!act || !['start', 'stop', 'restart', 'reload'].includes(act)) {
        activeError = '服务控制提议缺少有效动作 (action: start|stop|restart|reload)，无法发起审查';
        return;
      }
    }

    if (!targetHostId) {
      activeError = '未指定目标主机，无法发起审查';
      return;
    }

    try {
      const evalRes = await evaluateOperationProposal({
        hostId: targetHostId,
        sessionId: targetSessionId,
        capabilityType: op.capabilityType,
        target: op.target.trim(),
        action: op.action,
        summary: op.summary || '操作提议审查',
      });

      const typedOp: ProposedOperation = {
        ...op,
        proposalId: evalRes.proposalId,
        digest: evalRes.digest,
        hostId: evalRes.hostId,
        sessionId: evalRes.sessionId,
        command: evalRes.command,
        capability: evalRes.capability,
        risk: evalRes.riskLevel,
        expiresAtUtc: evalRes.expiresAtUtc,
      };

      onReviewOperation?.(typedOp);
    } catch (err) {
      activeError = `提议生成失败: ${err instanceof Error ? err.message : String(err)}`;
    }
  }

  /**
   * Parent entry point for handing the assistant a prompt.
   *
   * The prompt is queued until the panel's conversation and history have loaded,
   * then dispatched by the effect above. Dispatching immediately could be
   * overwritten by the in-flight history load, and the user would see their
   * message disappear — the very silent failure this guards against.
   */
  export function sendPrompt(text: string) {
    const trimmed = text.trim();
    if (!trimmed) return;
    if (!conversationReady) {
      deferredPrompt = trimmed;
      return;
    }
    inputMessage = trimmed;
    void handleSend();
  }
</script>

<aside class="ai-panel" aria-label="AI 排障助手">
  <!-- Header -->
  <div class="panel-header">
    <div class="header-title">
      <svg class="sparkle" viewBox="0 0 24 24" width="16" height="16" fill="currentColor">
        <path d="M12 2l2.4 7.2L22 12l-7.6 2.8L12 22l-2.4-7.2L2 12l7.6-2.8z" />
      </svg>
      <span>AI 助手</span>
    </div>

    <div class="header-actions">
      <div
        class="model-status"
        title="当前 AI 模型；请从左下角设置中修改"
        data-testid="provider-status"
      >
        <span>{activeProvider.name} · {activeProvider.model}</span>
      </div>
      <button
        class="icon-btn"
        title="新建会话"
        aria-label="新建会话"
        onclick={handleNewConversation}
        data-testid="btn-new-conversation"
      >
        <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2">
          <line x1="12" y1="5" x2="12" y2="19" />
          <line x1="5" y1="12" x2="19" y2="12" />
        </svg>
      </button>
      <button
        class="icon-btn"
        title="清空当前会话（不可恢复）"
        aria-label="清空当前会话"
        onclick={handleClearChat}
        data-testid="btn-clear-conversation"
      >
        <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2">
          <polyline points="3 6 5 6 21 6" />
          <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" />
        </svg>
      </button>
      <button
        class="icon-btn"
        title="删除当前会话（不可恢复）"
        aria-label="删除当前会话"
        onclick={handleDeleteConversation}
        data-testid="btn-delete-conversation"
      >
        <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2">
          <circle cx="12" cy="12" r="9" />
          <line x1="9" y1="9" x2="15" y2="15" />
          <line x1="15" y1="9" x2="9" y2="15" />
        </svg>
      </button>
      <button class="icon-btn" title="隐藏 AI 助手" aria-label="隐藏 AI 助手" onclick={onCollapse} data-testid="btn-collapse-ai">
        <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2">
          <polyline points="9 18 15 12 9 6" />
        </svg>
      </button>
    </div>
  </div>

  <!-- Conversation selector: history is scoped to the selected host. -->
  <div class="conversation-bar">
    {#if conversationError}
      <span class="conversation-error" role="alert" data-testid="conversation-error">
        {conversationError}
      </span>
    {:else if conversations.length === 0}
      <span class="conversation-empty">尚无会话</span>
    {:else}
      <select
        class="conversation-select"
        aria-label="选择会话"
        data-testid="select-conversation"
        value={activeConversationId ?? ''}
        onchange={(e) => (activeConversationId = (e.currentTarget as HTMLSelectElement).value)}
      >
        {#each conversations as conversation (conversation.id)}
          <option value={conversation.id}>
            {conversation.title}（{conversation.messageCount} 条）
          </option>
        {/each}
      </select>
    {/if}
  </div>

  <!-- Context Tags Bar -->
  <div class="context-bar">
    <span class="context-label">上下文:</span>
    <span class="context-tag">{activeHost?.name ?? '纯对话模式'}</span>
    {#if includeTerminal}
      <span class="context-tag">
        终端输出
        <button class="tag-x" onclick={() => (includeTerminal = false)} aria-label="移除终端上下文">&times;</button>
      </span>
    {/if}
    {#if activeHost?.isDemo === true && includeLogs}
      <span class="context-tag">
        Nginx 日志
        <button class="tag-x" onclick={() => (includeLogs = false)} aria-label="移除日志上下文">&times;</button>
      </span>
    {/if}
    <button class="manage-context-btn" onclick={openContextModal} data-testid="btn-manage-context">管理上下文</button>
  </div>

  <!-- Message Stream -->
  <div class="messages-container" role="region" aria-label="排障对话记录" aria-live="polite">
    {#each localMessages as msg (msg.id)}
      {#if msg.role === 'user'}
        <div class="msg-bubble user-bubble">
          <p>{msg.content}</p>
        </div>
      {:else}
        <div class="msg-card assistant-card">
          <div class="card-title-row">
            <div class="card-icon">
              <svg viewBox="0 0 24 24" width="14" height="14" fill="currentColor">
                <path d="M12 2l2.4 7.2L22 12l-7.6 2.8L12 22l-2.4-7.2L2 12l7.6-2.8z" />
              </svg>
            </div>
            <div class="card-summary">
              <span class="status-heading">诊断分析</span>
              <p class="status-desc">{msg.content}</p>
            </div>
          </div>

          {#if msg.checklist && msg.checklist.length > 0}
            <div class="checklist">
              {#each msg.checklist as item}
                <div class="check-item" class:done={item.completed}>
                  <span class="check-icon">{item.completed ? '✓' : '○'}</span>
                  <span>{item.text}</span>
                </div>
              {/each}
            </div>
          {/if}

          {#if msg.evidence && msg.evidence.length > 0}
            <div class="evidence-box">
              <span class="evidence-title">判断依据与证据</span>
              {#each msg.evidence as ev}
                <div class="evidence-line">{ev}</div>
              {/each}
            </div>
          {/if}

          {#if msg.proposedOperation}
            {@const op = msg.proposedOperation}
            <div class="proposed-operation-box" data-testid="proposed-operation-card">
              <div class="op-header">
                <span class="op-label">建议操作 · {op.hostId} ({op.capability ?? 'service:control'})</span>
                <span class="confirm-badge">需人工审查</span>
              </div>

              <div class="code-box">
                <code class="cmd-text">{op.command}</code>
                <button
                  class="copy-btn"
                  title="复制命令"
                  onclick={() => handleCopy(op.command)}
                  aria-label="复制操作命令"
                >
                  {#if copyFeedback}
                    <span class="copied-text">已复制</span>
                  {:else}
                    <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2">
                      <rect x="9" y="9" width="13" height="13" rx="2" ry="2" />
                      <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
                    </svg>
                  {/if}
                </button>
              </div>

              <p class="op-desc">{op.summary}</p>

              <div class="op-actions">
                <button
                  class="btn-review"
                  onclick={() => handleReviewClick(op)}
                  data-testid="btn-ai-review"
                >
                  安全审查
                </button>
                <button
                  class="btn-copy-only"
                  onclick={() => handleCopy(op.command)}
                >
                  仅复制
                </button>
              </div>
            </div>
          {/if}
        </div>
      {/if}
    {/each}

    {#if isSending}
      <div class="assistant-card loading">
        <div class="loading-dots">
          <span>AI 诊断分析中</span>
          <span class="dot-spin">...</span>
        </div>
      </div>
    {/if}
  </div>

  <!-- Input and Footer -->
  <div class="panel-footer">
    {#if activeError}
      <div class="error-banner" role="alert" data-testid="ai-error-banner">
        <div class="error-left">
          <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2">
            <circle cx="12" cy="12" r="10" />
            <line x1="12" y1="8" x2="12" y2="12" />
            <line x1="12" y1="16" x2="12.01" y2="16" />
          </svg>
          <span class="error-msg">{activeError}</span>
        </div>
        <div class="error-actions">
          <button type="button" class="btn-retry" onclick={handleRetry} data-testid="btn-ai-retry">
            重试
          </button>
          <button type="button" class="btn-dismiss-err" onclick={() => (activeError = null)} aria-label="关闭错误">
            ✕
          </button>
        </div>
      </div>
    {/if}

    <div class="policy-indicator" data-testid="ai-policy-indicator">
      <span class="indicator-dot" class:unverified={!policySummary}></span>
      {#if policySummary}
        <span>{policySummary.mode === 'ConfirmPerOperation' ? '单次确认模式 (ConfirmPerOperation)' : policySummary.mode === 'SuggestOnly' ? '仅建议模式 (SuggestOnly)' : policySummary.mode === 'AutoExecuteReadOnly' ? '只读自动执行模式 (AutoExecuteReadOnly)' : policySummary.mode} · 原生 Broker 防篡改摘要约束</span>
      {:else}
        <span>策略未验证 / 加载中 · 原生 Broker 防篡改摘要约束</span>
      {/if}
    </div>

    <form class="input-wrap" onsubmit={handleSend}>
      <input
        type="text"
        placeholder="向 AI 描述问题 (如「排查 502 错误」或「重启 app」)..."
        bind:value={inputMessage}
        disabled={isSending}
        aria-label="向 AI 助手提问"
        data-testid="input-ai-chat"
      />

      {#if isSending}
        <button
          type="button"
          class="stop-btn"
          title="停止生成"
          aria-label="停止生成"
          onclick={handleStop}
          data-testid="btn-ai-stop"
        >
          <svg viewBox="0 0 24 24" width="12" height="12" fill="currentColor">
            <rect x="5" y="5" width="14" height="14" rx="2" />
          </svg>
          <span>停止</span>
        </button>
      {:else}
        <button type="submit" class="send-btn" title="发送提问" aria-label="发送提问" disabled={isSending}>
          <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2">
            <line x1="22" y1="2" x2="11" y2="13" />
            <polygon points="22 2 15 22 11 13 2 9 22 2" />
          </svg>
        </button>
      {/if}
    </form>

    <div class="disclaimer">
      <span>AI 输出属于不受信任数据 · 执行动作需通过安全审查单次人工确认</span>
    </div>
  </div>
</aside>

<!-- Context Management & Redaction Preview Modal -->
{#if isContextModalOpen}
  <div class="modal-overlay" role="presentation">
    <div class="modal-box">
      <div class="modal-header">
        <h3>上下文管理与敏感数据脱敏预览</h3>
        <button class="close-btn" onclick={() => (isContextModalOpen = false)}>✕</button>
      </div>

      <div class="modal-body">
        <p class="modal-intro">
          Shellaxon 在将上下文输出发送至 AI 助手前，会自动通过本地 Rust 安全域进行敏感凭据脱敏，擦除密码、私钥与 Token。
        </p>

        <div class="context-toggles">
          <label class="toggle-item">
            <input
              type="checkbox"
              checked={includeTerminal}
              onchange={(e) => setIncludeTerminal((e.currentTarget as HTMLInputElement).checked)}
            />
            <span>包含当前终端活动历史</span>
          </label>

          <label class="toggle-item">
            <input
              type="checkbox"
              checked={includeLogs}
              onchange={(e) => setIncludeLogs((e.currentTarget as HTMLInputElement).checked)}
            />
            <span>包含系统错误日志流 (/var/log/nginx/error.log)</span>
          </label>
        </div>

        {#if isPreviewingContext}
          <div class="loading-state">正在生成脱敏安全预览...</div>
        {:else if contextPreviewError}
          <div class="loading-state" data-testid="context-preview-error">{contextPreviewError}</div>
        {:else if aiContextPreview}
          <div class="preview-box" data-testid="context-preview">
            <span class="preview-title">
              本次将实际发送的内容（脱敏后 {aiContextPreview.totalCleanBytes} 字节，
              终端 {aiContextPreview.terminalLineCount} 行
              {#if aiContextPreview.terminalTruncated}· 已按上限截断{/if}）:
            </span>
            <pre><code>{aiContextPreview.redactedText}</code></pre>
            <div class="pattern-types">
              {#if aiContextPreview.redactedSecretCount > 0}
                <span class="redact-tag">
                  已脱敏 {aiContextPreview.redactedSecretCount} 处敏感内容
                </span>
              {:else}
                <span class="redact-tag">未检测到敏感内容</span>
              {/if}
              {#each aiContextPreview.excludedContext as item}
                <span class="redact-tag">未包含: {item}</span>
              {/each}
            </div>
          </div>
        {/if}
      </div>

      <div class="modal-footer">
        <button class="btn-primary" onclick={() => (isContextModalOpen = false)}>确定</button>
      </div>
    </div>
  </div>
{/if}

<style>
  .ai-panel {
    width: 380px;
    background: var(--bg-panel);
    border-left: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    flex-shrink: 0;
  }

  .panel-header {
    height: 42px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 12px;
    border-bottom: 1px solid var(--border-subtle);
  }

  .header-title {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 13px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .sparkle {
    color: var(--accent-purple);
  }

  .header-actions {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .model-status {
    display: flex;
    align-items: center;
    gap: 4px;
    padding: 3px 8px;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    font-size: 11px;
    font-family: inherit;
    color: var(--text-secondary);
    max-width: 155px;
  }

  .model-status span {
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .icon-btn {
    width: 24px;
    height: 24px;
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--text-muted);
    border-radius: var(--radius-sm);
  }

  .icon-btn:hover {
    background: var(--bg-surface-hover);
    color: var(--text-primary);
  }

  .context-bar {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 6px 12px;
    border-bottom: 1px solid var(--border-subtle);
    font-size: 11px;
    overflow-x: auto;
  }

  .conversation-bar {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 4px 12px 6px;
    border-bottom: 1px solid var(--border-subtle);
    font-size: 11px;
  }

  .conversation-select {
    flex: 1;
    min-width: 0;
    padding: 2px 4px;
    font-size: 11px;
    color: var(--text-secondary);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
  }

  .conversation-empty {
    color: var(--text-muted);
  }

  .conversation-error {
    color: var(--danger-text, #f09595);
  }

  .context-label {
    color: var(--text-muted);
    white-space: nowrap;
  }

  .context-tag {
    display: flex;
    align-items: center;
    gap: 4px;
    padding: 1px 6px;
    background: var(--bg-surface-elevated);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    color: var(--text-secondary);
    white-space: nowrap;
    font-family: var(--font-mono);
  }

  .tag-x {
    color: var(--text-muted);
    cursor: pointer;
    background: none;
    border: none;
    padding: 0;
  }

  .manage-context-btn {
    color: var(--accent-teal);
    font-size: 11px;
    white-space: nowrap;
    margin-left: auto;
    padding: 0;
    background: none;
    border: none;
    cursor: pointer;
  }

  .messages-container {
    flex: 1;
    overflow-y: auto;
    padding: 12px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .user-bubble {
    align-self: flex-end;
    background: #1e3a5f;
    color: #e2e8f0;
    padding: 8px 12px;
    border-radius: var(--radius-md) var(--radius-md) 0 var(--radius-md);
    max-width: 85%;
    font-size: 12px;
  }

  .assistant-card {
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-lg);
    padding: 12px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .card-title-row {
    display: flex;
    gap: 8px;
  }

  .card-icon {
    color: var(--accent-purple);
    margin-top: 2px;
  }

  .status-heading {
    font-weight: 600;
    font-size: 13px;
    color: var(--text-primary);
  }

  .status-desc {
    font-size: 12px;
    color: var(--text-secondary);
    margin-top: 2px;
    line-height: 1.4;
    white-space: pre-wrap;
  }

  .checklist {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding-left: 20px;
  }

  .check-item {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 11px;
    color: var(--text-muted);
  }

  .check-item.done {
    color: var(--text-secondary);
  }

  .check-icon {
    color: var(--accent-teal);
    font-weight: bold;
  }

  .evidence-box {
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    padding: 8px;
    font-family: var(--font-mono);
    font-size: 11px;
  }

  .evidence-title {
    color: var(--text-muted);
    display: block;
    margin-bottom: 4px;
    font-family: var(--font-sans);
  }

  .evidence-line {
    color: var(--text-secondary);
  }

  .proposed-operation-box {
    background: var(--bg-input);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-md);
    padding: 10px;
  }

  .op-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 6px;
  }

  .op-label {
    font-size: 11px;
    color: var(--text-secondary);
  }

  .confirm-badge {
    font-size: 10px;
    padding: 1px 6px;
    background: rgba(245, 158, 11, 0.15);
    color: var(--status-amber);
    border-radius: var(--radius-sm);
    border: 1px solid rgba(245, 158, 11, 0.3);
  }

  .code-box {
    display: flex;
    align-items: center;
    justify-content: space-between;
    background: #090d13;
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    padding: 6px 8px;
  }

  .cmd-text {
    font-family: var(--font-mono);
    font-size: 12px;
    color: var(--accent-teal);
  }

  .copy-btn {
    color: var(--text-muted);
    padding: 2px;
  }

  .copy-btn:hover {
    color: var(--text-primary);
  }

  .copied-text {
    font-size: 10px;
    color: var(--accent-teal);
  }

  .op-desc {
    font-size: 11px;
    color: var(--text-muted);
    margin: 6px 0 10px;
  }

  .op-actions {
    display: flex;
    gap: 8px;
  }

  .btn-review {
    flex: 1;
    padding: 6px 0;
    background: var(--accent-purple);
    color: #fff;
    font-weight: 600;
    font-size: 12px;
    border-radius: var(--radius-sm);
    text-align: center;
  }

  .btn-review:hover {
    background: var(--accent-purple-hover);
  }

  .btn-copy-only {
    flex: 1;
    padding: 6px 0;
    background: var(--bg-surface-elevated);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    font-size: 12px;
    border-radius: var(--radius-sm);
    text-align: center;
  }

  .btn-copy-only:hover {
    background: var(--bg-surface-hover);
    color: var(--text-primary);
  }

  .panel-footer {
    padding: 10px 12px;
    border-top: 1px solid var(--border-subtle);
    background: var(--bg-sidebar);
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .policy-indicator {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 11px;
    color: var(--accent-teal);
  }

  .indicator-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--accent-teal);
  }

  .input-wrap {
    display: flex;
    align-items: center;
    gap: 6px;
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    padding: 4px 8px;
  }

  .input-wrap input {
    flex: 1;
    border: none;
    background: transparent;
    font-size: 12px;
    color: var(--text-primary);
  }

  .input-wrap input:focus {
    outline: none;
  }

  .send-btn {
    width: 22px;
    height: 22px;
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--accent-teal);
  }

  .disclaimer {
    text-align: center;
    font-size: 10px;
    color: var(--text-muted);
  }

  /* Modal */
  .modal-overlay {
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.7);
    display: flex;
    align-items: center;
    justify-content: center;
    z-index: 1500;
  }

  .modal-box {
    width: 500px;
    max-width: 90vw;
    background: var(--bg-surface);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-lg);
    box-shadow: 0 20px 40px rgba(0, 0, 0, 0.5);
    overflow: hidden;
  }

  .modal-header {
    height: 40px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 16px;
    background: var(--bg-panel);
    border-bottom: 1px solid var(--border-subtle);
  }

  .modal-header h3 {
    font-size: 13px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .modal-body {
    padding: 16px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .modal-intro {
    font-size: 12px;
    color: var(--text-muted);
    line-height: 1.4;
  }

  .context-toggles {
    display: flex;
    flex-direction: column;
    gap: 8px;
    background: var(--bg-input);
    padding: 10px;
    border-radius: var(--radius-md);
  }

  .toggle-item {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 12px;
    color: var(--text-secondary);
    cursor: pointer;
  }

  .preview-box {
    background: #090d13;
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    padding: 10px;
  }

  .preview-title {
    font-size: 11px;
    color: var(--text-muted);
    display: block;
    margin-bottom: 6px;
  }

  .preview-box pre {
    font-family: var(--font-mono);
    font-size: 11px;
    color: var(--accent-teal);
    margin: 0;
    white-space: pre-wrap;
  }

  .pattern-types {
    display: flex;
    gap: 4px;
    margin-top: 8px;
  }

  .redact-tag {
    font-size: 9px;
    padding: 1px 5px;
    background: rgba(239, 68, 68, 0.2);
    color: var(--status-red);
    border-radius: 2px;
  }

  .modal-footer {
    height: 44px;
    display: flex;
    align-items: center;
    justify-content: flex-end;
    padding: 0 16px;
    background: var(--bg-panel);
    border-top: 1px solid var(--border-subtle);
  }

  .btn-primary {
    padding: 5px 14px;
    background: var(--accent-teal);
    color: #000;
    font-weight: 600;
    font-size: 11px;
    border-radius: var(--radius-sm);
  }

  .stop-btn {
    display: flex;
    align-items: center;
    gap: 4px;
    padding: 3px 8px;
    background: rgba(239, 68, 68, 0.2);
    color: var(--status-red);
    border: 1px solid rgba(239, 68, 68, 0.4);
    border-radius: var(--radius-sm);
    font-size: 11px;
    cursor: pointer;
  }

  .stop-btn:hover {
    background: rgba(239, 68, 68, 0.3);
  }

  .error-banner {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 6px 10px;
    background: rgba(239, 68, 68, 0.15);
    border: 1px solid rgba(239, 68, 68, 0.3);
    border-radius: var(--radius-sm);
    font-size: 11px;
    color: var(--status-red);
    margin-bottom: 6px;
  }

  .error-left {
    display: flex;
    align-items: center;
    gap: 6px;
    overflow: hidden;
  }

  .error-msg {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .error-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  .btn-retry {
    padding: 2px 8px;
    background: rgba(239, 68, 68, 0.25);
    color: #fff;
    border: 1px solid rgba(239, 68, 68, 0.5);
    border-radius: var(--radius-sm);
    font-size: 11px;
    cursor: pointer;
  }

  .btn-retry:hover {
    background: rgba(239, 68, 68, 0.4);
  }

  .btn-dismiss-err {
    background: none;
    border: none;
    color: var(--text-muted);
    font-size: 12px;
    cursor: pointer;
    padding: 0 2px;
  }

  .btn-dismiss-err:hover {
    color: var(--text-primary);
  }

  @media (max-width: 1400px) {
    .ai-panel { width: 330px; }
  }

  @media (max-width: 1150px) {
    .ai-panel { width: 300px; }
  }
</style>
