<script lang="ts">
  import { onMount, onDestroy, untrack } from 'svelte';
  import type {
    AiChatMessage,
    HostItem,
    ProposedOperation,
    AiProviderConfig,
    AppSettings,
    AiTokenEvent,
    AiStateEvent,
    SessionInfo,
    RemoteLogContextAttachment,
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
  import {
    type AiConfigMutationEvent,
    type InflightConfigSnapshot,
    resolveEffectiveAiProvider,
    captureEffectiveConfigSnapshot,
    hasEffectiveConfigChanged,
  } from '../services/aiConfigSync';

  interface Props {
    messages?: AiChatMessage[];
    activeHost?: HostItem | null;
    activeSession?: SessionInfo | null;
    lastConfigMutation?: AiConfigMutationEvent | null;
    onReviewOperation?: (operation: ProposedOperation) => void;
    onCollapse?: () => void;
    width?: number;
  }

  let {
    messages = [],
    activeHost = null,
    activeSession = null,
    lastConfigMutation = null,
    onReviewOperation,
    onCollapse,
    width = undefined,
  }: Props = $props();

  let inputMessage = $state('');
  let copyFeedback = $state(false);
  let isSending = $state(false);
  let localMessages = $state<AiChatMessage[]>([]);
  let activeError = $state<string | null>(null);
  let lastPrompt = $state('');
  let activeRequestId = $state<string | null>(null);
  interface InflightRequestInfo {
    requestId: string;
    hostId: string;
    conversationId: string | null;
    sessionId: string | null;
    sessionGeneration: number | null;
    configSnapshot: InflightConfigSnapshot | null;
  }
  let activeRequestInfo = $state<InflightRequestInfo | null>(null);
  let hostSwitchEpoch = 0;
  let messageLoadEpoch = 0;
  let requestInvalidationEpoch = 0;
  let isDestroyed = false;
  let policySummary = $state<SecurityPolicySummary | null>(null);

  // Configuration refresh and epoch tracking
  let configReloadEpoch = 0;
  let isConfigRefreshing = $state(false);
  let isConfigStale = $state(false);
  let pendingExplicitRefresh = false;
  let configRefreshError = $state<string | null>(null);
  let processedMutationRevision = 0;

  // Safe tracking of credential revisions per provider id:
  // Maps providerId -> monotonic revision number.
  // Contains NO secret values, keys, or hashes.
  const providerCredentialRevisions = new Map<string, number>();

  function getProviderCredentialRevision(providerId: string): number {
    return providerCredentialRevisions.get(providerId) ?? 0;
  }

  function bumpProviderCredentialRevision(providerId: string): number {
    const next = (providerCredentialRevisions.get(providerId) ?? 0) + 1;
    providerCredentialRevisions.set(providerId, next);
    return next;
  }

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

  // Provider resolution using authoritative backend rules
  let providers = $state<AiProviderConfig[]>([]);
  let appSettings = $state<AppSettings | null>(null);
  let activeProvider = $derived.by(() => {
    const effective = resolveEffectiveAiProvider(providers, appSettings);
    if (effective) {
      const modelVal = effective.model?.trim();
      return {
        id: effective.id,
        name: effective.name || 'AI 助手',
        model: modelVal ? modelVal : 'default',
        raw: effective,
      };
    }
    return {
      id: '',
      name: 'AI 助手',
      model: 'default',
      raw: null,
    };
  });

  // Context management state
  let includeTerminal = $state(true);
  let includeLogs = $state(true);
  let isContextModalOpen = $state(false);
  let aiContextPreview = $state<AiContextPreview | null>(null);
  let contextPreviewError = $state<string | null>(null);
  let isPreviewingContext = $state(false);
  let contextPreviewEpoch = 0;
  let stagedLogContext = $state<RemoteLogContextAttachment | null>(null);
  let logSelectionRevision = $state(0);
  let draftRevision = $state(0);
  let logApprovalConfirmed = $state(false);
  let logApprovalToken = $state<string | null>(null);
  let logApprovalSnapshotId = $state<string | null>(null);

  function formatTime(timestampUtc?: number | null): string {
    if (!timestampUtc) return '';
    const ms = timestampUtc < 1e11 ? timestampUtc * 1000 : timestampUtc;
    const d = new Date(ms);
    return d.toTimeString().split(' ')[0] || '';
  }

  interface ConfirmedApprovalState {
    token: string;
    snapshotId: string;
    prompt: string;
    hostId: string;
    sessionId: string;
    generation: number;
    includeTerminal: boolean;
    conversationId: string | null;
    providerId: string;
    providerConfigFingerprint: string;
    configSnapshot: InflightConfigSnapshot | null;
    credentialRevision: number;
    expiresAtUtc: number;
    previewEpoch?: number;
  }
  let confirmedApprovalState = $state<ConfirmedApprovalState | null>(null);
  let previewDispatchedConfig = $state<InflightConfigSnapshot | null>(null);
  let previewDispatchedCredRev = $state(0);
  let previewDispatchedLogSelRev = $state(0);
  let nowEpochSeconds = $state(Math.floor(Date.now() / 1000));
  let expiryTimer: ReturnType<typeof setInterval> | null = null;

  function revokeApproval() {
    confirmedApprovalState = null;
    logApprovalConfirmed = false;
    logApprovalToken = null;
    logApprovalSnapshotId = null;
  }

  let isLogApprovedAndConfirmed = $derived.by(() => {
    if (!stagedLogContext || !confirmedApprovalState) return false;
    if (!logApprovalConfirmed || !logApprovalToken) return false;
    if (confirmedApprovalState.token !== logApprovalToken) return false;
    const nowSec = nowEpochSeconds;
    if (stagedLogContext.expiresAtUtc != null && stagedLogContext.expiresAtUtc <= nowSec) return false;
    if (confirmedApprovalState.expiresAtUtc <= nowSec) return false;
    if (confirmedApprovalState.snapshotId !== stagedLogContext.snapshotId) return false;
    if (confirmedApprovalState.prompt !== inputMessage.trim()) return false;
    if (confirmedApprovalState.hostId !== (activeHost?.id ?? '')) return false;
    if (confirmedApprovalState.sessionId !== (activeSession?.sessionId ?? '')) return false;
    if (confirmedApprovalState.generation !== (activeSession?.generation ?? 0)) return false;
    if (confirmedApprovalState.includeTerminal !== includeTerminal) return false;
    if (confirmedApprovalState.conversationId !== activeConversationId) return false;
    if (confirmedApprovalState.providerId !== activeProvider.id) return false;
    if (!activeSession || activeSession.status !== 'connected') return false;
    if (activeHost?.isDemo || activeSession?.isDemo) return false;
    if (confirmedApprovalState.configSnapshot) {
      const curEffective = resolveEffectiveAiProvider(providers, appSettings);
      const credRev = curEffective ? getProviderCredentialRevision(curEffective.id) : 0;
      if (hasEffectiveConfigChanged(confirmedApprovalState.configSnapshot, curEffective, credRev)) {
        return false;
      }
    }
    return true;
  });

  function getConnectedSession(): SessionInfo | null {
    if (!activeHost || !activeSession || activeSession.hostId !== activeHost.id ||
        activeSession.status !== 'connected' || !Number.isSafeInteger(activeSession.generation) ||
        activeSession.generation <= 0 ||
        activeSession.isDemo !== Boolean(activeHost.isDemo)) return null;
    return activeSession;
  }
  let connectedSession = $derived(getConnectedSession());

  // Sequence tracking per request
  const requestSeqs = new Map<string, number>();

  let unlistenToken: (() => void) | null = null;
  let unlistenState: (() => void) | null = null;

  async function performAiConfigurationLoad(isExplicitRefresh: boolean): Promise<void> {
    const thisEpoch = ++configReloadEpoch;
    if (isExplicitRefresh) {
      isConfigRefreshing = true;
      pendingExplicitRefresh = true;
    }
    configRefreshError = null;

    try {
      const [loadedProviders, loadedSettings] = await Promise.all([
        listAiProviders(),
        getAppSettings(),
      ]);

      let loadedPolicy: SecurityPolicySummary | null = null;
      try {
        loadedPolicy = await getSecurityPolicySummary();
      } catch {
        // Native security policy unavailable in browser preview; leave unverified
        loadedPolicy = null;
      }

      if (isDestroyed || thisEpoch !== configReloadEpoch) {
        return;
      }

      // If an explicit refresh, check whether the in-flight request configuration was invalidated
      if ((isExplicitRefresh || pendingExplicitRefresh) && activeRequestInfo) {
        if (!activeRequestInfo.configSnapshot) {
          cancelActiveRequest(true, 'AI 服务配置已更新，已中止当前生成。');
        } else {
          const nextEffective = resolveEffectiveAiProvider(loadedProviders, loadedSettings);
          const credRev = nextEffective ? getProviderCredentialRevision(nextEffective.id) : 0;
          const changed = hasEffectiveConfigChanged(
            activeRequestInfo.configSnapshot,
            nextEffective,
            credRev
          );

          if (changed) {
            cancelActiveRequest(true, 'AI 服务配置已更新，已中止当前生成。');
          }
        }
      }

      // Atomically apply reloaded state
      providers = loadedProviders;
      appSettings = loadedSettings;
      policySummary = loadedPolicy;
      configRefreshError = null;
      isConfigStale = false;
      pendingExplicitRefresh = false;

      // Invalidate confirmed log approval if effective config mutated
      if (confirmedApprovalState?.configSnapshot) {
        const nextEffective = resolveEffectiveAiProvider(loadedProviders, loadedSettings);
        const credRev = nextEffective ? getProviderCredentialRevision(nextEffective.id) : 0;
        if (hasEffectiveConfigChanged(confirmedApprovalState.configSnapshot, nextEffective, credRev)) {
          revokeApproval();
        }
      }
    } catch (err) {
      if (isDestroyed || thisEpoch !== configReloadEpoch) {
        return;
      }
      if (isExplicitRefresh || pendingExplicitRefresh) {
        isConfigStale = true;
        configRefreshError = err instanceof Error ? err.message : String(err);
      }
      pendingExplicitRefresh = false;
    } finally {
      if (!isDestroyed && thisEpoch === configReloadEpoch) {
        isConfigRefreshing = false;
      }
    }
  }

  export async function reloadAiConfiguration(mutation?: AiConfigMutationEvent | null): Promise<void> {
    isConfigStale = true;
    if (mutation?.credentialUpdated && mutation.providerId) {
      bumpProviderCredentialRevision(mutation.providerId);
    }

    if (confirmedApprovalState?.configSnapshot) {
      const activeProvId = confirmedApprovalState.configSnapshot.providerId;
      const isCredentialUpdate = Boolean(mutation?.credentialUpdated && mutation?.providerId === activeProvId);
      const isProviderDeletion = mutation?.type === 'provider_deleted' && mutation?.providerId === activeProvId;
      if (isCredentialUpdate || isProviderDeletion) {
        revokeApproval();
      }
    }

    if (previewDispatchedConfig) {
      const activeProvId = previewDispatchedConfig.providerId;
      const isCredentialUpdate = Boolean(mutation?.credentialUpdated && mutation?.providerId === activeProvId);
      const isProviderDeletion = mutation?.type === 'provider_deleted' && mutation?.providerId === activeProvId;
      if (isCredentialUpdate || isProviderDeletion) {
        contextPreviewEpoch++;
        aiContextPreview = null;
        previewDispatchedConfig = null;
        revokeApproval();
      }
    }

    if (activeRequestInfo) {
      if (!activeRequestInfo.configSnapshot) {
        // Dispatched before initial provider configuration resolved:
        // Configuration is unknown, handle conservatively with visible feedback immediately.
        cancelActiveRequest(true, 'AI 服务配置已更新，已中止当前生成。');
      } else if (mutation) {
        const activeProvId = activeRequestInfo.configSnapshot.providerId;
        const isCredentialUpdate = Boolean(mutation.credentialUpdated && mutation.providerId === activeProvId);
        const isProviderDeletion = mutation.type === 'provider_deleted' && mutation.providerId === activeProvId;
        if (isCredentialUpdate || isProviderDeletion) {
          // Known active credential or provider removal invalidation immediately
          cancelActiveRequest(true, 'AI 服务配置已更新，已中止当前生成。');
        }
      }
    }

    await performAiConfigurationLoad(true);

    const reloadedEffective = resolveEffectiveAiProvider(providers, appSettings);
    const reloadedCredRev = reloadedEffective ? getProviderCredentialRevision(reloadedEffective.id) : 0;
    if (confirmedApprovalState?.configSnapshot) {
      if (!reloadedEffective || hasEffectiveConfigChanged(confirmedApprovalState.configSnapshot, reloadedEffective, reloadedCredRev)) {
        revokeApproval();
      }
    }
    if (previewDispatchedConfig) {
      if (!reloadedEffective || hasEffectiveConfigChanged(previewDispatchedConfig, reloadedEffective, reloadedCredRev)) {
        contextPreviewEpoch++;
        aiContextPreview = null;
        previewDispatchedConfig = null;
        revokeApproval();
        if (isContextModalOpen && stagedLogContext) {
          void refreshAiContextPreview();
        }
      }
    }
  }

  async function retryReloadConfig(): Promise<void> {
    await performAiConfigurationLoad(true);
  }

  export async function notifyConfigMutation(mutation: AiConfigMutationEvent): Promise<void> {
    if (isDestroyed) return;
    if (mutation.revision <= processedMutationRevision) return;
    processedMutationRevision = mutation.revision;
    await reloadAiConfiguration(mutation);
  }

  let initialLoadStarted = false;

  $effect(() => {
    const mutation = lastConfigMutation;
    if (mutation && mutation.revision > processedMutationRevision) {
      untrack(() => {
        initialLoadStarted = true;
        processedMutationRevision = mutation.revision;
        void reloadAiConfiguration(mutation);
      });
    }
  });

  async function attachStreamingListeners() {
    try {
      const stopToken = await listenAiToken(handleAiToken);
      if (isDestroyed) { stopToken(); return; }
      unlistenToken = stopToken;
      const stopState = await listenAiState(handleAiState);
      if (isDestroyed) { stopState(); return; }
      unlistenState = stopState;
    } catch (e) {
      if (!isDestroyed) console.error('Failed to attach AI streaming event listeners', e);
    }
  }

  onMount(() => {
    // Streaming subscriptions must not wait for slower settings/provider reads.
    void attachStreamingListeners();

    // Avoid racing initial mount load with pending lastConfigMutation
    if (!initialLoadStarted && !lastConfigMutation) {
      initialLoadStarted = true;
      void performAiConfigurationLoad(false);
    }

    expiryTimer = setInterval(() => {
      nowEpochSeconds = Math.floor(Date.now() / 1000);
    }, 1000);
  });

  onDestroy(() => {
    isDestroyed = true;
    configReloadEpoch++;
    hostSwitchEpoch++;
    messageLoadEpoch++;
    contextPreviewEpoch++;
    requestInvalidationEpoch++;
    revokeApproval();
    if (expiryTimer) {
      clearInterval(expiryTimer);
      expiryTimer = null;
    }
    cancelActiveRequest();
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
  async function loadConversationsForHost(preferredConversationId?: string) {
    const targetHostId = activeHost?.id ?? '';
    const thisEpoch = ++hostSwitchEpoch;
    conversationError = null;
    try {
      let list = await listAiConversations(targetHostId);
      if (thisEpoch !== hostSwitchEpoch || (activeHost?.id ?? '') !== targetHostId) {
        return;
      }
      if (list.length === 0) {
        await createAiConversation(targetHostId);
        if (thisEpoch !== hostSwitchEpoch || (activeHost?.id ?? '') !== targetHostId) {
          return;
        }
        list = await listAiConversations(targetHostId);
        if (thisEpoch !== hostSwitchEpoch || (activeHost?.id ?? '') !== targetHostId) {
          return;
        }
      }
      conversations = list;
      if (preferredConversationId && list.some((c) => c.id === preferredConversationId)) {
        activeConversationId = preferredConversationId;
      }
      const stillPresent = list.some((c) => c.id === activeConversationId);
      if (!stillPresent) {
        activeConversationId = list[0]?.id ?? null;
      }
      // Nothing to load (the store returned no conversation): the panel is still
      // ready, so a deferred prompt is never stranded forever.
      if (!activeConversationId) conversationReady = true;
    } catch (err) {
      if (thisEpoch !== hostSwitchEpoch || (activeHost?.id ?? '') !== targetHostId) {
        return;
      }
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
    const targetConvId = activeConversationId;
    const targetHostId = activeHost?.id ?? '';
    const thisEpoch = ++messageLoadEpoch;

    if (!targetConvId) {
      localMessages = [];
      return;
    }
    try {
      const conversation = await getAiConversation(targetConvId);
      if (
        thisEpoch !== messageLoadEpoch ||
        activeConversationId !== targetConvId ||
        (activeHost?.id ?? '') !== targetHostId
      ) {
        return;
      }
      localMessages = conversation ? [...conversation.messages] : [];
    } catch (err) {
      if (
        thisEpoch !== messageLoadEpoch ||
        activeConversationId !== targetConvId ||
        (activeHost?.id ?? '') !== targetHostId
      ) {
        return;
      }
      conversationError = err instanceof Error ? err.message : String(err);
      localMessages = [];
    } finally {
      if (
        thisEpoch === messageLoadEpoch &&
        activeConversationId === targetConvId &&
        (activeHost?.id ?? '') === targetHostId
      ) {
        // History is now authoritative for this conversation, so a queued prompt
        // can be dispatched without being overwritten by this load.
        conversationReady = true;
      }
    }
  }

  let previousHostId: string | null = null;
  $effect(() => {
    // Re-run when the host changes.
    const hostId = activeHost?.id ?? '';
    untrack(() => {
      if (previousHostId !== null && previousHostId !== hostId) {
        // Host switched: immediately invalidate/reset old chat view and pending loads
        requestInvalidationEpoch++;
        conversations = [];
        activeConversationId = null;
        localMessages = [];
        conversationError = null;
        activeError = null;
        inputMessage = '';
        lastPrompt = '';
        // Do not replay a queued prompt against an outdated host/conversation
        deferredPrompt = null;
        stagedLogContext = null;
        logSelectionRevision++;
        draftRevision++;
        revokeApproval();
        // Cancel in-flight request on host switch if supported
        if (activeRequestId) {
          const reqToCancel = activeRequestId;
          void cancelAiRequest(reqToCancel).catch(() => {});
          requestSeqs.delete(reqToCancel);
          activeRequestId = null;
          activeRequestInfo = null;
          isSending = false;
        }
      }
      previousHostId = hostId;
      // The new host's conversation and history are not loaded yet: hold back any
      // prompt until they are, so it is never bound to the previous host's chat.
      conversationReady = false;
      void loadConversationsForHost();
    });
  });

  let previousConvId: string | null = null;
  $effect(() => {
    // Re-run when the selected conversation changes.
    const conversationId = activeConversationId;
    untrack(() => {
      if (previousConvId !== null && previousConvId !== conversationId) {
        requestInvalidationEpoch++;
        localMessages = [];
        conversationReady = false;
        activeError = null;
        inputMessage = '';
        lastPrompt = '';
        deferredPrompt = null;
        stagedLogContext = null;
        logSelectionRevision++;
        draftRevision++;
        revokeApproval();
        // Cancel in-flight request if bound to different conversation
        if (activeRequestId && activeRequestInfo && activeRequestInfo.conversationId !== conversationId) {
          const reqToCancel = activeRequestId;
          void cancelAiRequest(reqToCancel).catch(() => {});
          requestSeqs.delete(reqToCancel);
          activeRequestId = null;
          activeRequestInfo = null;
          isSending = false;
        }
      }
      previousConvId = conversationId;
      void loadActiveConversationMessages();
    });
  });

  $effect(() => {
    const sessionId = connectedSession?.sessionId ?? null;
    const generation = connectedSession?.generation ?? null;
    untrack(() => {
      const request = activeRequestInfo;
      // A pure-chat request is deliberately not tied to SSH connectivity.
      if (request?.sessionId &&
          (request.sessionId !== sessionId || request.sessionGeneration !== generation)) {
        cancelActiveRequest(true, 'SSH 会话已断开或重连，请在当前会话重新提问。');
      }
    });
  });

  $effect(() => {
    // Deliver a prompt that arrived before the panel was ready or while configuration
    // was refreshing. Re-runs when the queued prompt, the readiness flag, or the refresh
    // state changes, so the hand-off is deterministic with no polling or `await tick()`.
    const queued = deferredPrompt;
    if (queued === null || !conversationReady || isConfigRefreshing || isConfigStale) return;
    if (stagedLogContext) {
      // Must not auto-dispatch attached logs or overwrite draft
      activeError = '当前已有待审查的日志快照，请先完成审查或移除日志快照后再发送外部提问。';
      deferredPrompt = null;
      return;
    }
    untrack(() => {
      deferredPrompt = null;
      inputMessage = queued;
      void handleSend();
    });
  });

  /** Guards toolbar acknowledgements, including an A -> B -> A switch. */
  function captureConversationView() {
    const hostId = activeHost?.id ?? '';
    const conversationId = activeConversationId;
    const epoch = requestInvalidationEpoch;
    return {
      hostId,
      conversationId,
      isCurrent: () => !isDestroyed && (activeHost?.id ?? '') === hostId &&
        activeConversationId === conversationId && requestInvalidationEpoch === epoch,
    };
  }

  async function handleNewConversation() {
    const view = captureConversationView();
    try {
      const created = await createAiConversation(view.hostId);
      if (!view.isCurrent()) return;
      // Select only through the host-scoped loader, not after its guarded await.
      await loadConversationsForHost(created.id);
    } catch (err) {
      if (view.isCurrent()) {
        conversationError = err instanceof Error ? err.message : String(err);
      }
    }
  }

  /** Deletes the active conversation. Not recoverable. */
  async function handleDeleteConversation() {
    const view = captureConversationView();
    if (!view.conversationId) return;
    try {
      await deleteAiConversation(view.conversationId);
      if (!view.isCurrent()) return;
      activeConversationId = null;
      await loadConversationsForHost();
    } catch (err) {
      if (view.isCurrent()) {
        conversationError = err instanceof Error ? err.message : String(err);
      }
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

  function markRequestInterrupted(requestId: string, reason = '') {
    const notice = reason ? `[已中断生成] ${reason}` : '[已中断生成]';
    const streamId = `msg-stream-${requestId}`;
    const updated = updateMessageById(streamId, (existing) => ({
      ...existing,
      content: existing.content.includes('[已中断生成]')
        ? existing.content
        : existing.content
          ? `${existing.content}\n${notice}`
          : notice,
    }));
    if (!updated) {
      localMessages = [...localMessages, {
        id: streamId,
        role: 'assistant',
        content: notice,
        createdAtUtc: Math.floor(Date.now() / 1000),
      }];
    }
  }

  function requestMatchesCurrentView(request: InflightRequestInfo): boolean {
    if (isDestroyed || (activeHost?.id ?? '') !== request.hostId ||
        activeConversationId !== request.conversationId) return false;
    if (!request.sessionId) return true;
    const session = getConnectedSession();
    return session?.sessionId === request.sessionId && session.generation === request.sessionGeneration;
  }

  function handleAiToken(event: AiTokenEvent) {
    if (!activeRequestInfo || event.requestId !== activeRequestInfo.requestId ||
        !requestMatchesCurrentView(activeRequestInfo)) {
      return;
    }

    if (event.conversationId && activeConversationId && event.conversationId !== activeConversationId) {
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
    if (!activeRequestInfo || event.requestId !== activeRequestInfo.requestId ||
        !requestMatchesCurrentView(activeRequestInfo)) {
      return;
    }

    if (event.conversationId && activeConversationId && event.conversationId !== activeConversationId) return;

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
      activeRequestInfo = null;
      requestSeqs.delete(event.requestId);
    } else if (event.state === 'cancelled') {
      requestInvalidationEpoch++;
      isSending = false;
      markRequestInterrupted(event.requestId);
      activeRequestId = null;
      activeRequestInfo = null;
      requestSeqs.delete(event.requestId);
    } else if (event.state === 'error') {
      isSending = false;
      activeError = event.error || 'AI 诊断请求失败';
      activeRequestId = null;
      activeRequestInfo = null;
      requestSeqs.delete(event.requestId);
    }
  }

  function handleCopy(cmd: string) {
    navigator.clipboard?.writeText(cmd);
    copyFeedback = true;
    setTimeout(() => {
      copyFeedback = false;
    }, 1500);
  }

  function cancelActiveRequest(showNotice = false, reason = '') {
    const request = activeRequestInfo;
    const reqId = activeRequestId;
    if (!reqId || !request || request.requestId !== reqId) return;

    requestInvalidationEpoch++;
    if (showNotice && !isDestroyed && (activeHost?.id ?? '') === request.hostId &&
        activeConversationId === request.conversationId) {
      markRequestInterrupted(reqId, reason);
    }
    // Release the local request before awaiting cancellation. A late response,
    // token or cancel acknowledgement must not affect a newly selected chat.
    isSending = false;
    activeRequestId = null;
    activeRequestInfo = null;
    requestSeqs.delete(reqId);
    // Local invalidation is immediate, even if the native acknowledgement fails.
    void cancelAiRequest(reqId).catch(() => {});
  }

  function handleStop() {
    cancelActiveRequest(true);
  }

  function handleRetry() {
    if (lastPrompt && !isSending) {
      if (stagedLogContext) {
        const nowSec = Math.floor(Date.now() / 1000);
        if (
          (stagedLogContext.expiresAtUtc != null && stagedLogContext.expiresAtUtc <= nowSec) ||
          !isLogApprovedAndConfirmed ||
          !logApprovalToken ||
          (confirmedApprovalState && confirmedApprovalState.expiresAtUtc <= nowSec)
        ) {
          activeError = '包含远端日志快照的提问必须先审查并确认';
          revokeApproval();
          return;
        }
      }
      activeError = null;
      inputMessage = lastPrompt;
      draftRevision++;
      void handleSend();
    }
  }

  async function handleSend(e?: Event) {
    e?.preventDefault();
    if (isDestroyed || !conversationReady) return;
    if (isConfigRefreshing || isConfigStale) {
      const prompt = inputMessage.trim();
      if (prompt) {
        deferredPrompt = prompt;
      }
      return;
    }
    const prompt = inputMessage.trim();
    if (!prompt || isSending) return;

    if (stagedLogContext) {
      const nowSec = Math.floor(Date.now() / 1000);
      if (stagedLogContext.expiresAtUtc != null && stagedLogContext.expiresAtUtc <= nowSec) {
        activeError = '所选日志快照已过期，请重新读取后提问';
        return;
      }
      if (!isLogApprovedAndConfirmed || !logApprovalToken) {
        activeError = '包含远端日志快照的提问必须先审查并确认';
        return;
      }
      if (confirmedApprovalState) {
        if (confirmedApprovalState.expiresAtUtc <= nowSec) {
          activeError = '日志上下文审批已过期，请重新审查并确认';
          revokeApproval();
          return;
        }
        const curEffective = resolveEffectiveAiProvider(providers, appSettings);
        const credRev = curEffective ? getProviderCredentialRevision(curEffective.id) : 0;
        if (
          !curEffective ||
          curEffective.id !== confirmedApprovalState.providerId ||
          (confirmedApprovalState.configSnapshot &&
            hasEffectiveConfigChanged(confirmedApprovalState.configSnapshot, curEffective, credRev))
        ) {
          activeError = 'AI 模型配置已变更，请重新审查并确认日志上下文';
          revokeApproval();
          return;
        }
      }
    }

    activeError = null;
    lastPrompt = prompt;

    const dispatchEpoch = ++requestInvalidationEpoch;
    const dispatchView = captureConversationView();
    const sendLogSelectionRevision = logSelectionRevision;
    const sendDraftRevision = draftRevision;
    const sendingPrompt = prompt;
    const sendingLogContext = stagedLogContext;
    const sendLogSnapshotId = stagedLogContext?.snapshotId ?? null;
    const sendLogApprovalToken = logApprovalToken ?? null;

    // Immediately revoke approval so token cannot be reused/replayed
    revokeApproval();
    inputMessage = '';
    isSending = true;

    const reqId = `req-${Date.now()}-${Math.random().toString(36).substring(2, 7)}`;
    const sendHostId = activeHost?.id ?? '';
    const sendConversationId = activeConversationId;

    const sendSession = getConnectedSession();
    const currentEffective = resolveEffectiveAiProvider(providers, appSettings);
    const configSnapshot = currentEffective
      ? captureEffectiveConfigSnapshot(
          currentEffective,
          getProviderCredentialRevision(currentEffective.id)
        )
      : null;

    const requestInfo: InflightRequestInfo = {
      requestId: reqId,
      hostId: sendHostId,
      conversationId: sendConversationId,
      sessionId: sendSession?.sessionId ?? null,
      sessionGeneration: sendSession?.generation ?? null,
      configSnapshot,
    };
    activeRequestId = reqId;
    activeRequestInfo = requestInfo;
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
      reqSessionId = sendSession?.sessionId;
      reqIncludeTerminal = includeTerminal;
    } else if (activeHost && sendSession && !sendSession.isDemo) {
      reqHostId = activeHost.id;
      reqSessionId = sendSession.sessionId;
      reqIncludeTerminal = includeTerminal;
    } else if (activeHost && !activeHost.isDemo) {
      // Disconnected real host: send selected real host ID for pure chat
      reqHostId = activeHost.id;
      reqSessionId = undefined;
      reqIncludeTerminal = false;
    } else {
      reqHostId = undefined;
      reqSessionId = undefined;
      reqIncludeTerminal = false;
    }

    try {
      const sendParams: Parameters<typeof sendAiChatMessage>[0] = {
        prompt,
        hostId: reqHostId,
        sessionId: reqSessionId,
        includeTerminalBuffer: reqIncludeTerminal,
        includeNginxLog: isDemoHost ? includeLogs : false,
        requestId: reqId,
        conversationId: sendConversationId ?? undefined,
        isDemo: isDemoHost,
      };
      if (sendLogSnapshotId) {
        sendParams.logSnapshotId = sendLogSnapshotId;
        sendParams.logApprovalToken = sendLogApprovalToken;
      }
      const assistantMsg = await sendAiChatMessage(sendParams);

      // On successful dispatch completion:
      if (
        dispatchView.isCurrent() &&
        logSelectionRevision === sendLogSelectionRevision &&
        sendingLogContext &&
        stagedLogContext?.snapshotId === sendingLogContext.snapshotId
      ) {
        stagedLogContext = null;
      }

      if (
        requestInvalidationEpoch === dispatchEpoch &&
        requestMatchesCurrentView(requestInfo)
      ) {
        const streamId = `msg-stream-${reqId}`;
        const updated = updateMessageById(streamId, (existing) => ({
          ...assistantMsg,
          content: assistantMsg.content || existing.content,
        }));
        if (!updated) {
          localMessages = [...localMessages, assistantMsg];
        }
      }
    } catch (err) {
      if (
        requestInvalidationEpoch === dispatchEpoch &&
        requestMatchesCurrentView(requestInfo)
      ) {
        // Restore originating draft and attachment with revoked approval:
        if (draftRevision === sendDraftRevision && inputMessage === '') {
          inputMessage = sendingPrompt;
        }
        if (
          logSelectionRevision === sendLogSelectionRevision &&
          sendingLogContext
        ) {
          stagedLogContext = sendingLogContext;
        }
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
      }
    } finally {
      requestSeqs.delete(reqId);
      if (!isDestroyed && activeRequestId === reqId) {
        isSending = false;
        activeRequestId = null;
        activeRequestInfo = null;
      }
    }
  }

  /**
   * Clears the open conversation's messages.
   *
   * Clears only this host's conversation, and only the active one. Not
   * recoverable — the button is labelled accordingly.
   */
  async function handleClearChat() {
    const view = captureConversationView();
    if (!view.conversationId) return;
    try {
      await clearAiConversation(view.conversationId);
      if (!view.isCurrent()) return;
      localMessages = [];
      await loadConversationsForHost();
    } catch (err) {
      if (view.isCurrent()) {
        conversationError = err instanceof Error ? err.message : String(err);
      }
    }
  }

  function getPreviewSnapshot() {
    const curEffective = resolveEffectiveAiProvider(providers, appSettings);
    const credRev = curEffective ? getProviderCredentialRevision(curEffective.id) : 0;
    const configSnapshot = curEffective ? captureEffectiveConfigSnapshot(curEffective, credRev) : null;
    return {
      open: isContextModalOpen,
      hostId: activeHost?.id ?? '',
      hostIsDemo: Boolean(activeHost?.isDemo),
      sessionId: activeSession?.sessionId ?? '',
      sessionHostId: activeSession?.hostId ?? '',
      generation: activeSession?.generation ?? 0,
      status: activeSession?.status ?? 'disconnected',
      sessionIsDemo: Boolean(activeSession?.isDemo),
      conversationId: activeConversationId,
      prompt: inputMessage.trim(),
      includeTerminalBuffer: includeTerminal,
      logSnapshotId: stagedLogContext?.snapshotId ?? null,
      logSelectionRevision,
      draftRevision,
      providerId: curEffective?.id ?? activeProvider.id ?? '',
      configSnapshot,
      credentialRevision: credRev,
    };
  }

  function previewIsCurrent(snapshot: ReturnType<typeof getPreviewSnapshot>, epoch: number) {
    if (isDestroyed || !isContextModalOpen || epoch !== contextPreviewEpoch) return false;
    if (isConfigRefreshing || isConfigStale) return false;
    if (logSelectionRevision !== snapshot.logSelectionRevision) return false;
    const curEffective = resolveEffectiveAiProvider(providers, appSettings);
    const curCredRev = curEffective ? getProviderCredentialRevision(curEffective.id) : 0;
    if (snapshot.logSnapshotId) {
      if (!snapshot.configSnapshot || !curEffective) return false;
      if (hasEffectiveConfigChanged(snapshot.configSnapshot, curEffective, curCredRev)) return false;
    }
    const current = getPreviewSnapshot();
    return (
      current.hostId === snapshot.hostId &&
      current.sessionId === snapshot.sessionId &&
      current.generation === snapshot.generation &&
      current.status === snapshot.status &&
      current.prompt === snapshot.prompt &&
      current.includeTerminalBuffer === snapshot.includeTerminalBuffer &&
      current.logSnapshotId === snapshot.logSnapshotId &&
      current.conversationId === snapshot.conversationId
    );
  }

  /** Reads a native, redacted snapshot for the current draft and SSH generation. */
  async function refreshAiContextPreview(snapshot = getPreviewSnapshot()) {
    if (isDestroyed || !snapshot.open) return;
    const epoch = ++contextPreviewEpoch;
    revokeApproval();
    isPreviewingContext = true;
    contextPreviewError = null;
    aiContextPreview = null;
    previewDispatchedConfig = snapshot.configSnapshot;
    previewDispatchedCredRev = snapshot.credentialRevision;
    previewDispatchedLogSelRev = snapshot.logSelectionRevision;
    try {
      if (!snapshot.hostId || !snapshot.sessionId) {
        contextPreviewError = '尚未选择主机与会话，无法生成上下文预览。';
        return;
      }
      if (snapshot.hostIsDemo || snapshot.sessionIsDemo) {
        contextPreviewError = '演示会话不产生真实 AI 上下文，请连接真实主机后查看。';
        return;
      }
      if (snapshot.status !== 'connected') {
        contextPreviewError = '会话未连接，无法读取真实终端输出。';
        return;
      }
      if (snapshot.sessionHostId !== snapshot.hostId || snapshot.generation <= 0) {
        contextPreviewError = '会话与当前主机不匹配，请重新连接后预览。';
        return;
      }
      const previewParams: Parameters<typeof previewAiContext>[0] = {
        hostId: snapshot.hostId,
        sessionId: snapshot.sessionId,
        prompt: snapshot.prompt,
        includeTerminalBuffer: snapshot.includeTerminalBuffer,
      };
      if (snapshot.logSnapshotId) {
        previewParams.logSnapshotId = snapshot.logSnapshotId;
        previewParams.conversationId = snapshot.conversationId;
        previewParams.providerId = snapshot.providerId || undefined;
      }
      const preview = await previewAiContext(previewParams);
      if (!previewIsCurrent(snapshot, epoch)) return;
      if (
        !preview ||
        preview.hostId !== snapshot.hostId ||
        preview.sessionId !== snapshot.sessionId ||
        preview.sessionGeneration !== snapshot.generation ||
        preview.includedTerminal !== snapshot.includeTerminalBuffer ||
        (snapshot.logSnapshotId && (
          preview.logSnapshotId !== snapshot.logSnapshotId ||
          !preview.logApprovalToken ||
          !preview.providerConfigFingerprint ||
          preview.expiresAtUtc == null ||
          preview.expiresAtUtc <= Math.floor(Date.now() / 1000) ||
          preview.logPath !== (stagedLogContext?.path ?? '')
        ))
      ) {
        throw new Error('上下文预览与当前会话或选项不一致，请刷新预览。');
      }
      aiContextPreview = preview;
      previewDispatchedConfig = snapshot.configSnapshot;
      previewDispatchedCredRev = snapshot.credentialRevision;
      previewDispatchedLogSelRev = snapshot.logSelectionRevision;
    } catch (err) {
      if (previewIsCurrent(snapshot, epoch)) {
        contextPreviewError = err instanceof Error ? err.message : String(err);
      }
    } finally {
      if (epoch === contextPreviewEpoch) isPreviewingContext = false;
    }
  }

  $effect(() => {
    const snapshot = getPreviewSnapshot();
    untrack(() => {
      if (snapshot.open) {
        revokeApproval();
        void refreshAiContextPreview(snapshot);
      } else {
        contextPreviewEpoch++;
        aiContextPreview = null;
        previewDispatchedConfig = null;
        contextPreviewError = null;
        isPreviewingContext = false;
      }
    });
  });

  function openContextModal() {
    isContextModalOpen = true;
  }

  function setIncludeTerminal(value: boolean) {
    includeTerminal = value;
    revokeApproval();
  }

  function setIncludeLogs(value: boolean) {
    includeLogs = value;
  }

  // Invalidate log approval on draft prompt edits
  let prevDraftMessage = $state('');
  $effect(() => {
    const curDraft = inputMessage;
    if (curDraft !== prevDraftMessage) {
      prevDraftMessage = curDraft;
      untrack(() => {
        revokeApproval();
      });
    }
  });

  // Invalidate log approval on provider change
  let prevProviderId = $state('');
  $effect(() => {
    const curProv = activeProvider.id;
    if (curProv !== prevProviderId) {
      prevProviderId = curProv;
      untrack(() => {
        revokeApproval();
      });
    }
  });

  // Invalidate log approval on conversation change
  let prevConvId = $state<string | null>(null);
  $effect(() => {
    const curConv = activeConversationId;
    if (curConv !== prevConvId) {
      prevConvId = curConv;
      untrack(() => {
        revokeApproval();
      });
    }
  });

  // Invalidate staged log context on host/session/generation change or disconnect
  $effect(() => {
    const curHostId = activeHost?.id ?? null;
    const curSessionId = activeSession?.sessionId ?? null;
    const curGen = activeSession?.generation ?? null;
    const curStatus = activeSession?.status ?? null;
    const isDemo = Boolean(activeHost?.isDemo || activeSession?.isDemo);

    if (stagedLogContext) {
      if (
        isDemo ||
        curStatus !== 'connected' ||
        curHostId !== stagedLogContext.hostId ||
        curSessionId !== stagedLogContext.sessionId ||
        curGen !== stagedLogContext.generation
      ) {
        logSelectionRevision++;
        stagedLogContext = null;
        revokeApproval();
      }
    }
  });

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
    if (stagedLogContext) {
      activeError = '当前已有待审查的日志快照，请先完成审查或移除日志快照后再发送外部提问。';
      return;
    }
    if (!conversationReady || isConfigRefreshing || isConfigStale) {
      deferredPrompt = trimmed;
      return;
    }
    inputMessage = trimmed;
    void handleSend();
  }

  /**
   * Stages a remote log snapshot reference as optional AI context.
   *
   * Carries ONLY authoritative ID and safe metadata.
   * NEVER auto-dispatches sendPrompt or calls the provider.
   */
  export function stageLogContext(attachment: RemoteLogContextAttachment) {
    if (
      !activeHost ||
      !activeSession ||
      activeHost.isDemo ||
      activeSession.isDemo ||
      activeSession.status !== 'connected' ||
      activeHost.id !== attachment.hostId ||
      activeSession.sessionId !== attachment.sessionId ||
      activeSession.generation !== attachment.generation ||
      !attachment.snapshotId ||
      !attachment.path ||
      attachment.sourceTimestampUtc == null
    ) {
      return;
    }

    logSelectionRevision++;
    stagedLogContext = attachment;
    revokeApproval();

    if (!inputMessage.trim()) {
      inputMessage = '请分析所选日志快照的异常与排障建议';
      draftRevision++;
    }
  }

  function handleRemoveStagedLog() {
    logSelectionRevision++;
    stagedLogContext = null;
    revokeApproval();
  }

  export function hasStagedLogContext(): boolean {
    return stagedLogContext !== null;
  }
</script>

<aside
  class="ai-panel"
  id="ai-assistant-panel"
  aria-label="AI 排障助手"
  style={width !== undefined ? `width: ${width}px;` : undefined}
>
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
        class:stale={isConfigStale}
        title={isConfigStale
          ? `AI 配置同步失败，当前配置未验证；请重试刷新 (${activeProvider.name} · ${activeProvider.model})`
          : `当前 AI 模型: ${activeProvider.name} · ${activeProvider.model}；请从左下角设置中修改`}
        data-testid="provider-status"
      >
        <span>{activeProvider.name} · {activeProvider.model}{#if isConfigStale}（未验证 / 待同步）{/if}</span>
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
      <details class="conversation-actions-details" data-testid="conversation-actions-disclosure">
        <summary
          class="conversation-actions-summary"
          title="会话操作"
          aria-label="会话操作"
          data-testid="btn-conversation-actions"
        >
          <span>会话操作 ▾</span>
        </summary>
        <div class="conversation-actions-menu">
          <button
            type="button"
            class="conversation-action-btn danger"
            title="清空当前会话（不可恢复）"
            aria-label="清空当前会话"
            onclick={handleClearChat}
            data-testid="btn-clear-conversation"
          >
            <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2">
              <polyline points="3 6 5 6 21 6" />
              <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" />
            </svg>
            <span>清空当前会话</span>
          </button>
          <button
            type="button"
            class="conversation-action-btn danger"
            title="删除当前会话（不可恢复）"
            aria-label="删除当前会话"
            onclick={handleDeleteConversation}
            data-testid="btn-delete-conversation"
          >
            <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2">
              <circle cx="12" cy="12" r="9" />
              <line x1="9" y1="9" x2="15" y2="15" />
              <line x1="15" y1="9" x2="9" y2="15" />
            </svg>
            <span>删除当前会话</span>
          </button>
        </div>
      </details>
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
    {#if includeTerminal && (connectedSession || activeHost?.isDemo)}
      <span class="context-tag">
        终端输出
        <button class="tag-x" onclick={() => (includeTerminal = false)} aria-label="移除终端上下文">&times;</button>
      </span>
    {/if}
    {#if !connectedSession && !activeHost?.isDemo}
      <span class="context-tag">纯对话 · 不附带服务器内容</span>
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
    {#if localMessages.length === 0 && !isSending}
      <div class="empty-chat-prompt" data-testid="empty-chat-prompt">
        <div class="empty-chat-icon">
          <svg viewBox="0 0 24 24" width="22" height="22" fill="currentColor">
            <path d="M12 2l2.4 7.2L22 12l-7.6 2.8L12 22l-2.4-7.2L2 12l7.6-2.8z" />
          </svg>
        </div>
        <p class="empty-chat-title">开始排障对话</p>
        <p class="empty-chat-desc">在下方描述运维问题或附带上下文，获取诊断建议与安全审查提议。</p>
      </div>
    {/if}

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
            <details class="evidence-details" open>
              <summary class="evidence-summary" title="判断依据与证据">
                <span class="evidence-title">判断依据与证据 ({msg.evidence.length}) ▾</span>
              </summary>
              <div class="evidence-box">
                {#each msg.evidence as ev}
                  <div class="evidence-line">{ev}</div>
                {/each}
              </div>
            </details>
          {/if}

          {#if msg.proposedOperation}
            {@const op = msg.proposedOperation}
            <div class="proposed-operation-box" data-testid="proposed-operation-card">
              <div class="op-header">
                <span class="op-label" title={`${op.hostId} (${op.capability ?? 'service:control'})`}>建议操作 · {op.hostId} ({op.capability ?? 'service:control'})</span>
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
    {#if configRefreshError}
      <div class="error-banner" role="alert" data-testid="ai-config-refresh-error">
        <div class="error-left">
          <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2">
            <circle cx="12" cy="12" r="10" />
            <line x1="12" y1="8" x2="12" y2="12" />
            <line x1="12" y1="16" x2="12.01" y2="16" />
          </svg>
          <span class="error-msg" title={configRefreshError}>AI 配置刷新失败：{configRefreshError}</span>
        </div>
        <div class="error-actions">
          <button type="button" class="btn-retry" onclick={() => void retryReloadConfig()} data-testid="btn-retry-config-refresh">
            重试
          </button>
          <button type="button" class="btn-dismiss-err" onclick={() => (configRefreshError = null)} aria-label="关闭配置刷新错误">
            ✕
          </button>
        </div>
      </div>
    {:else if isConfigStale}
      <div class="error-banner warning" role="alert" data-testid="ai-config-stale-banner">
        <div class="error-left">
          <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" />
            <line x1="12" y1="9" x2="12" y2="13" />
            <line x1="12" y1="17" x2="12.01" y2="17" />
          </svg>
          <span class="error-msg">AI 配置未验证，当前处于未同步状态；请重试刷新后再发送。</span>
        </div>
        <div class="error-actions">
          <button type="button" class="btn-retry" onclick={() => void retryReloadConfig()} data-testid="btn-retry-config-refresh">
            重试刷新
          </button>
        </div>
      </div>
    {/if}

    {#if activeError}
      <div class="error-banner" role="alert" data-testid="ai-error-banner">
        <div class="error-left">
          <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2">
            <circle cx="12" cy="12" r="10" />
            <line x1="12" y1="8" x2="12" y2="12" />
            <line x1="12" y1="16" x2="12.01" y2="16" />
          </svg>
          <span class="error-msg" title={activeError}>{activeError}</span>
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

    {#if stagedLogContext}
      <div class="staged-log-bar" data-testid="staged-log-context-bar">
        <div class="staged-log-info">
          <div class="staged-log-main">
            <span class="staged-log-icon">📄</span>
            <span class="staged-log-path" title={stagedLogContext.path}>日志快照: {stagedLogContext.path}</span>
          </div>
          <div class="staged-log-meta">
            {#if stagedLogContext.sourceTimestampUtc}
              <span class="staged-log-time" title="读取源时间">{formatTime(stagedLogContext.sourceTimestampUtc)}</span>
            {/if}
            {#if stagedLogContext.sanitizedExcerptBytes != null}
              <span class="staged-log-bytes" title="包含脱敏片段大小">{stagedLogContext.sanitizedExcerptBytes}B/{stagedLogContext.sanitizedExcerptLines ?? 0}行</span>
            {/if}
            {#if stagedLogContext.redactionCount != null && stagedLogContext.redactionCount > 0}
              <span class="staged-log-redact" title="已脱敏敏感项">{stagedLogContext.redactionCount}处脱敏</span>
            {/if}
            {#if stagedLogContext.excerptTruncated || stagedLogContext.truncated}
              <span class="staged-log-trunc">已截断</span>
            {/if}
            {#if stagedLogContext.expiresAtUtc != null && stagedLogContext.expiresAtUtc <= nowEpochSeconds}
              <span class="staged-log-status expired" data-testid="status-log-context-expired">已过期</span>
            {:else if isLogApprovedAndConfirmed && logApprovalToken}
              <span class="staged-log-status confirmed" data-testid="status-log-context-confirmed">已审查确认</span>
            {:else}
              <span class="staged-log-status pending" data-testid="status-log-context-pending">待审查确认</span>
            {/if}
          </div>
        </div>
        <div class="staged-log-actions">
          <button
            type="button"
            class="btn-open-preview"
            data-testid="btn-open-log-context-preview"
            onclick={() => {
              isContextModalOpen = true;
            }}
          >
            审查并确认
          </button>
          <button
            type="button"
            class="btn-remove-log"
            data-testid="btn-remove-log-context"
            onclick={handleRemoveStagedLog}
            aria-label="移除日志快照"
            title="移除日志快照"
          >
            ✕
          </button>
        </div>
      </div>
    {/if}

    <form class="input-wrap" onsubmit={handleSend}>
      <input
        type="text"
        placeholder="向 AI 描述问题 (如「排查 502 错误」或「重启 app」)..."
        bind:value={inputMessage}
        oninput={() => { draftRevision++; }}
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
        <button
          type="submit"
          class="send-btn"
          title="发送提问"
          aria-label="发送提问"
          data-testid="btn-ai-send"
          disabled={isSending || !conversationReady || isConfigRefreshing || isConfigStale || Boolean(stagedLogContext && (!isLogApprovedAndConfirmed || !logApprovalToken))}
        >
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
        <button class="close-btn" aria-label="关闭上下文预览" data-testid="btn-close-context" onclick={() => (isContextModalOpen = false)}>✕</button>
      </div>

      <div class="modal-body">
        <p class="modal-intro">
          Shellaxon 在将上下文输出发送至 AI 助手前，会自动通过本地 Rust 安全域进行敏感凭据脱敏，擦除密码、私钥与 Token。
        </p>
        {#if stagedLogContext}
          <p class="modal-intro">
            已选远端日志快照处于固定审查模式：发送时将严格发送当前已审查并脱敏的固定日志快照内容（上限 4096 字节 / 50 行），不会在发送时静默重新读取远端文件。本地脱敏规则会擦除常见凭据与私钥，但不能保证检测到所有任意格式的敏感数据，发送前请人工仔细核对。
          </p>
        {:else}
          <p class="modal-intro">
            预览使用当前输入草稿与终端快照；发送时会重新读取并脱敏。本地脱敏规则会擦除常见凭据与私钥，但不能保证检测到所有任意格式的敏感数据。未输入问题时使用预览占位文字，不会自动附带远程日志或文件。
          </p>
        {/if}

        <div class="context-toggles">
          <label class="toggle-item">
            <input
              type="checkbox"
              checked={includeTerminal && Boolean(connectedSession || activeHost?.isDemo)}
              disabled={!connectedSession && !activeHost?.isDemo}
              onchange={(e) => setIncludeTerminal((e.currentTarget as HTMLInputElement).checked)}
            />
            <span>包含当前终端活动历史</span>
          </label>

          {#if activeHost?.isDemo}
            <label class="toggle-item">
              <input
                type="checkbox"
                checked={includeLogs}
                onchange={(e) => setIncludeLogs((e.currentTarget as HTMLInputElement).checked)}
              />
              <span>包含演示错误日志样本</span>
            </label>
          {/if}
        </div>

        {#if stagedLogContext}
          <div class="modal-staged-log-box" data-testid="modal-log-context-section">
            <div class="modal-staged-title">
              <strong>已选远端日志快照:</strong> {stagedLogContext.path}
              {#if stagedLogContext.sourceTimestampUtc}
                <span class="modal-staged-meta">读取时间: {formatTime(stagedLogContext.sourceTimestampUtc)}</span>
              {/if}
              {#if stagedLogContext.expiresAtUtc}
                <span class="modal-staged-meta">过期时间: {formatTime(stagedLogContext.expiresAtUtc)}</span>
              {/if}
              {#if stagedLogContext.excerptTruncated || stagedLogContext.truncated}
                <span class="trunc-tag">已截断最新尾部</span>
              {/if}
            </div>
            <div class="modal-staged-desc">
              远端日志作为不可信诊断数据，脱敏后将按上限（4096 字节 / 50 行）包含在提问上下文中。
              原文件读取 {stagedLogContext.readBytes} / {stagedLogContext.totalBytes} 字节 · {stagedLogContext.lineCount} 行
              {#if stagedLogContext.sanitizedExcerptBytes != null}
                · 实际包含脱敏片段: {stagedLogContext.sanitizedExcerptBytes} 字节 · {stagedLogContext.sanitizedExcerptLines ?? 0} 行
              {/if}
              {#if stagedLogContext.redactionCount != null && stagedLogContext.redactionCount > 0}
                · 已脱敏 {stagedLogContext.redactionCount} 处敏感内容
              {/if}
            </div>
          </div>
        {/if}

        {#if isPreviewingContext}
          <div class="loading-state">正在生成脱敏安全预览...</div>
        {:else if contextPreviewError}
          <div class="loading-state" data-testid="context-preview-error">{contextPreviewError}</div>
        {:else if aiContextPreview}
          <div class="preview-box" data-testid="context-preview">
            <span class="preview-title">
              当前草稿与终端快照（脱敏后 {aiContextPreview.totalCleanBytes} 字节，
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
        <button
          class="btn-secondary"
          data-testid="btn-refresh-context"
          disabled={isPreviewingContext}
          onclick={() => {
            revokeApproval();
            void refreshAiContextPreview();
          }}
        >
          刷新预览
        </button>
        {#if stagedLogContext && aiContextPreview?.logApprovalToken}
          <button
            type="button"
            class="btn-confirm-log"
            data-testid="btn-confirm-log-context"
            disabled={isPreviewingContext ||
              isConfigRefreshing ||
              isConfigStale ||
              Boolean(contextPreviewError) ||
              !aiContextPreview.providerConfigFingerprint ||
              (aiContextPreview.expiresAtUtc !== null &&
                aiContextPreview.expiresAtUtc !== undefined &&
                aiContextPreview.expiresAtUtc <= nowEpochSeconds)}
            onclick={() => {
              const freshNowSec = Math.floor(Date.now() / 1000);
              if (
                isPreviewingContext ||
                isConfigRefreshing ||
                isConfigStale ||
                contextPreviewError ||
                !aiContextPreview?.logApprovalToken ||
                !aiContextPreview.providerConfigFingerprint ||
                (aiContextPreview.expiresAtUtc !== null &&
                  aiContextPreview.expiresAtUtc !== undefined &&
                  aiContextPreview.expiresAtUtc <= freshNowSec)
              ) {
                return;
              }
              const curEffective = resolveEffectiveAiProvider(providers, appSettings);
              const credRev = curEffective ? getProviderCredentialRevision(curEffective.id) : 0;
              if (
                !curEffective ||
                !previewDispatchedConfig ||
                hasEffectiveConfigChanged(previewDispatchedConfig, curEffective, credRev)
              ) {
                return;
              }
              if (logSelectionRevision !== previewDispatchedLogSelRev) {
                return;
              }
              const currentPrompt = inputMessage.trim();
              confirmedApprovalState = {
                token: aiContextPreview.logApprovalToken,
                snapshotId: aiContextPreview.logSnapshotId ?? stagedLogContext?.snapshotId ?? '',
                prompt: currentPrompt,
                hostId: activeHost?.id ?? '',
                sessionId: activeSession?.sessionId ?? '',
                generation: activeSession?.generation ?? 0,
                includeTerminal: includeTerminal,
                conversationId: activeConversationId,
                providerId: curEffective.id,
                providerConfigFingerprint: aiContextPreview.providerConfigFingerprint,
                expiresAtUtc: aiContextPreview.expiresAtUtc ?? stagedLogContext?.expiresAtUtc ?? 0,
                previewEpoch: contextPreviewEpoch,
                configSnapshot: previewDispatchedConfig,
                credentialRevision: credRev,
              };
              logApprovalConfirmed = true;
              logApprovalToken = aiContextPreview.logApprovalToken;
              logApprovalSnapshotId = aiContextPreview.logSnapshotId ?? stagedLogContext?.snapshotId ?? null;
              isContextModalOpen = false;
            }}
          >
            {isLogApprovedAndConfirmed ? '已确认使用此日志上下文' : '确认使用此日志上下文'}
          </button>
        {/if}
        <button class="btn-primary" data-testid="btn-close-context-modal" onclick={() => (isContextModalOpen = false)}>关闭</button>
      </div>
    </div>
  </div>
{/if}

<style>
  .ai-panel {
    width: 380px;
    min-width: 280px;
    max-width: 720px;
    height: 100%;
    min-height: 0;
    background: var(--bg-panel, #131924);
    border-left: 1px solid var(--border-subtle, #1c2636);
    display: flex;
    flex-direction: column;
    flex-shrink: 0;
    box-sizing: border-box;
  }

  .panel-header {
    height: 38px;
    min-height: 38px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 10px;
    background: var(--bg-panel, #131924);
    border-bottom: 1px solid var(--border-subtle, #1c2636);
    box-sizing: border-box;
    position: relative;
    z-index: 30;
  }

  .header-title {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 12px;
    font-weight: 600;
    color: var(--text-primary, #f8fafc);
    white-space: nowrap;
    flex-shrink: 0;
  }

  .sparkle {
    color: var(--accent-indigo, #6366f1);
    flex-shrink: 0;
  }

  .header-actions {
    display: flex;
    align-items: center;
    gap: 4px;
    min-width: 0;
    flex-shrink: 1;
    position: relative;
  }

  .model-status {
    display: flex;
    align-items: center;
    gap: 4px;
    padding: 2px 6px;
    background: var(--bg-surface, #18202d);
    border: 1px solid var(--border-subtle, #1c2636);
    border-radius: var(--radius-sm, 4px);
    font-size: 11px;
    font-family: inherit;
    color: var(--text-secondary, #94a3b8);
    max-width: 165px;
    min-width: 0;
    flex-shrink: 1;
    cursor: default;
  }

  .model-status.stale {
    border-color: rgba(245, 158, 11, 0.4);
    background: rgba(245, 158, 11, 0.08);
    color: var(--status-warn, #f59e0b);
  }

  .model-status span {
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .conversation-actions-details {
    position: relative;
    display: inline-block;
  }

  .conversation-actions-summary {
    list-style: none;
    cursor: pointer;
    font-size: 11px;
    color: var(--text-secondary, #94a3b8);
    padding: 2px 6px;
    border: 1px solid var(--border-subtle, #1c2636);
    border-radius: var(--radius-sm, 4px);
    background: var(--bg-surface, #18202d);
    display: flex;
    align-items: center;
    gap: 2px;
    user-select: none;
    white-space: nowrap;
    transition: background 0.15s, color 0.15s, border-color 0.15s;
    outline: none;
  }

  .conversation-actions-summary::-webkit-details-marker {
    display: none;
  }

  .conversation-actions-summary:hover,
  .conversation-actions-summary:focus-visible {
    background: var(--bg-surface-elevated, #1e2736);
    color: var(--text-primary, #f8fafc);
    border-color: var(--border-default, #253347);
  }

  .conversation-actions-summary:focus-visible {
    outline: 2px solid var(--accent-teal, #10b981);
    outline-offset: 1px;
  }

  .conversation-actions-menu {
    position: absolute;
    right: 0;
    top: calc(100% + 4px);
    z-index: 100;
    min-width: 140px;
    background: var(--bg-surface-elevated, #1e2736);
    border: 1px solid var(--border-strong, #33445d);
    border-radius: var(--radius-md, 6px);
    box-shadow: 0 8px 24px rgba(0, 0, 0, 0.5);
    padding: 4px;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .conversation-action-btn {
    display: flex;
    align-items: center;
    gap: 6px;
    width: 100%;
    padding: 6px 8px;
    background: transparent;
    border: none;
    border-radius: var(--radius-sm, 4px);
    font-size: 11px;
    color: var(--text-secondary, #94a3b8);
    cursor: pointer;
    text-align: left;
    white-space: nowrap;
    transition: background 0.12s, color 0.12s;
  }

  .conversation-action-btn:hover,
  .conversation-action-btn:focus-visible {
    background: var(--bg-surface-hover, rgba(255, 255, 255, 0.06));
    color: var(--text-primary, #f8fafc);
    outline: none;
  }

  .conversation-action-btn.danger {
    color: var(--status-danger, #ef4444);
  }

  .conversation-action-btn.danger:hover,
  .conversation-action-btn.danger:focus-visible {
    background: rgba(239, 68, 68, 0.14);
    color: #fca5a5;
  }

  .conversation-action-btn:focus-visible {
    outline: 2px solid var(--accent-teal, #10b981);
    outline-offset: -1px;
  }

  .icon-btn {
    width: 24px;
    height: 24px;
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--text-muted, #64748b);
    background: transparent;
    border: 1px solid transparent;
    border-radius: var(--radius-sm, 4px);
    cursor: pointer;
    flex-shrink: 0;
    transition: background 0.15s, color 0.15s, border-color 0.15s;
  }

  .icon-btn:hover {
    background: var(--bg-surface-elevated, #1e2736);
    color: var(--text-primary, #f8fafc);
    border-color: var(--border-subtle, #1c2636);
  }

  .icon-btn:focus-visible {
    outline: 2px solid var(--accent-teal, #10b981);
    outline-offset: 1px;
  }

  .conversation-bar {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 4px 10px;
    background: var(--bg-panel, #131924);
    border-bottom: 1px solid var(--border-subtle, #1c2636);
    font-size: 11px;
    min-height: 28px;
    box-sizing: border-box;
    flex-shrink: 0;
  }

  .conversation-select {
    flex: 1;
    min-width: 0;
    padding: 3px 6px;
    font-size: 11px;
    color: var(--text-secondary, #94a3b8);
    background: var(--bg-surface, #18202d);
    border: 1px solid var(--border-default, #253347);
    border-radius: var(--radius-sm, 4px);
    outline: none;
  }

  .conversation-select:focus-visible {
    border-color: var(--accent-teal, #10b981);
    outline: 1px solid var(--accent-teal, #10b981);
  }

  .conversation-empty {
    color: var(--text-muted, #64748b);
    font-size: 11px;
  }

  .conversation-error {
    color: var(--status-danger, #ef4444);
    font-size: 11px;
    word-break: break-all;
  }

  .context-bar {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 5px 10px;
    background: rgba(0, 0, 0, 0.2);
    border-bottom: 1px solid var(--border-subtle, #1c2636);
    font-size: 11px;
    overflow-x: auto;
    overflow-y: hidden;
    flex-shrink: 0;
    box-sizing: border-box;
  }

  .context-label {
    color: var(--text-muted, #64748b);
    white-space: nowrap;
    font-size: 10px;
  }

  .context-tag {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 2px 6px;
    background: var(--bg-surface-elevated, #1e2736);
    border: 1px solid var(--border-default, #253347);
    border-radius: var(--radius-sm, 4px);
    color: var(--text-secondary, #94a3b8);
    white-space: nowrap;
    font-size: 10px;
    font-family: var(--font-mono, monospace);
  }

  .tag-x {
    color: var(--text-muted, #64748b);
    cursor: pointer;
    background: none;
    border: none;
    padding: 0;
    font-size: 11px;
    line-height: 1;
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }

  .tag-x:hover {
    color: var(--text-primary, #f8fafc);
  }

  .manage-context-btn {
    color: var(--accent-teal, #10b981);
    font-size: 11px;
    white-space: nowrap;
    margin-left: auto;
    padding: 2px 4px;
    background: none;
    border: none;
    cursor: pointer;
    border-radius: var(--radius-sm, 4px);
    transition: opacity 0.15s;
  }

  .manage-context-btn:hover {
    opacity: 0.8;
    text-decoration: underline;
  }

  .manage-context-btn:focus-visible {
    outline: 2px solid var(--accent-teal, #10b981);
    outline-offset: 1px;
  }

  .messages-container {
    flex: 1 1 0;
    min-height: 0;
    overflow-y: auto;
    overflow-x: hidden;
    padding: 10px;
    display: flex;
    flex-direction: column;
    gap: 10px;
    box-sizing: border-box;
  }

  .empty-chat-prompt {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    padding: 24px 16px;
    margin: auto 0;
    text-align: center;
    color: var(--text-muted, #64748b);
    border: 1px dashed var(--border-subtle, #1c2636);
    border-radius: var(--radius-md, 6px);
    background: rgba(0, 0, 0, 0.15);
  }

  .empty-chat-icon {
    color: var(--accent-indigo, #6366f1);
    margin-bottom: 8px;
    opacity: 0.8;
  }

  .empty-chat-title {
    font-size: 12px;
    font-weight: 600;
    color: var(--text-secondary, #94a3b8);
    margin: 0 0 4px;
  }

  .empty-chat-desc {
    font-size: 11px;
    color: var(--text-muted, #64748b);
    margin: 0;
    line-height: 1.4;
  }

  .user-bubble {
    align-self: flex-end;
    background: var(--bg-surface-elevated, #1e2736);
    border: 1px solid var(--border-default, #253347);
    color: var(--text-primary, #f8fafc);
    padding: 8px 10px;
    border-radius: var(--radius-lg, 8px) var(--radius-lg, 8px) 2px var(--radius-lg, 8px);
    max-width: 90%;
    font-size: 12px;
    line-height: 1.45;
    word-break: break-word;
    user-select: text;
  }

  .user-bubble p {
    margin: 0;
    white-space: pre-wrap;
  }

  .assistant-card {
    background: var(--bg-surface, #18202d);
    border: 1px solid var(--border-default, #253347);
    border-radius: var(--radius-lg, 8px);
    padding: 10px;
    display: flex;
    flex-direction: column;
    gap: 8px;
    user-select: text;
    box-sizing: border-box;
  }

  .card-title-row {
    display: flex;
    gap: 8px;
    align-items: flex-start;
  }

  .card-icon {
    color: var(--accent-indigo, #6366f1);
    margin-top: 1px;
    flex-shrink: 0;
  }

  .card-summary {
    flex: 1;
    min-width: 0;
  }

  .status-heading {
    font-weight: 600;
    font-size: 12px;
    color: var(--text-primary, #f8fafc);
  }

  .status-desc {
    font-size: 12px;
    color: var(--text-secondary, #94a3b8);
    margin-top: 2px;
    line-height: 1.45;
    white-space: pre-wrap;
    word-break: break-word;
    user-select: text;
  }

  .checklist {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding-left: 18px;
  }

  .check-item {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 11px;
    color: var(--text-muted, #64748b);
  }

  .check-item.done {
    color: var(--text-secondary, #94a3b8);
  }

  .check-icon {
    color: var(--accent-teal, #10b981);
    font-weight: bold;
    flex-shrink: 0;
  }

  .evidence-details {
    background: var(--bg-input, #10151f);
    border: 1px solid var(--border-subtle, #1c2636);
    border-radius: var(--radius-sm, 4px);
    overflow: hidden;
  }

  .evidence-summary {
    padding: 4px 8px;
    cursor: pointer;
    list-style: none;
    display: flex;
    align-items: center;
    user-select: none;
    font-size: 11px;
    color: var(--text-muted, #64748b);
  }

  .evidence-summary::-webkit-details-marker {
    display: none;
  }

  .evidence-summary:hover {
    color: var(--text-secondary, #94a3b8);
    background: rgba(255, 255, 255, 0.02);
  }

  .evidence-summary:focus-visible {
    outline: 2px solid var(--accent-teal, #10b981);
    outline-offset: -1px;
  }

  .evidence-title {
    font-weight: 500;
  }

  .evidence-box {
    padding: 6px 8px;
    border-top: 1px solid var(--border-subtle, #1c2636);
    font-family: var(--font-mono, monospace);
    font-size: 11px;
    display: flex;
    flex-direction: column;
    gap: 3px;
    overflow-x: auto;
  }

  .evidence-line {
    color: var(--text-secondary, #94a3b8);
    white-space: pre-wrap;
    word-break: break-word;
  }

  .proposed-operation-box {
    background: #090d14;
    border: 1px solid var(--border-strong, #33445d);
    border-radius: var(--radius-md, 6px);
    padding: 10px;
    display: flex;
    flex-direction: column;
    gap: 6px;
    box-sizing: border-box;
  }

  .op-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 6px;
    font-size: 10px;
  }

  .op-label {
    font-size: 11px;
    color: var(--text-secondary, #94a3b8);
    font-weight: 500;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    flex: 1;
  }

  .confirm-badge {
    font-size: 10px;
    padding: 1px 6px;
    background: rgba(245, 158, 11, 0.15);
    color: var(--status-warn, #f59e0b);
    border-radius: var(--radius-sm, 3px);
    border: 1px solid rgba(245, 158, 11, 0.3);
    white-space: nowrap;
    flex-shrink: 0;
    font-weight: 600;
  }

  .code-box {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    background: rgba(0, 0, 0, 0.4);
    border: 1px solid var(--border-subtle, #1c2636);
    border-radius: var(--radius-sm, 4px);
    padding: 6px 8px;
    box-sizing: border-box;
  }

  .cmd-text {
    font-family: var(--font-mono, monospace);
    font-size: 12px;
    color: #a7f3d0;
    overflow-x: auto;
    white-space: pre-wrap;
    word-break: break-all;
    user-select: text;
    flex: 1;
  }

  .copy-btn {
    color: var(--text-muted, #64748b);
    background: none;
    border: none;
    padding: 3px;
    cursor: pointer;
    border-radius: var(--radius-sm, 3px);
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    transition: color 0.15s, background 0.15s;
  }

  .copy-btn:hover {
    color: var(--text-primary, #f8fafc);
    background: rgba(255, 255, 255, 0.08);
  }

  .copy-btn:focus-visible {
    outline: 2px solid var(--accent-teal, #10b981);
  }

  .copied-text {
    font-size: 10px;
    color: var(--accent-teal, #10b981);
    font-weight: 500;
  }

  .op-desc {
    font-size: 11px;
    color: var(--text-secondary, #94a3b8);
    margin: 2px 0 4px;
    line-height: 1.4;
  }

  .op-actions {
    display: flex;
    gap: 8px;
    justify-content: flex-end;
  }

  .btn-review {
    flex: 1;
    padding: 5px 10px;
    background: var(--accent-indigo, #6366f1);
    color: #fff;
    font-weight: 600;
    font-size: 11px;
    border: none;
    border-radius: var(--radius-sm, 4px);
    text-align: center;
    cursor: pointer;
    transition: background 0.15s;
  }

  .btn-review:hover {
    background: #4f46e5;
  }

  .btn-review:focus-visible {
    outline: 2px solid var(--accent-teal, #10b981);
    outline-offset: 1px;
  }

  .btn-copy-only {
    flex: 1;
    padding: 5px 10px;
    background: var(--bg-surface-elevated, #1e2736);
    border: 1px solid var(--border-default, #253347);
    color: var(--text-secondary, #94a3b8);
    font-size: 11px;
    border-radius: var(--radius-sm, 4px);
    text-align: center;
    cursor: pointer;
    transition: background 0.15s, color 0.15s;
  }

  .btn-copy-only:hover {
    background: var(--bg-surface-hover, rgba(255, 255, 255, 0.08));
    color: var(--text-primary, #f8fafc);
  }

  .btn-copy-only:focus-visible {
    outline: 2px solid var(--accent-teal, #10b981);
    outline-offset: 1px;
  }

  .assistant-card.loading {
    padding: 10px;
  }

  .loading-dots {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 11px;
    color: var(--accent-indigo, #6366f1);
  }

  .dot-spin {
    font-weight: bold;
    letter-spacing: 2px;
  }

  .panel-footer {
    padding: 8px 10px;
    border-top: 1px solid var(--border-subtle, #1c2636);
    background: var(--bg-panel, #131924);
    display: flex;
    flex-direction: column;
    gap: 6px;
    flex-shrink: 0;
    box-sizing: border-box;
    max-height: 48%;
    overflow-y: auto;
    overflow-x: hidden;
  }

  .error-banner {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 8px;
    padding: 5px 8px;
    background: rgba(239, 68, 68, 0.15);
    border: 1px solid rgba(239, 68, 68, 0.3);
    border-radius: var(--radius-sm, 4px);
    font-size: 11px;
    color: var(--status-danger, #ef4444);
    box-sizing: border-box;
  }

  .error-banner.warning {
    background: rgba(245, 158, 11, 0.15);
    border: 1px solid rgba(245, 158, 11, 0.3);
    color: var(--status-warn, #f59e0b);
  }

  .error-banner.warning .btn-retry {
    background: rgba(245, 158, 11, 0.25);
    border-color: rgba(245, 158, 11, 0.4);
    color: #fde68a;
  }

  .error-left {
    display: flex;
    align-items: flex-start;
    gap: 6px;
    overflow: hidden;
    flex: 1;
    min-width: 0;
  }

  .error-left svg {
    flex-shrink: 0;
    margin-top: 2px;
  }

  .error-msg {
    word-break: break-word;
    overflow-wrap: anywhere;
    font-size: 11px;
    line-height: 1.35;
  }

  .error-actions {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }

  .btn-retry {
    padding: 2px 6px;
    background: rgba(239, 68, 68, 0.25);
    color: #fff;
    border: 1px solid rgba(239, 68, 68, 0.5);
    border-radius: var(--radius-sm, 3px);
    font-size: 10px;
    cursor: pointer;
    white-space: nowrap;
  }

  .btn-retry:hover {
    background: rgba(239, 68, 68, 0.4);
  }

  .btn-retry:focus-visible {
    outline: 2px solid var(--accent-teal, #10b981);
  }

  .btn-dismiss-err {
    background: none;
    border: none;
    color: var(--text-muted, #64748b);
    font-size: 11px;
    cursor: pointer;
    padding: 0 2px;
    line-height: 1;
  }

  .btn-dismiss-err:hover {
    color: var(--text-primary, #f8fafc);
  }

  .policy-indicator {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 10px;
    color: var(--text-muted, #64748b);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .indicator-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--accent-teal, #10b981);
    flex-shrink: 0;
  }

  .indicator-dot.unverified {
    background: var(--status-warn, #f59e0b);
  }

  .staged-log-bar {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 6px;
    padding: 6px 8px;
    background: var(--bg-surface-elevated, #161b22);
    border: 1px solid var(--border-subtle, #30363d);
    border-radius: var(--radius-sm, 4px);
    font-size: 11px;
    box-sizing: border-box;
    flex-wrap: wrap;
  }

  .staged-log-info {
    display: flex;
    flex-direction: column;
    gap: 4px;
    flex: 1;
    min-width: 0;
  }

  .staged-log-main {
    display: flex;
    align-items: center;
    gap: 4px;
    min-width: 0;
  }

  .staged-log-icon {
    flex-shrink: 0;
  }

  .staged-log-path {
    word-break: break-all;
    overflow-wrap: anywhere;
    color: var(--text-primary, #f8fafc);
    font-family: var(--font-mono, monospace);
    font-size: 11px;
    line-height: 1.35;
  }

  .staged-log-meta {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 4px 6px;
    min-width: 0;
  }

  .staged-log-time,
  .staged-log-bytes,
  .staged-log-redact {
    font-size: 10px;
    color: var(--text-secondary, #94a3b8);
    flex-shrink: 0;
    white-space: nowrap;
  }

  .staged-log-trunc {
    font-size: 9px;
    padding: 1px 4px;
    background: rgba(245, 158, 11, 0.15);
    color: #f59e0b;
    border-radius: 2px;
    flex-shrink: 0;
    white-space: nowrap;
  }

  .staged-log-status {
    font-size: 9px;
    padding: 1px 5px;
    border-radius: 2px;
    flex-shrink: 0;
    white-space: nowrap;
  }

  .staged-log-status.confirmed {
    background: rgba(16, 185, 129, 0.15);
    color: #10b981;
  }

  .staged-log-status.pending {
    background: rgba(239, 68, 68, 0.15);
    color: #ef4444;
  }

  .staged-log-status.expired {
    background: rgba(245, 158, 11, 0.15);
    color: #f59e0b;
  }

  .staged-log-actions {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
    margin-top: 1px;
  }

  .btn-open-preview {
    font-size: 10px;
    padding: 2px 6px;
    background: rgba(56, 189, 248, 0.15);
    color: #38bdf8;
    border: 1px solid rgba(56, 189, 248, 0.3);
    border-radius: var(--radius-sm, 3px);
    cursor: pointer;
    white-space: nowrap;
  }

  .btn-open-preview:hover {
    background: rgba(56, 189, 248, 0.25);
  }

  .btn-open-preview:focus-visible {
    outline: 2px solid var(--accent-teal, #10b981);
  }

  .btn-remove-log {
    background: none;
    border: none;
    color: var(--text-muted, #64748b);
    cursor: pointer;
    font-size: 11px;
    padding: 0 4px;
    line-height: 1;
  }

  .btn-remove-log:hover {
    color: var(--status-danger, #ef4444);
  }

  .input-wrap {
    display: flex;
    align-items: center;
    gap: 6px;
    background: var(--bg-input, #10151f);
    border: 1px solid var(--border-default, #253347);
    border-radius: var(--radius-md, 6px);
    padding: 4px 8px;
    box-sizing: border-box;
  }

  .input-wrap:focus-within {
    border-color: var(--accent-teal, #10b981);
  }

  .input-wrap input {
    flex: 1;
    border: none;
    background: transparent;
    font-size: 12px;
    color: var(--text-primary, #f8fafc);
    min-width: 0;
  }

  .input-wrap input:focus {
    outline: none;
  }

  .input-wrap input::placeholder {
    color: var(--text-muted, #64748b);
  }

  .send-btn {
    width: 24px;
    height: 24px;
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--accent-teal, #10b981);
    background: transparent;
    border: none;
    border-radius: var(--radius-sm, 4px);
    cursor: pointer;
    flex-shrink: 0;
    transition: background 0.15s;
  }

  .send-btn:hover:not(:disabled) {
    background: rgba(16, 185, 129, 0.12);
  }

  .send-btn:disabled {
    opacity: 0.35;
    cursor: not-allowed;
  }

  .send-btn:focus-visible {
    outline: 2px solid var(--accent-teal, #10b981);
  }

  .stop-btn {
    display: flex;
    align-items: center;
    gap: 4px;
    padding: 3px 8px;
    background: rgba(239, 68, 68, 0.2);
    color: var(--status-danger, #ef4444);
    border: 1px solid rgba(239, 68, 68, 0.4);
    border-radius: var(--radius-sm, 4px);
    font-size: 11px;
    cursor: pointer;
  }

  .stop-btn:hover {
    background: rgba(239, 68, 68, 0.3);
  }

  .stop-btn:focus-visible {
    outline: 2px solid var(--accent-teal, #10b981);
  }

  .disclaimer {
    text-align: center;
    font-size: 10px;
    color: var(--text-muted, #64748b);
    line-height: 1.3;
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
    background: var(--bg-surface, #18202d);
    border: 1px solid var(--border-strong, #33445d);
    border-radius: var(--radius-lg, 8px);
    box-shadow: 0 20px 40px rgba(0, 0, 0, 0.5);
    overflow: hidden;
  }

  .modal-header {
    height: 40px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 16px;
    background: var(--bg-panel, #131924);
    border-bottom: 1px solid var(--border-subtle, #1c2636);
  }

  .modal-header h3 {
    font-size: 13px;
    font-weight: 600;
    color: var(--text-primary, #f8fafc);
  }

  .close-btn {
    background: none;
    border: none;
    color: var(--text-muted, #64748b);
    font-size: 14px;
    cursor: pointer;
    padding: 2px 6px;
    border-radius: var(--radius-sm, 3px);
  }

  .close-btn:hover {
    color: var(--text-primary, #f8fafc);
    background: var(--bg-surface-elevated, #1e2736);
  }

  .close-btn:focus-visible {
    outline: 2px solid var(--accent-teal, #10b981);
  }

  .modal-body {
    padding: 16px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .modal-intro {
    font-size: 12px;
    color: var(--text-muted, #64748b);
    line-height: 1.4;
  }

  .context-toggles {
    display: flex;
    flex-direction: column;
    gap: 8px;
    background: var(--bg-input, #10151f);
    padding: 10px;
    border-radius: var(--radius-md, 6px);
  }

  .toggle-item {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 12px;
    color: var(--text-secondary, #94a3b8);
    cursor: pointer;
  }

  .modal-staged-log-box {
    background: #090d13;
    border: 1px solid var(--border-subtle, #1c2636);
    border-radius: var(--radius-md, 6px);
    padding: 10px;
    font-size: 11px;
  }

  .modal-staged-title {
    color: var(--text-primary, #f8fafc);
    margin-bottom: 4px;
    font-family: var(--font-mono, monospace);
  }

  .modal-staged-meta {
    font-size: 11px;
    color: var(--text-secondary, #94a3b8);
    margin-left: 6px;
  }

  .modal-staged-desc {
    color: var(--text-muted, #64748b);
    line-height: 1.4;
  }

  .trunc-tag {
    font-size: 9px;
    padding: 1px 4px;
    background: rgba(245, 158, 11, 0.15);
    color: #f59e0b;
    border-radius: 2px;
    margin-left: 4px;
  }

  .loading-state {
    font-size: 11px;
    color: var(--text-muted, #64748b);
    padding: 12px;
    text-align: center;
  }

  .preview-box {
    background: #090d13;
    border: 1px solid var(--border-subtle, #1c2636);
    border-radius: var(--radius-md, 6px);
    padding: 10px;
  }

  .preview-title {
    font-size: 11px;
    color: var(--text-muted, #64748b);
    display: block;
    margin-bottom: 6px;
  }

  .preview-box pre {
    font-family: var(--font-mono, monospace);
    font-size: 11px;
    color: var(--accent-teal, #10b981);
    margin: 0;
    white-space: pre-wrap;
  }

  .pattern-types {
    display: flex;
    gap: 4px;
    margin-top: 8px;
    flex-wrap: wrap;
  }

  .redact-tag {
    font-size: 9px;
    padding: 1px 5px;
    background: rgba(239, 68, 68, 0.2);
    color: var(--status-danger, #ef4444);
    border-radius: 2px;
  }

  .modal-footer {
    height: 44px;
    display: flex;
    align-items: center;
    justify-content: flex-end;
    padding: 0 16px;
    background: var(--bg-panel, #131924);
    border-top: 1px solid var(--border-subtle, #1c2636);
  }

  .btn-secondary {
    padding: 5px 12px;
    background: var(--bg-surface-elevated, #1e2736);
    border: 1px solid var(--border-default, #253347);
    color: var(--text-secondary, #94a3b8);
    font-size: 11px;
    border-radius: var(--radius-sm, 3px);
    cursor: pointer;
    margin-right: 6px;
  }

  .btn-secondary:hover:not(:disabled) {
    background: var(--bg-surface-hover, rgba(255, 255, 255, 0.08));
    color: var(--text-primary, #f8fafc);
  }

  .btn-secondary:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .btn-secondary:focus-visible {
    outline: 2px solid var(--accent-teal, #10b981);
  }

  .btn-confirm-log {
    padding: 5px 12px;
    background: var(--accent-teal, #10b981);
    color: #000;
    font-weight: 600;
    font-size: 11px;
    border-radius: var(--radius-sm, 3px);
    border: none;
    cursor: pointer;
    margin-right: 6px;
  }

  .btn-confirm-log:hover:not(:disabled) {
    background: #059669;
    color: #fff;
  }

  .btn-confirm-log:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .btn-confirm-log:focus-visible {
    outline: 2px solid var(--accent-teal, #10b981);
  }

  .btn-primary {
    padding: 5px 14px;
    background: var(--accent-teal, #10b981);
    color: #000;
    font-weight: 600;
    font-size: 11px;
    border-radius: var(--radius-sm, 3px);
    border: none;
    cursor: pointer;
  }

  .btn-primary:hover {
    background: #059669;
    color: #fff;
  }

  .btn-primary:focus-visible {
    outline: 2px solid var(--accent-teal, #10b981);
  }

  @media (max-width: 1400px) {
    .ai-panel { width: 330px; }
  }

  @media (max-width: 1150px) {
    .ai-panel { width: 290px; }
  }
</style>
