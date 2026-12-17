<script lang="ts">
  import type { DemoApprovalResult } from './types/security';
  import { onMount, onDestroy } from 'svelte';
  import TopBar from './components/TopBar.svelte';
  import SidebarNav from './components/SidebarNav.svelte';
  import ConnectionManager from './components/ConnectionManager.svelte';
  import HostTabBar from './components/HostTabBar.svelte';
  import { getConnectionBlock } from './services/connectionPresentation';
  import TerminalPanel from './components/TerminalPanel.svelte';
  import SftpPanel from './components/SftpPanel.svelte';
  import AiAssistantPanel from './components/AiAssistantPanel.svelte';
  import OperationReviewDialog from './components/OperationReviewDialog.svelte';
  import SettingsModal from './components/SettingsModal.svelte';
  import PanelResizeHandle from './components/PanelResizeHandle.svelte';
  import CommandPalette from './components/CommandPalette.svelte';
  import {
    buildCommandPaletteItems,
    type PaletteAction,
  } from './services/commandPalette';
  import { shouldOpenCommandPalette } from './services/terminalShortcutOrigin';
  import type { AiConfigMutationEvent } from './services/aiConfigSync';
  import {
    HOST_PANEL_MIN_WIDTH,
    HOST_PANEL_MAX_WIDTH,
    DEFAULT_HOST_PANEL_WIDTH,
    AI_PANEL_MIN_WIDTH,
    AI_PANEL_MAX_WIDTH,
    DEFAULT_AI_PANEL_WIDTH,
    SFTP_PANEL_MIN_HEIGHT,
    SFTP_PANEL_MAX_HEIGHT,
    DEFAULT_SFTP_PANEL_HEIGHT,
    validateHostWidth,
    validateAiWidth,
    validateSftpHeight,
    isLayoutEqual as baseIsLayoutEqual,
    computeEffectiveSizes,
    TOPBAR_HEIGHT,
    TAB_STRIP_HEIGHT,
    TAB_SUBBAR_HEIGHT,
    BANNER_HEIGHT,
  } from './services/workspaceLayoutSizing';

  import type {
    HostItem,
    SessionInfo,
    ProposedOperation,
    TerminalStateEvent,
    HostLifecycleSummary,
    HostToolTab,
    RemoteLogContextAttachment,
    HostRecencyEntry,
    RuntimeProfileStatus,
    AppSettings,
  } from './types/workspace';
  import {
    listHosts,
    listRecentHosts,
    saveHost,
    deleteHost,
    toggleFavoriteHost,
    connectSession,
    connectRdpSession,
    cancelRdpConnect,
    releaseRdpFrames,
    closeSession,
    listActiveSessions,
    listenTerminalState,
    buildLifecycleSummary,
    reduceTerminalLifecycleState,
    syncAuthoritativeSessionLifecycles,
    getWorkspaceLayout,
    saveWorkspaceLayout,
    getWorkspaceCatalog,
    switchWorkspace,
    createWorkspace,
    renameWorkspace,
    deleteWorkspace,
    type WorkspaceLayout,
    type WorkspaceEntry,
    deleteHostWithReport,
    canonicalizeRemotePath,
    sanitizeLifecycleReason,
    normalizeHostToolTab,
    DEFAULT_HOST_TOOL_TAB,
    getRuntimeProfileStatus,
    getAppSettings,
  } from './services/tauriClient';
  import {
    resolveTerminalPreferences,
    DEFAULT_TERMINAL_PREFERENCES,
    type TerminalPreferences,
  } from './services/terminalPreferences';
  import { ConnectAttempts } from './services/connectAttempts';

  let activeNav = $state('connections');
  let hostLifecycles = $state<Record<string, HostLifecycleSummary>>({});

  /**
   * Saved host profiles, straight from the native store.
   *
   * Starts empty on purpose: the workspace must never present placeholder hosts
   * as if they were the user's own. Until the native store answers, the honest
   * state is "no hosts yet", not a fabricated fleet.
   */
  let hosts = $state<HostItem[]>([]);
  /** Selected host, or null when there is nothing to select. */
  let activeHost = $state<HostItem | null>(null);
  let openHosts = $state<HostItem[]>([]);
  /** True while the initial native host read is in flight. */
  let isLoadingHosts = $state(true);
  /** Surfaced when the native host read fails, instead of showing fake hosts. */
  let hostsError = $state<string | null>(null);

  /** Recent host connection history loaded from native store. */
  let recentEntries = $state<HostRecencyEntry[]>([]);
  let isLoadingRecentHosts = $state(false);
  let recentHistoryError = $state<string | null>(null);
  let recentReadRevision = 0;

  /**
   * Session cache, keyed by host id.
   *
   * The Rust session manager is the single source of truth. This map is only a
   * projection of it: every entry is re-read from `list_active_sessions` after any
   * action that can change session state, and entries absent from the native list
   * are dropped. Never trust this map to decide whether a connection still exists —
   * that decision belongs to the backend.
   */
  let sessions = $state<Record<string, SessionInfo>>({});
  /** Hosts whose connect/close is currently in flight, to keep UI honest. */
  let pendingHosts = $state<Record<string, 'connecting' | 'closing'>>({});
  /**
   * Monotonic connect attempts per host. Closing a tab reserves a newer
   * sequence so a late native result or error cannot republish a session the
   * user closed. The sequence is also carried to the native RDP manager.
   */
  const connectAttempts = new ConnectAttempts();

  function nextConnectAttempt(hostId: string): number {
    return connectAttempts.next(hostId);
  }
  /** Surfaced when the authoritative session read fails, instead of silently lying. */
  let sessionSyncError = $state<string | null>(null);

  let isSettingsOpen = $state(false);
  let isReviewOpen = $state(false);
  /**
   * Panel visibility.
   *
   * These initial values are the *first* paint, shown before `getWorkspaceLayout()`
   * resolves. They must equal the native default (`src-tauri/src/settings/layout.rs`,
   * `impl Default for WorkspaceLayout`) and `DEFAULT_WORKSPACE_LAYOUT`, otherwise the
   * workspace would visibly expand then collapse on startup. The default workspace is
   * the host list plus the terminal; AI and SFTP open on demand.
   */
  let isHostPanelVisible = $state(true);
  let isSftpPanelVisible = $state(false);
  let sftpPanelRef = $state<ReturnType<typeof SftpPanel>>();
  // Persist the requested layout, but don't unmount the owner of an open
  // editor until the user finishes editing or explicitly discards the draft.
  const sftpEditorOpen = $derived(sftpPanelRef?.hasOpenTextEditor() ?? false);
  const showSftpPanel = $derived(isSftpPanelVisible || sftpEditorOpen);
  let isAiPanelVisible = $state(false);
  let isDemoLogVisible = $state(true);
  let commandPaletteOpen = $state(false);
  let aiSearchFocusToken = $state(0);
  let workspaceCatalog = $state<WorkspaceEntry[]>([{ id: 'personal', name: '个人工作区' }]);
  let activeWorkspaceId = $state('personal');
  let workspaceError = $state<string | null>(null);
  let workspaceActionInFlight = false;
  let workspaceCatalogRevision = 0;
  let isCatalogLoaded = $state(false);
  let isLoadingCatalog = $state(false);
  let hostPanelWidth = $state(260);
  let aiPanelWidth = $state(380);
  let sftpPanelHeight = $state(240);
  let hostToolTab = $state<HostToolTab>('sftp');

  let liveHostWidth = $state<number | null>(null);
  let liveAiWidth = $state<number | null>(null);
  let liveSftpHeight = $state<number | null>(null);

  let layoutLoadError = $state<string | null>(null);
  let layoutSaveError = $state<string | null>(null);

  let windowWidth = $state(typeof window !== 'undefined' ? window.innerWidth : 1280);
  let windowHeight = $state(typeof window !== 'undefined' ? window.innerHeight : 800);

  let workspaceSplitEl = $state<HTMLDivElement | null>(null);
  let workspaceLayoutEl = $state<HTMLDivElement | null>(null);
  let measuredSplitHeight = $state<number | null>(null);
  let measuredLayoutWidth = $state<number | null>(null);

  $effect(() => {
    if (typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(() => {
      if (workspaceSplitEl) {
        measuredSplitHeight = workspaceSplitEl.clientHeight > 0 ? workspaceSplitEl.clientHeight : null;
      }
      if (workspaceLayoutEl) {
        measuredLayoutWidth = workspaceLayoutEl.clientWidth > 0 ? workspaceLayoutEl.clientWidth : null;
      }
    });
    if (workspaceSplitEl) ro.observe(workspaceSplitEl);
    if (workspaceLayoutEl) ro.observe(workspaceLayoutEl);
    return () => {
      ro.disconnect();
    };
  });

  const bannerCount = $derived(
    (layoutLoadError || layoutSaveError ? 1 : 0) +
    (hostsError ? 1 : 0) +
    (sessionSyncError ? 1 : 0)
  );
  const fallbackVerticalChrome = $derived(
    TOPBAR_HEIGHT +
    TAB_STRIP_HEIGHT +
    (activeHost ? TAB_SUBBAR_HEIGHT : 0) +
    bannerCount * BANNER_HEIGHT
  );
  const actualContainerHeight = $derived(
    measuredSplitHeight ??
    (workspaceSplitEl && workspaceSplitEl.clientHeight > 0
      ? workspaceSplitEl.clientHeight
      : Math.max(0, windowHeight - fallbackVerticalChrome))
  );
  const actualContainerWidth = $derived(
    measuredLayoutWidth ??
    (workspaceLayoutEl && workspaceLayoutEl.clientWidth > 0
      ? workspaceLayoutEl.clientWidth
      : windowWidth)
  );

  let effectiveSizes = $derived(
    computeEffectiveSizes({
      containerWidth: actualContainerWidth,
      containerHeight: actualContainerHeight,
      isHostVisible: activeNav === 'connections' && isHostPanelVisible,
      isAiVisible: isAiPanelVisible,
      isSftpVisible: showSftpPanel,
      preferredHostWidth: liveHostWidth ?? hostPanelWidth,
      preferredAiWidth: liveAiWidth ?? aiPanelWidth,
      preferredSftpHeight: liveSftpHeight ?? sftpPanelHeight,
    })
  );

  function handleWindowResize() {
    if (typeof window !== 'undefined') {
      windowWidth = window.innerWidth;
      windowHeight = window.innerHeight;
      if (workspaceSplitEl) {
        measuredSplitHeight = workspaceSplitEl.clientHeight > 0 ? workspaceSplitEl.clientHeight : null;
      }
      if (workspaceLayoutEl) {
        measuredLayoutWidth = workspaceLayoutEl.clientWidth > 0 ? workspaceLayoutEl.clientWidth : null;
      }
    }
  }

  let sftpLastPaths = $state<Record<string, string>>({});
  /** True once the persisted layout has been applied, so the save effect does not
   *  write the defaults over the user's stored layout before it is read. */
  let layoutLoaded = $state(false);
  let reviewOperation = $state<{
    proposalId?: string;
    digest?: string;
    hostId: string;
    sessionId?: string;
    command: string;
    summary: string;
    risk: string;
    capability?: string;
    reason?: string;
    expirySeconds?: number;
    onSuccess?: () => void;
    onDismiss?: () => void;
    onApprovalStarted?: () => void;
    onResult?: (result: DemoApprovalResult) => void;
    onApprovalError?: (message: string) => void;
  } | null>(null);

  let aiAssistantRef = $state<any>(null);
  let terminalPanelRef = $state<any>(null);

  /**
   * Queue of prompts awaiting delivery to the assistant panel.
   *
   * The assistant panel is conditionally unmounted while hidden, so `aiAssistantRef`
   * is null when closed. All AI prompt submissions (top search box, terminal AI input,
   * explain-error action) reveal the panel if hidden and enqueue the prompt in this
   * parent-owned queue. Once the panel is mounted and bound to `aiAssistantRef`,
   * the delivery effect drains the queue in FIFO order and calls `sendPrompt`.
   *
   * Unmounting/collapsing the panel clears any unconsumed prompts so stale submissions
   * cannot survive across unmounts or duplicate on future mounts.
   */
  let pendingAiPromptQueue = $state<string[]>([]);

  function clearPendingAiPrompts() {
    pendingAiPromptQueue = [];
  }

  let unlistenSessionState: (() => void) | null = null;
  let sessionRefreshTimer: ReturnType<typeof setTimeout> | null = null;
  let sessionReadRevision = 0;

  function handlePrefillCommand(cmd: string) {
    if (terminalPanelRef?.prefillCommand) {
      terminalPanelRef.prefillCommand(cmd);
    }
  }

  function handleSftpPathConfirmed(hostId: string, path: string) {
    if (!hostId || !hosts.some((h) => h.id === hostId)) return;
    const canon = canonicalizeRemotePath(path);
    if (!canon) return;
    if (sftpLastPaths[hostId] === canon) return;
    sftpLastPaths = {
      ...sftpLastPaths,
      [hostId]: canon,
    };
  }

  const activeSession = $derived(activeHost ? sessions[activeHost.id] || null : null);
  const connectedSessionCount = $derived(
    Object.values(sessions).filter((session) => session.status === 'connected').length
  );
  const demoSessionCount = $derived(
    Object.values(sessions).filter((session) => session.status === 'connected' && session.isDemo).length
  );

  let runtimeProfile = $state<RuntimeProfileStatus | null>(null);
  let runtimeProfileError = $state<string | null>(null);
  let isLoadingRuntimeProfile = $state(true);
  const connectionMode = $derived({
    isIsolatedTrial: runtimeProfile?.isIsolatedTrial ?? false,
    memoryOnlyCredentials: runtimeProfile?.memoryOnlyCredentials ?? false,
    sshAgentSupported: runtimeProfile?.sshAgentSupported ?? false,
    isLoadingRuntimeProfile,
    profileLoadError: runtimeProfileError,
  });
  const reconnectBlock = $derived(activeHost ? getConnectionBlock(activeHost, connectionMode) : null);

  let terminalPreferences = $state<TerminalPreferences>({ ...DEFAULT_TERMINAL_PREFERENCES });
  let terminalPreferencesError = $state<string | null>(null);
  let isLoadingTerminalPreferences = $state(false);

  let currentReadId = 0;
  let lastAcknowledgedSaveRev = 0;
  let activeReadPromise: Promise<void> | null = null;

  function loadTerminalPreferences(): Promise<void> {
    if (isDestroyed) return Promise.resolve();
    if (activeReadPromise) {
      return activeReadPromise;
    }

    const thisReadId = ++currentReadId;
    const saveRevAtStart = lastAcknowledgedSaveRev;
    isLoadingTerminalPreferences = true;

    activeReadPromise = (async () => {
      try {
        const settings = await getAppSettings();
        if (isDestroyed) return;

        // An older read must NEVER overwrite a newer save
        if (lastAcknowledgedSaveRev > saveRevAtStart) {
          return;
        }

        terminalPreferences = resolveTerminalPreferences(settings, terminalPreferences);
        terminalPreferencesError = null;
      } catch (err) {
        if (isDestroyed) return;
        if (lastAcknowledgedSaveRev > saveRevAtStart) {
          return;
        }
        terminalPreferencesError = err instanceof Error ? err.message : String(err);
      } finally {
        if (currentReadId === thisReadId) {
          isLoadingTerminalPreferences = false;
          activeReadPromise = null;
        }
      }
    })();

    return activeReadPromise;
  }

  export function retryLoadTerminalPreferences(): Promise<void> {
    return loadTerminalPreferences();
  }

  export function getTerminalPreferences(): TerminalPreferences {
    return terminalPreferences;
  }

  onMount(() => {
    initWorkspace();
    void loadTerminalPreferences();
    registerSessionStateListener();
  });

  /** Debounce handle for layout writes. */
  let layoutSaveTimer: ReturnType<typeof setTimeout> | null = null;
  let isSaveInFlight = false;
  let inFlightRevision = 0;
  let inFlightSnapshot: WorkspaceLayout | null = null;
  let lastSavedSnapshot: WorkspaceLayout | null = null;
  let lastSavedRevision = 0;

  let latestIntentRevision = 0;
  let latestIntentSnapshot: WorkspaceLayout | null = null;

  type LayoutFieldKey =
    | 'hostPanelVisible'
    | 'sftpPanelVisible'
    | 'aiPanelVisible'
    | 'demoLogVisible'
    | 'hostPanelWidth'
    | 'aiPanelWidth'
    | 'sftpPanelHeight'
    | 'openHostIds'
    | 'activeHostId'
    | 'hostToolTab';

  const fieldIntentRevisions: Record<string, number> = {};
  const fieldAckRevisions: Record<string, number> = {};
  const pathIntentRevisions: Record<string, number> = {};
  const pathAckRevisions: Record<string, number> = {};

  let isHydratingLayout = false;
  let isApplyingClamp = false;
  let explicitlyClosedHostIds = new Set<string>();

  const initialFirstPaintSnapshot: WorkspaceLayout = {
    hostPanelVisible: true,
    sftpPanelVisible: false,
    aiPanelVisible: false,
    demoLogVisible: true,
    hostPanelWidth: DEFAULT_HOST_PANEL_WIDTH,
    aiPanelWidth: DEFAULT_AI_PANEL_WIDTH,
    sftpPanelHeight: DEFAULT_SFTP_PANEL_HEIGHT,
    openHostIds: [],
    activeHostId: null,
    sftpLastPaths: {},
    hostToolTab: DEFAULT_HOST_TOOL_TAB,
  };

  let lastObservedLayout: WorkspaceLayout = { ...initialFirstPaintSnapshot };

  function areFieldValuesEqual(
    field: LayoutFieldKey,
    a: WorkspaceLayout,
    b: WorkspaceLayout
  ): boolean {
    switch (field) {
      case 'hostPanelVisible':
        return a.hostPanelVisible === b.hostPanelVisible;
      case 'sftpPanelVisible':
        return a.sftpPanelVisible === b.sftpPanelVisible;
      case 'aiPanelVisible':
        return a.aiPanelVisible === b.aiPanelVisible;
      case 'demoLogVisible':
        return a.demoLogVisible === b.demoLogVisible;
      case 'hostPanelWidth':
        return a.hostPanelWidth === b.hostPanelWidth;
      case 'aiPanelWidth':
        return a.aiPanelWidth === b.aiPanelWidth;
      case 'sftpPanelHeight':
        return a.sftpPanelHeight === b.sftpPanelHeight;
      case 'openHostIds': {
        if (a.openHostIds.length !== b.openHostIds.length) return false;
        return a.openHostIds.every((id, idx) => id === b.openHostIds[idx]);
      }
      case 'activeHostId':
        return a.activeHostId === b.activeHostId;
      case 'hostToolTab':
        return a.hostToolTab === b.hostToolTab;
      default:
        return true;
    }
  }

  function isLayoutEqual(
    a: WorkspaceLayout,
    b: WorkspaceLayout | null | undefined
  ): boolean {
    if (!baseIsLayoutEqual(a, b)) return false;
    return a.hostToolTab === b!.hostToolTab;
  }

  function isFieldDirty(field: LayoutFieldKey): boolean {
    if (!layoutLoaded) {
      return (fieldIntentRevisions[field] ?? 0) > 0;
    }
    const intentRev = fieldIntentRevisions[field] ?? 0;
    const ackRev = fieldAckRevisions[field] ?? 0;
    if (intentRev > ackRev) return true;
    if (lastSavedSnapshot && latestIntentSnapshot) {
      return !areFieldValuesEqual(field, latestIntentSnapshot, lastSavedSnapshot);
    }
    return false;
  }

  function isPathDirty(hostId: string): boolean {
    if (!layoutLoaded) {
      return (pathIntentRevisions[hostId] ?? 0) > 0;
    }
    const intentRev = pathIntentRevisions[hostId] ?? 0;
    const ackRev = pathAckRevisions[hostId] ?? 0;
    if (intentRev > ackRev) return true;
    if (lastSavedSnapshot && latestIntentSnapshot) {
      return latestIntentSnapshot.sftpLastPaths[hostId] !== lastSavedSnapshot.sftpLastPaths[hostId];
    }
    return false;
  }

  interface ReadContext {
    readIntentRev: number;
    startFieldIntentRevs: Record<string, number>;
    startFieldAckRevs: Record<string, number>;
    startPathIntentRevs: Record<string, number>;
    startPathAckRevs: Record<string, number>;
  }

  function shouldFieldAcceptRead(field: LayoutFieldKey, ctx?: ReadContext): boolean {
    if (isFieldDirty(field)) {
      return false;
    }
    if (!ctx) {
      return true;
    }
    const currentIntent = fieldIntentRevisions[field] ?? 0;
    const startIntent = ctx.startFieldIntentRevs[field] ?? 0;
    if (currentIntent > startIntent) {
      return false;
    }
    const currentAck = fieldAckRevisions[field] ?? 0;
    const startAck = ctx.startFieldAckRevs[field] ?? 0;
    if (currentAck > startAck) {
      return false;
    }
    if (startIntent > startAck) {
      return false;
    }
    return true;
  }

  function shouldPathAcceptRead(hostId: string, ctx?: ReadContext): boolean {
    if (isPathDirty(hostId)) {
      return false;
    }
    if (!ctx) {
      return true;
    }
    const currentIntent = pathIntentRevisions[hostId] ?? 0;
    const startIntent = ctx.startPathIntentRevs[hostId] ?? 0;
    if (currentIntent > startIntent) {
      return false;
    }
    const currentAck = pathAckRevisions[hostId] ?? 0;
    const startAck = ctx.startPathAckRevs[hostId] ?? 0;
    if (currentAck > startAck) {
      return false;
    }
    if (startIntent > startAck) {
      return false;
    }
    return true;
  }

  let activeReadRevision = 0;
  let isDestroyed = false;

  function registerLayoutIntent(snapshot: WorkspaceLayout, delayMs = 250) {
    if (isDestroyed || !layoutLoaded) return;

    if (
      lastSavedSnapshot &&
      latestIntentSnapshot &&
      isLayoutEqual(snapshot, latestIntentSnapshot) &&
      (isLayoutEqual(snapshot, lastSavedSnapshot) || layoutSaveTimer !== null || isSaveInFlight)
    ) {
      return;
    }

    latestIntentRevision += 1;
    latestIntentSnapshot = { ...snapshot };
    const currentRev = latestIntentRevision;

    // Check if the new intent returns to the acknowledged backend state
    if (lastSavedSnapshot && isLayoutEqual(snapshot, lastSavedSnapshot)) {
      // Backend already matches this intent.
      // If a write is NOT in flight, cancel any pending debounce timer so obsolete intents never write.
      if (!isSaveInFlight) {
        if (layoutSaveTimer) {
          clearTimeout(layoutSaveTimer);
          layoutSaveTimer = null;
        }
        return;
      }
      // If a write IS in flight (e.g. B was dispatched to backend), B will overwrite backend with B.
      // We must cancel any debounce timer and let the in-flight write's completion handler
      // dispatch latest intent (A) without parallel concurrency.
      if (layoutSaveTimer) {
        clearTimeout(layoutSaveTimer);
        layoutSaveTimer = null;
      }
      return;
    }

    // New intent differs from last saved backend state.
    if (isSaveInFlight) {
      // A write is already in flight. Cancel any debounce timer because once the in-flight
      // write finishes, it will immediately coalesce and flush the newest intent.
      if (layoutSaveTimer) {
        clearTimeout(layoutSaveTimer);
        layoutSaveTimer = null;
      }
      return;
    }

    // No write in flight; schedule debounced save for latest intent
    if (layoutSaveTimer) {
      clearTimeout(layoutSaveTimer);
      layoutSaveTimer = null;
    }

    if (delayMs <= 0) {
      executeSave(snapshot, currentRev);
    } else {
      layoutSaveTimer = setTimeout(() => {
        layoutSaveTimer = null;
        executeSave(snapshot, currentRev);
      }, delayMs);
    }
  }

  async function executeSave(snapshot: WorkspaceLayout, rev: number) {
    if (isDestroyed || !layoutLoaded) return;
    if (isSaveInFlight) return;

    // Coalesce queued and debounced work to the newest snapshot
    const actualRev = latestIntentRevision;
    const actualSnapshot = latestIntentSnapshot ? { ...latestIntentSnapshot } : { ...snapshot };

    if (lastSavedSnapshot && isLayoutEqual(actualSnapshot, lastSavedSnapshot)) {
      return;
    }

    isSaveInFlight = true;
    inFlightRevision = actualRev;
    inFlightSnapshot = actualSnapshot;
    const capturedFieldRevisions = { ...fieldIntentRevisions };
    const capturedPathRevisions = { ...pathIntentRevisions };

    try {
      const acknowledged = await saveWorkspaceLayout(actualSnapshot);
      if (isDestroyed) return;
      layoutSaveError = null;

      // Backend acknowledges actualSnapshot (with native normalization/clamping)
      const acknowledgedSnapshot: WorkspaceLayout = acknowledged
        ? {
            ...actualSnapshot,
            hostPanelWidth: validateHostWidth(acknowledged.hostPanelWidth),
            aiPanelWidth: validateAiWidth(acknowledged.aiPanelWidth),
            sftpPanelHeight: validateSftpHeight(acknowledged.sftpPanelHeight),
            hostPanelVisible: acknowledged.hostPanelVisible,
            sftpPanelVisible: acknowledged.sftpPanelVisible,
            aiPanelVisible: acknowledged.aiPanelVisible,
            demoLogVisible: acknowledged.demoLogVisible,
            hostToolTab: normalizeHostToolTab(acknowledged.hostToolTab),
          }
        : { ...actualSnapshot };

      lastSavedSnapshot = { ...acknowledgedSnapshot };
      lastSavedRevision = Math.max(lastSavedRevision, actualRev);

      for (const [field, fRev] of Object.entries(capturedFieldRevisions)) {
        fieldAckRevisions[field] = Math.max(fieldAckRevisions[field] ?? 0, fRev);
      }
      for (const [hId, pRev] of Object.entries(capturedPathRevisions)) {
        pathAckRevisions[hId] = Math.max(pathAckRevisions[hId] ?? 0, pRev);
      }

      // Returned native clamps are allowed ONLY for the still-relevant intent, never metadata rollback
      if (actualRev === latestIntentRevision) {
        if (acknowledged) {
          const clampedH = validateHostWidth(acknowledged.hostPanelWidth);
          const clampedA = validateAiWidth(acknowledged.aiPanelWidth);
          const clampedS = validateSftpHeight(acknowledged.sftpPanelHeight);
          isApplyingClamp = true;
          try {
            if (clampedH !== hostPanelWidth) hostPanelWidth = clampedH;
            if (clampedA !== aiPanelWidth) aiPanelWidth = clampedA;
            if (clampedS !== sftpPanelHeight) sftpPanelHeight = clampedS;
            lastObservedLayout.hostPanelWidth = clampedH;
            lastObservedLayout.aiPanelWidth = clampedA;
            lastObservedLayout.sftpPanelHeight = clampedS;
          } finally {
            isApplyingClamp = false;
          }
        }
        latestIntentSnapshot = { ...acknowledgedSnapshot };
      }
    } catch (err) {
      if (isDestroyed) return;
      layoutSaveError = err instanceof Error ? err.message : '工作区布局保存未确认';
    } finally {
      isSaveInFlight = false;
      inFlightSnapshot = null;

      if (!isDestroyed && layoutLoaded) {
        if (
          latestIntentRevision > actualRev &&
          latestIntentSnapshot &&
          (!lastSavedSnapshot || !isLayoutEqual(latestIntentSnapshot, lastSavedSnapshot))
        ) {
          const nextRev = latestIntentRevision;
          const nextSnapshot = { ...latestIntentSnapshot };
          executeSave(nextSnapshot, nextRev);
        }
      }
    }
  }

  function retrySaveLayout() {
    if (isDestroyed || !layoutLoaded) return;
    layoutSaveError = null;
    const snapshot = captureLayoutSnapshot();
    latestIntentRevision += 1;
    latestIntentSnapshot = { ...snapshot };
    lastSavedSnapshot = null;
    executeSave(snapshot, latestIntentRevision);
  }

  function captureLayoutSnapshot(): WorkspaceLayout {
    return {
      hostPanelVisible: isHostPanelVisible,
      sftpPanelVisible: isSftpPanelVisible,
      aiPanelVisible: isAiPanelVisible,
      demoLogVisible: isDemoLogVisible,
      hostPanelWidth: validateHostWidth(hostPanelWidth),
      aiPanelWidth: validateAiWidth(aiPanelWidth),
      sftpPanelHeight: validateSftpHeight(sftpPanelHeight),
      openHostIds: openHosts.map((h) => h.id),
      activeHostId: activeHost?.id ?? null,
      sftpLastPaths: { ...sftpLastPaths },
      hostToolTab: normalizeHostToolTab(hostToolTab),
    };
  }

  /**
   * Persists the layout whenever a panel is toggled, resized or reordered.
   *
   * Guarded on `layoutLoaded` so the initial render cannot overwrite the stored
   * layout with defaults before it has been read. Writes are debounced and coalesced
   * so rapid modifications schedule a single coherent write.
   */
  $effect(() => {
    const vHosts = isHostPanelVisible;
    const vSftp = isSftpPanelVisible;
    const vAi = isAiPanelVisible;
    const vDemoLog = isDemoLogVisible;
    const hW = hostPanelWidth;
    const aW = aiPanelWidth;
    const sH = sftpPanelHeight;
    const openIds = openHosts.map((h) => h.id);
    const actId = activeHost?.id ?? null;
    const paths = { ...sftpLastPaths };
    const toolTab = hostToolTab;

    if (isDestroyed) return;

    const snapshot: WorkspaceLayout = {
      hostPanelVisible: vHosts,
      sftpPanelVisible: vSftp,
      aiPanelVisible: vAi,
      demoLogVisible: vDemoLog,
      hostPanelWidth: validateHostWidth(hW),
      aiPanelWidth: validateAiWidth(aW),
      sftpPanelHeight: validateSftpHeight(sH),
      openHostIds: openIds,
      activeHostId: actId,
      sftpLastPaths: paths,
      hostToolTab: normalizeHostToolTab(toolTab),
    };

    if (isHydratingLayout || isApplyingClamp) {
      return;
    }

    let hasFieldChanged = false;
    if (snapshot.hostPanelVisible !== lastObservedLayout.hostPanelVisible) {
      fieldIntentRevisions['hostPanelVisible'] = (fieldIntentRevisions['hostPanelVisible'] ?? 0) + 1;
      hasFieldChanged = true;
    }
    if (snapshot.sftpPanelVisible !== lastObservedLayout.sftpPanelVisible) {
      fieldIntentRevisions['sftpPanelVisible'] = (fieldIntentRevisions['sftpPanelVisible'] ?? 0) + 1;
      hasFieldChanged = true;
    }
    if (snapshot.aiPanelVisible !== lastObservedLayout.aiPanelVisible) {
      fieldIntentRevisions['aiPanelVisible'] = (fieldIntentRevisions['aiPanelVisible'] ?? 0) + 1;
      hasFieldChanged = true;
    }
    if (snapshot.demoLogVisible !== lastObservedLayout.demoLogVisible) {
      fieldIntentRevisions['demoLogVisible'] = (fieldIntentRevisions['demoLogVisible'] ?? 0) + 1;
      hasFieldChanged = true;
    }
    if (snapshot.hostPanelWidth !== lastObservedLayout.hostPanelWidth) {
      fieldIntentRevisions['hostPanelWidth'] = (fieldIntentRevisions['hostPanelWidth'] ?? 0) + 1;
      hasFieldChanged = true;
    }
    if (snapshot.aiPanelWidth !== lastObservedLayout.aiPanelWidth) {
      fieldIntentRevisions['aiPanelWidth'] = (fieldIntentRevisions['aiPanelWidth'] ?? 0) + 1;
      hasFieldChanged = true;
    }
    if (snapshot.sftpPanelHeight !== lastObservedLayout.sftpPanelHeight) {
      fieldIntentRevisions['sftpPanelHeight'] = (fieldIntentRevisions['sftpPanelHeight'] ?? 0) + 1;
      hasFieldChanged = true;
    }
    if (
      snapshot.openHostIds.length !== lastObservedLayout.openHostIds.length ||
      snapshot.openHostIds.some((id, idx) => id !== lastObservedLayout.openHostIds[idx])
    ) {
      fieldIntentRevisions['openHostIds'] = (fieldIntentRevisions['openHostIds'] ?? 0) + 1;
      hasFieldChanged = true;
    }
    if (snapshot.activeHostId !== lastObservedLayout.activeHostId) {
      fieldIntentRevisions['activeHostId'] = (fieldIntentRevisions['activeHostId'] ?? 0) + 1;
      hasFieldChanged = true;
    }
    if (snapshot.hostToolTab !== lastObservedLayout.hostToolTab) {
      fieldIntentRevisions['hostToolTab'] = (fieldIntentRevisions['hostToolTab'] ?? 0) + 1;
      hasFieldChanged = true;
    }

    const allPathKeys = new Set([
      ...Object.keys(snapshot.sftpLastPaths),
      ...Object.keys(lastObservedLayout.sftpLastPaths),
    ]);
    for (const hostId of allPathKeys) {
      if (snapshot.sftpLastPaths[hostId] !== lastObservedLayout.sftpLastPaths[hostId]) {
        pathIntentRevisions[hostId] = (pathIntentRevisions[hostId] ?? 0) + 1;
        hasFieldChanged = true;
      }
    }

    lastObservedLayout = {
      ...snapshot,
      openHostIds: [...snapshot.openHostIds],
      sftpLastPaths: { ...snapshot.sftpLastPaths },
    };

    if (hasFieldChanged) {
      latestIntentRevision += 1;
      latestIntentSnapshot = { ...snapshot };
    }

    if (!layoutLoaded) {
      return;
    }

    registerLayoutIntent(snapshot, 250);
  });

  onDestroy(() => {
    isDestroyed = true;
    clearPendingAiPrompts();
    if (layoutSaveTimer) {
      clearTimeout(layoutSaveTimer);
      layoutSaveTimer = null;
    }
    if (unlistenSessionState) {
      unlistenSessionState();
      unlistenSessionState = null;
    }
    if (sessionRefreshTimer) {
      clearTimeout(sessionRefreshTimer);
      sessionRefreshTimer = null;
    }
  });

  // ---------------------------------------------------------------------------
  // Authoritative host recency synchronisation
  // ---------------------------------------------------------------------------

  async function refreshRecentHosts(): Promise<void> {
    if (isDestroyed) return;
    recentReadRevision += 1;
    const currentRev = recentReadRevision;
    isLoadingRecentHosts = true;
    try {
      const resp = await listRecentHosts();
      if (isDestroyed || currentRev !== recentReadRevision) return;
      recentEntries = resp.entries ?? [];
      recentHistoryError = resp.lastError ?? null;
    } catch (err) {
      if (isDestroyed || currentRev !== recentReadRevision) return;
      recentHistoryError = err instanceof Error ? err.message : String(err);
      recentEntries = [];
    } finally {
      if (!isDestroyed && currentRev === recentReadRevision) {
        isLoadingRecentHosts = false;
      }
    }
  }

  // ---------------------------------------------------------------------------
  // Authoritative session synchronisation
  // ---------------------------------------------------------------------------

  /**
   * Rebuilds the session cache from the Rust session manager.
   *
   * The native list wins unconditionally: a session missing from it has really
   * gone, so a stale `connected` entry can never survive as a phantom connection.
   */
  async function refreshSessions(): Promise<void> {
    if (isDestroyed) return;
    const read = ++sessionReadRevision;
    let activeList: SessionInfo[];
    try {
      activeList = await listActiveSessions();
    } catch (error) {
      if (isDestroyed || read !== sessionReadRevision) return;
      throw error;
    }
    if (isDestroyed || read !== sessionReadRevision) return;
    const next: Record<string, SessionInfo> = {};
    for (const session of activeList) {
      const existing = next[session.hostId];
      if (!existing) {
        next[session.hostId] = session;
      } else if (session.generation > existing.generation) {
        next[session.hostId] = session;
      } else if (session.generation === existing.generation && session.status === 'connected' && existing.status !== 'connected') {
        next[session.hostId] = session;
      }
    }
    // Retain failed/error sessions from current workspace state if not superseded by an active session
    for (const [hostId, currentSession] of Object.entries(sessions)) {
      if (currentSession.status === 'error' && !next[hostId]) {
        next[hostId] = currentSession;
      }
    }
    sessions = next;
    sessionSyncError = null;

    // Keep hostLifecycles aligned with authoritative session state
    hostLifecycles = syncAuthoritativeSessionLifecycles(next, hostLifecycles);
  }

  /** Coalesces bursts of native state events into a single authoritative re-read. */
  function scheduleSessionRefresh() {
    if (sessionRefreshTimer) clearTimeout(sessionRefreshTimer);
    sessionRefreshTimer = setTimeout(() => {
      sessionRefreshTimer = null;
      refreshSessions().catch((err) => {
        sessionSyncError = err instanceof Error ? err.message : String(err);
      });
    }, 0);
  }

  async function registerSessionStateListener() {
    try {
      const release = await listenTerminalState((event: TerminalStateEvent) => {
        if (isDestroyed) return;
        const result = reduceTerminalLifecycleState(event, sessions, hostLifecycles);
        if (!result.accepted) return;

        hostLifecycles = result.nextLifecycles;
        scheduleSessionRefresh();
      });
      if (isDestroyed) release();
      else unlistenSessionState = release;
    } catch (err) {
      if (isDestroyed) return;
      sessionSyncError = err instanceof Error ? err.message : String(err);
    }
  }

  function applyLoadedLayout(
    layout: WorkspaceLayout,
    readIntentRev: number,
    readCtx?: ReadContext
  ) {
    isHydratingLayout = true;
    try {
      const persistedHostWidth = validateHostWidth(layout.hostPanelWidth);
      const persistedAiWidth = validateAiWidth(layout.aiPanelWidth);
      const persistedSftpHeight = validateSftpHeight(layout.sftpPanelHeight);

      // Filter persisted openHostIds against actual hosts preserving order
      const validOpenHosts: HostItem[] = [];
      const seen = new Set<string>();
      for (const id of layout.openHostIds ?? []) {
        if (explicitlyClosedHostIds.has(id)) continue;
        const found = hosts.find((h) => h.id === id);
        if (found && !seen.has(found.id)) {
          seen.add(found.id);
          validOpenHosts.push(found);
        }
      }

      // Retain valid locally opened hosts that were not explicitly closed
      const validLocalHosts: HostItem[] = [];
      for (const h of openHosts) {
        if (explicitlyClosedHostIds.has(h.id)) continue;
        const found = hosts.find((existing) => existing.id === h.id);
        if (found && !seen.has(found.id)) {
          seen.add(found.id);
          validLocalHosts.push(found);
        }
      }

      // Stable merge: restore stored tabs in stored order, then append valid locally opened tabs
      const mergedOpenHosts: HostItem[] = [...validOpenHosts, ...validLocalHosts];

      let restoredOpenHosts: HostItem[] = mergedOpenHosts;
      let restoredActiveHost: HostItem | null = null;
      if (mergedOpenHosts.length > 0) {
        const persistedActive = layout.activeHostId
          ? mergedOpenHosts.find((h) => h.id === layout.activeHostId)
          : null;
        restoredActiveHost = persistedActive ?? mergedOpenHosts[0]!;
      } else {
        restoredOpenHosts = [];
        const stillPresent = activeHost ? hosts.find((h) => h.id === activeHost!.id) : null;
        restoredActiveHost = stillPresent ?? hosts[0] ?? null;
      }

      // Restore only paths for hosts that still exist, host-scoped
      const validSftpPaths: Record<string, string> = {};
      const existingHostIds = new Set(hosts.map((h) => h.id));
      if (layout.sftpLastPaths && typeof layout.sftpLastPaths === 'object') {
        for (const [hostId, path] of Object.entries(layout.sftpLastPaths)) {
          if (existingHostIds.has(hostId) && typeof path === 'string') {
            const canon = canonicalizeRemotePath(path);
            if (canon) {
              validSftpPaths[hostId] = canon;
            }
          }
        }
      }

      // Merge: preserve fields modified by user or newer confirmed outcomes; restore untouched from backend
      const persistedToolTab = normalizeHostToolTab(layout.hostToolTab);
      if (shouldFieldAcceptRead('hostPanelVisible', readCtx)) {
        isHostPanelVisible = layout.hostPanelVisible;
      }
      if (shouldFieldAcceptRead('sftpPanelVisible', readCtx)) {
        isSftpPanelVisible = layout.sftpPanelVisible;
      }
      if (shouldFieldAcceptRead('aiPanelVisible', readCtx)) {
        isAiPanelVisible = layout.aiPanelVisible;
      }
      if (shouldFieldAcceptRead('demoLogVisible', readCtx)) {
        isDemoLogVisible = layout.demoLogVisible;
      }

      if (shouldFieldAcceptRead('hostPanelWidth', readCtx)) {
        hostPanelWidth = persistedHostWidth;
      }
      if (shouldFieldAcceptRead('aiPanelWidth', readCtx)) {
        aiPanelWidth = persistedAiWidth;
      }
      if (shouldFieldAcceptRead('sftpPanelHeight', readCtx)) {
        sftpPanelHeight = persistedSftpHeight;
      }

      if (!layoutLoaded || shouldFieldAcceptRead('openHostIds', readCtx)) {
        openHosts = restoredOpenHosts;
      }

      if (shouldFieldAcceptRead('activeHostId', readCtx)) {
        activeHost = restoredActiveHost;
      } else {
        // User explicitly chose activeHost: preserve the selection, and ensure it belongs to openHosts if valid
        if (activeHost && !openHosts.some((h) => h.id === activeHost!.id)) {
          const found = hosts.find((h) => h.id === activeHost!.id);
          if (found && !explicitlyClosedHostIds.has(found.id)) {
            openHosts = [...openHosts, found];
          }
        }
      }
      if (!activeHost && openHosts.length > 0) {
        activeHost = openHosts[0]!;
      }

      if (shouldFieldAcceptRead('hostToolTab', readCtx)) {
        hostToolTab = persistedToolTab;
      }

      const mergedSftpPaths: Record<string, string> = { ...sftpLastPaths };
      for (const [hId, p] of Object.entries(validSftpPaths)) {
        if (shouldPathAcceptRead(hId, readCtx)) {
          mergedSftpPaths[hId] = p;
        }
      }
      sftpLastPaths = mergedSftpPaths;

      const loadedSnapshot: WorkspaceLayout = {
        hostPanelVisible: isHostPanelVisible,
        sftpPanelVisible: isSftpPanelVisible,
        aiPanelVisible: isAiPanelVisible,
        demoLogVisible: isDemoLogVisible,
        hostPanelWidth: validateHostWidth(hostPanelWidth),
        aiPanelWidth: validateAiWidth(aiPanelWidth),
        sftpPanelHeight: validateSftpHeight(sftpPanelHeight),
        openHostIds: openHosts.map((h) => h.id),
        activeHostId: activeHost?.id ?? null,
        sftpLastPaths: { ...sftpLastPaths },
        hostToolTab: normalizeHostToolTab(hostToolTab),
      };

      const authoritativeSnapshot: WorkspaceLayout = {
        hostPanelVisible: layout.hostPanelVisible,
        sftpPanelVisible: layout.sftpPanelVisible,
        aiPanelVisible: layout.aiPanelVisible,
        demoLogVisible: layout.demoLogVisible,
        hostPanelWidth: persistedHostWidth,
        aiPanelWidth: persistedAiWidth,
        sftpPanelHeight: persistedSftpHeight,
        openHostIds: restoredOpenHosts.map((h) => h.id),
        activeHostId: restoredActiveHost?.id ?? null,
        sftpLastPaths: validSftpPaths,
        hostToolTab: persistedToolTab,
      };

      lastObservedLayout = {
        ...loadedSnapshot,
        openHostIds: [...loadedSnapshot.openHostIds],
        sftpLastPaths: { ...loadedSnapshot.sftpLastPaths },
      };

      latestIntentSnapshot = { ...loadedSnapshot };
      latestIntentRevision = Math.max(latestIntentRevision, lastSavedRevision) + 1;
      lastSavedRevision = Math.max(lastSavedRevision, readIntentRev);

      // If an acknowledged state already existed (e.g. reload/recovery), keep it;
      // protect fields that did not accept this read from having their confirmed state overwritten.
      // on initial startup, leave null so the initial normalized layout is saved and acknowledged.
      if (lastSavedSnapshot !== null) {
        lastSavedSnapshot = {
          hostPanelVisible: shouldFieldAcceptRead('hostPanelVisible', readCtx)
            ? layout.hostPanelVisible
            : lastSavedSnapshot.hostPanelVisible,
          sftpPanelVisible: shouldFieldAcceptRead('sftpPanelVisible', readCtx)
            ? layout.sftpPanelVisible
            : lastSavedSnapshot.sftpPanelVisible,
          aiPanelVisible: shouldFieldAcceptRead('aiPanelVisible', readCtx)
            ? layout.aiPanelVisible
            : lastSavedSnapshot.aiPanelVisible,
          demoLogVisible: shouldFieldAcceptRead('demoLogVisible', readCtx)
            ? layout.demoLogVisible
            : lastSavedSnapshot.demoLogVisible,
          hostPanelWidth: shouldFieldAcceptRead('hostPanelWidth', readCtx)
            ? persistedHostWidth
            : lastSavedSnapshot.hostPanelWidth,
          aiPanelWidth: shouldFieldAcceptRead('aiPanelWidth', readCtx)
            ? persistedAiWidth
            : lastSavedSnapshot.aiPanelWidth,
          sftpPanelHeight: shouldFieldAcceptRead('sftpPanelHeight', readCtx)
            ? persistedSftpHeight
            : lastSavedSnapshot.sftpPanelHeight,
          openHostIds: (!layoutLoaded || shouldFieldAcceptRead('openHostIds', readCtx))
            ? restoredOpenHosts.map((h) => h.id)
            : lastSavedSnapshot.openHostIds,
          activeHostId: shouldFieldAcceptRead('activeHostId', readCtx)
            ? (restoredActiveHost?.id ?? null)
            : lastSavedSnapshot.activeHostId,
          sftpLastPaths: {
            ...lastSavedSnapshot.sftpLastPaths,
            ...Object.fromEntries(
              Object.entries(validSftpPaths).filter(([hId]) => shouldPathAcceptRead(hId, readCtx))
            ),
          },
          hostToolTab: shouldFieldAcceptRead('hostToolTab', readCtx)
            ? persistedToolTab
            : lastSavedSnapshot.hostToolTab,
        };
      }

      layoutLoadError = null;
      layoutLoaded = true;

      if (lastSavedSnapshot !== null && !isSaveInFlight && !layoutSaveTimer) {
        if (!isLayoutEqual(loadedSnapshot, lastSavedSnapshot)) {
          registerLayoutIntent(loadedSnapshot, 250);
        }
      }
    } finally {
      isHydratingLayout = false;
    }
  }

  let profileLoadInFlight: Promise<RuntimeProfileStatus | null> | null = null;

  async function loadRuntimeProfile(forceRetry = false): Promise<RuntimeProfileStatus | null> {
    if (isDestroyed) return null;
    if (profileLoadInFlight && !forceRetry) {
      return profileLoadInFlight;
    }
    isLoadingRuntimeProfile = true;
    const task = (async () => {
      try {
        const status = await getRuntimeProfileStatus();
        if (!isDestroyed) {
          runtimeProfile = status;
          runtimeProfileError = null;
        }
        return status;
      } catch (err) {
        if (!isDestroyed) {
          runtimeProfileError = (err instanceof Error ? err.message : String(err)) || '运行模式读取失败';
          runtimeProfile = null;
        }
        return null;
      } finally {
        if (!isDestroyed) {
          isLoadingRuntimeProfile = false;
        }
        profileLoadInFlight = null;
      }
    })();
    profileLoadInFlight = task;
    return task;
  }

  async function initWorkspace() {
    if (isDestroyed) return;
    await loadRuntimeProfile();
    if (isDestroyed) return;
    void loadWorkspaceCatalog();

    isLoadingHosts = true;
    try {
      const fetchedHosts = await listHosts();
      if (isDestroyed) return;
      hosts = fetchedHosts ?? [];
      hostsError = null;
    } catch (err) {
      if (isDestroyed) return;
      hostsError = err instanceof Error ? err.message : String(err);
      isHydratingLayout = true;
      try {
        hosts = [];
        activeHost = null;
        openHosts = [];
        lastObservedLayout.activeHostId = null;
        lastObservedLayout.openHostIds = [];
      } finally {
        isHydratingLayout = false;
      }
    } finally {
      if (!isDestroyed) {
        isLoadingHosts = false;
      }
    }

    if (isDestroyed) return;
    refreshRecentHosts().catch(() => {});

    activeReadRevision += 1;
    const readRev = activeReadRevision;
    const readIntentRev = latestIntentRevision;
    const readCtx: ReadContext = {
      readIntentRev,
      startFieldIntentRevs: { ...fieldIntentRevisions },
      startFieldAckRevs: { ...fieldAckRevisions },
      startPathIntentRevs: { ...pathIntentRevisions },
      startPathAckRevs: { ...pathAckRevisions },
    };

    try {
      const layout = await getWorkspaceLayout();
      if (isDestroyed || readRev !== activeReadRevision) return;

      applyLoadedLayout(layout, readIntentRev, readCtx);
    } catch (err) {
      if (isDestroyed || readRev !== activeReadRevision) return;
      layoutLoadError = err instanceof Error ? err.message : '工作区布局恢复失败';
      layoutLoaded = false;
      isHydratingLayout = true;
      try {
        if (openHosts.length === 0) {
          const stillPresent = activeHost ? hosts.find((h) => h.id === activeHost!.id) : null;
          activeHost = stillPresent ?? hosts[0] ?? null;
        }
        sftpLastPaths = {};
        lastObservedLayout.activeHostId = activeHost?.id ?? null;
        lastObservedLayout.openHostIds = openHosts.map((h) => h.id);
        lastObservedLayout.sftpLastPaths = { ...sftpLastPaths };
        lastObservedLayout.hostToolTab = hostToolTab;
      } finally {
        isHydratingLayout = false;
      }
    }

    try {
      await refreshSessions();
    } catch (err) {
      sessionSyncError = err instanceof Error ? err.message : String(err);
    }
  }

  export async function retryLoadLayout() {
    if (isDestroyed) return;
    layoutLoadError = null;
    activeReadRevision += 1;
    const readRev = activeReadRevision;
    const readIntentRev = latestIntentRevision;
    const readCtx: ReadContext = {
      readIntentRev,
      startFieldIntentRevs: { ...fieldIntentRevisions },
      startFieldAckRevs: { ...fieldAckRevisions },
      startPathIntentRevs: { ...pathIntentRevisions },
      startPathAckRevs: { ...pathAckRevisions },
    };

    try {
      const layout = await getWorkspaceLayout();
      if (isDestroyed || readRev !== activeReadRevision) return;

      applyLoadedLayout(layout, readIntentRev, readCtx);
    } catch (err) {
      if (isDestroyed || readRev !== activeReadRevision) return;
      layoutLoadError = err instanceof Error ? err.message : '工作区布局恢复失败';
      layoutLoaded = false;
    }
  }

  // ---------------------------------------------------------------------------
  // Session operations
  // ---------------------------------------------------------------------------

  /**
   * Closes the live session for a host, if any, and re-syncs from the backend.
   *
   * `reservedAttempt` is supplied by a connect that already allocated its
   * sequence but has not started yet. Cleanup then cancels only older attempts:
   * if the user closes the tab during this wait, their close allocates a newer
   * sequence and overwrites this one, so the waiting connect must not resume.
   */
  async function closeHostSession(hostId: string, reservedAttempt?: number): Promise<void> {
    // Invalidate any in-flight connect before it can publish a session, and
    // cancel a first RDP handshake that has no session record yet. The attempt
    // number travels with the cancel so a native task that has not started yet
    // still observes the close before dialling.
    const attempt = reservedAttempt ?? nextConnectAttempt(hostId);
    const cancelThrough =
      reservedAttempt === undefined ? attempt : Math.max(0, attempt - 1);
    await cancelRdpConnect(hostId, cancelThrough);
    // A newer close/connect owns this host now. This cleanup must not release
    // its frame stream, clear its lifecycle, or close the session it publishes.
    if (!connectAttempts.isCurrent(hostId, attempt)) return;
    releaseRdpFrames(hostId);
    if (hostLifecycles[hostId]) {
      const nextLifecycles = { ...hostLifecycles };
      delete nextLifecycles[hostId];
      hostLifecycles = nextLifecycles;
    }
    if (pendingHosts[hostId]) {
      const nextPending = { ...pendingHosts };
      delete nextPending[hostId];
      pendingHosts = nextPending;
    }

    const existing = sessions[hostId];
    if (!existing) return;
    const existingSessionId = existing.sessionId;

    pendingHosts = { ...pendingHosts, [hostId]: 'closing' };
    try {
      await closeSession(existingSessionId);
    } catch {
      // A failed close must not leave a phantom entry behind: the refresh below
      // re-reads the authoritative state, and any surviving session stays visible.
    } finally {
      if (connectAttempts.isCurrent(hostId, attempt)) {
        const next = { ...pendingHosts };
        delete next[hostId];
        pendingHosts = next;
      }
    }

    // The session captured above is the only one this cleanup may remove. A
    // newer connect may have published a different session while close_session
    // was in flight.
    if (!connectAttempts.isCurrent(hostId, attempt)) return;
    if (sessions[hostId]?.sessionId === existingSessionId) {
      const nextSessions = { ...sessions };
      delete nextSessions[hostId];
      sessions = nextSessions;
    }

    await refreshSessions();
  }

  /** Requests a bounded RDP desktop that roughly matches the workspace area. */
  function resolveRdpDesktopWidth(): number {
    const available = typeof window === 'undefined' ? 1280 : window.innerWidth - 420;
    return Math.min(1920, Math.max(800, Math.floor(available)));
  }

  function resolveRdpDesktopHeight(): number {
    const available = typeof window === 'undefined' ? 800 : window.innerHeight - 200;
    return Math.min(1200, Math.max(600, Math.floor(available)));
  }

  function closedDuringConnectSession(host: HostItem): SessionInfo {
    return {
      sessionId: '',
      hostId: host.id,
      hostName: host.name,
      status: 'disconnected',
      connectedAtUtc: null,
      lastActivityUtc: Math.floor(Date.now() / 1000),
      errorMessage: null,
      isDemo: false,
      generation: 0,
    };
  }

  /** Explicit user-initiated connect. Tears down any prior session first. */
  async function connectHost(host: HostItem): Promise<SessionInfo> {
    const block = getConnectionBlock(host, connectionMode);
    if (block) throw new Error(block);
    activeHost = host;
    if (!openHosts.some((h) => h.id === host.id)) {
      openHosts = [...openHosts, host];
    }
    explicitlyClosedHostIds.delete(host.id);
    fieldIntentRevisions['activeHostId'] = (fieldIntentRevisions['activeHostId'] ?? 0) + 1;
    fieldIntentRevisions['openHostIds'] = (fieldIntentRevisions['openHostIds'] ?? 0) + 1;

    // Always start from a clean generation so a reconnect cannot inherit the
    // previous attempt's PTY, transfers or approvals. The attempt is allocated
    // before the cleanup wait: a tab closed during that wait supersedes it and
    // this function returns without dialling.
    const attempt = nextConnectAttempt(host.id);
    await closeHostSession(host.id, attempt);
    if (!connectAttempts.isCurrent(host.id, attempt)) {
      return closedDuringConnectSession(host);
    }

    // Reset lifecycle summary on explicit connect/reconnect
    const initialConnectingSummary: HostLifecycleSummary = {
      hostId: host.id,
      sessionId: '',
      generation: 0,
      sequence: 0,
      state: 'connecting',
      exitStatus: null,
      errorMessage: null,
      kind: 'connecting',
      label: '连接中...',
      tooltip: `正在连接 ${host.name}...`,
      isBenign: true,
      timestampUtc: Date.now(),
    };
    hostLifecycles = { ...hostLifecycles, [host.id]: initialConnectingSummary };

    pendingHosts = { ...pendingHosts, [host.id]: 'connecting' };
    try {
      const session =
        host.protocol === 'RDP'
          ? await connectRdpSession(
              host.id,
              resolveRdpDesktopWidth(),
              resolveRdpDesktopHeight(),
              attempt
            )
          : host.protocol === 'TIL'
            ? await connectSession(host.id, true)
            : await connectSession(host.id);
      if (!connectAttempts.isCurrent(host.id, attempt)) {
        // The tab was closed while the native connect was in flight. Never
        // publish that late session; close it if it actually connected.
        if (session.status === 'connected' && session.sessionId) {
          await closeSession(session.sessionId).catch(() => {});
        }
        return closedDuringConnectSession(host);
      }
      // Earlier snapshots cannot retire the just-created renderer before the
      // post-connect authoritative read has a chance to see the new session.
      sessionReadRevision++;
      sessions = { ...sessions, [host.id]: session };
      if (session.status === 'connected') {
        const connectedSummary: HostLifecycleSummary = {
          hostId: host.id,
          sessionId: session.sessionId,
          generation: session.generation,
          sequence: 0,
          state: 'connected',
          exitStatus: null,
          errorMessage: null,
          kind: 'connected',
          label: '已连接',
          tooltip: '会话已安全连接',
          isBenign: true,
          timestampUtc: Date.now(),
        };
        if (!hostLifecycles[host.id] || hostLifecycles[host.id]?.state === 'connecting') {
          hostLifecycles = { ...hostLifecycles, [host.id]: connectedSummary };
        }
        await refreshRecentHosts().catch(() => {});
      } else if (session.status === 'error') {
        const sanitizedErr = sanitizeLifecycleReason(session.errorMessage);
        const errSummary: HostLifecycleSummary = {
          hostId: host.id,
          sessionId: session.sessionId,
          generation: session.generation,
          sequence: 0,
          state: 'error',
          exitStatus: null,
          errorMessage: sanitizedErr || null,
          kind: 'error',
          label: sanitizedErr ? `连接失败: ${sanitizedErr.slice(0, 24)}` : '连接失败',
          tooltip: sanitizedErr ? `连接失败：${sanitizedErr}` : '连接失败',
          isBenign: false,
          timestampUtc: Date.now(),
        };
        hostLifecycles = { ...hostLifecycles, [host.id]: errSummary };
      }
      await refreshSessions();
      return session;
    } catch (err) {
      if (!connectAttempts.isCurrent(host.id, attempt)) {
        return closedDuringConnectSession(host);
      }
      const errMsg = err instanceof Error ? err.message : String(err);
      const sanitizedErr = sanitizeLifecycleReason(errMsg);
      const errSummary: HostLifecycleSummary = {
        hostId: host.id,
        sessionId: '',
        generation: 0,
        sequence: 0,
        state: 'error',
        exitStatus: null,
        errorMessage: sanitizedErr || null,
        kind: 'error',
        label: sanitizedErr ? `连接失败: ${sanitizedErr.slice(0, 24)}` : '连接失败',
        tooltip: sanitizedErr ? `连接失败：${sanitizedErr}` : '连接失败',
        isBenign: false,
        timestampUtc: Date.now(),
      };
      hostLifecycles = { ...hostLifecycles, [host.id]: errSummary };
      throw err;
    } finally {
      if (connectAttempts.isCurrent(host.id, attempt)) {
        const next = { ...pendingHosts };
        delete next[host.id];
        pendingHosts = next;
      }
    }
  }

  async function handleSelectHost(host: HostItem) {
    // Selection is view-only. It must not dial the host.
    activeHost = host;
    if (!openHosts.some((h) => h.id === host.id)) {
      openHosts = [...openHosts, host];
    }
    explicitlyClosedHostIds.delete(host.id);
    fieldIntentRevisions['activeHostId'] = (fieldIntentRevisions['activeHostId'] ?? 0) + 1;
    fieldIntentRevisions['openHostIds'] = (fieldIntentRevisions['openHostIds'] ?? 0) + 1;
  }

  async function handleSaveHost(hostData: Partial<HostItem> & { name: string; host: string }) {
    const outcome = await saveHost(hostData);
    const saved = outcome.host;

    // An endpoint change closes the host's live sessions — which is what invalidates
    // any pending proposal minted against the old address. Say so, rather than letting
    // the user find their terminal gone with no explanation.
    if (outcome.endpointChanged && outcome.sessionsClosed > 0) {
      hostsError = `已修改主机地址，因此关闭了 ${outcome.sessionsClosed} 个活动会话。此前针对旧地址的待审批操作已失效。`;
      await refreshSessions();
    }

    const updated = await listHosts();
    hosts = updated;
    if (activeHost?.id === saved.id) {
      activeHost = saved;
    } else if (!activeHost) {
      activeHost = saved;
    }
    openHosts = openHosts.map((h) => (h.id === saved.id ? saved : h));
    return saved;
  }

  async function handleConnectSavedHost(host: HostItem) {
    return await connectHost(host);
  }

  /**
   * Deletes a host through the native cleanup path.
   *
   * The native side stops live resources first and reports each step. Any partial
   * failure — a credential that could not be removed, a session that would not stop
   * — is surfaced rather than hidden behind a success message, because a
   * half-deletion that looks complete is the dangerous outcome.
   */
  async function handleDeleteHost(hostId: string) {
    // Stop the session before removing the configuration, so the UI can never end
    // up in the "host deleted but still connected in the background" state.
    await closeHostSession(hostId);

    let report;
    try {
      report = await deleteHostWithReport(hostId);
    } catch (err) {
      hostsError = err instanceof Error ? err.message : String(err);
      return;
    }

    const problems: string[] = [];
    if (!report.sessionStopped) {
      problems.push(`会话未能停止${report.sessionStopError ? `：${report.sessionStopError}` : ''}`);
    }
    if (!report.resourcesReleased) {
      problems.push('重新读取后仍发现该主机存在残留的会话或主机密钥挑战');
    }
    if (report.credentialsFailed.length > 0) {
      problems.push(
        `以下凭据未能删除，可能仍残留在系统凭据库中：${report.credentialsFailed
          .map((c) => c.kind)
          .join('、')}`
      );
    }
    if (problems.length > 0) {
      hostsError = `主机已删除，但存在问题：${problems.join('；')}`;
    }

    hosts = hosts.filter((h) => h.id !== hostId);

    if (sftpLastPaths[hostId] !== undefined) {
      const nextPaths = { ...sftpLastPaths };
      delete nextPaths[hostId];
      sftpLastPaths = nextPaths;
    }

    if (hostLifecycles[hostId]) {
      const nextLifecycles = { ...hostLifecycles };
      delete nextLifecycles[hostId];
      hostLifecycles = nextLifecycles;
    }

    const remainingOpen = openHosts.filter((h) => h.id !== hostId);
    openHosts = remainingOpen;
    explicitlyClosedHostIds.add(hostId);

    if (activeHost?.id === hostId) {
      const fallback = remainingOpen[0] ?? hosts.find((h) => h.id !== hostId) ?? null;
      activeHost = fallback;
    }

    await refreshSessions();
    await refreshRecentHosts().catch(() => {});
  }

  /**
   * Re-reads hosts after a group rename or delete.
   *
   * The native side re-points the member hosts inside the same operation, so the
   * workspace's copy is stale until it is re-read. Refreshing here keeps the host
   * list and the group list consistent instead of showing a host under a group that
   * no longer exists.
   */
  async function handleGroupsChanged() {
    try {
      const updated = await listHosts();
      hosts = updated ?? [];
      const current = activeHost ? hosts.find((h) => h.id === activeHost!.id) : null;
      if (current) {
        activeHost = current;
      }
      openHosts = openHosts.map((h) => hosts.find((x) => x.id === h.id) ?? h);
    } catch (err) {
      hostsError = err instanceof Error ? err.message : String(err);
    }
  }

  async function handleToggleFavorite(hostId: string) {    const isFav = await toggleFavoriteHost(hostId);
    hosts = hosts.map((h) => (h.id === hostId ? { ...h, isFavorite: isFav } : h));
    if (activeHost?.id === hostId) {
      activeHost = { ...activeHost, isFavorite: isFav };
    }
    openHosts = openHosts.map((h) => (h.id === hostId ? { ...h, isFavorite: isFav } : h));
  }

  async function handleSelectTab(hostId: string) {
    // Tab switching is view-only; it never opens a connection.
    const found = openHosts.find((h) => h.id === hostId) || hosts.find((h) => h.id === hostId);
    if (found) {
      activeHost = found;
      fieldIntentRevisions['activeHostId'] = (fieldIntentRevisions['activeHostId'] ?? 0) + 1;
    }
  }

  async function handleCloseTab(hostId: string) {
    explicitlyClosedHostIds.add(hostId);
    await closeHostSession(hostId);

    if (hostLifecycles[hostId]) {
      const nextLifecycles = { ...hostLifecycles };
      delete nextLifecycles[hostId];
      hostLifecycles = nextLifecycles;
    }

    const remaining = openHosts.filter((h) => h.id !== hostId);

    if (remaining.length === 0) {
      // Closing the last tab must not silently connect to another host.
      openHosts = [];
      activeHost = null;
      fieldIntentRevisions['openHostIds'] = (fieldIntentRevisions['openHostIds'] ?? 0) + 1;
      fieldIntentRevisions['activeHostId'] = (fieldIntentRevisions['activeHostId'] ?? 0) + 1;
      return;
    }

    openHosts = remaining;
    if (activeHost?.id === hostId) {
      activeHost = remaining[0]!;
    }
    fieldIntentRevisions['openHostIds'] = (fieldIntentRevisions['openHostIds'] ?? 0) + 1;
    fieldIntentRevisions['activeHostId'] = (fieldIntentRevisions['activeHostId'] ?? 0) + 1;
  }

  async function handleReconnectTab(hostId: string) {
    const found = hosts.find((h) => h.id === hostId) || openHosts.find((h) => h.id === hostId);
    if (!found) return;
    try {
      await connectHost(found);
    } catch {
      // Reconnect buttons have no awaiting caller. The mode notice or the
      // host's lifecycle already shows the reason. Form submissions still reject.
    }
  }

  function handleNewTab() {
    activeNav = 'connections';
  }

  /**
   * Handles a click on a global navigation destination.
   *
   * Showing the host list is gated on *two* pieces of workspace state — `activeNav`
   * and `isHostPanelVisible` — but a navigation click previously set only the
   * former. Once the panel had been collapsed (from its own control, or from the
   * top-bar layout menu), clicking "连接" re-assigned `activeNav` to the value it
   * already held: no state change, no re-render, and the button appeared dead,
   * with the layout menu as the only way back. Re-asserting visibility here makes
   * navigation and the collapse control consistent: asking for the connections
   * view always reveals it.
   */
  function handleNavChange(nav: string) {
    activeNav = nav;
    if (nav === 'connections') {
      isHostPanelVisible = true;
    }
  }

  function handleReviewOperation(op: ProposedOperation | {
    hostId: string;
    sessionId?: string;
    command: string;
    summary: string;
    risk: string;
    capability?: string;
    proposalId?: string;
    digest?: string;
    onSuccess?: () => void;
    onDismiss?: () => void;
    onApprovalStarted?: () => void;
    onResult?: (result: DemoApprovalResult) => void;
    onApprovalError?: (message: string) => void;
  }) {
    reviewOperation?.onDismiss?.();
    reviewOperation = {
      ...op,
      capability: op.capability ?? 'service:control',
    };
    isReviewOpen = true;
  }

  function handleCloseReview() {
    const dismissed = reviewOperation?.onDismiss;
    isReviewOpen = false;
    reviewOperation = null;
    dismissed?.();
  }

  function handleOpenSettings() {
    isSettingsOpen = true;
  }

  export function openSettings() {
    handleOpenSettings();
  }

  function handleCloseSettings() {
    isSettingsOpen = false;
  }

  export function closeSettings() {
    handleCloseSettings();
  }

  let lastAiConfigMutation = $state<AiConfigMutationEvent | null>(null);

  function handleAiConfigMutated(mutation: AiConfigMutationEvent) {
    lastAiConfigMutation = mutation;
    if (aiAssistantRef?.notifyConfigMutation) {
      void aiAssistantRef.notifyConfigMutation(mutation);
    }
  }

  function handleSettingsSaved(saved: AppSettings) {
    lastAcknowledgedSaveRev += 1;
    terminalPreferences = resolveTerminalPreferences(saved, terminalPreferences);
    terminalPreferencesError = null;
  }

  /**
   * Reveals the assistant and queues a prompt for it.
   *
   * This is the single entry point for every "ask the AI" affordance (the top
   * search box, the terminal's "生成命令" box, and the "解释报错" shortcut). It
   * never drops the request: if the panel is hidden it is expanded and the prompt
   * is queued, then delivered in FIFO order on mount by the effect below.
   */
  function dispatchAiPrompt(prompt: string) {
    const text = prompt.trim();
    if (!text) return;
    isAiPanelVisible = true;
    pendingAiPromptQueue = [...pendingAiPromptQueue, text];
  }

  function handleSendAiPrompt(prompt: string) {
    dispatchAiPrompt(prompt);
  }

  function handleExplainError(snippet: string) {
    dispatchAiPrompt(`请分析此错误日志并给出排障建议：\n${snippet}`);
  }

  let pendingLogContextAttachment = $state<RemoteLogContextAttachment | null>(null);

  function handleStageLogContext(attachment: RemoteLogContextAttachment) {
    isAiPanelVisible = true;
    if (aiAssistantRef?.stageLogContext) {
      aiAssistantRef.stageLogContext(attachment);
    } else {
      pendingLogContextAttachment = attachment;
    }
  }

  /**
   * Delivers queued prompts as soon as the assistant panel is mounted and ready.
   *
   * `$effect` runs after the DOM update, so when `isAiPanelVisible` flips to true
   * the panel is already mounted and `aiAssistantRef` is bound. The effect re-runs
   * when either the queued prompts, panel visibility, or the ref changes, so the
   * delivery is deterministic without polling or `await tick()`.
   *
   * When hidden, any undelivered prompts are discarded so stale prompts cannot
   * survive across unmounts. When mounted, prompts are drained in FIFO order
   * and delivered once without duplication.
   */
  $effect(() => {
    if (!isAiPanelVisible) {
      if (pendingAiPromptQueue.length > 0) {
        pendingAiPromptQueue = [];
      }
      pendingLogContextAttachment = null;
      return;
    }

    const panel = aiAssistantRef;
    if (panel?.stageLogContext && pendingLogContextAttachment) {
      const attachment = pendingLogContextAttachment;
      pendingLogContextAttachment = null;
      panel.stageLogContext(attachment);
    }

    if (!panel?.sendPrompt || pendingAiPromptQueue.length === 0) return;

    if (panel?.hasStagedLogContext?.()) {
      // Do not deliver prompts from queue while log context is staged to prevent overwriting draft or sending unreviewed log
      return;
    }

    const toSend = [...pendingAiPromptQueue];
    pendingAiPromptQueue = [];
    for (const prompt of toSend) {
      panel.sendPrompt(prompt);
    }
  });

  function handleHostResizeMove(previewWidth: number) {
    liveHostWidth = previewWidth;
  }
  function handleHostResizeCommit(finalWidth: number) {
    liveHostWidth = null;
    const bounded = validateHostWidth(finalWidth);
    if (bounded !== hostPanelWidth) {
      hostPanelWidth = bounded;
    }
  }
  function handleHostResizeCancel() {
    liveHostWidth = null;
  }

  function handleAiResizeMove(previewWidth: number) {
    liveAiWidth = previewWidth;
  }
  function handleAiResizeCommit(finalWidth: number) {
    liveAiWidth = null;
    const bounded = validateAiWidth(finalWidth);
    if (bounded !== aiPanelWidth) {
      aiPanelWidth = bounded;
    }
  }
  function handleAiResizeCancel() {
    liveAiWidth = null;
  }

  function handleSftpResizeMove(previewHeight: number) {
    liveSftpHeight = previewHeight;
  }
  function handleSftpResizeCommit(finalHeight: number) {
    liveSftpHeight = null;
    const bounded = validateSftpHeight(finalHeight);
    if (bounded !== sftpPanelHeight) {
      sftpPanelHeight = bounded;
    }
  }
  function handleSftpResizeCancel() {
    liveSftpHeight = null;
  }

  const commandPaletteItems = $derived(
    buildCommandPaletteItems({
      hosts,
      activeHostId: activeHost?.id ?? null,
      hostPanelVisible: isHostPanelVisible,
      sftpPanelVisible: isSftpPanelVisible,
      sftpEditorOpen,
      aiPanelVisible: isAiPanelVisible,
      demoLogAvailable: activeHost?.isDemo === true,
      demoLogVisible: isDemoLogVisible,
    }),
  );

  function handlePaletteShortcut(event: KeyboardEvent) {
    if (isSettingsOpen || isReviewOpen) return;
    if (!shouldOpenCommandPalette(event)) return;
    event.preventDefault();
    commandPaletteOpen = !commandPaletteOpen;
  }

  function applyPaletteAction(action: PaletteAction) {
    commandPaletteOpen = false;
    if (action.type === 'select-host') {
      const host = hosts.find((item) => item.id === action.hostId);
      if (host) void handleSelectHost(host);
      return;
    }
    if (action.type === 'toggle-panel') {
      if (action.panel === 'hosts') isHostPanelVisible = !isHostPanelVisible;
      else if (action.panel === 'sftp') isSftpPanelVisible = !isSftpPanelVisible;
      else if (action.panel === 'ai') {
        isAiPanelVisible = !isAiPanelVisible;
        if (!isAiPanelVisible) clearPendingAiPrompts();
      } else if (action.panel === 'logs' && activeHost?.isDemo === true) {
        isDemoLogVisible = !isDemoLogVisible;
      }
      return;
    }
    aiSearchFocusToken += 1;
  }

  const activeWorkspaceName = $derived(
    workspaceCatalog.find((workspace) => workspace.id === activeWorkspaceId)?.name ?? '个人工作区',
  );

  let activeCatalogReadSeq = 0;

  async function loadWorkspaceCatalog() {
    if (workspaceActionInFlight) return;
    const seq = ++workspaceCatalogRevision;
    const readSeq = ++activeCatalogReadSeq;
    isLoadingCatalog = true;
    try {
      const view = await getWorkspaceCatalog();
      if (isDestroyed || seq !== workspaceCatalogRevision) return;
      workspaceCatalog = view.workspaces;
      activeWorkspaceId = view.activeId;
      workspaceError = null;
      isCatalogLoaded = true;
    } catch (err) {
      if (isDestroyed || seq !== workspaceCatalogRevision) return;
      workspaceError = err instanceof Error ? err.message : '工作区目录读取失败';
    } finally {
      if (!isDestroyed && readSeq === activeCatalogReadSeq) {
        isLoadingCatalog = false;
      }
    }
  }

  async function retryLoadWorkspaceCatalog() {
    if (isDestroyed || workspaceActionInFlight) return;
    await loadWorkspaceCatalog();
  }

  function applySwitchedLayout(layout: WorkspaceLayout) {
    if (layoutSaveTimer) {
      clearTimeout(layoutSaveTimer);
      layoutSaveTimer = null;
    }
    isHydratingLayout = true;
    try {
      const open: HostItem[] = [];
      const seen = new Set<string>();
      for (const id of layout.openHostIds ?? []) {
        const found = hosts.find((host) => host.id === id);
        if (found && !seen.has(found.id)) {
          seen.add(found.id);
          open.push(found);
        }
      }
      explicitlyClosedHostIds.clear();
      openHosts = open;
      activeHost =
        (layout.activeHostId ? open.find((host) => host.id === layout.activeHostId) : null) ??
        open[0] ??
        null;
      isHostPanelVisible = layout.hostPanelVisible;
      isSftpPanelVisible = layout.sftpPanelVisible;
      isAiPanelVisible = layout.aiPanelVisible;
      isDemoLogVisible = layout.demoLogVisible;
      hostPanelWidth = validateHostWidth(layout.hostPanelWidth);
      aiPanelWidth = validateAiWidth(layout.aiPanelWidth);
      sftpPanelHeight = validateSftpHeight(layout.sftpPanelHeight);
      hostToolTab = normalizeHostToolTab(layout.hostToolTab);
      const paths: Record<string, string> = {};
      for (const [hostId, path] of Object.entries(layout.sftpLastPaths ?? {})) {
        if (!hosts.some((host) => host.id === hostId)) continue;
        const canon = canonicalizeRemotePath(path);
        if (canon) paths[hostId] = canon;
      }
      sftpLastPaths = paths;
      const snapshot = captureLayoutSnapshot();
      lastObservedLayout = {
        ...snapshot,
        openHostIds: [...snapshot.openHostIds],
        sftpLastPaths: { ...snapshot.sftpLastPaths },
      };
      lastSavedSnapshot = {
        ...snapshot,
        openHostIds: [...snapshot.openHostIds],
        sftpLastPaths: { ...snapshot.sftpLastPaths },
      };
      latestIntentSnapshot = { ...snapshot };
      latestIntentRevision += 1;
      lastSavedRevision = latestIntentRevision;
      const fields: LayoutFieldKey[] = [
        'hostPanelVisible',
        'sftpPanelVisible',
        'aiPanelVisible',
        'demoLogVisible',
        'hostPanelWidth',
        'aiPanelWidth',
        'sftpPanelHeight',
        'openHostIds',
        'activeHostId',
        'hostToolTab',
      ];
      for (const field of fields) {
        const next = (fieldIntentRevisions[field] ?? 0) + 1;
        fieldIntentRevisions[field] = next;
        fieldAckRevisions[field] = next;
      }
      for (const hostId of Object.keys(pathIntentRevisions)) {
        const next = (pathIntentRevisions[hostId] ?? 0) + 1;
        pathIntentRevisions[hostId] = next;
        pathAckRevisions[hostId] = next;
      }
    } finally {
      isHydratingLayout = false;
    }
  }

  async function handleSwitchWorkspace(workspaceId: string) {
    if (workspaceActionInFlight || !layoutLoaded || workspaceId === activeWorkspaceId) return;
    const seq = ++workspaceCatalogRevision;
    activeCatalogReadSeq++;
    workspaceActionInFlight = true;
    workspaceError = null;
    isLoadingCatalog = false;
    try {
      const outcome = await switchWorkspace(workspaceId, captureLayoutSnapshot());
      if (isDestroyed || seq !== workspaceCatalogRevision) return;
      applySwitchedLayout(outcome.layout);
      workspaceCatalog = outcome.catalog.workspaces;
      activeWorkspaceId = outcome.catalog.activeId;
      isCatalogLoaded = true;
      isLoadingCatalog = false;
    } catch (err) {
      if (!isDestroyed && seq === workspaceCatalogRevision) {
        workspaceError = err instanceof Error ? err.message : '切换工作区失败';
      }
    } finally {
      if (seq === workspaceCatalogRevision) {
        workspaceActionInFlight = false;
        isLoadingCatalog = false;
      }
    }
  }

  async function handleCreateWorkspace(name: string) {
    if (workspaceActionInFlight || !layoutLoaded) return;
    const seq = ++workspaceCatalogRevision;
    activeCatalogReadSeq++;
    workspaceActionInFlight = true;
    workspaceError = null;
    isLoadingCatalog = false;
    try {
      const outcome = await createWorkspace(name, captureLayoutSnapshot());
      if (isDestroyed || seq !== workspaceCatalogRevision) return;
      applySwitchedLayout(outcome.layout);
      workspaceCatalog = outcome.catalog.workspaces;
      activeWorkspaceId = outcome.catalog.activeId;
      isCatalogLoaded = true;
      isLoadingCatalog = false;
    } catch (err) {
      if (!isDestroyed && seq === workspaceCatalogRevision) {
        workspaceError = err instanceof Error ? err.message : '新建工作区失败';
      }
    } finally {
      if (seq === workspaceCatalogRevision) {
        workspaceActionInFlight = false;
        isLoadingCatalog = false;
      }
    }
  }

  async function handleRenameWorkspace(workspaceId: string, name: string) {
    if (workspaceActionInFlight) return;
    const seq = ++workspaceCatalogRevision;
    activeCatalogReadSeq++;
    workspaceActionInFlight = true;
    workspaceError = null;
    isLoadingCatalog = false;
    try {
      const view = await renameWorkspace(workspaceId, name);
      if (isDestroyed || seq !== workspaceCatalogRevision) return;
      workspaceCatalog = view.workspaces;
      activeWorkspaceId = view.activeId;
      isCatalogLoaded = true;
      isLoadingCatalog = false;
    } catch (err) {
      if (!isDestroyed && seq === workspaceCatalogRevision) {
        workspaceError = err instanceof Error ? err.message : '重命名工作区失败';
      }
    } finally {
      if (seq === workspaceCatalogRevision) {
        workspaceActionInFlight = false;
        isLoadingCatalog = false;
      }
    }
  }

  async function handleDeleteWorkspace(workspaceId: string) {
    if (workspaceActionInFlight) return;
    const seq = ++workspaceCatalogRevision;
    activeCatalogReadSeq++;
    workspaceActionInFlight = true;
    workspaceError = null;
    isLoadingCatalog = false;
    try {
      const view = await deleteWorkspace(workspaceId);
      if (isDestroyed || seq !== workspaceCatalogRevision) return;
      workspaceCatalog = view.workspaces;
      activeWorkspaceId = view.activeId;
      isCatalogLoaded = true;
      isLoadingCatalog = false;
    } catch (err) {
      if (!isDestroyed && seq === workspaceCatalogRevision) {
        workspaceError = err instanceof Error ? err.message : '删除工作区失败';
      }
    } finally {
      if (seq === workspaceCatalogRevision) {
        workspaceActionInFlight = false;
        isLoadingCatalog = false;
      }
    }
  }
</script>

<svelte:window onresize={handleWindowResize} onkeydown={handlePaletteShortcut} />

<div class="app-root">
  <TopBar
    connectedSessions={connectedSessionCount}
    demoSessions={demoSessionCount}
    onSearch={handleSendAiPrompt}
    hostPanelVisible={isHostPanelVisible}
    sftpPanelVisible={showSftpPanel}
    aiPanelVisible={isAiPanelVisible}
    demoLogVisible={isDemoLogVisible}
    demoLogAvailable={activeHost?.isDemo === true}
    onToggleHostPanel={() => (isHostPanelVisible = !isHostPanelVisible)}
    onToggleSftpPanel={() => (isSftpPanelVisible = !isSftpPanelVisible)}
    onToggleAiPanel={() => {
      isAiPanelVisible = !isAiPanelVisible;
      if (!isAiPanelVisible) clearPendingAiPrompts();
    }}
    onToggleDemoLog={() => (isDemoLogVisible = !isDemoLogVisible)}
    isIsolatedTrial={runtimeProfile?.isIsolatedTrial ?? false}
    profileLoadError={runtimeProfileError}
    isLoadingRuntimeProfile={isLoadingRuntimeProfile}
    onOpenCommandPalette={() => (commandPaletteOpen = true)}
    focusAiSearchToken={aiSearchFocusToken}
    activeWorkspace={activeWorkspaceName}
    workspaces={workspaceCatalog}
    {activeWorkspaceId}
    onSwitchWorkspace={handleSwitchWorkspace}
    onCreateWorkspace={handleCreateWorkspace}
    onRenameWorkspace={handleRenameWorkspace}
    onDeleteWorkspace={handleDeleteWorkspace}
    {workspaceError}
    {isLoadingCatalog}
    {isCatalogLoaded}
    onRetryCatalog={retryLoadWorkspaceCatalog}
  >
    {#snippet hostTabs()}
      <HostTabBar
        {activeHost}
        {openHosts}
        {sessions}
        lifecycles={hostLifecycles}
        {pendingHosts}
        onSelectTab={handleSelectTab}
        onCloseTab={handleCloseTab}
        onReconnectTab={handleReconnectTab}
        {reconnectBlock}
        onNewTab={handleNewTab}
      />
    {/snippet}
  </TopBar>

  {#if layoutLoadError}
    <div class="layout-sync-banner read-error" role="alert" data-testid="layout-load-error-banner">
      <span>工作区布局恢复失败：{layoutLoadError}</span>
      <button type="button" onclick={retryLoadLayout} data-testid="btn-retry-load-layout">重试恢复</button>
    </div>
  {:else if layoutSaveError}
    <div class="layout-sync-banner write-error" role="alert" data-testid="layout-save-error-banner">
      <span>工作区布局保存未确认：{layoutSaveError}</span>
      <button type="button" onclick={retrySaveLayout} data-testid="btn-retry-save-layout">重试保存</button>
    </div>
  {/if}

  {#if hostsError}
    <div class="session-sync-banner" role="alert">
      <span>主机列表加载失败：{hostsError}</span>
      <button type="button" onclick={() => initWorkspace()}>重试</button>
    </div>
  {/if}

  {#if sessionSyncError}
    <div class="session-sync-banner" role="alert">
      <span>会话状态同步失败：{sessionSyncError}</span>
      <button type="button" onclick={() => refreshSessions().catch(() => {})}>重试</button>
    </div>
  {/if}

  {#if terminalPreferencesError}
    <div class="session-sync-banner terminal-preferences-banner" role="alert" data-testid="terminal-preferences-error-banner">
      <span>终端偏好加载失败：{terminalPreferencesError}</span>
      <button
        type="button"
        onclick={() => retryLoadTerminalPreferences()}
        disabled={isLoadingTerminalPreferences}
        data-testid="btn-retry-terminal-preferences"
      >
        {isLoadingTerminalPreferences ? '重试中…' : '重试'}
      </button>
    </div>
  {/if}

  <div class="workspace-layout" bind:this={workspaceLayoutEl}>
    <SidebarNav
      {activeNav}
      onNavChange={handleNavChange}
      onOpenSettings={handleOpenSettings}
      hostPanelVisible={isHostPanelVisible}
      sftpPanelVisible={showSftpPanel}
      aiPanelVisible={isAiPanelVisible}
      onToggleHostPanel={() => (isHostPanelVisible = !isHostPanelVisible)}
      onToggleSftpPanel={() => (isSftpPanelVisible = !isSftpPanelVisible)}
      onToggleAiPanel={() => {
        isAiPanelVisible = !isAiPanelVisible;
        if (!isAiPanelVisible) clearPendingAiPrompts();
      }}
    />

    {#if activeNav === 'connections' && isHostPanelVisible}
      <ConnectionManager
        {hosts}
        {isLoadingHosts}
        recentEntries={recentEntries}
        isLoadingRecent={isLoadingRecentHosts}
        recentLoadError={recentHistoryError}
        onRetryRecentHistory={refreshRecentHosts}
        selectedHostId={activeHost?.id}
        {sessions}
        lifecycles={hostLifecycles}
        {pendingHosts}
        width={effectiveSizes.effectiveHostWidth}
        onSelectHost={handleSelectHost}
        onSaveHost={handleSaveHost}
        onConnectHost={handleConnectSavedHost}
        onDeleteHost={handleDeleteHost}
        onToggleFavorite={handleToggleFavorite}
        onGroupsChanged={handleGroupsChanged}
        onCollapse={() => (isHostPanelVisible = false)}
        isIsolatedTrial={runtimeProfile?.isIsolatedTrial ?? false}
        memoryOnlyCredentials={runtimeProfile?.memoryOnlyCredentials ?? false}
        profileLoadError={runtimeProfileError}
        isLoadingRuntimeProfile={isLoadingRuntimeProfile}
        sshAgentSupported={runtimeProfile?.sshAgentSupported ?? false}
        onRetryRuntimeProfile={() => loadRuntimeProfile()}
      />
      <PanelResizeHandle
        orientation="vertical"
        expandDirection="right"
        currentSize={liveHostWidth ?? hostPanelWidth}
        displayedSize={effectiveSizes.effectiveHostWidth}
        min={HOST_PANEL_MIN_WIDTH}
        max={HOST_PANEL_MAX_WIDTH}
        disabled={!layoutLoaded}
        ariaLabel="调整主机列表面板宽度"
        ariaControls="connection-manager-panel"
        testId="resize-handle-host"
        onResizeMove={handleHostResizeMove}
        onResizeCommit={handleHostResizeCommit}
        onResizeCancel={handleHostResizeCancel}
      />
    {/if}

    <main class="center-content" aria-label="主机终端与工作区">
      <div class="workspace-split" bind:this={workspaceSplitEl}>
        <TerminalPanel
          bind:this={terminalPanelRef}
          {activeHost}
          {activeSession}
          workspaceSessions={sessions}
          activeLifecycle={activeHost ? hostLifecycles[activeHost.id] : null}
          pendingConnect={Boolean(activeHost && pendingHosts[activeHost.id] === 'connecting')}
          onSendAiPrompt={handleSendAiPrompt}
          onExplainError={handleExplainError}
          onReconnect={() => activeHost && handleReconnectTab(activeHost.id)}
          {reconnectBlock}
          onRetryProfile={runtimeProfileError && !isLoadingRuntimeProfile ? () => loadRuntimeProfile() : undefined}
          showDemoLog={isDemoLogVisible}
          onCollapseDemoLog={() => (isDemoLogVisible = false)}
          onStageLogContext={handleStageLogContext}
          {terminalPreferences}
        />
        {#if showSftpPanel}
          <PanelResizeHandle
            orientation="horizontal"
            expandDirection="up"
            currentSize={liveSftpHeight ?? sftpPanelHeight}
            displayedSize={effectiveSizes.effectiveSftpHeight}
            min={SFTP_PANEL_MIN_HEIGHT}
            max={SFTP_PANEL_MAX_HEIGHT}
            disabled={!layoutLoaded}
            ariaLabel="调整SFTP与工具面板高度"
            ariaControls="sftp-panel"
            testId="resize-handle-sftp"
            onResizeMove={handleSftpResizeMove}
            onResizeCommit={handleSftpResizeCommit}
            onResizeCancel={handleSftpResizeCancel}
          />
          <SftpPanel
            bind:this={sftpPanelRef}
            files={[]}
            transfers={[]}
            height={effectiveSizes.effectiveSftpHeight}
            activeHostProtocol={activeHost?.protocol}
            activeHostId={activeHost?.id}
            activeHostName={activeHost?.name}
            activeSessionId={activeSession?.sessionId}
            activeSessionStatus={activeSession?.status}
            activeSessionGeneration={activeSession?.generation}
            restoredPath={activeHost ? sftpLastPaths[activeHost.id] : undefined}
            onPathConfirmed={(path, hostId) => {
              const targetHostId = hostId ?? activeHost?.id;
              if (targetHostId && activeHost?.id === targetHostId) {
                handleSftpPathConfirmed(targetHostId, path);
              }
            }}
            onPrefillCommand={handlePrefillCommand}
            onReviewCommand={handleReviewOperation}
            onCollapse={() => (isSftpPanelVisible = false)}
            bind:activeToolTab={hostToolTab}
          />
        {/if}
      </div>
    </main>

    {#if isAiPanelVisible}
      <!--
        No `messages` prop is passed. The workspace must never seed the assistant
        with fixture conversations: a real host opens with an empty conversation,
        and its own persisted history is loaded by the panel. Demo content is
        confined to the demo data domain and is never injected into a real host.
      -->
      <PanelResizeHandle
        orientation="vertical"
        expandDirection="left"
        currentSize={liveAiWidth ?? aiPanelWidth}
        displayedSize={effectiveSizes.effectiveAiWidth}
        min={AI_PANEL_MIN_WIDTH}
        max={AI_PANEL_MAX_WIDTH}
        disabled={!layoutLoaded}
        ariaLabel="调整AI助手面板宽度"
        ariaControls="ai-assistant-panel"
        testId="resize-handle-ai"
        onResizeMove={handleAiResizeMove}
        onResizeCommit={handleAiResizeCommit}
        onResizeCancel={handleAiResizeCancel}
      />
      <AiAssistantPanel
        bind:this={aiAssistantRef}
        {activeHost}
        activeSession={activeHost?.protocol === 'SSH' ? activeSession : null}
        width={effectiveSizes.effectiveAiWidth}
        lastConfigMutation={lastAiConfigMutation}
        onReviewOperation={handleReviewOperation}
        onCollapse={() => {
          isAiPanelVisible = false;
          clearPendingAiPrompts();
        }}
      />
    {/if}
  </div>

  {#if commandPaletteOpen}
    <CommandPalette
      items={commandPaletteItems}
      onPick={applyPaletteAction}
      onClose={() => (commandPaletteOpen = false)}
    />
  {/if}

  <OperationReviewDialog
    isOpen={isReviewOpen}
    operation={reviewOperation}
    onClose={handleCloseReview}
  />

  <SettingsModal
    isOpen={isSettingsOpen}
    onClose={handleCloseSettings}
    onAiConfigMutated={handleAiConfigMutated}
    onSettingsSaved={handleSettingsSaved}
    isIsolatedTrial={runtimeProfile?.isIsolatedTrial ?? false}
    memoryOnlyCredentials={runtimeProfile?.memoryOnlyCredentials ?? false}
    profileLoadError={runtimeProfileError}
    isLoadingRuntimeProfile={isLoadingRuntimeProfile}
  />
</div>

<style>
  .app-root {
    width: 100vw;
    height: 100vh;
    display: flex;
    flex-direction: column;
    overflow: hidden;
    background: var(--bg-app);
    color: var(--text-primary);
  }

  .session-sync-banner {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 6px 12px;
    font-size: 12px;
    color: var(--danger-text, #f09595);
    background: var(--danger-bg, #2a1416);
    border-bottom: 1px solid var(--danger-border, #a32d2d);
  }

  .session-sync-banner button {
    padding: 2px 10px;
    font-size: 12px;
    cursor: pointer;
    color: inherit;
    background: transparent;
    border: 1px solid currentColor;
    border-radius: 4px;
  }

  .layout-sync-banner {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 6px 12px;
    font-size: 12px;
    color: var(--warning-text, #f59e0b);
    background: var(--warning-bg, #2b1f09);
    border-bottom: 1px solid var(--warning-border, #78350f);
  }

  .layout-sync-banner.read-error {
    color: var(--danger-text, #f09595);
    background: var(--danger-bg, #2a1416);
    border-bottom: 1px solid var(--danger-border, #a32d2d);
  }

  .layout-sync-banner button {
    padding: 2px 10px;
    font-size: 12px;
    cursor: pointer;
    color: inherit;
    background: transparent;
    border: 1px solid currentColor;
    border-radius: 4px;
  }

  .workspace-layout {
    flex: 1;
    display: flex;
    min-height: 0;
    overflow: hidden;
  }

  .center-content {
    flex: 1;
    display: flex;
    flex-direction: column;
    min-width: 0;
    background: var(--bg-app);
  }

  .workspace-split {
    flex: 1;
    display: flex;
    flex-direction: column;
    min-height: 0;
  }
</style>
