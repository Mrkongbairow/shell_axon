<script lang="ts">
  import { onMount, onDestroy } from 'svelte';
  import TopBar from './components/TopBar.svelte';
  import SidebarNav from './components/SidebarNav.svelte';
  import ConnectionManager from './components/ConnectionManager.svelte';
  import HostTabBar from './components/HostTabBar.svelte';
  import TerminalPanel from './components/TerminalPanel.svelte';
  import SftpPanel from './components/SftpPanel.svelte';
  import AiAssistantPanel from './components/AiAssistantPanel.svelte';
  import OperationReviewDialog from './components/OperationReviewDialog.svelte';
  import SettingsModal from './components/SettingsModal.svelte';

  import type {
    HostItem,
    SessionInfo,
    ProposedOperation,
    TerminalStateEvent,
  } from './types/workspace';
  import {
    listHosts,
    saveHost,
    deleteHost,
    toggleFavoriteHost,
    connectSession,
    closeSession,
    listActiveSessions,
    listenTerminalState,
    getWorkspaceLayout,
    saveWorkspaceLayout,
    deleteHostWithReport,
  } from './services/tauriClient';

  let activeNav = $state('connections');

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
  let isAiPanelVisible = $state(false);
  let isDemoLogVisible = $state(true);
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
  } | null>(null);

  let aiAssistantRef = $state<any>(null);
  let terminalPanelRef = $state<any>(null);

  /**
   * Prompt queued for the assistant until its panel is mounted.
   *
   * The assistant panel is unmounted while hidden, so `aiAssistantRef` is null
   * then and a direct `sendPrompt` call would be dropped without a trace. Rather
   * than race the mount (polling the ref, or `await tick()`), the prompt is stored
   * here and delivered by the effect below once the panel has actually mounted —
   * a state hand-off with no timing window.
   */
  let pendingAiPrompt = $state<string | null>(null);

  let unlistenSessionState: (() => void) | null = null;
  let sessionRefreshTimer: ReturnType<typeof setTimeout> | null = null;

  function handlePrefillCommand(cmd: string) {
    if (terminalPanelRef?.prefillCommand) {
      terminalPanelRef.prefillCommand(cmd);
    }
  }

  const activeSession = $derived(activeHost ? sessions[activeHost.id] || null : null);
  const connectedSessionCount = $derived(
    Object.values(sessions).filter((session) => session.status === 'connected').length
  );
  const demoSessionCount = $derived(
    Object.values(sessions).filter((session) => session.status === 'connected' && session.isDemo).length
  );

  onMount(() => {
    initWorkspace();
    registerSessionStateListener();
  });

  /** Debounce handle for layout writes. */
  let layoutSaveTimer: ReturnType<typeof setTimeout> | null = null;

  /**
   * Persists the layout whenever a panel is toggled.
   *
   * Guarded on `layoutLoaded` so the initial render cannot overwrite the stored
   * layout with the defaults before it has been read. Writes are debounced because
   * toggling several panels in a row would otherwise write several times.
   */
  $effect(() => {
    const snapshot = {
      hostPanelVisible: isHostPanelVisible,
      sftpPanelVisible: isSftpPanelVisible,
      aiPanelVisible: isAiPanelVisible,
      demoLogVisible: isDemoLogVisible,
    };
    if (!layoutLoaded) return;

    if (layoutSaveTimer) clearTimeout(layoutSaveTimer);
    layoutSaveTimer = setTimeout(() => {
      saveWorkspaceLayout({
        ...snapshot,
        hostPanelWidth: 260,
        aiPanelWidth: 380,
        sftpPanelHeight: 240,
      }).catch(() => {
        // A layout write failure is cosmetic; the user keeps working and the next
        // toggle retries.
      });
    }, 250);
  });

  onDestroy(() => {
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
  // Authoritative session synchronisation
  // ---------------------------------------------------------------------------

  /**
   * Rebuilds the session cache from the Rust session manager.
   *
   * The native list wins unconditionally: a session missing from it has really
   * gone, so a stale `connected` entry can never survive as a phantom connection.
   */
  async function refreshSessions(): Promise<void> {
    const activeList = await listActiveSessions();
    const next: Record<string, SessionInfo> = {};
    for (const session of activeList) {
      next[session.hostId] = session;
    }
    sessions = next;
    sessionSyncError = null;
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
      unlistenSessionState = await listenTerminalState((event: TerminalStateEvent) => {
        const current = Object.values(sessions).find((s) => s.sessionId === event.sessionId);
        // Events for sessions this workspace does not track (e.g. a superseded
        // generation from a closed tab) must not drive the UI.
        if (!current) return;
        // Ignore anything bound to an older generation than the authoritative one.
        if (event.generation < current.generation) return;
        scheduleSessionRefresh();
      });
    } catch (err) {
      sessionSyncError = err instanceof Error ? err.message : String(err);
    }
  }

  async function initWorkspace() {
    isLoadingHosts = true;
    try {
      const fetchedHosts = await listHosts();
      hosts = fetchedHosts ?? [];
      // Restore the selection only if it still exists; otherwise fall back to the
      // first real host. With no saved hosts this stays null, and the workspace
      // shows an empty state rather than inventing one.
      const stillPresent = activeHost ? hosts.find((h) => h.id === activeHost!.id) : null;
      activeHost = stillPresent ?? hosts[0] ?? null;
      hostsError = null;
    } catch (err) {
      // A failed read must be visible. Falling back to placeholder hosts here
      // would show the user a fleet that does not exist.
      hostsError = err instanceof Error ? err.message : String(err);
      hosts = [];
      activeHost = null;
    } finally {
      isLoadingHosts = false;
    }

    try {
      const layout = await getWorkspaceLayout();
      isHostPanelVisible = layout.hostPanelVisible;
      isSftpPanelVisible = layout.sftpPanelVisible;
      isAiPanelVisible = layout.aiPanelVisible;
      isDemoLogVisible = layout.demoLogVisible;
      layoutLoaded = true;
    } catch {
      // A layout read failure is not worth blocking startup for; the defaults are
      // already applied and the next toggle will attempt a write.
      layoutLoaded = true;
    }

    try {
      await refreshSessions();
    } catch (err) {
      sessionSyncError = err instanceof Error ? err.message : String(err);
    }

    // Deliberately no connection attempt here.
    //
    // Restoring the workspace must only restore *view* state. Launching the app
    // must never open a network connection to a saved host: the user has not asked
    // for one, and a persisted production host would otherwise be dialled silently
    // on every start. Connecting is an explicit action (`connectHost`) or a
    // per-host opt-in that is off by default.
  }

  // ---------------------------------------------------------------------------
  // Session operations
  // ---------------------------------------------------------------------------

  /** Closes the live session for a host, if any, and re-syncs from the backend. */
  async function closeHostSession(hostId: string): Promise<void> {
    const existing = sessions[hostId];
    if (!existing) return;

    pendingHosts = { ...pendingHosts, [hostId]: 'closing' };
    try {
      await closeSession(existing.sessionId);
    } catch {
      // A failed close must not leave a phantom entry behind: the refresh below
      // re-reads the authoritative state, and any surviving session stays visible.
    } finally {
      const next = { ...pendingHosts };
      delete next[hostId];
      pendingHosts = next;
    }
    await refreshSessions();
  }

  /** Explicit user-initiated connect. Tears down any prior session first. */
  async function connectHost(host: HostItem): Promise<SessionInfo> {
    activeHost = host;
    if (!openHosts.some((h) => h.id === host.id)) {
      openHosts = [...openHosts, host];
    }

    // Always start from a clean generation so a reconnect cannot inherit the
    // previous attempt's PTY, transfers or approvals.
    await closeHostSession(host.id);

    pendingHosts = { ...pendingHosts, [host.id]: 'connecting' };
    try {
      const session = await connectSession(host.id);
      await refreshSessions();
      return session;
    } finally {
      const next = { ...pendingHosts };
      delete next[host.id];
      pendingHosts = next;
    }
  }

  async function handleSelectHost(host: HostItem) {
    // Selection is view-only. It must not dial the host.
    activeHost = host;
    if (!openHosts.some((h) => h.id === host.id)) {
      openHosts = [...openHosts, host];
    }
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

    const remainingOpen = openHosts.filter((h) => h.id !== hostId);
    openHosts = remainingOpen;

    if (activeHost?.id === hostId) {
      const fallback = remainingOpen[0] ?? hosts.find((h) => h.id !== hostId) ?? null;
      activeHost = fallback;
    }

    await refreshSessions();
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
    }
  }

  async function handleCloseTab(hostId: string) {
    await closeHostSession(hostId);

    const remaining = openHosts.filter((h) => h.id !== hostId);

    if (remaining.length === 0) {
      // Closing the last tab must not silently connect to another host.
      openHosts = [];
      activeHost = null;
      return;
    }

    openHosts = remaining;
    if (activeHost?.id === hostId) {
      activeHost = remaining[0]!;
    }
  }

  async function handleReconnectTab(hostId: string) {
    const found = openHosts.find((h) => h.id === hostId) || hosts.find((h) => h.id === hostId);
    if (!found) return;
    // Reconnect is an explicit user action, so it may dial the host.
    await connectHost(found);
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
  }) {
    reviewOperation = {
      ...op,
      capability: op.capability ?? 'service:control',
    };
    isReviewOpen = true;
  }

  function handleCloseReview() {
    isReviewOpen = false;
    reviewOperation = null;
  }

  function handleOpenSettings() {
    isSettingsOpen = true;
  }

  function handleCloseSettings() {
    isSettingsOpen = false;
  }

  /**
   * Reveals the assistant and queues a prompt for it.
   *
   * This is the single entry point for every "ask the AI" affordance (the top
   * search box, the terminal's "生成命令" box, and the "解释报错" shortcut). It
   * never drops the request: if the panel is hidden it is expanded and the prompt
   * is queued, then delivered on mount by the effect below.
   */
  function dispatchAiPrompt(prompt: string) {
    const text = prompt.trim();
    if (!text) return;
    isAiPanelVisible = true;
    pendingAiPrompt = text;
  }

  function handleSendAiPrompt(prompt: string) {
    dispatchAiPrompt(prompt);
  }

  function handleExplainError(snippet: string) {
    dispatchAiPrompt(`请分析此错误日志并给出排障建议：\n${snippet}`);
  }

  /**
   * Delivers a queued prompt as soon as the assistant panel is mounted.
   *
   * `$effect` runs after the DOM update, so when `isAiPanelVisible` flips to true
   * the panel is already mounted and `aiAssistantRef` is bound. The effect re-runs
   * when either the queued prompt or the ref changes, so the delivery is
   * deterministic without polling or `await tick()`.
   */
  $effect(() => {
    const prompt = pendingAiPrompt;
    if (prompt === null) return;
    const panel = aiAssistantRef;
    if (!panel?.sendPrompt) return;
    pendingAiPrompt = null;
    panel.sendPrompt(prompt);
  });
</script>

<div class="app-root">
  <TopBar
    connectedSessions={connectedSessionCount}
    demoSessions={demoSessionCount}
    onSearch={handleSendAiPrompt}
    hostPanelVisible={isHostPanelVisible}
    sftpPanelVisible={isSftpPanelVisible}
    aiPanelVisible={isAiPanelVisible}
    demoLogVisible={isDemoLogVisible}
    demoLogAvailable={activeHost?.isDemo === true}
    onToggleHostPanel={() => (isHostPanelVisible = !isHostPanelVisible)}
    onToggleSftpPanel={() => (isSftpPanelVisible = !isSftpPanelVisible)}
    onToggleAiPanel={() => (isAiPanelVisible = !isAiPanelVisible)}
    onToggleDemoLog={() => (isDemoLogVisible = !isDemoLogVisible)}
  />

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

  <div class="workspace-layout">
    <SidebarNav
      {activeNav}
      onNavChange={handleNavChange}
      onOpenSettings={handleOpenSettings}
    />

    {#if activeNav === 'connections' && isHostPanelVisible}
      <ConnectionManager
        {hosts}
        {isLoadingHosts}
        selectedHostId={activeHost?.id}
        onSelectHost={handleSelectHost}
        onSaveHost={handleSaveHost}
        onConnectHost={handleConnectSavedHost}
        onDeleteHost={handleDeleteHost}
        onToggleFavorite={handleToggleFavorite}
        onGroupsChanged={handleGroupsChanged}
        onCollapse={() => (isHostPanelVisible = false)}
      />
    {/if}

    <main class="center-content" aria-label="主机终端与工作区">
      <HostTabBar
        {activeHost}
        {openHosts}
        {sessions}
        {pendingHosts}
        onSelectTab={handleSelectTab}
        onCloseTab={handleCloseTab}
        onReconnectTab={handleReconnectTab}
        onNewTab={handleNewTab}
      />

      <div class="workspace-split">
        <TerminalPanel
          bind:this={terminalPanelRef}
          {activeHost}
          {activeSession}
          onSendAiPrompt={handleSendAiPrompt}
          onExplainError={handleExplainError}
          onReconnect={() => activeHost && handleReconnectTab(activeHost.id)}
          showDemoLog={isDemoLogVisible}
          onCollapseDemoLog={() => (isDemoLogVisible = false)}
        />
        {#if isSftpPanelVisible}
          <SftpPanel
            files={[]}
            transfers={[]}
            activeHostId={activeHost?.id}
            activeSessionId={activeSession?.sessionId}
            activeSessionStatus={activeSession?.status}
            onPrefillCommand={handlePrefillCommand}
            onReviewCommand={handleReviewOperation}
            onCollapse={() => (isSftpPanelVisible = false)}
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
      <AiAssistantPanel
        bind:this={aiAssistantRef}
        {activeHost}
        {activeSession}
        onReviewOperation={handleReviewOperation}
        onCollapse={() => (isAiPanelVisible = false)}
      />
    {/if}
  </div>

  <OperationReviewDialog
    isOpen={isReviewOpen}
    operation={reviewOperation}
    onClose={handleCloseReview}
  />

  <SettingsModal
    isOpen={isSettingsOpen}
    onClose={handleCloseSettings}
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
