<script lang="ts">
  import { onMount } from 'svelte';
  import TopBar from './components/TopBar.svelte';
  import SidebarNav from './components/SidebarNav.svelte';
  import ConnectionManager from './components/ConnectionManager.svelte';
  import HostTabBar from './components/HostTabBar.svelte';
  import TerminalPanel from './components/TerminalPanel.svelte';
  import SftpPanel from './components/SftpPanel.svelte';
  import AiAssistantPanel from './components/AiAssistantPanel.svelte';
  import OperationReviewDialog from './components/OperationReviewDialog.svelte';
  import SettingsModal from './components/SettingsModal.svelte';

  import { DEMO_HOSTS, DEMO_AI_MESSAGES } from './data/demoWorkspace';
  import type { HostItem, SessionInfo, ProposedOperation } from './types/workspace';
  import {
    listHosts,
    saveHost,
    deleteHost,
    toggleFavoriteHost,
    connectSession,
    disconnectSession,
    listActiveSessions,
  } from './services/tauriClient';

  let activeNav = $state('connections');
  let hosts = $state<HostItem[]>(DEMO_HOSTS);
  let activeHost = $state<HostItem>(DEMO_HOSTS[0]!);
  let openHosts = $state<HostItem[]>([DEMO_HOSTS[0]!, DEMO_HOSTS[1]!, DEMO_HOSTS[2]!]);
  let sessions = $state<Record<string, SessionInfo>>({});

  let isSettingsOpen = $state(false);
  let isReviewOpen = $state(false);
  let isHostPanelVisible = $state(true);
  let isSftpPanelVisible = $state(true);
  let isAiPanelVisible = $state(true);
  let isDemoLogVisible = $state(true);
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

  function handlePrefillCommand(cmd: string) {
    if (terminalPanelRef?.prefillCommand) {
      terminalPanelRef.prefillCommand(cmd);
    }
  }

  const activeSession = $derived(sessions[activeHost.id] || null);
  const connectedSessionCount = $derived(
    Object.values(sessions).filter((session) => session.status === 'connected').length
  );
  const demoSessionCount = $derived(
    Object.values(sessions).filter((session) => session.status === 'connected' && session.isDemo).length
  );

  onMount(() => {
    initWorkspace();
  });

  async function initWorkspace() {
    try {
      const fetchedHosts = await listHosts();
      if (fetchedHosts && fetchedHosts.length > 0) {
        hosts = fetchedHosts;
        const currentInFetched = fetchedHosts.find((h) => h.id === activeHost.id);
        if (currentInFetched) {
          activeHost = currentInFetched;
        } else if (fetchedHosts[0]) {
          activeHost = fetchedHosts[0];
        }
      }
    } catch {
      // Retain DEMO_HOSTS fallback
    }

    try {
      const activeList = await listActiveSessions();
      const sessionMap: Record<string, SessionInfo> = {};
      for (const s of activeList) {
        sessionMap[s.hostId] = s;
      }
      sessions = sessionMap;
    } catch {
      // Retain empty session map
    }

    // Ensure session for active host is established (demo or real)
    ensureSession(activeHost.id);
  }

  async function ensureSession(hostId: string) {
    if (
      !sessions[hostId] ||
      sessions[hostId]?.status === 'disconnected' ||
      sessions[hostId]?.status === 'error'
    ) {
      try {
        const sess = await connectSession(hostId);
        sessions = {
          ...sessions,
          [hostId]: sess,
        };
      } catch (err) {
        sessions = {
          ...sessions,
          [hostId]: {
            sessionId: `sess-err-${hostId}`,
            hostId,
            hostName: activeHost.name,
            status: 'error',
            lastActivityUtc: Math.floor(Date.now() / 1000),
            errorMessage: err instanceof Error ? err.message : String(err),
            isDemo: false,
          },
        };
      }
    }
  }

  async function handleSelectHost(host: HostItem) {
    activeHost = host;
    if (!openHosts.some((h) => h.id === host.id)) {
      openHosts = [...openHosts, host];
    }
    await ensureSession(host.id);
  }

  async function handleSaveHost(hostData: Partial<HostItem> & { name: string; host: string }) {
    const saved = await saveHost(hostData);
    const updated = await listHosts();
    hosts = updated;
    if (activeHost.id === saved.id) {
      activeHost = saved;
    }
    openHosts = openHosts.map((h) => (h.id === saved.id ? saved : h));
    return saved;
  }

  async function handleConnectSavedHost(host: HostItem) {
    const current = sessions[host.id];
    if (current) {
      try {
        await disconnectSession(current.sessionId);
      } catch {
        // A stale/failed session must not prevent a fresh explicit connection attempt.
      }
    }

    activeHost = host;
    openHosts = [...openHosts.filter((item) => item.id !== host.id), host];

    const session = await connectSession(host.id);
    sessions = {
      ...sessions,
      [host.id]: session,
    };
    return session;
  }

  async function handleDeleteHost(hostId: string) {
    await deleteHost(hostId);
    hosts = hosts.filter((h) => h.id !== hostId);
    handleCloseTab(hostId);
  }

  async function handleToggleFavorite(hostId: string) {
    const isFav = await toggleFavoriteHost(hostId);
    hosts = hosts.map((h) => (h.id === hostId ? { ...h, isFavorite: isFav } : h));
    if (activeHost.id === hostId) {
      activeHost = { ...activeHost, isFavorite: isFav };
    }
    openHosts = openHosts.map((h) => (h.id === hostId ? { ...h, isFavorite: isFav } : h));
  }

  async function handleSelectTab(hostId: string) {
    const found = openHosts.find((h) => h.id === hostId) || hosts.find((h) => h.id === hostId);
    if (found) {
      activeHost = found;
      await ensureSession(hostId);
    }
  }

  async function handleCloseTab(hostId: string) {
    const sess = sessions[hostId];
    if (sess) {
      try {
        await disconnectSession(sess.sessionId);
      } catch {
        // Ignored
      }
    }
    if (openHosts.length <= 1) {
      const remaining = hosts.filter((h) => h.id !== hostId);
      if (remaining[0]) {
        openHosts = [remaining[0]];
        activeHost = remaining[0];
        await ensureSession(activeHost.id);
      }
      return;
    }
    const nextOpen = openHosts.filter((h) => h.id !== hostId);
    openHosts = nextOpen;
    if (activeHost.id === hostId && nextOpen[0]) {
      activeHost = nextOpen[0];
      await ensureSession(activeHost.id);
    }
  }

  async function handleReconnectTab(hostId: string) {
    const current = sessions[hostId];
    if (current) {
      try {
        await disconnectSession(current.sessionId);
      } catch {
        // Ignored
      }
    }
    await ensureSession(hostId);
  }

  function handleNewTab() {
    activeNav = 'connections';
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

  function handleSendAiPrompt(prompt: string) {
    if (aiAssistantRef?.sendPrompt) {
      aiAssistantRef.sendPrompt(prompt);
    }
  }

  function handleExplainError(snippet: string) {
    if (aiAssistantRef?.sendPrompt) {
      aiAssistantRef.sendPrompt(`请分析此错误日志并给出排障建议：\n${snippet}`);
    }
  }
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
    demoLogAvailable={activeHost.isDemo === true}
    onToggleHostPanel={() => (isHostPanelVisible = !isHostPanelVisible)}
    onToggleSftpPanel={() => (isSftpPanelVisible = !isSftpPanelVisible)}
    onToggleAiPanel={() => (isAiPanelVisible = !isAiPanelVisible)}
    onToggleDemoLog={() => (isDemoLogVisible = !isDemoLogVisible)}
  />

  <div class="workspace-layout">
    <SidebarNav
      {activeNav}
      onNavChange={(nav) => (activeNav = nav)}
      onOpenSettings={handleOpenSettings}
    />

    {#if activeNav === 'connections' && isHostPanelVisible}
      <ConnectionManager
        {hosts}
        selectedHostId={activeHost.id}
        onSelectHost={handleSelectHost}
        onSaveHost={handleSaveHost}
        onConnectHost={handleConnectSavedHost}
        onDeleteHost={handleDeleteHost}
        onToggleFavorite={handleToggleFavorite}
        onCollapse={() => (isHostPanelVisible = false)}
      />
    {/if}

    <main class="center-content" aria-label="主机终端与工作区">
      <HostTabBar
        {activeHost}
        {openHosts}
        {sessions}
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
            activeHostId={activeHost.id}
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
      <AiAssistantPanel
        bind:this={aiAssistantRef}
        messages={DEMO_AI_MESSAGES}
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
