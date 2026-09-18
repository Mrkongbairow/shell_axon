<script lang="ts">
  interface Props {
    activeWorkspace?: string;
    connectedSessions?: number;
    demoSessions?: number;
    onSearch?: (query: string) => void;
    hostPanelVisible?: boolean;
    sftpPanelVisible?: boolean;
    aiPanelVisible?: boolean;
    demoLogVisible?: boolean;
    demoLogAvailable?: boolean;
    onToggleHostPanel?: () => void;
    onToggleSftpPanel?: () => void;
    onToggleAiPanel?: () => void;
    onToggleDemoLog?: () => void;
  }

  let {
    activeWorkspace = '个人工作区',
    connectedSessions = 0,
    demoSessions = 0,
    onSearch,
    hostPanelVisible = true,
    sftpPanelVisible = true,
    aiPanelVisible = true,
    demoLogVisible = true,
    demoLogAvailable = false,
    onToggleHostPanel,
    onToggleSftpPanel,
    onToggleAiPanel,
    onToggleDemoLog,
  }: Props = $props();

  let searchQuery = $state('');
  let searchInput = $state<HTMLInputElement | null>(null);
  let showLayoutMenu = $state(false);

  function submitSearch(event: Event) {
    event.preventDefault();
    const query = searchQuery.trim();
    if (!query) return;
    onSearch?.(query);
    searchQuery = '';
  }

  function handleShortcut(event: KeyboardEvent) {
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      searchInput?.focus();
    } else if (event.key === 'Escape') {
      showLayoutMenu = false;
    }
  }
</script>

<svelte:window onkeydown={handleShortcut} />

<header class="topbar">
  <div class="brand-section">
    <div class="logo">
      <span class="logo-icon">&gt;_</span>
      <span class="logo-text">AI SSH</span>
    </div>

    <!--
      A plain label, not a control.

      This previously rendered a chevron, which reads as "click to switch
      workspace". Multi-workspace switching is not implemented, so the affordance
      is gone: an indicator that promises a menu and delivers nothing is worse than
      no indicator.
    -->
    <div class="workspace-label" title="当前工作区（多工作区切换尚未实现）">
      <svg class="icon user-icon" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2">
        <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2" />
        <circle cx="12" cy="7" r="4" />
      </svg>
      <span class="workspace-name">{activeWorkspace}</span>
    </div>
  </div>

  <div class="search-section">
    <form class="search-box" onsubmit={submitSearch}>
      <svg class="search-icon" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2">
        <circle cx="11" cy="11" r="8" />
        <line x1="21" y1="21" x2="16.65" y2="16.65" />
      </svg>
      <input
        type="text"
        placeholder="向 AI 提问或输入运维指令..."
        aria-label="全局搜索与 AI 指令输入"
        bind:value={searchQuery}
        bind:this={searchInput}
      />
      <kbd class="shortcut">Ctrl K</kbd>
    </form>
  </div>

  <div class="actions-section">
    <div class="session-badge" title="当前已连接会话">
      <span class="status-dot"></span>
      <span>{connectedSessions} 个会话</span>
      {#if demoSessions > 0}
        <span class="demo-count">其中 {demoSessions} 个演示</span>
      {/if}
    </div>

    <div class="layout-menu-wrap">
      <button
        class="layout-trigger"
        class:active={showLayoutMenu}
        onclick={() => (showLayoutMenu = !showLayoutMenu)}
        aria-expanded={showLayoutMenu}
        aria-haspopup="menu"
        data-testid="btn-layout-menu"
      >
        <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2">
          <rect x="3" y="4" width="18" height="16" rx="2" />
          <line x1="8" y1="4" x2="8" y2="20" />
          <line x1="16" y1="4" x2="16" y2="20" />
        </svg>
        <span>布局</span>
      </button>

      {#if showLayoutMenu}
        <div class="layout-menu" role="menu" aria-label="工作区显示区域">
          <div class="layout-menu-title">显示区域</div>
          <button role="menuitemcheckbox" aria-checked={hostPanelVisible} onclick={onToggleHostPanel} data-testid="layout-toggle-hosts">
            <span>主机列表</span><span class="visibility-state">{hostPanelVisible ? '✓' : ''}</span>
          </button>
          <button role="menuitemcheckbox" aria-checked={demoLogVisible} disabled={!demoLogAvailable} onclick={onToggleDemoLog} data-testid="layout-toggle-logs">
            <span>日志分屏</span><span class="visibility-state">{demoLogVisible && demoLogAvailable ? '✓' : ''}</span>
          </button>
          <button role="menuitemcheckbox" aria-checked={sftpPanelVisible} onclick={onToggleSftpPanel} data-testid="layout-toggle-sftp">
            <span>SFTP / 主机工具</span><span class="visibility-state">{sftpPanelVisible ? '✓' : ''}</span>
          </button>
          <button role="menuitemcheckbox" aria-checked={aiPanelVisible} onclick={onToggleAiPanel} data-testid="layout-toggle-ai">
            <span>AI 助手</span><span class="visibility-state">{aiPanelVisible ? '✓' : ''}</span>
          </button>
        </div>
      {/if}
    </div>

  </div>
</header>

<style>
  .topbar {
    height: 42px;
    background: var(--bg-sidebar);
    border-bottom: 1px solid var(--border-subtle);
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 12px;
    flex-shrink: 0;
  }

  .brand-section {
    display: flex;
    align-items: center;
    gap: 16px;
  }

  .logo {
    display: flex;
    align-items: center;
    gap: 6px;
    font-weight: 700;
    font-size: 14px;
    color: var(--text-primary);
  }

  .logo-icon {
    color: var(--accent-teal);
    font-family: var(--font-mono);
    font-size: 15px;
    font-weight: bold;
  }

  .workspace-label {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 3px 8px;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    color: var(--text-secondary);
    font-size: 12px;
    /* No pointer cursor: this is a label, not a control. */
    cursor: default;
  }

  .search-section {
    flex: 1;
    max-width: 480px;
    margin: 0 24px;
  }

  .search-box {
    display: flex;
    align-items: center;
    gap: 8px;
    background: var(--bg-panel);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    padding: 4px 10px;
    height: 28px;
  }

  .search-icon {
    color: var(--text-muted);
  }

  .search-box input {
    flex: 1;
    background: transparent;
    border: none;
    font-size: 12px;
    color: var(--text-primary);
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

  .actions-section {
    display: flex;
    align-items: center;
    gap: 12px;
  }

  .layout-menu-wrap {
    position: relative;
    z-index: 100;
  }

  .layout-trigger {
    height: 28px;
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 0 9px;
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    color: var(--text-secondary);
    font-size: 11px;
  }

  .layout-trigger:hover,
  .layout-trigger.active {
    color: var(--accent-teal);
    border-color: rgba(45, 212, 191, 0.45);
    background: rgba(45, 212, 191, 0.06);
  }

  .layout-menu {
    position: absolute;
    right: 0;
    top: 34px;
    width: 190px;
    padding: 7px;
    background: var(--bg-surface-elevated);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-md);
    box-shadow: 0 16px 36px rgba(0, 0, 0, 0.48);
  }

  .layout-menu-title {
    padding: 3px 7px 7px;
    color: var(--text-muted);
    font-size: 10px;
    letter-spacing: 0.08em;
  }

  .layout-menu button {
    width: 100%;
    min-height: 30px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 5px 8px;
    border-radius: var(--radius-sm);
    color: var(--text-secondary);
    font-size: 11px;
    text-align: left;
  }

  .layout-menu button:hover:not(:disabled) {
    color: var(--text-primary);
    background: var(--bg-surface-hover);
  }

  .layout-menu button:disabled {
    opacity: 0.4;
    cursor: not-allowed;
  }

  .visibility-state {
    width: 16px;
    color: var(--accent-teal);
    font-weight: 700;
    text-align: right;
  }

  .session-badge {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 12px;
    color: var(--text-secondary);
  }

  .status-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--status-green);
    box-shadow: 0 0 6px rgba(16, 185, 129, 0.4);
  }

  .demo-count {
    color: var(--status-amber);
    font-size: 10px;
  }

</style>
