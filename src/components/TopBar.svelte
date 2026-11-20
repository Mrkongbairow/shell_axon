<script lang="ts">
  import { isTerminalOrigin } from '../services/terminalShortcutOrigin';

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
    isIsolatedTrial?: boolean;
    profileLoadError?: string | null;
    isLoadingRuntimeProfile?: boolean;
    onOpenCommandPalette?: () => void;
    focusAiSearchToken?: number;
    workspaces?: { id: string; name: string }[];
    activeWorkspaceId?: string;
    onSwitchWorkspace?: (workspaceId: string) => void;
    onCreateWorkspace?: (name: string) => void;
    onRenameWorkspace?: (workspaceId: string, name: string) => void;
    onDeleteWorkspace?: (workspaceId: string) => void;
    workspaceError?: string | null;
    isLoadingCatalog?: boolean;
    isCatalogLoaded?: boolean;
    onRetryCatalog?: () => void;
    hostTabs?: import('svelte').Snippet;
  }

  let {
    activeWorkspace = '个人工作区',
    connectedSessions = 0,
    demoSessions = 0,
    onSearch,
    hostPanelVisible = true,
    sftpPanelVisible = false,
    aiPanelVisible = false,
    demoLogVisible = true,
    demoLogAvailable = false,
    onToggleHostPanel,
    onToggleSftpPanel,
    onToggleAiPanel,
    onToggleDemoLog,
    isIsolatedTrial = false,
    profileLoadError = null,
    isLoadingRuntimeProfile = false,
    onOpenCommandPalette,
    focusAiSearchToken = 0,
    workspaces = [],
    activeWorkspaceId = '',
    onSwitchWorkspace,
    onCreateWorkspace,
    onRenameWorkspace,
    onDeleteWorkspace,
    workspaceError = null,
    isLoadingCatalog = false,
    isCatalogLoaded = false,
    onRetryCatalog,
    hostTabs,
  }: Props = $props();

  let searchQuery = $state('');
  let searchInput = $state<HTMLInputElement | null>(null);
  let showLayoutMenu = $state(false);
  let workspaceMenuOpen = $state(false);
  let workspaceDraft = $state('');
  let renameDraft = $state('');

  function submitSearch(event: Event) {
    event.preventDefault();
    const query = searchQuery.trim();
    if (!query) return;
    onSearch?.(query);
    searchQuery = '';
  }

  let appliedAiSearchToken = 0;
  $effect(() => {
    if (focusAiSearchToken > appliedAiSearchToken) {
      appliedAiSearchToken = focusAiSearchToken;
      searchInput?.focus();
    }
  });

  function handleShortcut(event: KeyboardEvent) {
    if ((event.ctrlKey || event.metaKey) && event.key?.toLowerCase() === 'k') {
      if (event.defaultPrevented) return;
      if (event.isComposing || event.keyCode === 229 || event.key === 'Process') return;
      if (isTerminalOrigin(event)) return;

      event.preventDefault();
      searchInput?.focus();
    } else if (event.key === 'Escape') {
      showLayoutMenu = false;
      workspaceMenuOpen = false;
    }
  }
</script>

<svelte:window onkeydown={handleShortcut} />

<header class="topbar">
  <div class="brand-section">
    <div class="logo">
      <span class="logo-icon">&gt;_</span>
      <span class="logo-text">Shellaxon</span>
    </div>

    <div class="workspace-switcher">
      <button
        type="button"
        class="workspace-label"
        data-testid="btn-workspace-switcher"
        aria-haspopup="menu"
        aria-expanded={workspaceMenuOpen}
        title="切换工作区。只更换打开的标签和面板，不连接主机，也不读取凭据。"
        onclick={() => (workspaceMenuOpen = !workspaceMenuOpen)}
      >
        <span class="workspace-name">{activeWorkspace}</span>
        {#if isLoadingCatalog}
          <span class="spinner-sm" data-testid="workspace-catalog-loading"></span>
        {/if}
        <span aria-hidden="true">▾</span>
      </button>
      {#if workspaceError}
        <button
          type="button"
          class="workspace-error-badge"
          data-testid="btn-retry-workspace-catalog"
          title={`工作区目录读取失败：${workspaceError}。点击重试`}
          disabled={isLoadingCatalog}
          onclick={(e) => {
            e.stopPropagation();
            onRetryCatalog?.();
          }}
        >
          {isLoadingCatalog ? '重试中…' : '重试'}
        </button>
      {/if}
      {#if workspaceMenuOpen}
        <div class="workspace-menu" role="menu" aria-label="工作区" data-testid="workspace-menu">
          {#each workspaces as workspace (workspace.id)}
            <div class="workspace-row">
              <button
                type="button"
                role="menuitemradio"
                aria-checked={workspace.id === activeWorkspaceId}
                data-testid="workspace-option"
                data-workspace-id={workspace.id}
                onclick={() => {
                  workspaceMenuOpen = false;
                  onSwitchWorkspace?.(workspace.id);
                }}
              >
                {workspace.name}
              </button>
              {#if workspace.id !== activeWorkspaceId}
                <button
                  type="button"
                  aria-label={`删除工作区 ${workspace.name}`}
                  onclick={() => onDeleteWorkspace?.(workspace.id)}
                >
                  删除
                </button>
              {/if}
            </div>
          {/each}
          <form
            class="workspace-create"
            onsubmit={(event) => {
              event.preventDefault();
              const name = workspaceDraft.trim();
              if (!name) return;
              workspaceDraft = '';
              workspaceMenuOpen = false;
              onCreateWorkspace?.(name);
            }}
          >
            <input aria-label="新工作区名称" placeholder="新工作区名称" bind:value={workspaceDraft} />
            <button type="submit">新建</button>
          </form>
          <form
            class="workspace-create"
            onsubmit={(event) => {
              event.preventDefault();
              const name = renameDraft.trim();
              if (!name || !activeWorkspaceId) return;
              renameDraft = '';
              workspaceMenuOpen = false;
              onRenameWorkspace?.(activeWorkspaceId, name);
            }}
          >
            <input aria-label="重命名当前工作区" placeholder="重命名当前工作区" bind:value={renameDraft} />
            <button type="submit">重命名</button>
          </form>
          {#if workspaceError}
            <div class="workspace-error-container" role="alert" data-testid="workspace-catalog-error">
              <p class="workspace-error">{workspaceError}</p>
              {#if onRetryCatalog}
                <button
                  type="button"
                  class="workspace-retry-inline"
                  data-testid="btn-retry-workspace-menu"
                  disabled={isLoadingCatalog}
                  onclick={(e) => {
                    e.stopPropagation();
                    onRetryCatalog?.();
                  }}
                >
                  {isLoadingCatalog ? '重试中…' : '重试工作区目录'}
                </button>
              {/if}
            </div>
          {/if}
        </div>
      {/if}
    </div>

    {#if isIsolatedTrial}
      <div
        class="trial-badge"
        data-testid="isolated-trial-badge"
        title="独立试验配置环境：凭据驻留于内存，退出即销毁"
      >
        <span class="trial-pill"><span class="trial-main">独立试验</span>{' '}<span class="trial-extra">(Isolated Trial)</span></span>
      </div>
    {:else if profileLoadError}
      <div
        class="trial-badge error"
        data-testid="profile-load-error-badge"
        title={`运行时配置状态未能验证: ${profileLoadError}`}
      >
        <span class="trial-pill error"><span class="trial-main">配置状态异常</span>{' '}<span class="trial-extra">(未经验证)</span></span>
      </div>
    {:else if isLoadingRuntimeProfile}
      <div
        class="trial-badge pending"
        data-testid="profile-load-pending-badge"
        title="正在检测运行时配置状态..."
      >
        <span class="trial-pill pending"><span class="trial-main">配置状态检测中</span><span class="trial-extra">...</span></span>
      </div>
    {/if}
  </div>

  {#if hostTabs}
    <div class="header-tabs-area">
      {@render hostTabs()}
    </div>
  {/if}

  <div class="actions-section">
    <div class="search-section">
      <form class="search-box" onsubmit={submitSearch}>
        <svg class="search-icon" viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2">
          <circle cx="11" cy="11" r="8" />
          <line x1="21" y1="21" x2="16.65" y2="16.65" />
        </svg>
        <input
          type="text"
          placeholder="向 AI 提问..."
          aria-label="向 AI 提问"
          bind:value={searchQuery}
          bind:this={searchInput}
        />
        <kbd class="shortcut">Ctrl K</kbd>
      </form>
    </div>

    <div
      class="session-badge"
      title={`当前已连接会话: ${connectedSessions} 个${demoSessions > 0 ? ` (其中 ${demoSessions} 个演示)` : ''}`}
    >
      <span class="status-dot"></span>
      <span class="session-count">{connectedSessions}</span>
      <span class="session-unit"> 个会话</span>
      {#if demoSessions > 0}
        <span class="demo-count">其中 {demoSessions} 个演示</span>
      {/if}
    </div>

    <button
      type="button"
      class="layout-trigger"
      data-testid="btn-command-palette"
      title="搜索主机和工作区命令（Ctrl+Shift+P）。终端获得焦点时此快捷键不会拦截。"
      onclick={() => onOpenCommandPalette?.()}
    >
      命令
    </button>

    <div class="layout-menu-wrap">
      <button
        class="layout-trigger"
        class:active={showLayoutMenu}
        onclick={() => (showLayoutMenu = !showLayoutMenu)}
        aria-expanded={showLayoutMenu}
        aria-haspopup="menu"
        data-testid="btn-layout-menu"
      >
        <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2">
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
    height: 40px;
    background: var(--bg-sidebar, #0f141d);
    border-bottom: 1px solid var(--border-subtle, #1c2636);
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 10px 0 12px;
    flex-shrink: 0;
    user-select: none;
    gap: 8px;
    min-width: 0;
  }

  .brand-section {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-shrink: 1;
    min-width: 0;
  }

  .logo {
    display: flex;
    align-items: center;
    gap: 6px;
    font-weight: 700;
    font-size: 13px;
    color: var(--text-primary, #f8fafc);
    flex-shrink: 0;
  }

  .logo-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 20px;
    height: 20px;
    border-radius: 4px;
    background: var(--accent-teal, #10b981);
    color: #020617;
    font-family: var(--font-mono);
    font-size: 11px;
    font-weight: bold;
    flex-shrink: 0;
  }

  .workspace-label {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 2px 6px;
    background: var(--bg-surface, #18202d);
    border: 1px solid var(--border-subtle, #1c2636);
    border-radius: var(--radius-sm, 4px);
    color: var(--text-muted, #64748b);
    font-size: 11px;
    cursor: pointer;
    min-width: 0;
    max-width: 160px;
    flex-shrink: 1;
  }

  .workspace-switcher {
    position: relative;
    min-width: 0;
  }

  .workspace-menu {
    position: absolute;
    top: calc(100% + 4px);
    left: 0;
    width: 240px;
    z-index: 120;
    background: var(--bg-surface, #18202d);
    border: 1px solid var(--border-default, #253347);
    border-radius: 6px;
    padding: 6px;
  }

  .workspace-row,
  .workspace-create {
    display: flex;
    gap: 4px;
    align-items: center;
  }

  .workspace-row button,
  .workspace-create button,
  .workspace-create input {
    font-size: 12px;
    color: var(--text-primary, #f8fafc);
    background: transparent;
    border: 0;
  }

  .workspace-row button[role='menuitemradio'] {
    flex: 1;
    text-align: left;
    padding: 5px 6px;
    cursor: pointer;
  }

  .workspace-create {
    margin-top: 4px;
  }

  .workspace-create input {
    flex: 1;
    min-width: 0;
    border: 1px solid var(--border-subtle, #1c2636);
    border-radius: 4px;
    padding: 4px 6px;
  }

  .workspace-error {
    margin: 6px 0 0;
    color: var(--status-danger, #ef4444);
    font-size: 11px;
  }

  .workspace-error-badge {
    font-size: 10.5px;
    padding: 1px 6px;
    background: rgba(239, 68, 68, 0.16);
    color: var(--status-danger, #ef4444);
    border: 1px solid rgba(239, 68, 68, 0.35);
    border-radius: var(--radius-sm, 4px);
    cursor: pointer;
    white-space: nowrap;
    margin-left: 4px;
    display: inline-flex;
    align-items: center;
  }

  .workspace-error-badge:disabled {
    opacity: 0.6;
    cursor: not-allowed;
  }

  .workspace-error-container {
    margin-top: 6px;
  }

  .workspace-retry-inline {
    margin-top: 4px;
    font-size: 11px;
    padding: 3px 6px;
    background: var(--bg-surface-elevated, #1e2736);
    border: 1px solid var(--border-subtle, #1c2636);
    border-radius: 4px;
    color: var(--text-primary, #f8fafc);
    cursor: pointer;
    width: 100%;
  }

  .workspace-retry-inline:disabled {
    opacity: 0.6;
    cursor: not-allowed;
  }

  .workspace-name {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .trial-badge {
    display: inline-flex;
    align-items: center;
    flex-shrink: 0;
    min-width: 0;
  }

  .trial-pill {
    font-size: 10.5px;
    padding: 2px 8px;
    border-radius: var(--radius-pill, 9999px);
    background: rgba(234, 179, 8, 0.14);
    color: var(--status-warn, #f59e0b);
    border: 1px solid rgba(234, 179, 8, 0.35);
    font-weight: 500;
    letter-spacing: 0.2px;
    white-space: nowrap;
    display: inline-flex;
    align-items: center;
  }

  .trial-pill.error {
    background: rgba(239, 68, 68, 0.14);
    color: var(--status-danger, #ef4444);
    border-color: rgba(239, 68, 68, 0.35);
  }

  .trial-pill.pending {
    background: rgba(148, 163, 184, 0.14);
    color: var(--text-secondary, #94a3b8);
    border-color: rgba(148, 163, 184, 0.35);
  }

  .header-tabs-area {
    flex: 1 1 auto;
    min-width: 180px;
    height: 100%;
    display: flex;
    align-items: center;
    overflow: hidden;
  }

  .actions-section {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-shrink: 0;
  }

  .search-section {
    flex-shrink: 1;
    min-width: 0;
  }

  .search-box {
    display: flex;
    align-items: center;
    gap: 6px;
    background: var(--bg-input, #10151f);
    border: 1px solid var(--border-subtle, #1c2636);
    border-radius: var(--radius-sm, 4px);
    padding: 2px 8px;
    height: 26px;
    transition: border-color 0.15s ease, width 0.15s ease;
  }

  .search-box:focus-within {
    border-color: var(--border-focus, #10b981);
  }

  .search-box:focus-within .shortcut {
    display: none;
  }

  .search-icon {
    color: var(--text-muted, #64748b);
    flex-shrink: 0;
  }

  .search-box input {
    background: transparent;
    border: none;
    font-size: 11px;
    color: var(--text-primary, #f8fafc);
    width: 130px;
    outline: none;
    transition: width 0.15s ease;
  }

  .search-box input:focus {
    width: 155px;
  }

  .shortcut {
    font-family: var(--font-mono);
    font-size: 9.5px;
    padding: 1px 4px;
    background: var(--bg-surface-elevated, #1e2736);
    border: 1px solid var(--border-subtle, #1c2636);
    border-radius: 3px;
    color: var(--text-muted, #64748b);
    white-space: nowrap;
    flex-shrink: 0;
  }

  .session-badge {
    display: flex;
    align-items: center;
    gap: 5px;
    font-size: 11px;
    color: var(--text-secondary, #94a3b8);
    padding: 2px 8px;
    background: var(--bg-surface, #18202d);
    border-radius: var(--radius-sm, 4px);
    border: 1px solid var(--border-subtle, #1c2636);
    white-space: nowrap;
    flex-shrink: 0;
  }

  .status-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--accent-teal, #10b981);
    flex-shrink: 0;
  }

  @media (max-width: 1180px) {
    .trial-extra {
      display: none;
    }

    .demo-count {
      display: none;
    }

    .search-box input {
      width: 100px;
    }

    .search-box input:focus {
      width: 125px;
    }
  }

  @media (max-width: 1024px) {
    .workspace-name {
      display: none;
    }

    .shortcut {
      display: none;
    }

    .session-unit {
      display: none;
    }

    .session-badge {
      padding: 2px 6px;
    }

    .search-box input {
      width: 85px;
    }

    .search-box input:focus {
      width: 105px;
    }
  }

  .layout-menu-wrap {
    position: relative;
  }

  .layout-trigger {
    display: flex;
    align-items: center;
    gap: 4px;
    padding: 3px 8px;
    height: 26px;
    border-radius: var(--radius-sm, 4px);
    background: var(--bg-surface, #18202d);
    border: 1px solid var(--border-subtle, #1c2636);
    color: var(--text-secondary, #94a3b8);
    font-size: 11px;
    cursor: pointer;
    transition: all 0.15s ease;
  }

  .layout-trigger:hover,
  .layout-trigger.active {
    background: var(--bg-surface-hover, #1e2736);
    color: var(--text-primary, #f8fafc);
    border-color: var(--border-default, #253347);
  }

  .layout-menu {
    position: absolute;
    top: calc(100% + 4px);
    right: 0;
    width: 170px;
    background: var(--bg-surface, #18202d);
    border: 1px solid var(--border-default, #253347);
    border-radius: var(--radius-md, 6px);
    box-shadow: 0 4px 16px rgba(0, 0, 0, 0.4);
    z-index: 100;
    padding: 4px 0;
  }

  .layout-menu-title {
    font-size: 10px;
    color: var(--text-muted, #64748b);
    padding: 4px 10px;
    text-transform: uppercase;
    letter-spacing: 0.5px;
  }

  .layout-menu button {
    display: flex;
    align-items: center;
    justify-content: space-between;
    width: 100%;
    padding: 5px 10px;
    font-size: 11.5px;
    color: var(--text-secondary, #94a3b8);
    border: none;
    background: transparent;
    cursor: pointer;
    text-align: left;
  }

  .layout-menu button:hover:not(:disabled) {
    background: var(--bg-surface-hover, #1e2736);
    color: var(--text-primary, #f8fafc);
  }

  .layout-menu button:disabled {
    opacity: 0.4;
    cursor: not-allowed;
  }

  .visibility-state {
    color: var(--accent-teal, #10b981);
    font-weight: bold;
    font-size: 12px;
  }
</style>
