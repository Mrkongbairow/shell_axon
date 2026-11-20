<script lang="ts">
  interface Props {
    activeNav?: string;
    onNavChange?: (nav: string) => void;
    onOpenSettings?: () => void;
    hostPanelVisible?: boolean;
    sftpPanelVisible?: boolean;
    aiPanelVisible?: boolean;
    onToggleHostPanel?: () => void;
    onToggleSftpPanel?: () => void;
    onToggleAiPanel?: () => void;
  }

  let {
    activeNav = 'connections',
    onNavChange,
    onOpenSettings,
    hostPanelVisible = true,
    sftpPanelVisible = false,
    aiPanelVisible = false,
    onToggleHostPanel,
    onToggleSftpPanel,
    onToggleAiPanel,
  }: Props = $props();

  function handleHostToggle() {
    if (onToggleHostPanel) {
      onToggleHostPanel();
    } else {
      onNavChange?.('connections');
    }
  }
</script>

<aside class="sidebar-nav" aria-label="全局活动导航">
  <div class="nav-group top-group">
    <button
      type="button"
      class="nav-item"
      class:active={hostPanelVisible}
      aria-label="连接"
      aria-pressed={hostPanelVisible}
      title={hostPanelVisible ? "收起主机列表" : "展开主机列表"}
      onclick={handleHostToggle}
      data-testid="rail-toggle-hosts"
    >
      <div class="nav-active-bar" aria-hidden="true"></div>
      <svg class="nav-icon" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8">
        <rect x="2" y="3" width="20" height="7" rx="2" />
        <rect x="2" y="14" width="20" height="7" rx="2" />
        <circle cx="6" cy="6.5" r="1" fill="currentColor" />
        <circle cx="6" cy="17.5" r="1" fill="currentColor" />
      </svg>
      <span class="nav-label">主机</span>
    </button>

    <div
      class="nav-item static-nav-item"
      aria-label="终端工作区"
      title="终端核心工作区 (活动中)"
      data-testid="rail-indicator-terminal"
    >
      <svg class="nav-icon" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8">
        <polyline points="4 17 10 11 4 5" />
        <line x1="12" y1="19" x2="20" y2="19" />
      </svg>
      <span class="nav-label">终端</span>
    </div>

    <button
      type="button"
      class="nav-item"
      class:active={sftpPanelVisible}
      aria-label="文件与主机工具"
      aria-pressed={sftpPanelVisible}
      title={sftpPanelVisible ? "收起文件与工具面板" : "展开文件与工具面板 (SFTP)"}
      onclick={() => onToggleSftpPanel?.()}
      data-testid="rail-toggle-sftp"
    >
      <div class="nav-active-bar" aria-hidden="true"></div>
      <svg class="nav-icon" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8">
        <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" />
      </svg>
      <span class="nav-label">文件</span>
    </button>

    <button
      type="button"
      class="nav-item"
      class:active={aiPanelVisible}
      aria-label="AI 排障助手"
      aria-pressed={aiPanelVisible}
      title={aiPanelVisible ? "收起 AI 排障助手" : "展开 AI 排障助手"}
      onclick={() => onToggleAiPanel?.()}
      data-testid="rail-toggle-ai"
    >
      <div class="nav-active-bar" aria-hidden="true"></div>
      <svg class="nav-icon" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8">
        <path d="M12 2l2.4 7.2L22 12l-7.6 2.8L12 22l-2.4-7.2L2 12l7.6-2.8z" />
      </svg>
      <span class="nav-label">AI</span>
    </button>
  </div>

  <div class="nav-group bottom-group">
    <button
      type="button"
      class="nav-item settings-item"
      onclick={onOpenSettings}
      aria-label="设置"
      title="工作区设置与安全策略"
      data-testid="rail-btn-settings"
    >
      <svg class="nav-icon" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8">
        <circle cx="12" cy="12" r="3" />
        <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" />
      </svg>
      <span class="nav-label">设置</span>
    </button>
  </div>
</aside>

<style>
  .sidebar-nav {
    width: 48px;
    background: var(--bg-sidebar, #0f141d);
    border-right: 1px solid var(--border-subtle, #1c2636);
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    align-items: center;
    padding: 8px 0;
    flex-shrink: 0;
    user-select: none;
  }

  .nav-group {
    display: flex;
    flex-direction: column;
    gap: 6px;
    width: 100%;
    align-items: center;
  }

  .nav-item {
    position: relative;
    width: 38px;
    height: 42px;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 2px;
    border-radius: var(--radius-md, 6px);
    color: var(--text-secondary, #94a3b8);
    transition: background-color 0.15s ease, color 0.15s ease;
    background: transparent;
    border: none;
    cursor: pointer;
  }

  .static-nav-item {
    cursor: default;
    opacity: 0.8;
  }

  .nav-item:hover:not(.static-nav-item) {
    background: var(--bg-surface-hover, #1e2736);
    color: var(--text-primary, #f8fafc);
  }

  .nav-active-bar {
    display: none;
    position: absolute;
    left: -5px;
    top: 8px;
    bottom: 8px;
    width: 3px;
    background: var(--accent-teal, #10b981);
    border-radius: 0 2px 2px 0;
  }

  .nav-item.active {
    background: var(--accent-teal-soft, rgba(16, 185, 129, 0.14));
    color: var(--accent-teal, #10b981);
    font-weight: 600;
  }

  .nav-item.active .nav-active-bar {
    display: block;
  }

  .nav-label {
    font-size: 10px;
    letter-spacing: 0.2px;
    line-height: 1;
  }

  .settings-item {
    color: var(--text-muted, #64748b);
  }

  .settings-item:hover {
    color: var(--text-primary, #f8fafc);
  }
</style>
