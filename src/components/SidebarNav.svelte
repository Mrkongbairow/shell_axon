<script lang="ts">
  interface Props {
    activeNav?: string;
    onNavChange?: (nav: string) => void;
    onOpenSettings?: () => void;
  }

  let { activeNav = 'connections', onNavChange, onOpenSettings }: Props = $props();

  // Only expose destinations that have a complete page behind them. Remote files,
  // processes and containers live in the active host workspace instead of being
  // duplicated as inert global navigation entries.
  const navItems = [
    { id: 'connections', label: '连接', icon: 'M4 6h16M4 12h16M4 18h16' },
  ];
</script>

<aside class="sidebar-nav" aria-label="全局导航">
  <div class="nav-group top-group">
    {#each navItems as item (item.id)}
      <button
        class="nav-item"
        class:active={activeNav === item.id}
        onclick={() => onNavChange?.(item.id)}
        aria-label={item.label}
        title={item.label}
      >
        <svg class="nav-icon" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2">
          <path d={item.icon} />
        </svg>
        <span class="nav-label">{item.label}</span>
      </button>
    {/each}
  </div>

  <div class="nav-group bottom-group">
    <button
      class="nav-item settings-item"
      onclick={onOpenSettings}
      aria-label="设置"
      title="工作区设置与安全策略"
    >
      <svg class="nav-icon" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2">
        <circle cx="12" cy="12" r="3" />
        <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" />
      </svg>
      <span class="nav-label">设置</span>
    </button>
  </div>
</aside>

<style>
  .sidebar-nav {
    width: 54px;
    background: var(--bg-app);
    border-right: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    align-items: center;
    padding: 10px 0;
    flex-shrink: 0;
  }

  .nav-group {
    display: flex;
    flex-direction: column;
    gap: 8px;
    width: 100%;
    align-items: center;
  }

  .nav-item {
    width: 42px;
    height: 42px;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 2px;
    border-radius: var(--radius-lg);
    color: var(--text-secondary);
    transition: all 0.15s ease;
  }

  .nav-item:hover {
    background: var(--bg-surface-hover);
    color: var(--text-primary);
  }

  .nav-item.active {
    background: var(--accent-teal);
    color: var(--text-inverse);
    font-weight: 600;
  }

  .nav-label {
    font-size: 9px;
    letter-spacing: 0.5px;
  }

  .settings-item {
    color: var(--text-muted);
  }

  .settings-item:hover {
    color: var(--text-primary);
  }

  @media (max-width: 1200px) {
    .sidebar-nav { width: 44px; }
    .nav-item { width: 36px; height: 38px; }
  }
</style>
