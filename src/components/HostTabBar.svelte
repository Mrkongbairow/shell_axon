<script lang="ts">
  import type { HostItem, SessionInfo } from '../types/workspace';

  interface Props {
    activeHost: HostItem;
    openHosts: HostItem[];
    sessions?: Record<string, SessionInfo>;
    onSelectTab?: (hostId: string) => void;
    onCloseTab?: (hostId: string) => void;
    onReconnectTab?: (hostId: string) => void;
    onNewTab?: () => void;
  }

  let {
    activeHost,
    openHosts,
    sessions = {},
    onSelectTab,
    onCloseTab,
    onReconnectTab,
    onNewTab,
  }: Props = $props();

  function getSessionStatus(hostId: string): 'connected' | 'connecting' | 'error' | 'disconnected' {
    const s = sessions[hostId];
    return s ? s.status : 'disconnected';
  }

  function getSessionStatusLabel(status: string): string {
    switch (status) {
      case 'connected': return '已连接';
      case 'connecting': return '连接中...';
      case 'error': return '连接失败 (需要凭据)';
      case 'disconnected': return '已断开';
      default: return '本地仿真';
    }
  }

  const activeSessionStatus = $derived(getSessionStatus(activeHost.id));
</script>

<div class="host-tab-container">
  <div class="tab-strip" role="tablist">
    <div class="tabs-scroll">
      {#each openHosts as host (host.id)}
        {@const status = getSessionStatus(host.id)}
        <div
          class="tab"
          class:active={host.id === activeHost.id}
          role="tab"
          aria-selected={host.id === activeHost.id}
          onclick={() => onSelectTab?.(host.id)}
          onkeydown={(e) => e.key === 'Enter' && onSelectTab?.(host.id)}
          tabindex="0"
          data-testid={`tab-${host.id}`}
        >
          <span
            class="tab-dot"
            class:connected={status === 'connected'}
            class:connecting={status === 'connecting'}
            class:error={status === 'error'}
            class:disconnected={status === 'disconnected'}
            title={`状态: ${getSessionStatusLabel(status)}`}
          ></span>
          <span class="tab-title">{host.name}</span>
          <button
            class="tab-close"
            onclick={(e) => {
              e.stopPropagation();
              onCloseTab?.(host.id);
            }}
            aria-label={`关闭 ${host.name} 标签页`}
            data-testid={`tab-close-${host.id}`}
          >
            <svg viewBox="0 0 12 12" width="9" height="9">
              <path d="M1 1l10 10M11 1l-10 10" stroke="currentColor" stroke-width="1.5" />
            </svg>
          </button>
        </div>
      {/each}
      <button
        class="new-tab-btn"
        title="新标签页"
        aria-label="新标签页"
        onclick={() => onNewTab?.()}
        data-testid="btn-new-tab"
      >
        <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2">
          <line x1="12" y1="5" x2="12" y2="19" />
          <line x1="5" y1="12" x2="19" y2="12" />
        </svg>
      </button>
    </div>

  </div>

  <div class="host-subbar">
    <div class="host-breadcrumbs">
      <span class="env-tag">{activeHost.group}</span>
      <span class="divider">/</span>
      <span class="hostname">{activeHost.name}</span>
      <span class="host-specs">
        {activeHost.protocol} {activeHost.port} · {activeHost.username}@{activeHost.host} ·
        <span
          class="status-badge"
          class:badge-error={activeSessionStatus === 'error'}
          class:badge-connected={activeSessionStatus === 'connected'}
        >
          {getSessionStatusLabel(activeSessionStatus)}
        </span>
      </span>
    </div>

    <div class="subbar-actions">
      <button
        class="sub-btn"
        onclick={() => onReconnectTab?.(activeHost.id)}
        title="重新连接会话"
        data-testid="btn-reconnect-session"
      >
        <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2">
          <polyline points="1 4 1 10 7 10" />
          <path d="M3.51 15a9 9 0 1 0 2.13-9.36L1 10" />
        </svg>
        <span>重连</span>
      </button>
    </div>
  </div>
</div>

<style>
  .host-tab-container {
    background: var(--bg-panel);
    border-bottom: 1px solid var(--border-subtle);
    flex-shrink: 0;
  }

  .tab-strip {
    height: 36px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 8px;
    background: var(--bg-app);
    border-bottom: 1px solid var(--border-subtle);
  }

  .tabs-scroll {
    display: flex;
    align-items: center;
    gap: 4px;
    height: 100%;
  }

  .tab {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 0 12px;
    height: 30px;
    margin-top: 5px;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-bottom: none;
    border-radius: var(--radius-md) var(--radius-md) 0 0;
    color: var(--text-secondary);
    font-size: 12px;
    font-family: var(--font-mono);
    cursor: pointer;
  }

  .tab.active {
    background: var(--bg-panel);
    color: var(--text-primary);
    border-color: var(--border-strong);
    border-top: 2px solid var(--accent-teal);
    font-weight: 500;
  }

  .tab-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--status-green);
  }

  .tab-dot.connecting {
    background: #f59e0b;
  }

  .tab-dot.error {
    background: #ef4444;
  }

  .tab-dot.disconnected {
    background: #6b7280;
  }

  .tab-close {
    display: flex;
    align-items: center;
    justify-content: center;
    width: 14px;
    height: 14px;
    border-radius: var(--radius-sm);
    color: var(--text-muted);
  }

  .tab-close:hover {
    background: var(--bg-surface-hover);
    color: var(--text-primary);
  }

  .new-tab-btn {
    width: 24px;
    height: 24px;
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--text-secondary);
    border-radius: var(--radius-sm);
  }

  .new-tab-btn:hover {
    background: var(--bg-surface-hover);
    color: var(--text-primary);
  }

  .host-subbar {
    height: 34px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 12px;
  }

  .host-breadcrumbs {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .env-tag {
    font-size: 12px;
    color: var(--text-secondary);
  }

  .divider {
    color: var(--text-muted);
  }

  .hostname {
    font-size: 13px;
    font-weight: 600;
    color: var(--text-primary);
    font-family: var(--font-mono);
  }

  .host-specs {
    font-size: 11px;
    color: var(--text-muted);
    margin-left: 10px;
  }

  .status-badge {
    margin-left: 4px;
    font-size: 11px;
    font-weight: 500;
  }

  .status-badge.badge-error {
    color: #ef4444;
  }

  .status-badge.badge-connected {
    color: var(--status-green);
  }

  .subbar-actions {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .sub-btn {
    display: flex;
    align-items: center;
    gap: 5px;
    padding: 3px 8px;
    border-radius: var(--radius-sm);
    color: var(--text-secondary);
    font-size: 11px;
  }

  .sub-btn:hover {
    background: var(--bg-surface-hover);
    color: var(--text-primary);
  }

</style>
