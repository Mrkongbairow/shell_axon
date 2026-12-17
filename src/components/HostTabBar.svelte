<script lang="ts">
  import type { HostItem, SessionInfo, HostLifecycleSummary } from '../types/workspace';
  import { getHostDisplayState } from '../services/connectionPresentation';

  interface Props {
    /**
     * Currently selected host, or null when the workspace has no host selected.
     */
    activeHost?: HostItem | null;
    openHosts: HostItem[];
    sessions?: Record<string, SessionInfo>;
    /**
     * Bounded, validated lifecycle summaries received directly from App.
     */
    lifecycles?: Record<string, HostLifecycleSummary>;
    /**
     * In-flight connect/close operations, keyed by host id.
     */
    pendingHosts?: Record<string, 'connecting' | 'closing'>;
    onSelectTab?: (hostId: string) => void;
    onCloseTab?: (hostId: string) => void;
    onReconnectTab?: (hostId: string) => void;
    reconnectBlock?: string | null;
    onNewTab?: () => void;
  }

  let {
    activeHost = null,
    openHosts,
    sessions = {},
    lifecycles = {},
    pendingHosts = {},
    onSelectTab,
    onCloseTab,
    onReconnectTab,
    reconnectBlock,
    onNewTab,
  }: Props = $props();

  const activeDisplay = $derived(
    activeHost ? getHostDisplayState(activeHost.id, sessions, lifecycles, pendingHosts, activeHost) : null
  );

  const endpoint = $derived.by(() => {
    if (!activeHost) return '';
    const { protocol, host, port, username, serialBaudRate } = activeHost;
    if (protocol === 'TIL') {
      return host === 'local' || host === 'default' ? '本机 · 默认 Shell' : `本机 · ${host}`;
    }
    if (protocol === 'Serial') return `串口 · ${host} · ${serialBaudRate ?? 115200} 波特`;
    return `${protocol} ${port} · ${username ? username + '@' : ''}${host}`;
  });
</script>

<div class="host-tab-container">
  <div class="tabs-scroll" role="tablist">
    {#each openHosts as host (host.id)}
      {@const tabDisplay = getHostDisplayState(host.id, sessions, lifecycles, pendingHosts, host)}
      <div
        class="tab"
        class:active={host.id === activeHost?.id}
        role="tab"
        aria-selected={host.id === activeHost?.id}
        onclick={() => onSelectTab?.(host.id)}
        onkeydown={(e) => e.key === 'Enter' && onSelectTab?.(host.id)}
        tabindex="0"
        data-testid={`tab-${host.id}`}
        title={host.name}
      >
        <span
          class="tab-dot"
          class:connected={tabDisplay.kind === 'connected'}
          class:connecting={tabDisplay.kind === 'connecting'}
          class:clean-exit={tabDisplay.kind === 'clean_exit'}
          class:nonzero-exit={tabDisplay.kind === 'nonzero_exit'}
          class:eof={tabDisplay.kind === 'eof'}
          class:abnormal-disconnect={tabDisplay.kind === 'abnormal_disconnect'}
          class:error={tabDisplay.kind === 'error'}
          class:disconnected={tabDisplay.kind === 'disconnected'}
          class:idle={tabDisplay.kind === 'idle'}
          title={tabDisplay.tooltip}
          data-testid={`tab-dot-${host.id}`}
        ></span>
        <span class="tab-title">{host.name}</span>
        {#if tabDisplay.tabBadgeLabel && tabDisplay.kind !== 'connected'}
          <span
            class="tab-lifecycle-badge"
            class:benign={tabDisplay.isBenign}
            class:error={!tabDisplay.isBenign}
            class:eof={tabDisplay.kind === 'eof'}
            title={tabDisplay.tooltip}
            data-testid={`tab-lifecycle-${host.id}`}
          >
            {tabDisplay.tabBadgeLabel}
          </span>
        {/if}
        <button
          type="button"
          class="tab-close"
          onclick={(e) => {
            e.stopPropagation();
            onCloseTab?.(host.id);
          }}
          aria-label={`关闭 ${host.name} 标签页`}
          data-testid={`tab-close-${host.id}`}
        >
          <svg viewBox="0 0 12 12" width="8" height="8">
            <path d="M1 1l10 10M11 1l-10 10" stroke="currentColor" stroke-width="1.5" />
          </svg>
        </button>
      </div>
    {/each}
    <button
      type="button"
      class="new-tab-btn"
      title="新标签页"
      aria-label="新标签页"
      onclick={() => onNewTab?.()}
      data-testid="btn-new-tab"
    >
      <svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2">
        <line x1="12" y1="5" x2="12" y2="19" />
        <line x1="5" y1="12" x2="19" y2="12" />
      </svg>
    </button>
  </div>

  <div class="endpoint-status-wrap">
    {#if activeHost && activeDisplay}
      <div class="endpoint-capsule" title={endpoint}>
        <span class="endpoint-specs">{endpoint}</span>
        <span
          class="status-badge"
          class:badge-error={!activeDisplay.isBenign}
          class:badge-connected={activeDisplay.isConnected}
          class:badge-eof={activeDisplay.isEof}
          class:badge-idle={activeDisplay.isIdle}
          title={activeDisplay.tooltip}
          data-testid="subbar-status-badge"
        >
          {activeDisplay.subbarLabel}
        </span>
      </div>
    {:else}
      <div class="endpoint-capsule idle">
        <span
          class="status-badge badge-idle"
          title="未选择主机"
          data-testid="subbar-status-badge"
        >
          未选择主机
        </span>
      </div>
    {/if}

    <div class="subbar-actions">
      <button
        type="button"
        class="sub-btn reconnect-btn"
        onclick={() => activeHost && onReconnectTab?.(activeHost.id)}
        title={reconnectBlock ?? (activeDisplay?.isIdle ? '连接会话' : '重新连接会话')}
        disabled={!activeHost || Boolean(reconnectBlock)}
        data-testid="btn-reconnect-session"
      >
        <svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2">
          <polyline points="1 4 1 10 7 10" />
          <path d="M3.51 15a9 9 0 1 0 2.13-9.36L1 10" />
        </svg>
        <span>{activeDisplay?.isIdle ? '连接' : '重连'}</span>
      </button>
    </div>
  </div>
</div>

<style>
  .host-tab-container {
    display: flex;
    align-items: center;
    justify-content: space-between;
    width: 100%;
    height: 100%;
    min-width: 0;
    gap: 8px;
    background: transparent;
  }

  .tabs-scroll {
    display: flex;
    align-items: center;
    gap: 4px;
    overflow-x: auto;
    flex: 1 1 auto;
    min-width: 140px;
    height: 100%;
    scrollbar-width: none;
  }

  .tabs-scroll::-webkit-scrollbar {
    display: none;
  }

  .tab {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 0 8px;
    height: 28px;
    background: transparent;
    border: 1px solid transparent;
    border-radius: var(--radius-sm, 4px);
    color: var(--text-secondary, #94a3b8);
    font-size: 11.5px;
    max-width: 170px;
    min-width: 60px;
    flex-shrink: 0;
    cursor: pointer;
    transition: all 0.15s ease;
  }

  .tab:hover {
    background: var(--bg-surface-hover, #1e2736);
    color: var(--text-primary, #f8fafc);
  }

  .tab.active {
    background: var(--bg-panel, #131924);
    border-color: var(--border-default, #253347);
    color: var(--text-primary, #f8fafc);
    font-weight: 600;
  }

  .tab-title {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-family: var(--font-mono);
    font-size: 11.5px;
    min-width: 0;
  }

  .tab-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    flex-shrink: 0;
    background: var(--text-muted, #64748b);
  }

  .tab-dot.connected {
    background: var(--accent-teal, #10b981);
    box-shadow: 0 0 5px rgba(16, 185, 129, 0.4);
  }

  .tab-dot.connecting {
    background: var(--status-warn, #f59e0b);
  }

  .tab-dot.error,
  .tab-dot.nonzero-exit,
  .tab-dot.abnormal-disconnect {
    background: var(--status-danger, #ef4444);
  }

  .tab-dot.clean-exit,
  .tab-dot.eof {
    background: var(--text-muted, #64748b);
  }

  .tab-lifecycle-badge {
    font-size: 9px;
    padding: 1px 4px;
    border-radius: 3px;
    flex-shrink: 0;
    white-space: nowrap;
  }

  .tab-lifecycle-badge.benign {
    background: rgba(148, 163, 184, 0.15);
    color: var(--text-secondary, #94a3b8);
  }

  .tab-lifecycle-badge.error {
    background: rgba(239, 68, 68, 0.15);
    color: var(--status-danger, #ef4444);
  }

  .tab-close {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 14px;
    height: 14px;
    border-radius: 2px;
    color: var(--text-muted, #64748b);
    flex-shrink: 0;
    cursor: pointer;
    background: transparent;
    border: none;
    padding: 0;
  }

  .tab-close:hover {
    color: var(--text-primary, #f8fafc);
    background: rgba(255, 255, 255, 0.1);
  }

  .new-tab-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 24px;
    height: 24px;
    border-radius: var(--radius-sm, 4px);
    border: 1px dashed var(--border-default, #253347);
    color: var(--text-muted, #64748b);
    flex-shrink: 0;
    cursor: pointer;
    background: transparent;
    transition: all 0.15s ease;
  }

  .new-tab-btn:hover {
    color: var(--text-primary, #f8fafc);
    border-color: var(--accent-teal, #10b981);
    background: var(--bg-surface-hover, #1e2736);
  }

  .endpoint-status-wrap {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 1;
    min-width: 0;
  }

  .endpoint-capsule {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 2px 8px;
    height: 24px;
    border-radius: var(--radius-pill, 9999px);
    background: var(--bg-surface, #18202d);
    border: 1px solid var(--border-subtle, #1c2636);
    font-size: 11px;
    font-family: var(--font-mono);
    max-width: 240px;
    min-width: 0;
    flex-shrink: 1;
  }

  .endpoint-capsule.idle {
    justify-content: center;
  }

  .endpoint-specs {
    color: var(--text-muted, #64748b);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    min-width: 0;
    flex: 1 1 auto;
  }

  .status-badge {
    font-size: 10.5px;
    font-weight: 500;
    white-space: nowrap;
    flex-shrink: 0;
  }

  .status-badge.badge-connected {
    color: var(--accent-teal, #10b981);
  }

  .status-badge.badge-error {
    color: var(--status-danger, #ef4444);
  }

  .status-badge.badge-eof {
    color: var(--status-warn, #f59e0b);
  }

  .status-badge.badge-idle {
    color: var(--text-muted, #64748b);
  }

  .subbar-actions {
    display: flex;
    align-items: center;
    flex-shrink: 0;
  }

  .reconnect-btn {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    padding: 2px 7px;
    height: 24px;
    border-radius: var(--radius-sm, 4px);
    background: var(--bg-surface-elevated, #1e2736);
    border: 1px solid var(--border-subtle, #1c2636);
    color: var(--text-secondary, #94a3b8);
    font-size: 11px;
    cursor: pointer;
    transition: all 0.15s ease;
    flex-shrink: 0;
    white-space: nowrap;
  }

  .reconnect-btn:hover:not(:disabled) {
    background: var(--bg-surface-hover, #242f40);
    color: var(--text-primary, #f8fafc);
    border-color: var(--border-focus, #10b981);
  }

  .reconnect-btn:disabled {
    opacity: 0.4;
    cursor: not-allowed;
  }

  @media (max-width: 1180px) {
    .endpoint-capsule {
      max-width: 180px;
    }
  }

  @media (max-width: 1024px) {
    .endpoint-capsule {
      max-width: 140px;
    }
  }
</style>
