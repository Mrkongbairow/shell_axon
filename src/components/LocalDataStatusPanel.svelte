<script lang="ts">
  import { onDestroy } from 'svelte';
  import { getLocalDataInventory } from '../services/tauriClient';
  import type { LocalDataInventory } from '../types/workspace';

  interface Props {
    isIsolatedTrial?: boolean;
    memoryOnlyCredentials?: boolean;
    profileLoadError?: string | null;
    isLoadingRuntimeProfile?: boolean;
  }

  let {
    isIsolatedTrial = false,
    memoryOnlyCredentials = false,
    profileLoadError = null,
    isLoadingRuntimeProfile = false,
  }: Props = $props();

  let isExpanded = $state(false);
  let inventory = $state<LocalDataInventory | null>(null);
  let isLoading = $state(false);
  let loadError = $state<string | null>(null);
  let isStale = $state(false);

  let isDestroyed = false;
  let activeRequestId = 0;

  onDestroy(() => {
    isDestroyed = true;
  });

  async function performRead() {
    if (isLoading) return;
    isLoading = true;
    const reqId = ++activeRequestId;

    try {
      const result = await getLocalDataInventory();
      if (isDestroyed || reqId !== activeRequestId) return;
      inventory = result;
      loadError = null;
      isStale = false;
    } catch (err: unknown) {
      if (isDestroyed || reqId !== activeRequestId) return;
      loadError = err instanceof Error ? err.message : String(err);
      if (inventory) {
        isStale = true;
      }
    } finally {
      if (!isDestroyed && reqId === activeRequestId) {
        isLoading = false;
      }
    }
  }

  async function toggleExpand() {
    const next = !isExpanded;
    isExpanded = next;
    if (next && !inventory && !isLoading && !loadError) {
      await performRead();
    }
  }

  async function handleRefresh() {
    if (isLoading) return;
    await performRead();
  }
</script>

<div class="local-data-status-box" data-testid="local-data-status-panel">
  <div class="disclosure-header">
    <button
      type="button"
      class="disclosure-toggle"
      onclick={toggleExpand}
      aria-expanded={isExpanded}
      aria-controls="local-data-status-body"
      data-testid="local-data-status-toggle"
    >
      <span class="toggle-icon">{isExpanded ? '▼' : '▶'}</span>
      <span class="toggle-title">本地数据状态</span>
      {#if isStale}
        <span class="stale-badge" data-testid="local-data-stale-badge">历史快照（刷新未成功）</span>
      {/if}
    </button>

    {#if isExpanded}
      <button
        type="button"
        class="action-link btn-refresh"
        onclick={handleRefresh}
        disabled={isLoading}
        data-testid="local-data-refresh-btn"
      >
        {isLoading ? '读取中…' : '刷新快照'}
      </button>
    {/if}
  </div>

  {#if isExpanded}
    <div id="local-data-status-body" class="disclosure-body" data-testid="local-data-status-body">
      <div class="section-meta">
        <p class="section-intro">
          展示应用核心配置文件及存储目录（不包含日志、缓存或全盘文件）。
        </p>
        <div class="profile-mode-row">
          <span class="meta-label">运行模式：</span>
          {#if isIsolatedTrial || memoryOnlyCredentials}
            <span class="mode-tag trial" data-testid="profile-mode-tag">独立试用环境（隔离存储，凭据仅在内存）</span>
          {:else if isLoadingRuntimeProfile}
            <span class="mode-tag pending" data-testid="profile-mode-tag">正在检查运行环境状态...</span>
          {:else if profileLoadError}
            <span class="mode-tag unverified" data-testid="profile-mode-tag">运行环境未验证 ({profileLoadError})</span>
          {:else}
            <span class="mode-tag standard" data-testid="profile-mode-tag">标准模式（默认存储目录）</span>
          {/if}
        </div>
      </div>

      {#if isLoading && !inventory}
        <div class="status-message loading" data-testid="local-data-loading">
          <span>正在读取本地数据状态…</span>
        </div>
      {:else if loadError && !inventory}
        <div class="form-error" role="alert" data-testid="local-data-error">
          <span>读取失败：{loadError}</span>
          <button
            type="button"
            class="action-link retry-btn"
            onclick={handleRefresh}
            disabled={isLoading}
            data-testid="local-data-retry-btn"
          >
            重试
          </button>
        </div>
      {/if}

      {#if loadError && inventory}
        <div class="form-error stale-warning" role="alert" data-testid="local-data-stale-error">
          <span>刷新失败：{loadError}。以下为此前读取的历史快照，尚未刷新。</span>
        </div>
      {/if}

      {#if inventory}
        <div class="data-dir-box" data-testid="local-data-dir-box">
          <span class="dir-label">存储根目录：</span>
          <span class="dir-path" data-testid="local-data-directory">{inventory.dataDirectory}</span>
        </div>

        {#if inventory.files.length === 0}
          <div class="form-hint" data-testid="local-data-empty">
            未发现任何已知配置文件条目。
          </div>
        {:else}
          <div class="table-wrap" data-testid="local-data-table-wrap">
            <table class="inventory-table" data-testid="local-data-table">
              <thead>
                <tr>
                  <th>文件名</th>
                  <th>说明</th>
                  <th>状态</th>
                  <th>文件大小</th>
                </tr>
              </thead>
              <tbody>
                {#each inventory.files as file (file.filename)}
                  <tr data-testid={`local-data-row-${file.filename}`}>
                    <td class="col-mono col-filename">{file.filename}</td>
                    <td class="col-desc">{file.description}</td>
                    <td>
                      {#if file.exists}
                        <span class="status-pill exists" data-testid={`status-${file.filename}`}>已存在</span>
                      {:else}
                        <span class="status-pill absent" data-testid={`status-${file.filename}`}>未生成</span>
                      {/if}
                    </td>
                    <td class="col-mono col-size">
                      {#if file.exists}
                        {file.sizeBytes} 字节
                      {:else}
                        <span class="text-muted">—</span>
                      {/if}
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      {/if}
    </div>
  {/if}
</div>

<style>
  .local-data-status-box {
    margin-top: 16px;
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    background: rgba(19, 25, 36, 0.4);
    overflow: hidden;
  }

  .disclosure-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 8px 12px;
    background: var(--bg-surface);
    border-bottom: 1px solid transparent;
  }

  .disclosure-toggle {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    background: none;
    border: none;
    color: var(--text-primary);
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
    padding: 4px 0;
    text-align: left;
  }

  .disclosure-toggle:hover:not(:disabled) {
    color: var(--accent-teal);
  }

  .disclosure-toggle:disabled {
    opacity: 0.6;
    cursor: not-allowed;
  }

  .toggle-icon {
    font-size: 10px;
    color: var(--text-muted);
    width: 12px;
    display: inline-block;
  }

  .stale-badge {
    font-size: 10px;
    font-weight: normal;
    padding: 2px 6px;
    border-radius: var(--radius-sm);
    background: rgba(245, 158, 11, 0.15);
    border: 1px solid rgba(245, 158, 11, 0.4);
    color: var(--status-amber);
    margin-left: 6px;
  }

  .action-link {
    background: none;
    border: none;
    color: var(--accent-teal);
    font-size: 11px;
    cursor: pointer;
    padding: 2px 6px;
    border-radius: var(--radius-sm);
    text-decoration: underline;
  }

  .action-link:hover:not(:disabled) {
    color: var(--accent-teal-hover);
  }

  .action-link:disabled {
    opacity: 0.5;
    cursor: not-allowed;
    text-decoration: none;
  }

  .disclosure-body {
    padding: 12px;
    border-top: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .section-intro {
    font-size: 11px;
    color: var(--text-muted);
    line-height: 1.5;
    margin-bottom: 6px;
  }

  .profile-mode-row {
    font-size: 11px;
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .meta-label {
    color: var(--text-muted);
  }

  .mode-tag {
    font-size: 11px;
    padding: 2px 8px;
    border-radius: var(--radius-sm);
    display: inline-block;
  }

  .mode-tag.trial {
    background: rgba(234, 179, 8, 0.12);
    border: 1px solid rgba(234, 179, 8, 0.35);
    color: #eab308;
  }

  .mode-tag.pending {
    background: rgba(148, 163, 184, 0.12);
    border: 1px solid rgba(148, 163, 184, 0.3);
    color: var(--text-secondary);
  }

  .mode-tag.unverified {
    background: rgba(239, 68, 68, 0.12);
    border: 1px solid rgba(239, 68, 68, 0.3);
    color: var(--status-red);
  }

  .mode-tag.standard {
    background: rgba(16, 185, 129, 0.12);
    border: 1px solid rgba(16, 185, 129, 0.3);
    color: var(--accent-teal);
  }

  .data-dir-box {
    display: flex;
    align-items: baseline;
    gap: 8px;
    padding: 6px 10px;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    font-size: 11px;
    flex-wrap: wrap;
  }

  .dir-label {
    color: var(--text-muted);
    white-space: nowrap;
  }

  .dir-path {
    color: var(--text-primary);
    font-family: var(--font-mono);
    word-break: break-all;
    user-select: text;
    -webkit-user-select: text;
  }

  .status-message {
    padding: 8px 12px;
    font-size: 11px;
    border-radius: var(--radius-sm);
  }

  .status-message.loading {
    background: rgba(59, 130, 246, 0.1);
    color: var(--status-blue);
    border: 1px solid rgba(59, 130, 246, 0.25);
  }

  .form-error {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 6px 10px;
    font-size: 11px;
    background: rgba(239, 68, 68, 0.12);
    border: 1px solid rgba(239, 68, 68, 0.3);
    border-radius: var(--radius-sm);
    color: var(--status-red);
  }

  .form-error.stale-warning {
    background: rgba(245, 158, 11, 0.12);
    border-color: rgba(245, 158, 11, 0.35);
    color: var(--status-amber);
  }

  .form-hint {
    font-size: 11px;
    color: var(--text-muted);
    padding: 6px 0;
  }

  .table-wrap {
    overflow-x: auto;
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    max-width: 100%;
  }

  .inventory-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 11px;
  }

  .inventory-table th {
    text-align: left;
    padding: 6px 10px;
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border-subtle);
    color: var(--text-muted);
    font-weight: 600;
    white-space: nowrap;
  }

  .inventory-table td {
    padding: 6px 10px;
    border-bottom: 1px solid rgba(255, 255, 255, 0.03);
    vertical-align: middle;
  }

  .col-mono {
    font-family: var(--font-mono);
  }

  .col-filename {
    white-space: nowrap;
    color: var(--text-primary);
  }

  .col-desc {
    color: var(--text-secondary);
  }

  .col-size {
    white-space: nowrap;
    text-align: right;
  }

  .inventory-table th:last-child {
    text-align: right;
  }

  .status-pill {
    display: inline-block;
    padding: 1px 6px;
    border-radius: var(--radius-pill);
    font-size: 10px;
    font-weight: 500;
  }

  .status-pill.exists {
    background: rgba(16, 185, 129, 0.15);
    border: 1px solid rgba(16, 185, 129, 0.3);
    color: var(--accent-teal);
  }

  .status-pill.absent {
    background: rgba(148, 163, 184, 0.15);
    border: 1px solid rgba(148, 163, 184, 0.3);
    color: var(--text-muted);
  }

  .text-muted {
    color: var(--text-muted);
  }
</style>
