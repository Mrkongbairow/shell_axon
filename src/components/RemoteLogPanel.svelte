<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import type { HostItem, SessionInfo, RemoteLogTailResponse, RemoteLogContextAttachment } from '../types/workspace';
  import { readRemoteLogTail, canonicalizeRemotePath } from '../services/tauriClient';
  import { applyLogFollow } from '../services/logFollow';
  import {
    AUTO_REFRESH_INTERVAL_MS,
    isAutoRefreshEligible,
    matchesAutoRefreshOrigin,
    formatAutoRefreshModeTag,
    type AutoRefreshOrigin,
  } from '../services/remoteLogAutoRefresh';

  interface Props {
    activeHost?: HostItem | null;
    activeSession?: SessionInfo | null;
    onCollapse?: () => void;
    onStageLogContext?: (attachment: RemoteLogContextAttachment) => void;
  }

  let {
    activeHost,
    activeSession,
    onCollapse,
    onStageLogContext,
  }: Props = $props();

  let remotePath = $state('');
  let isLoading = $state(false);
  let isReadPending = $state(false);
  let activeReadId = 0;
  let errorMessage = $state<string | null>(null);
  let lastSnapshot = $state<RemoteLogTailResponse | null>(null);
  let lastLoadedPath = $state('');
  let requestEpoch = $state(0);
  let isStagingAiContext = $state(false);
  let hasMergedFollowContent = $state(false);

  let isAutoRefresh = $state(false);
  let isFollow = $state(false);
  let isSuspendedByVisibility = $state(false);
  let activeOrigin = $state<AutoRefreshOrigin | null>(null);
  let autoRefreshEpoch = 0;
  let autoRefreshTimer: ReturnType<typeof setTimeout> | null = null;
  let hasVisibilityListener = false;

  let trackedHostId = $state<string | null>(null);
  let trackedSessionId = $state<string | null>(null);
  let trackedGeneration = $state<number | null>(null);
  let trackedStatus = $state<string | null>(null);
  let trackedIsDemo = $state<boolean>(false);
  let trackedSessionHostId = $state<string | null>(null);
  let trackedBindingValid = $state<boolean>(false);

  function isValidConnectedBinding(
    host?: HostItem | null,
    session?: SessionInfo | null
  ): boolean {
    if (!host || !session) return false;
    if (host.isDemo || session.isDemo) return false;
    if (session.status !== 'connected') return false;
    if (session.hostId !== host.id) return false;
    return true;
  }

  const isConnected = $derived(isValidConnectedBinding(activeHost, activeSession));

  const isAutoRefreshButtonEnabled = $derived(
    isAutoRefresh || isAutoRefreshEligible({ isConnected, isReadPending, lastLoadedPath })
  );

  const isSnapshotEligibleForAi = $derived(
    Boolean(
      lastSnapshot &&
      lastSnapshot.snapshotId &&
      !lastSnapshot.isEmpty &&
      lastSnapshot.readBytes > 0 &&
      isConnected &&
      !activeHost?.isDemo &&
      !activeSession?.isDemo
    )
  );

  function clearAutoRefreshTimer() {
    if (autoRefreshTimer !== null) {
      clearTimeout(autoRefreshTimer);
      autoRefreshTimer = null;
    }
  }

  function stopAutoRefresh() {
    isAutoRefresh = false;
    isFollow = false;
    isSuspendedByVisibility = false;
    activeOrigin = null;
    autoRefreshEpoch++;
    clearAutoRefreshTimer();
  }

  function armLiveLog(follow: boolean) {
    if (!isAutoRefreshEligible({ isConnected, isReadPending, lastLoadedPath })) return;
    isFollow = follow;
    isAutoRefresh = !follow;
    isSuspendedByVisibility = false;
    activeOrigin = {
      hostId: activeHost!.id,
      sessionId: activeSession!.sessionId,
      generation: activeSession!.generation,
      confirmedPath: lastLoadedPath,
    };
    autoRefreshEpoch++;
    const thisAutoEpoch = autoRefreshEpoch;
    clearAutoRefreshTimer();
    autoRefreshTimer = setTimeout(() => {
      executeAutoTick(thisAutoEpoch);
    }, AUTO_REFRESH_INTERVAL_MS);
  }

  function startAutoRefresh() {
    armLiveLog(false);
  }

  function handleToggleAutoRefresh() {
    if (isAutoRefresh) {
      stopAutoRefresh();
    } else {
      if (isReadPending) return;
      startAutoRefresh();
    }
  }

  function handleToggleFollow() {
    if (isFollow) {
      stopAutoRefresh();
    } else {
      if (isReadPending) return;
      armLiveLog(true);
    }
  }

  async function executeAutoTick(expectedEpoch: number) {
    if (expectedEpoch !== autoRefreshEpoch || (!isAutoRefresh && !isFollow)) return;
    if (typeof document !== 'undefined' && Boolean(document.hidden || document.visibilityState === 'hidden')) {
      isSuspendedByVisibility = true;
      return;
    }
    if (!activeOrigin || !matchesAutoRefreshOrigin(activeOrigin, activeHost, activeSession, lastLoadedPath, remotePath)) {
      stopAutoRefresh();
      return;
    }
    const pathToFetch = activeOrigin.confirmedPath;
    if (isReadPending) {
      return;
    }
    const since = isFollow ? lastSnapshot?.totalBytes : undefined;
    await handleLoad(pathToFetch, since);
  }

  function handleVisibilityChange() {
    if (typeof document === 'undefined') return;
    const hidden = Boolean(document.hidden || document.visibilityState === 'hidden');
    if (hidden) {
      if (isAutoRefresh || isFollow) {
        isSuspendedByVisibility = true;
        clearAutoRefreshTimer();
      }
    } else {
      if (isSuspendedByVisibility) {
        if (
          (isAutoRefresh || isFollow) &&
          isValidConnectedBinding(activeHost, activeSession) &&
          matchesAutoRefreshOrigin(activeOrigin, activeHost, activeSession, lastLoadedPath, remotePath)
        ) {
          isSuspendedByVisibility = false;
          // If a physical read is currently pending, do not bump autoRefreshEpoch or schedule here.
          // Wait for the in-flight read's actual settlement, which will schedule exactly one tick 5000ms later.
          if (!isReadPending) {
            autoRefreshEpoch++;
            const resumeEpoch = autoRefreshEpoch;
            clearAutoRefreshTimer();
            autoRefreshTimer = setTimeout(() => {
              executeAutoTick(resumeEpoch);
            }, AUTO_REFRESH_INTERVAL_MS);
          }
        } else {
          stopAutoRefresh();
        }
      }
    }
  }

  onMount(() => {
    if (typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', handleVisibilityChange);
      hasVisibilityListener = true;
    }
  });

  async function handleStageAiContext() {
    if (isStagingAiContext || isReadPending) return;
    if (isAutoRefresh || isFollow) {
      stopAutoRefresh();
    }
    if (!lastSnapshot || !lastSnapshot.snapshotId || !isSnapshotEligibleForAi) return;
    if (!isConnected || !lastLoadedPath) return;

    if (!hasMergedFollowContent) {
      stageSnapshot(lastSnapshot);
      return;
    }

    // Acquire physical single-flight guard synchronously before IPC
    const readId = ++activeReadId;
    const stageEpoch = ++requestEpoch;
    isReadPending = true;
    isStagingAiContext = true;

    const targetHostId = activeHost!.id;
    const targetSessionId = activeSession!.sessionId;
    const targetGeneration = activeSession!.generation;
    const targetPath = lastLoadedPath;

    try {
      const freshRes = await readRemoteLogTail({
        hostId: targetHostId,
        sessionId: targetSessionId,
        generation: targetGeneration,
        path: targetPath,
      });

      if (stageEpoch !== requestEpoch) return;
      if (!isValidConnectedBinding(activeHost, activeSession)) return;
      if (
        activeHost?.id !== targetHostId ||
        activeSession?.sessionId !== targetSessionId ||
        activeSession?.generation !== targetGeneration ||
        lastLoadedPath !== targetPath
      ) {
        return;
      }

      if (
        freshRes.hostId !== targetHostId ||
        freshRes.sessionId !== targetSessionId ||
        freshRes.generation !== targetGeneration ||
        freshRes.path !== targetPath ||
        freshRes.snapshotStatus !== 'ready' ||
        !freshRes.snapshotId ||
        freshRes.isEmpty ||
        freshRes.readBytes <= 0
      ) {
        errorMessage = '刷新日志快照元数据不符合加入 AI 条件，已取消加入';
        return;
      }

      lastSnapshot = freshRes;
      hasMergedFollowContent = false;
      errorMessage = null;
      stageSnapshot(freshRes);
    } catch (err) {
      if (stageEpoch !== requestEpoch) return;
      if (!isValidConnectedBinding(activeHost, activeSession)) return;
      if (
        activeHost?.id !== targetHostId ||
        activeSession?.sessionId !== targetSessionId ||
        activeSession?.generation !== targetGeneration ||
        lastLoadedPath !== targetPath
      ) {
        return;
      }
      const raw = err instanceof Error ? err.message : String(err);
      errorMessage = raw || '加入 AI 上下文前刷新日志快照失败';
    } finally {
      // Release physical guard and busy state only for this request
      if (readId === activeReadId) {
        isReadPending = false;
        isStagingAiContext = false;
      }
    }
  }

  function stageSnapshot(snapshot: RemoteLogTailResponse) {
    onStageLogContext?.({
      snapshotId: snapshot.snapshotId!,
      hostId: snapshot.hostId,
      sessionId: snapshot.sessionId,
      generation: snapshot.generation,
      path: snapshot.path,
      truncated: snapshot.truncated,
      stagedAt: Date.now(),
      expiresAtUtc: snapshot.expiresAtUtc ?? null,
      lineCount: snapshot.lineCount,
      readBytes: snapshot.readBytes,
      totalBytes: snapshot.totalBytes,
      sourceTimestampUtc: snapshot.sourceTimestampUtc ?? snapshot.timestampUtc,
      redactionCount: snapshot.redactionCount ?? 0,
      sanitizedExcerptBytes: snapshot.sanitizedExcerptBytes,
      sanitizedExcerptLines: snapshot.sanitizedExcerptLines,
      excerptTruncated: snapshot.excerptTruncated,
    });
  }

  // Invalidate in-flight reads and clear snapshot on host/session/generation transition,
  // or on loss of a valid connected real-host/session binding
  $effect(() => {
    const curHostId = activeHost?.id ?? null;
    const curSessionId = activeSession?.sessionId ?? null;
    const curGen = activeSession?.generation ?? null;
    const curStatus = activeSession?.status ?? null;
    const curIsDemo = Boolean(activeHost?.isDemo || activeSession?.isDemo);
    const curSessionHostId = activeSession?.hostId ?? null;
    const curBindingValid = isValidConnectedBinding(activeHost, activeSession);

    const changed =
      curHostId !== trackedHostId ||
      curSessionId !== trackedSessionId ||
      curGen !== trackedGeneration ||
      curStatus !== trackedStatus ||
      curIsDemo !== trackedIsDemo ||
      curSessionHostId !== trackedSessionHostId ||
      curBindingValid !== trackedBindingValid;

    if (changed) {
      trackedHostId = curHostId;
      trackedSessionId = curSessionId;
      trackedGeneration = curGen;
      trackedStatus = curStatus;
      trackedIsDemo = curIsDemo;
      trackedSessionHostId = curSessionHostId;
      trackedBindingValid = curBindingValid;

      stopAutoRefresh();

      // Invalidate any in-flight request presentation and clear UI
      requestEpoch++;
      isLoading = false;
      errorMessage = null;
      lastSnapshot = null;
      hasMergedFollowContent = false;
      lastLoadedPath = '';
      // NOTE: isReadPending and isStagingAiContext are intentionally NOT reset here. The physical
      // single-flight guard and busy state are released only when the underlying in-flight promise actually settles.
    }
  });

  onDestroy(() => {
    stopAutoRefresh();
    if (hasVisibilityListener && typeof document !== 'undefined') {
      document.removeEventListener('visibilitychange', handleVisibilityChange);
      hasVisibilityListener = false;
    }
    // Invalidate any background completion on unmount
    requestEpoch++;
    // NOTE: Physical guard and busy state remain held until in-flight promise settles.
  });

  function formatBytes(bytes: number): string {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }

  function formatTime(timestampUtc: number): string {
    if (!timestampUtc) return '';
    // Handle both second and millisecond timestamps
    const ms = timestampUtc < 1e11 ? timestampUtc * 1000 : timestampUtc;
    const d = new Date(ms);
    return d.toTimeString().split(' ')[0] || '';
  }

  function handlePathInput(newVal: string) {
    if (newVal === remotePath) return;
    stopAutoRefresh();
    remotePath = newVal;
    // Discard old completions, clear old snapshot so it cannot masquerade as new selection,
    // and clear lastLoadedPath to prevent Refresh from reading old path.
    requestEpoch++;
    isLoading = false;
    lastSnapshot = null;
    hasMergedFollowContent = false;
    lastLoadedPath = '';
    errorMessage = null;
    // NOTE: isReadPending and isStagingAiContext are intentionally NOT reset here. The physical
    // single-flight guard remains acquired until the underlying read promise settles.
  }

  async function handleLoad(targetPathToUse?: string, sinceOffset?: number) {
    // Physical single-flight guard: reject overlapping dispatches
    if (isReadPending) return;

    const pathToFetch = (typeof targetPathToUse === 'string' ? targetPathToUse : remotePath).trim();
    if (!pathToFetch) {
      errorMessage = '请输入远端日志文件绝对路径';
      return;
    }

    const canonical = canonicalizeRemotePath(pathToFetch);
    if (!canonical) {
      errorMessage = '路径格式无效：必须是以 / 开头的非空绝对路径，且不含控制字符';
      return;
    }

    if (!isValidConnectedBinding(activeHost, activeSession)) {
      if (!activeHost || !activeSession) {
        errorMessage = '未连接活动会话，无法读取远端日志';
      } else if (activeHost.isDemo || activeSession.isDemo) {
        errorMessage = 'Demo 演示会话不支持读取真实生产日志';
      } else if (activeSession.hostId !== activeHost.id) {
        errorMessage = '会话归属主机与当前选定主机不匹配，无法读取远端日志';
      } else {
        errorMessage = '终端会话未处于连接状态，无法读取远端日志';
      }
      return;
    }

    // Acquire physical guard synchronously BEFORE invoking IPC
    const readId = ++activeReadId;
    const thisEpoch = ++requestEpoch;
    const thisAutoEpoch = autoRefreshEpoch;
    isReadPending = true;
    isLoading = true;
    errorMessage = null;

    const targetHostId = activeHost!.id;
    const targetSessionId = activeSession!.sessionId;
    const targetGeneration = activeSession!.generation;

    try {
      const res = await readRemoteLogTail({
        hostId: targetHostId,
        sessionId: targetSessionId,
        generation: targetGeneration,
        path: canonical,
        sinceOffset,
      });

      // Strict race / context validation
      if (thisEpoch !== requestEpoch) return;
      if (!isValidConnectedBinding(activeHost, activeSession)) return;
      if (
        activeHost?.id !== targetHostId ||
        activeSession?.sessionId !== targetSessionId ||
        activeSession?.generation !== targetGeneration
      ) {
        return;
      }

      // Validate response hostId/sessionId/generation/path against the captured request
      if (
        res.hostId !== targetHostId ||
        res.sessionId !== targetSessionId ||
        res.generation !== targetGeneration ||
        res.path !== canonical
      ) {
        const wasFollow = isFollow;
        const wasAuto = isAutoRefresh;
        if (wasAuto || wasFollow) {
          stopAutoRefresh();
        }
        errorMessage = wasFollow
          ? '接收到的日志快照元数据与当前请求不匹配，已拒绝渲染（持续跟踪已停止）'
          : wasAuto
            ? '接收到的日志快照元数据与当前请求不匹配，已拒绝渲染（自动刷新已停止）'
            : '接收到的日志快照元数据与当前请求不匹配，已拒绝渲染';
        return;
      }

      if (
        typeof sinceOffset === 'number' &&
        lastSnapshot &&
        (res.follow === 'appended' || res.follow === 'unchanged')
      ) {
        if (res.follow === 'appended') {
          hasMergedFollowContent = true;
        }
        const merged = applyLogFollow(lastSnapshot.content, res.follow, res.content);
        lastSnapshot = {
          ...res,
          content: merged.content,
          lineCount: merged.lineCount,
          readBytes: merged.byteLength,
          truncated: Boolean(lastSnapshot.truncated || merged.truncated || res.truncated),
          snapshotId: lastSnapshot.snapshotId,
          snapshotStatus: lastSnapshot.snapshotStatus,
          expiresAtUtc: lastSnapshot.expiresAtUtc,
          redactionCount: lastSnapshot.redactionCount,
          sanitizedExcerptBytes: lastSnapshot.sanitizedExcerptBytes,
          sanitizedExcerptLines: lastSnapshot.sanitizedExcerptLines,
          excerptTruncated: lastSnapshot.excerptTruncated,
        };
      } else {
        hasMergedFollowContent = false;
        lastSnapshot = res;
      }
      lastLoadedPath = canonical;
    } catch (err) {
      if (thisEpoch !== requestEpoch) return;
      if (!isValidConnectedBinding(activeHost, activeSession)) return;
      if (
        activeHost?.id !== targetHostId ||
        activeSession?.sessionId !== targetSessionId ||
        activeSession?.generation !== targetGeneration
      ) {
        return;
      }

      const raw = err instanceof Error ? err.message : String(err);
      const wasFollow = isFollow;
      const wasAuto = isAutoRefresh;
      if (wasAuto || wasFollow) {
        stopAutoRefresh();
      }
      errorMessage = wasFollow
        ? `${raw || '读取远端日志失败'}（持续跟踪已停止）`
        : wasAuto
          ? `${raw || '读取远端日志失败'}（自动刷新已停止）`
          : (raw || '读取远端日志失败');
    } finally {
      // Release physical guard only for this request, preventing stale finally blocks
      // from resetting state belonging to a newer request
      if (readId === activeReadId) {
        isReadPending = false;
      }
      if (thisEpoch === requestEpoch) {
        isLoading = false;
      }

      if (
        (isAutoRefresh || isFollow) &&
        thisAutoEpoch === autoRefreshEpoch &&
        thisEpoch === requestEpoch &&
        !errorMessage &&
        isValidConnectedBinding(activeHost, activeSession) &&
        matchesAutoRefreshOrigin(activeOrigin, activeHost, activeSession, lastLoadedPath, remotePath)
      ) {
        if (typeof document !== 'undefined' && Boolean(document.hidden || document.visibilityState === 'hidden')) {
          isSuspendedByVisibility = true;
          clearAutoRefreshTimer();
        } else {
          isSuspendedByVisibility = false;
          clearAutoRefreshTimer();
          const nextEpoch = autoRefreshEpoch;
          autoRefreshTimer = setTimeout(() => {
            executeAutoTick(nextEpoch);
          }, AUTO_REFRESH_INTERVAL_MS);
        }
      }
    }
  }

  function handleFormSubmit(e: Event) {
    e.preventDefault();
    if (isReadPending || !isConnected || !remotePath.trim()) return;
    if (isAutoRefresh || isFollow) {
      clearAutoRefreshTimer();
      autoRefreshEpoch++;
    }
    handleLoad();
  }

  function handleRefresh() {
    if (isReadPending || !isConnected || !lastLoadedPath) return;
    if (isAutoRefresh || isFollow) {
      clearAutoRefreshTimer();
      autoRefreshEpoch++;
    }
    handleLoad(lastLoadedPath);
  }
</script>

<div class="remote-log-panel" aria-label="真实远端日志查看器">
  <div class="pane-header">
    <div class="pane-tab">
      <span class="log-indicator-dot" class:connected={isConnected}></span>
      <span>远端日志快照</span>
      <span class="snapshot-tag" data-testid="remote-log-mode-tag">
        {#if isFollow}
          {isSuspendedByVisibility ? '持续跟踪 · 已挂起' : '持续跟踪 · 每 5 秒检查新增'}
        {:else}
          {formatAutoRefreshModeTag({ isAutoRefresh, isSuspendedByVisibility })}
        {/if}
      </span>
    </div>
    <div class="header-actions">
      <button
        class="pane-action"
        title="隐藏日志分屏"
        aria-label="隐藏日志分屏"
        onclick={() => {
          stopAutoRefresh();
          onCollapse?.();
        }}
        data-testid="btn-collapse-remote-log"
      >
        <svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2">
          <polyline points="9 18 15 12 9 6" />
        </svg>
      </button>
    </div>
  </div>

  <form class="log-toolbar" onsubmit={handleFormSubmit}>
    <input
      type="text"
      class="log-path-input"
      value={remotePath}
      oninput={(e) => handlePathInput((e.currentTarget as HTMLInputElement).value)}
      onkeydown={(e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          if (isReadPending || !isConnected || !remotePath.trim()) return;
          if (isAutoRefresh || isFollow) {
            clearAutoRefreshTimer();
            autoRefreshEpoch++;
          }
          handleLoad();
        }
      }}
      placeholder="输入远端绝对文件路径 (如 /var/log/syslog)..."
      disabled={!isConnected}
      aria-label="远端日志文件绝对路径"
      data-testid="input-remote-log-path"
    />
    <button
      type="submit"
      class="btn-log-action btn-load"
      disabled={!isConnected || isReadPending || !remotePath.trim()}
      onclick={(e) => {
        e.preventDefault();
        if (isReadPending || !isConnected || !remotePath.trim()) return;
        if (isAutoRefresh || isFollow) {
          clearAutoRefreshTimer();
          autoRefreshEpoch++;
        }
        handleLoad();
      }}
      title={isReadPending ? '底层日志读取中，请稍候' : '加载指定日志'}
      data-testid="btn-load-remote-log"
    >
      {#if isLoading || isReadPending}
        <span class="spinner-sm"></span>
      {/if}
      加载
    </button>
    <button
      type="button"
      class="btn-log-action btn-refresh"
      disabled={!isConnected || isReadPending || !lastLoadedPath}
      onclick={handleRefresh}
      title={isReadPending ? '底层日志读取中，请稍候' : '手动刷新当前日志快照'}
      data-testid="btn-refresh-remote-log"
    >
      刷新
    </button>
    <button
      type="button"
      class="btn-log-action btn-auto-refresh"
      class:active={isAutoRefresh}
      disabled={!isAutoRefreshButtonEnabled}
      onclick={handleToggleAutoRefresh}
      title={isAutoRefresh
        ? '暂停自动刷新'
        : '开启自动刷新：每次读取完成后等待 5 秒刷新快照'}
      aria-label={isAutoRefresh ? '暂停自动刷新' : '自动刷新（5秒）'}
      data-testid="btn-auto-refresh-remote-log"
    >
      {#if isAutoRefresh}
        <span class="auto-refresh-pulse"></span>
        暂停自动刷新
      {:else}
        自动刷新（5秒）
      {/if}
    </button>
    <button
      type="button"
      class="btn-log-action btn-auto-refresh"
      class:active={isFollow}
      disabled={!isFollow && !isAutoRefreshButtonEnabled}
      onclick={handleToggleFollow}
      title={isFollow
        ? '停止持续跟踪'
        : '持续跟踪：沿用上一次快照的文件末尾，每 5 秒只读取新增内容，仍限制在 64 KiB 和 500 行'}
      aria-label={isFollow ? '停止持续跟踪' : '持续跟踪'}
      data-testid="btn-follow-remote-log"
    >
      {isFollow ? '停止持续跟踪' : '持续跟踪'}
    </button>
  </form>

  {#if isSuspendedByVisibility}
    <div class="log-status-banner auto-suspended" data-testid="remote-log-auto-suspended">
      {isFollow ? '页面处于后台，持续跟踪已挂起' : '页面处于后台，自动刷新已挂起'}
    </div>
  {/if}

  {#if isReadPending && !isLoading && isConnected}
    <div class="log-status-banner pending-invalidation" data-testid="remote-log-previous-pending">
      前次日志读取正在等待底层完成，请稍候...
    </div>
  {/if}

  {#if !activeHost}
    <div class="log-status-banner no-host" data-testid="remote-log-no-host">
      未选择主机，请选择主机连接后查看日志
    </div>
  {:else if activeHost.isDemo}
    <div class="log-status-banner demo-notice" data-testid="remote-log-demo-notice">
      Demo 演示环境不支持真实远端日志读取，请查看 Demo 演示日志
    </div>
  {:else if !isConnected}
    <div class="log-status-banner disconnected" data-testid="remote-log-disconnected-hint">
      终端未连接 (当前状态: {activeSession?.status || '未连接'})，连接后可读取远端日志
    </div>
  {/if}

  {#if errorMessage}
    <div class="log-status-banner error" data-testid="remote-log-error">
      <span>读取失败: {errorMessage}</span>
    </div>
  {/if}

  {#if lastSnapshot}
    <div class="log-meta-bar" data-testid="remote-log-meta-bar">
      <div class="meta-item path" data-testid="remote-log-path-display" title={lastSnapshot.path}>
        路径: {lastSnapshot.path}
      </div>
      <div class="meta-item info" data-testid="remote-log-info-display">
        共 {formatBytes(lastSnapshot.totalBytes)} · 显示 {lastSnapshot.lineCount} 行
      </div>
      {#if lastSnapshot.truncated}
        <span class="truncation-badge" data-testid="remote-log-truncated-badge">已截取最新尾部 (上限 64 KiB / 500 行)</span>
      {/if}
      <div class="meta-item time" data-testid="remote-log-time-display">
        快照时间: {formatTime(lastSnapshot.timestampUtc)}
      </div>
      {#if isSnapshotEligibleForAi}
        <button
          type="button"
          class="btn-log-action btn-stage-ai"
          data-testid="btn-stage-ai-context"
          disabled={isStagingAiContext || isReadPending}
          onclick={handleStageAiContext}
          title={isStagingAiContext ? '正在刷新最新日志快照...' : '将此日志快照作为上下文加入 AI 助手（需在发送前明确确认）'}
        >
          {#if isStagingAiContext}
            <span class="spinner-sm"></span>
            刷新中...
          {:else}
            加入 AI 上下文
          {/if}
        </button>
      {:else if lastSnapshot && !lastSnapshot.snapshotId && lastSnapshot.snapshotStatus === 'ineligible_incomplete_context'}
        <span class="ai-context-unavailable">当前日志内容不完整，无法安全加入 AI</span>
      {:else if lastSnapshot && !lastSnapshot.snapshotId && (lastSnapshot.snapshotStatus === 'ineligible_exceeds_redactor_limit' || lastSnapshot.snapshotStatus === 'ineligible_redaction_truncated')}
        <span
          class="truncation-badge ineligible-notice"
          data-testid="remote-log-ineligible-badge"
          title="当前日志超出安全审查上限（32 KiB），无法提取最新尾部作为 AI 上下文；请缩小读取范围后重试"
        >
          超出审查上限 (无法加入 AI)
        </span>
      {/if}
    </div>
  {/if}

  <div class="log-body" role="region" aria-label="日志内容区域">
    {#if isLoading}
      <div class="log-loading-state" data-testid="remote-log-loading">
        <span class="spinner"></span>
        <span>正在读取远端日志快照...</span>
      </div>
    {:else if lastSnapshot}
      {#if lastSnapshot.isEmpty}
        <div class="log-empty-state" data-testid="remote-log-empty">
          日志文件为空 (0 字节)
        </div>
      {:else}
        <div class="log-content-container" data-testid="remote-log-content">
          <pre class="log-lines" data-testid="remote-log-text">{lastSnapshot.content}</pre>
        </div>
      {/if}
    {:else if !errorMessage && isConnected}
      <div class="log-idle-state" data-testid="remote-log-idle">
        输入远端绝对文件路径并点击「加载」以查看日志尾部快照
      </div>
    {/if}
  </div>
</div>

<style>
  .remote-log-panel {
    display: flex;
    flex-direction: column;
    height: 100%;
    width: 100%;
    background: var(--bg-surface);
    color: var(--text-primary);
    overflow: hidden;
    font-family: var(--font-sans);
  }

  .pane-header {
    height: 28px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 8px;
    background: var(--bg-panel);
    border-bottom: 1px solid var(--border-subtle);
    flex-shrink: 0;
  }

  .pane-tab {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 11px;
    color: var(--text-secondary);
    font-family: var(--font-mono);
  }

  .log-indicator-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--text-muted);
  }

  .log-indicator-dot.connected {
    background: var(--status-green);
    box-shadow: 0 0 6px rgba(16, 185, 129, 0.4);
  }

  .snapshot-tag {
    font-size: 10px;
    color: var(--text-muted);
    background: var(--bg-surface-elevated);
    border: 1px solid var(--border-subtle);
    padding: 1px 5px;
    border-radius: 2px;
  }

  .header-actions {
    display: flex;
    align-items: center;
    gap: 4px;
  }

  .pane-action {
    display: flex;
    align-items: center;
    justify-content: center;
    width: 20px;
    height: 20px;
    background: transparent;
    border: none;
    color: var(--text-muted);
    border-radius: var(--radius-sm);
    cursor: pointer;
  }

  .pane-action:hover {
    background: var(--bg-surface-elevated);
    color: var(--text-primary);
  }

  .log-toolbar {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 6px 8px;
    background: var(--bg-surface-elevated);
    border-bottom: 1px solid var(--border-subtle);
    flex-shrink: 0;
  }

  .log-path-input {
    flex: 1;
    min-width: 0;
    height: 24px;
    padding: 0 8px;
    font-size: 11px;
    font-family: var(--font-mono);
    background: var(--bg-panel);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    color: var(--text-primary);
  }

  .log-path-input:focus {
    outline: none;
    border-color: var(--accent-teal);
  }

  .log-path-input:disabled {
    opacity: 0.6;
    cursor: not-allowed;
  }

  .btn-log-action {
    height: 24px;
    padding: 0 10px;
    font-size: 11px;
    font-weight: 500;
    border-radius: var(--radius-sm);
    cursor: pointer;
    border: 1px solid var(--border-subtle);
    background: var(--bg-surface);
    color: var(--text-secondary);
    display: inline-flex;
    align-items: center;
    gap: 4px;
    white-space: nowrap;
    flex-shrink: 0;
  }

  .btn-log-action:hover:not(:disabled) {
    background: var(--bg-surface-elevated);
    color: var(--text-primary);
  }

  .btn-log-action:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .btn-load {
    background: var(--accent-teal-soft);
    border-color: rgba(16, 185, 129, 0.3);
    color: var(--accent-teal);
  }

  .btn-load:hover:not(:disabled) {
    background: rgba(16, 185, 129, 0.25);
  }

  .btn-auto-refresh {
    font-size: 11px;
  }

  .btn-auto-refresh.active {
    background: rgba(56, 189, 248, 0.15);
    color: #38bdf8;
    border-color: rgba(56, 189, 248, 0.4);
  }

  .btn-auto-refresh.active:hover:not(:disabled) {
    background: rgba(56, 189, 248, 0.25);
  }

  .auto-refresh-pulse {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: #38bdf8;
    box-shadow: 0 0 6px rgba(56, 189, 248, 0.6);
    display: inline-block;
  }

  .log-status-banner {
    padding: 6px 10px;
    font-size: 11px;
    line-height: 1.4;
    border-bottom: 1px solid var(--border-subtle);
    flex-shrink: 0;
  }

  .log-status-banner.no-host,
  .log-status-banner.disconnected,
  .log-status-banner.demo-notice {
    background: rgba(234, 179, 8, 0.08);
    color: #eab308;
    border-color: rgba(234, 179, 8, 0.2);
  }

  .log-status-banner.error {
    background: rgba(239, 68, 68, 0.1);
    color: #ef4444;
    border-color: rgba(239, 68, 68, 0.25);
  }

  .log-status-banner.pending-invalidation {
    background: rgba(56, 189, 248, 0.08);
    color: #38bdf8;
    border-color: rgba(56, 189, 248, 0.2);
  }

  .log-status-banner.auto-suspended {
    background: rgba(148, 163, 184, 0.1);
    color: var(--text-secondary);
    border-color: rgba(148, 163, 184, 0.25);
  }

  .log-meta-bar {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 4px 8px;
    font-size: 10px;
    font-family: var(--font-mono);
    color: var(--text-secondary);
    background: var(--bg-panel);
    border-bottom: 1px solid var(--border-subtle);
    flex-shrink: 0;
    overflow-x: auto;
  }

  .meta-item.path {
    max-width: 180px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    color: var(--text-primary);
  }

  .truncation-badge {
    font-size: 9px;
    padding: 1px 4px;
    border-radius: 2px;
    background: rgba(245, 158, 11, 0.15);
    border: 1px solid rgba(245, 158, 11, 0.3);
    color: #f59e0b;
    white-space: nowrap;
  }

  .btn-stage-ai {
    margin-left: auto;
    font-size: 10px;
    padding: 2px 8px;
    background: rgba(16, 185, 129, 0.15);
    color: var(--accent-teal, #10b981);
    border: 1px solid rgba(16, 185, 129, 0.35);
    border-radius: var(--radius-sm, 3px);
    cursor: pointer;
    white-space: nowrap;
  }

  .btn-stage-ai:hover {
    background: rgba(16, 185, 129, 0.25);
    color: #fff;
  }

  .log-body {
    flex: 1;
    min-height: 0;
    position: relative;
    overflow: hidden;
    background: #0d1117;
  }

  .log-content-container {
    height: 100%;
    width: 100%;
    overflow: auto;
    padding: 8px;
  }

  .log-lines {
    margin: 0;
    font-family: var(--font-mono);
    font-size: 11px;
    line-height: 1.45;
    color: #e6edf3;
    white-space: pre-wrap;
    word-break: break-all;
    user-select: text;
  }

  .log-loading-state,
  .log-empty-state,
  .log-idle-state {
    height: 100%;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 8px;
    padding: 16px;
    font-size: 11px;
    color: var(--text-muted);
    text-align: center;
  }

  .spinner-sm {
    width: 10px;
    height: 10px;
    border: 2px solid currentColor;
    border-top-color: transparent;
    border-radius: 50%;
    animation: spin 0.8s linear infinite;
    display: inline-block;
  }

  .spinner {
    width: 16px;
    height: 16px;
    border: 2px solid var(--accent-teal);
    border-top-color: transparent;
    border-radius: 50%;
    animation: spin 0.8s linear infinite;
  }

  @keyframes spin {
    to {
      transform: rotate(360deg);
    }
  }
</style>
