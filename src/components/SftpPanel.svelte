<script lang="ts">
  import { onMount, onDestroy } from 'svelte';
  import SftpTextEditor from './SftpTextEditor.svelte';
  import SavedPortForwardPanel from './SavedPortForwardPanel.svelte';
  import { downloadableFiles, MAX_DOWNLOAD_SELECTION, TransferHistory } from '../services/sftpTransfers';
  import type { DemoApprovalResult } from '../types/security';
  import type { SftpFileItem, TransferQueueItem, PortForwardRule, HostProcessItem, DockerContainerItem, CronTaskItem, SessionStatus, HostToolTab, HostProtocol } from '../types/workspace';
  import { normalizeHostToolTab } from '../types/workspace';
  import {
    listPortForwards,
    startPortForward,
    pausePortForward,
    deletePortForward,
    listHostProcesses,
    listDockerContainers,
    listCronTasks,
    listSftpFiles,
    readSftpFile,
    resolveSftpHome,
    listenSftpTransferProgress,
    cancelSftpTransfer,
    type SftpTransferProgressEvent,
    prepareSftpCreateFile,
    prepareSftpCreateDir,
    prepareSftpRename,
    prepareSftpDelete,
    prepareSftpUpload,
    downloadSftpFile,
    getDockerLogs,
    proposeKillProcess,
    proposeRestartContainer,
    evaluateOperationProposal,
    canonicalizeRemotePath,
  } from '../services/tauriClient';

  interface Props {
    files: SftpFileItem[];
    transfers: TransferQueueItem[];
    onPrefillCommand?: (cmd: string) => void;
    onReviewCommand?: (op: {
      hostId: string;
      sessionId?: string;
      command: string;
      summary: string;
      risk: string;
      capability?: string;
      proposalId?: string;
      digest?: string;
      onSuccess?: () => void;
      onDismiss?: () => void;
      onApprovalStarted?: () => void;
      onResult?: (result: DemoApprovalResult) => void;
      onApprovalError?: (message: string) => void;
    }) => void;
    activeHostId?: string;
    activeHostProtocol?: HostProtocol;
    activeHostName?: string;
    activeSessionId?: string;
    activeSessionStatus?: SessionStatus;
    activeSessionGeneration?: number;
    restoredPath?: string;
    onPathConfirmed?: (path: string, hostId?: string) => void;
    onCollapse?: () => void;
    height?: number;
    activeToolTab?: HostToolTab;
    onTabChange?: (tab: HostToolTab) => void;
  }

  let {
    files,
    transfers,
    onPrefillCommand,
    onReviewCommand,
    activeHostId,
    activeHostProtocol,
    activeHostName,
    activeSessionId: selectedSessionId,
    activeSessionStatus: selectedSessionStatus,
    activeSessionGeneration,
    restoredPath,
    onPathConfirmed,
    onCollapse,
    height = undefined,
    activeToolTab = $bindable('sftp'),
    onTabChange,
  }: Props = $props();

  // A live local terminal, serial port or RDP viewer is not an SSH tool
  // session. Keep the editor mounted, but retire its active owner until return.
  const supportsSshTools = $derived(activeHostProtocol === undefined || activeHostProtocol === 'SSH');
  const activeSessionId = $derived(supportsSshTools ? selectedSessionId : undefined);
  const activeSessionStatus = $derived(supportsSshTools ? selectedSessionStatus : undefined);
  let showToolsMenu = $state(false);
  /**
   * Current remote directory.
   *
   * Empty until the server tells us where the user's home is. A hardcoded default
   * would make a healthy connection look broken on any host that does not happen
   * to have that exact path.
   */
  let confirmedPath = $state<string | null>(null);
  let currentPath = $state('');
  let selectedFiles = $state(new Set<string>());
  let downloadStep = $state<{ index: number; total: number; name: string; stopping: boolean } | null>(null);
  let selectionFeedback = $state<{ text: string; error: boolean } | null>(null);
  let selectionRevision = 0;
  let sftpFiles = $state<SftpFileItem[]>([]);
  let sftpLoading = $state(false);
  let sftpError = $state<string | null>(null);
  let sftpNotice = $state<string | null>(null);
  let sftpRequestId = 0;
  let sftpContextEpoch = 0;
  let sftpDirectoryRevision = 0;
  let snapshotHostId = $state<string | undefined>(undefined);
  let snapshotSessionId = $state<string | undefined>(undefined);
  let snapshotEpoch = $state<number>(-1);
  let snapshotDirRevision = $state<number>(-1);
  let snapshotPath = $state<string | null>(null);
  let previewEpoch = 0;
  let previewDirPath = $state('');
  const sftpReady = $derived(
    Boolean(activeSessionId) &&
      (activeSessionStatus === undefined || activeSessionStatus === 'connected')
  );
  let isActionTargetValid = $derived(
    sftpReady &&
      Boolean(confirmedPath) &&
      !sftpLoading &&
      snapshotHostId !== undefined &&
      snapshotHostId === activeHostId &&
      snapshotSessionId !== undefined &&
      snapshotSessionId === activeSessionId &&
      snapshotEpoch === sftpContextEpoch &&
      snapshotDirRevision === sftpDirectoryRevision &&
      snapshotPath === confirmedPath &&
      Boolean(currentPath) &&
      canonicalizeRemotePath(currentPath) === confirmedPath
  );
  let firstTransfer = $derived(transfers[0]);
  const downloadPaths = $derived(downloadableFiles(confirmedPath, sftpFiles));
  // Only explicit picks may follow a link. The header checkbox covers direct files.
  const bulkNames = $derived(sftpFiles
    .filter(file => !file.isSymlink && downloadPaths.has(file.name))
    .map(file => file.name));
  const canSelectAll = $derived(bulkNames.length > 0 && bulkNames.length <= MAX_DOWNLOAD_SELECTION);
  const allSelected = $derived(canSelectAll && bulkNames.every(name => selectedFiles.has(name)));
  const canDownload = $derived(isActionTargetValid && !downloadStep && selectedFiles.size > 0);

  // ---------------------------------------------------------------------------
  // Transfer queue (driven by real native progress events)
  // ---------------------------------------------------------------------------

  /** Transfers observed for the current session, newest first. */
  let liveTransfers = $state<SftpTransferProgressEvent[]>([]);
  let unlistenTransferProgress: (() => void) | null = null;
  let transferHistory = new TransferHistory();
  let cancelRequests = $state<string[]>([]);
  let cancelFeedback = $state<{ id: string; message: string } | null>(null);
  const sftpOwner = $derived(sftpReady
    ? JSON.stringify([activeHostId, activeSessionId, activeSessionGeneration])
    : null);
  let transferOwner: string | null = null;

  function applyTransferProgress(event: SftpTransferProgressEvent) {
    if (isHostToolsDestroyed || !sftpOwner || transferOwner !== sftpOwner ||
        event.sessionId !== activeSessionId || !Number.isSafeInteger(event.generation) || event.generation < 1 ||
        (activeSessionGeneration !== undefined && activeSessionGeneration !== event.generation)) return;
    const next = transferHistory.update(liveTransfers, event);
    if (next === liveTransfers) return;
    liveTransfers = next;
    if (event.status !== 'in_progress') {
      cancelRequests = cancelRequests.filter(id => id !== event.transferId);
      if (cancelFeedback?.id === event.transferId) cancelFeedback = null;
    }
  }

  function clearFinishedTransfers() {
    liveTransfers = liveTransfers.filter((t) => t.status === 'in_progress');
  }

  /** Requests cancellation of an in-flight transfer. */
  async function handleCancelTransfer(transferId: string) {
    const pending = () => liveTransfers.find(t => t.transferId === transferId && t.status === 'in_progress');
    const row = pending();
    if (!row || !activeSessionId || !sftpOwner || transferOwner !== sftpOwner ||
        cancelRequests.includes(transferId)) return;
    const owner = transferHistory;
    cancelRequests = [...cancelRequests, transferId];
    cancelFeedback = null;
    let message = '未找到正在进行的传输，请核对传输结果';
    try {
      // Acknowledgement means the request was delivered. Only a native event can end the row.
      if (await cancelSftpTransfer(activeSessionId, transferId)) return;
    } catch (err) {
      message = err instanceof Error ? err.message : String(err);
    }
    if (isHostToolsDestroyed || owner !== transferHistory || !pending()) return;
    cancelRequests = cancelRequests.filter(id => id !== transferId);
    cancelFeedback = { id: transferId, message: `${row.filename} 取消失败：${message}` };
  }

  onMount(async () => {
    try {
      const release = await listenSftpTransferProgress(applyTransferProgress);
      if (isHostToolsDestroyed) release();
      else unlistenTransferProgress = release;
    } catch {
      // Event subsystem unavailable; the queue simply stays empty.
    }
  });

  onDestroy(() => {
    isHostToolsDestroyed = true;
    hostToolsContextEpoch += 1;
    processViewRevision += 1;
    dockerViewRevision += 1;
    cronViewRevision += 1;
    processRequestId += 1;
    dockerRequestId += 1;
    cronRequestId += 1;
    activeProcessKillOps = {};
    activeContainerRestartOps = {};
    closeDockerLogs();
    processesOriginContext = null;
    dockerOriginContext = null;
    cronOriginContext = null;
    isSnippetDestroyed = true;
    snippetContextEpoch += 1;
    snippetViewRevision += 1;
    activeSnippetReviewOps = {};
    isPortDestroyed = true;
    portContextEpoch += 1;
    portViewRevision += 1;
    portRequestId += 1;
    viewAddToken = null;
    sftpContextEpoch += 1;
    sftpRequestId += 1;
    sftpDirectoryRevision += 1;
    closePreview();
    if (unlistenTransferProgress) {
      unlistenTransferProgress();
      unlistenTransferProgress = null;
    }
  });

  // A reconnect can reuse the previous session ID with a new generation.
  $effect(() => {
    if (sftpOwner !== transferOwner) {
      transferOwner = sftpOwner;
      transferHistory = new TransferHistory();
      liveTransfers = [];
      cancelRequests = [];
      cancelFeedback = null;
    }
  });


  // Port Forwarding state & lifecycle
  let portForwards = $state<PortForwardRule[]>([]);
  let confirmedSavedRuleIds = $state<Set<string>>(new Set());
  let transientPortForwards = $derived(
    portForwards.filter((pf) => !confirmedSavedRuleIds.has(pf.id))
  );
  let showAddPort = $state(false);
  let portError = $state<string | null>(null);
  let portSyncError = $state<string | null>(null);
  let portSnapshotConfirmed = $state(false);
  let newLocalPort = $state(8081);
  let newRemoteTarget = $state('127.0.0.1:3000');
  let newPortDesc = $state('API 后端服务代理');
  let portsLoading = $state(false);
  let portViewRevision = 0;
  let portContextEpoch = 0;
  let portRequestId = 0;
  let isPortDestroyed = false;
  let globalRuleLocks = $state<Record<string, number>>({});
  let ruleLockSeq = 0;
  let globalAddLockToken = $state(0);
  let addLockSeq = 0;
  let viewAddToken = $state<number | null>(null);
  let isAddingPort = $derived(Boolean(viewAddToken));
  let nativeRegistryRevision = 0;
  let confirmedNativeRevision = 0;
  let portRegistryDirty = false;
  let isPortUnconfirmed = $derived(!portSnapshotConfirmed);
  let reconciliationPending = false;
  let actionErrorSeq = 0;
  let lastActionErrorSeq = 0;

  // Host tools ownership and context epoch state
  let hostToolsContextEpoch = 0;
  let isHostToolsDestroyed = false;
  let observedHostToolsInitialized = false;
  let observedHostToolsHostId: string | undefined = undefined;
  let observedHostToolsSessionId: string | undefined = undefined;
  let observedHostToolsSessionStatus: SessionStatus | undefined = undefined;
  let observedHostToolsTab: typeof activeToolTab | undefined = undefined;

  // Proposal operation locks: separate operation lifetime from view lifetime
  // key: `${hostId}:${sessionId}:${targetId}` -> unique opToken
  let activeProcessKillOps = $state<Record<string, number>>({});
  let activeContainerRestartOps = $state<Record<string, number>>({});
  let proposalOpSeq = 0;

  function isProcessKillPending(pid: number): boolean {
    if (!activeHostId || !activeSessionId) return false;
    return Boolean(activeProcessKillOps[`${activeHostId}:${activeSessionId}:${pid}`]);
  }

  function isContainerRestartPending(containerId: string): boolean {
    if (!activeHostId || !activeSessionId) return false;
    return Boolean(activeContainerRestartOps[`${activeHostId}:${activeSessionId}:${containerId}`]);
  }

  // Processes state - truthful dynamic initialization (empty array by default)
  let processSearch = $state('');
  let processes = $state<HostProcessItem[]>([]);
  let processesLoading = $state(false);
  let processesError = $state<string | null>(null);
  let processRequestId = 0;
  let processViewRevision = 0;
  let processesLoadedEpoch = -1;
  let processesOriginContext = $state<{ hostId: string; sessionId: string; status: SessionStatus; epoch: number; viewRevision: number } | null>(null);

  const filteredProcesses = $derived(
    processes.filter(
      (p) =>
        processSearch === '' ||
        p.command.toLowerCase().includes(processSearch.toLowerCase()) ||
        p.user.toLowerCase().includes(processSearch.toLowerCase()) ||
        p.pid.toString().includes(processSearch)
    )
  );

  // Command snippets
  //
  // A snippet is either a **display-only** command the user copies or pre-fills
  // into their own terminal, or a descriptor of a **typed capability** the native
  // side can turn into an authoritative proposal.
  //
  // A snippet must never carry a raw command string into the execution path: the
  // command that runs is always assembled by Rust from the typed capability, so a
  // model- or fixture-supplied string can never reach the shell.
  type SnippetCapability =
    | { kind: 'service_control'; serviceName: string; action: 'start' | 'stop' | 'restart' | 'reload' }
    | { kind: 'service_inspect'; serviceName: string };

  type Snippet = {
    id: string;
    title: string;
    /** Shown to the user only. Never sent as an executable command. */
    command: string;
    category: string;
    risk: 'low' | 'high';
    capability?: SnippetCapability;
  };

  let snippets = $state<Snippet[]>([
    { id: 'snip-1', title: '检查 Nginx 状态', command: 'sudo systemctl status nginx', category: '服务管理', risk: 'low' },
    { id: 'snip-2', title: '查看近期错误日志', command: 'sudo journalctl -u app.service -n 50 --no-pager', category: '日志排障', risk: 'low' },
    {
      id: 'snip-3',
      title: '平滑重启主应用',
      command: 'sudo systemctl restart app',
      category: '服务控制',
      risk: 'high',
      capability: { kind: 'service_control', serviceName: 'app', action: 'restart' },
    },
    { id: 'snip-4', title: '检查端口监听', command: 'sudo netstat -tlpn | grep :80', category: '网络排查', risk: 'low' },
    { id: 'snip-5', title: '内存使用分析', command: 'free -h && vmstat 1 3', category: '系统诊断', risk: 'low' },
    { id: 'snip-6', title: '磁盘剩余空间', command: 'df -h && du -sh /var/log/*', category: '系统诊断', risk: 'low' },
    {
      id: 'snip-7',
      title: '检查 Nginx 是否运行',
      command: 'systemctl is-active nginx',
      category: '服务检查',
      risk: 'low',
      capability: { kind: 'service_inspect', serviceName: 'nginx' },
    },
  ]);

  let snippetSearch = $state('');
  let snippetSearchInput = $state<HTMLInputElement | null>(null);

  const filteredSnippets = $derived.by(() => {
    const query = snippetSearch.trim().toLowerCase();
    if (!query) {
      return snippets;
    }
    return snippets.filter(
      (snip) =>
        snip.title.toLowerCase().includes(query) ||
        snip.command.toLowerCase().includes(query) ||
        snip.category.toLowerCase().includes(query)
    );
  });

  function clearSnippetSearch() {
    snippetSearch = '';
    snippetSearchInput?.focus();
  }

  /** Surfaced when a snippet cannot be routed to a controlled operation. */
  let snippetError = $state<string | null>(null);
  let snippetContextEpoch = 0;
  let snippetViewRevision = 0;
  let isSnippetDestroyed = false;
  // Proposal operation locks: separate operation lifetime from view lifetime
  // key: `${hostId}:${sessionId}:${snippetId}` -> unique opToken
  let activeSnippetReviewOps = $state<Record<string, number>>({});
  let snippetOpSeq = 0;

  function isSnippetProposalPending(snippetId: string): boolean {
    if (!activeHostId || !activeSessionId) return false;
    return Boolean(activeSnippetReviewOps[`${activeHostId}:${activeSessionId}:${snippetId}`]);
  }

  let isSnippetReviewReady = $derived(
    Boolean(
      activeHostId &&
      activeSessionId &&
      activeSessionStatus === 'connected' &&
      activeToolTab === 'snippets' &&
      !isSnippetDestroyed
    )
  );

  // Docker containers state - truthful dynamic initialization (empty array by default)
  let dockerContainers = $state<DockerContainerItem[]>([]);
  let dockerLoading = $state(false);
  let dockerError = $state<string | null>(null);
  let dockerRequestId = 0;
  let dockerViewRevision = 0;
  let dockerLoadedEpoch = -1;
  let dockerOriginContext = $state<{ hostId: string; sessionId: string; status: SessionStatus; epoch: number; viewRevision: number } | null>(null);

  let cronTasks = $state<CronTaskItem[]>([]);
  let cronLoading = $state(false);
  let cronError = $state<string | null>(null);
  let cronRequestId = 0;
  let cronViewRevision = 0;
  let cronLoadedEpoch = -1;
  let cronOriginContext = $state<{ hostId: string; sessionId: string; status: SessionStatus; epoch: number; viewRevision: number } | null>(null);

  // Docker logs modal state
  let showDockerLogs = $state(false);
  let dockerLogsContainerId = $state<string | null>(null);
  let dockerLogsContainerName = $state<string | null>(null);
  let dockerLogsContent = $state('');
  let dockerLogsLoading = $state(false);
  let dockerLogsError = $state<string | null>(null);
  let dockerLogsRequestId = 0;
  let dockerLogsDialogToken = 0;

  // In-panel text preview avoids leaking remote file contents through a global
  // browser alert and keeps the active host/path visible to the user.
  let previewFileName = $state<string | null>(null);
  let editorTarget = $state<{ hostId: string; hostName: string; sessionId: string; path: string; epoch: number; directory: number } | null>(null);

  export function hasOpenTextEditor(): boolean {
    return editorTarget !== null;
  }
  let previewContent = $state('');
  let previewLoading = $state(false);
  let previewError = $state<string | null>(null);
  /** Set when the previewed file is not safe to render as text. */
  let previewBinaryReason = $state<string | null>(null);
  /** Set when the preview shows only the head of a longer file. */
  let previewTruncated = $state(false);

  /** Maximum characters rendered in the preview pane. */
  const PREVIEW_MAX_CHARS = 8000;

  /**
   * Decides whether remote file content is safe to render as text.
   *
   * Remote file content is untrusted input. Dumping a binary file into the DOM
   * produces mojibake at best and can smuggle control characters into the UI at
   * worst, so binary files are reported rather than rendered.
   */
  function analyzePreviewContent(raw: string): {
    binaryReason: string | null;
    truncated: boolean;
    text: string;
  } {
    const truncated = raw.length > PREVIEW_MAX_CHARS;
    const sample = truncated ? raw.slice(0, PREVIEW_MAX_CHARS) : raw;

    // A NUL byte is the conventional signal that a file is not text.
    if (sample.includes('\0')) {
      return { binaryReason: '文件包含空字节，判定为二进制文件，未渲染内容', truncated, text: '' };
    }

    // Count characters that do not belong in a text file. U+FFFD means the bytes
    // were not valid UTF-8, which is itself a strong binary signal.
    let suspicious = 0;
    for (const ch of sample) {
      const code = ch.codePointAt(0) ?? 0;
      if (code === 0xfffd) {
        suspicious += 4; // an encoding failure is a stronger signal than one byte
      } else if (code < 9 || (code > 13 && code < 32)) {
        suspicious += 1;
      }
    }
    const ratio = sample.length > 0 ? suspicious / sample.length : 0;
    if (ratio > 0.05) {
      return {
        binaryReason: '文件包含大量不可打印字符或编码错误，判定为二进制文件，未渲染内容',
        truncated,
        text: '',
      };
    }

    return { binaryReason: null, truncated, text: sample };
  }

  // Async load functions
  function triggerPortReconciliation() {
    if (activeToolTab !== 'ports' || isPortDestroyed) {
      portRegistryDirty = true;
      return;
    }
    if (reconciliationPending) return;
    reconciliationPending = true;
    queueMicrotask(() => {
      reconciliationPending = false;
      if (activeToolTab === 'ports' && !isPortDestroyed) {
        reloadPorts({ isReconciliation: true });
      } else {
        portRegistryDirty = true;
      }
    });
  }

  async function reloadPorts(options?: { isReconciliation?: boolean; isRetry?: boolean }) {
    if (!supportsSshTools || activeToolTab !== 'ports' || isPortDestroyed) {
      portRegistryDirty = true;
      return;
    }

    const isReconcil = options?.isReconciliation ?? false;
    const isRetry = options?.isRetry ?? false;
    const thisRequestId = ++portRequestId;
    const thisRevision = portViewRevision;
    const thisEpoch = portContextEpoch;
    const thisTargetHost = activeHostId;
    const thisTargetSession = activeSessionId;
    const thisTargetStatus = activeSessionStatus;
    const thisFetchNativeRev = nativeRegistryRevision;

    if (!isReconcil) {
      portsLoading = true;
    }
    if (!isReconcil && !isRetry) {
      portError = null;
      lastActionErrorSeq = 0;
    }
    if (isRetry) {
      portSyncError = null;
    }

    try {
      const list = await listPortForwards();
      if (
        thisRevision !== portViewRevision ||
        thisEpoch !== portContextEpoch ||
        activeHostId !== thisTargetHost ||
        activeSessionId !== thisTargetSession ||
        activeSessionStatus !== thisTargetStatus ||
        isPortDestroyed
      ) {
        return;
      }

      if (thisRequestId !== portRequestId) {
        if (portRegistryDirty) {
          triggerPortReconciliation();
        }
        return;
      }

      // Check mutation ordering:
      // If a mutation settled and confirmed locally AFTER this fetch began,
      // this snapshot is stale and must not overwrite confirmed state.
      if (thisFetchNativeRev < confirmedNativeRevision) {
        return;
      }

      // If a native mutation settled in the backend (e.g. from an unconfirmed context-stale operation)
      // AFTER this fetch began, this snapshot is stale; reject it and schedule a fresh reconciliation.
      if (thisFetchNativeRev < nativeRegistryRevision) {
        portRegistryDirty = true;
        portSnapshotConfirmed = false;
        triggerPortReconciliation();
        return;
      }

      confirmedNativeRevision = thisFetchNativeRev;
      portForwards = list ?? [];
      portRegistryDirty = false;
      portSnapshotConfirmed = true;
      portSyncError = null;
    } catch (err) {
      if (
        thisRequestId !== portRequestId ||
        thisRevision !== portViewRevision ||
        thisEpoch !== portContextEpoch ||
        activeHostId !== thisTargetHost ||
        activeSessionId !== thisTargetSession ||
        activeSessionStatus !== thisTargetStatus ||
        isPortDestroyed
      ) {
        return;
      }

      const errMsg = err instanceof Error ? err.message : String(err);
      portSnapshotConfirmed = false;
      portRegistryDirty = true;
      portSyncError = '同步端口转发状态失败: ' + errMsg;

      if (!isReconcil && !isRetry) {
        portForwards = [];
        portError = errMsg;
      }
    } finally {
      if (
        thisRequestId === portRequestId &&
        thisRevision === portViewRevision &&
        thisEpoch === portContextEpoch &&
        activeHostId === thisTargetHost &&
        activeSessionId === thisTargetSession &&
        activeSessionStatus === thisTargetStatus &&
        !isPortDestroyed
      ) {
        portsLoading = false;
      }
    }
  }

  function getToolNotReadyReason(tool: 'processes' | 'docker' | 'tasks' | 'snippets'): string | null {
    if (!activeHostId) {
      if (tool === 'processes') return '未选择活动主机，无法查询进程列表';
      if (tool === 'docker') return '未选择活动主机，无法查询容器列表';
      if (tool === 'snippets') return '未选择活动主机，无法发起受控命令审查';
      return '未选择活动主机，无法读取 crontab';
    }
    if (!activeSessionId) {
      if (tool === 'processes') return '未选择活动会话，无法查询进程列表';
      if (tool === 'docker') return '未选择活动会话，无法查询容器列表';
      if (tool === 'snippets') return '未选择活动会话，无法发起受控命令审查';
      return '未选择活动会话，无法读取 crontab';
    }
    if (activeSessionStatus !== 'connected') {
      const toolDesc =
        tool === 'processes'
          ? '查询进程列表'
          : tool === 'docker'
            ? '查询容器列表'
            : tool === 'snippets'
              ? '发起受控命令审查'
              : '读取 crontab';
      if (activeSessionStatus === 'connecting') {
        return `SSH 会话正在连接，无法${toolDesc}`;
      }
      if (activeSessionStatus === 'error') {
        return `SSH 会话连接异常，无法${toolDesc}`;
      }
      if (activeSessionStatus === 'disconnected') {
        return `SSH 会话未连接，无法${toolDesc}`;
      }
      return `会话尚未就绪（状态: ${activeSessionStatus ?? '未知'}），无法${toolDesc}`;
    }
    return null;
  }

  function getSnippetNotReadyReason(): string | null {
    return getToolNotReadyReason('snippets');
  }

  function isProcessSnapshotOwned(): boolean {
    return (
      !isHostToolsDestroyed &&
      activeToolTab === 'processes' &&
      processesOriginContext !== null &&
      processesOriginContext.epoch === hostToolsContextEpoch &&
      processesOriginContext.viewRevision === processViewRevision &&
      processesOriginContext.hostId === activeHostId &&
      processesOriginContext.sessionId === activeSessionId &&
      activeSessionStatus === 'connected'
    );
  }

  function isDockerSnapshotOwned(): boolean {
    return (
      !isHostToolsDestroyed &&
      activeToolTab === 'docker' &&
      dockerOriginContext !== null &&
      dockerOriginContext.epoch === hostToolsContextEpoch &&
      dockerOriginContext.viewRevision === dockerViewRevision &&
      dockerOriginContext.hostId === activeHostId &&
      dockerOriginContext.sessionId === activeSessionId &&
      activeSessionStatus === 'connected'
    );
  }

  function isCronSnapshotOwned(): boolean {
    return (
      !isHostToolsDestroyed &&
      activeToolTab === 'tasks' &&
      cronOriginContext !== null &&
      cronOriginContext.epoch === hostToolsContextEpoch &&
      cronOriginContext.viewRevision === cronViewRevision &&
      cronOriginContext.hostId === activeHostId &&
      cronOriginContext.sessionId === activeSessionId &&
      activeSessionStatus === 'connected'
    );
  }

  async function reloadProcesses() {
    if (isHostToolsDestroyed) return;

    const notReadyReason = getToolNotReadyReason('processes');
    if (notReadyReason) {
      processes = [];
      processesLoading = false;
      processesError = notReadyReason;
      processesOriginContext = null;
      return;
    }

    const thisRequestId = ++processRequestId;
    const thisRevision = processViewRevision;
    const thisEpoch = hostToolsContextEpoch;
    const capturedHostId = activeHostId!;
    const capturedSessionId = activeSessionId!;
    const capturedStatus = activeSessionStatus!;

    processesLoading = true;
    processesError = null;

    try {
      const list = await listHostProcesses(capturedHostId, capturedSessionId);

      if (
        isHostToolsDestroyed ||
        thisRevision !== processViewRevision ||
        thisRequestId !== processRequestId ||
        thisEpoch !== hostToolsContextEpoch ||
        activeToolTab !== 'processes' ||
        activeHostId !== capturedHostId ||
        activeSessionId !== capturedSessionId ||
        activeSessionStatus !== capturedStatus
      ) {
        return;
      }

      processes = list ?? [];
      processesError = null;
      processesLoadedEpoch = thisEpoch;
      processesOriginContext = {
        hostId: capturedHostId,
        sessionId: capturedSessionId,
        status: capturedStatus,
        epoch: thisEpoch,
        viewRevision: thisRevision,
      };
    } catch (e) {
      if (
        isHostToolsDestroyed ||
        thisRevision !== processViewRevision ||
        thisRequestId !== processRequestId ||
        thisEpoch !== hostToolsContextEpoch ||
        activeToolTab !== 'processes' ||
        activeHostId !== capturedHostId ||
        activeSessionId !== capturedSessionId ||
        activeSessionStatus !== capturedStatus
      ) {
        return;
      }

      processes = [];
      processesError = e instanceof Error ? e.message : String(e);
      processesOriginContext = null;
    } finally {
      if (
        !isHostToolsDestroyed &&
        thisRevision === processViewRevision &&
        thisRequestId === processRequestId &&
        thisEpoch === hostToolsContextEpoch &&
        activeToolTab === 'processes' &&
        activeHostId === capturedHostId &&
        activeSessionId === capturedSessionId &&
        activeSessionStatus === capturedStatus
      ) {
        processesLoading = false;
      }
    }
  }

  async function reloadDocker() {
    if (isHostToolsDestroyed) return;

    const notReadyReason = getToolNotReadyReason('docker');
    if (notReadyReason) {
      dockerContainers = [];
      dockerLoading = false;
      dockerError = notReadyReason;
      dockerOriginContext = null;
      return;
    }

    const thisRequestId = ++dockerRequestId;
    const thisRevision = dockerViewRevision;
    const thisEpoch = hostToolsContextEpoch;
    const capturedHostId = activeHostId!;
    const capturedSessionId = activeSessionId!;
    const capturedStatus = activeSessionStatus!;

    dockerLoading = true;
    dockerError = null;

    try {
      const list = await listDockerContainers(capturedHostId, capturedSessionId);

      if (
        isHostToolsDestroyed ||
        thisRevision !== dockerViewRevision ||
        thisRequestId !== dockerRequestId ||
        thisEpoch !== hostToolsContextEpoch ||
        activeToolTab !== 'docker' ||
        activeHostId !== capturedHostId ||
        activeSessionId !== capturedSessionId ||
        activeSessionStatus !== capturedStatus
      ) {
        return;
      }

      dockerContainers = list ?? [];
      dockerError = null;
      dockerLoadedEpoch = thisEpoch;
      dockerOriginContext = {
        hostId: capturedHostId,
        sessionId: capturedSessionId,
        status: capturedStatus,
        epoch: thisEpoch,
        viewRevision: thisRevision,
      };
    } catch (e) {
      if (
        isHostToolsDestroyed ||
        thisRevision !== dockerViewRevision ||
        thisRequestId !== dockerRequestId ||
        thisEpoch !== hostToolsContextEpoch ||
        activeToolTab !== 'docker' ||
        activeHostId !== capturedHostId ||
        activeSessionId !== capturedSessionId ||
        activeSessionStatus !== capturedStatus
      ) {
        return;
      }

      dockerContainers = [];
      dockerError = e instanceof Error ? e.message : String(e);
      dockerOriginContext = null;
    } finally {
      if (
        !isHostToolsDestroyed &&
        thisRevision === dockerViewRevision &&
        thisRequestId === dockerRequestId &&
        thisEpoch === hostToolsContextEpoch &&
        activeToolTab === 'docker' &&
        activeHostId === capturedHostId &&
        activeSessionId === capturedSessionId &&
        activeSessionStatus === capturedStatus
      ) {
        dockerLoading = false;
      }
    }
  }

  async function reloadCronTasks() {
    if (isHostToolsDestroyed) return;

    const notReadyReason = getToolNotReadyReason('tasks');
    if (notReadyReason) {
      cronTasks = [];
      cronLoading = false;
      cronError = notReadyReason;
      cronOriginContext = null;
      return;
    }

    const thisRequestId = ++cronRequestId;
    const thisRevision = cronViewRevision;
    const thisEpoch = hostToolsContextEpoch;
    const capturedHostId = activeHostId!;
    const capturedSessionId = activeSessionId!;
    const capturedStatus = activeSessionStatus!;

    cronLoading = true;
    cronError = null;

    try {
      const list = await listCronTasks(capturedHostId, capturedSessionId);

      if (
        isHostToolsDestroyed ||
        thisRevision !== cronViewRevision ||
        thisRequestId !== cronRequestId ||
        thisEpoch !== hostToolsContextEpoch ||
        activeToolTab !== 'tasks' ||
        activeHostId !== capturedHostId ||
        activeSessionId !== capturedSessionId ||
        activeSessionStatus !== capturedStatus
      ) {
        return;
      }

      cronTasks = list ?? [];
      cronError = null;
      cronLoadedEpoch = thisEpoch;
      cronOriginContext = {
        hostId: capturedHostId,
        sessionId: capturedSessionId,
        status: capturedStatus,
        epoch: thisEpoch,
        viewRevision: thisRevision,
      };
    } catch (err) {
      if (
        isHostToolsDestroyed ||
        thisRevision !== cronViewRevision ||
        thisRequestId !== cronRequestId ||
        thisEpoch !== hostToolsContextEpoch ||
        activeToolTab !== 'tasks' ||
        activeHostId !== capturedHostId ||
        activeSessionId !== capturedSessionId ||
        activeSessionStatus !== capturedStatus
      ) {
        return;
      }

      cronTasks = [];
      cronError = err instanceof Error ? err.message : String(err);
      cronOriginContext = null;
    } finally {
      if (
        !isHostToolsDestroyed &&
        thisRevision === cronViewRevision &&
        thisRequestId === cronRequestId &&
        thisEpoch === hostToolsContextEpoch &&
        activeToolTab === 'tasks' &&
        activeHostId === capturedHostId &&
        activeSessionId === capturedSessionId &&
        activeSessionStatus === capturedStatus
      ) {
        cronLoading = false;
      }
    }
  }

  async function loadInitialSessionDirectory(
    hostId: string | undefined,
    sessionId: string,
    storedPath: string | undefined
  ) {
    const requestToken = ++sftpRequestId;
    const capturedEpoch = sftpContextEpoch;
    const capturedDirRevision = ++sftpDirectoryRevision;
    resetSelection();
    closePreview();
    const capturedHostId = hostId;
    const capturedSessionId = sessionId;
    const capturedStatus = activeSessionStatus;
    const capturedCallback = onPathConfirmed;

    const isStale = () =>
      requestToken !== sftpRequestId ||
      capturedEpoch !== sftpContextEpoch ||
      capturedDirRevision !== sftpDirectoryRevision ||
      activeHostId !== capturedHostId ||
      activeSessionId !== capturedSessionId ||
      activeSessionStatus !== capturedStatus ||
      (activeSessionStatus !== undefined && activeSessionStatus !== 'connected');

    if (isStale() || !capturedHostId) return;

    sftpLoading = true;
    sftpError = null;
    sftpNotice = null;

    const canonicalStored = canonicalizeRemotePath(storedPath);

    if (canonicalStored) {
      try {
        const list = await listSftpFiles(sessionId, canonicalStored);
        if (isStale()) return;
        sftpFiles = list ?? [];
        confirmedPath = canonicalStored;
        currentPath = canonicalStored;
        snapshotHostId = capturedHostId;
        snapshotSessionId = capturedSessionId;
        snapshotEpoch = capturedEpoch;
        snapshotDirRevision = capturedDirRevision;
        snapshotPath = canonicalStored;
        sftpLoading = false;
        capturedCallback?.(canonicalStored);
        return;
      } catch {
        if (isStale()) return;
        // Stored path is missing, unreadable, or stale -> fallback to remote home
      }
    }

    sftpNotice = '正在解析远端主目录…';
    let homePath: string | null = null;
    try {
      const resolvedHome = await resolveSftpHome(sessionId);
      if (isStale()) return;
      homePath = canonicalizeRemotePath(resolvedHome);
    } catch {
      if (isStale()) return;
      // Home resolution failed; fallback to root
    }

    const fallbackPath = homePath || '/';
    sftpNotice = null;
    sftpLoading = true;

    try {
      const list = await listSftpFiles(sessionId, fallbackPath);
      if (isStale()) return;
      sftpFiles = list ?? [];
      confirmedPath = fallbackPath;
      currentPath = fallbackPath;
      snapshotHostId = capturedHostId;
      snapshotSessionId = capturedSessionId;
      snapshotEpoch = capturedEpoch;
      snapshotDirRevision = capturedDirRevision;
      snapshotPath = fallbackPath;
      sftpLoading = false;
      capturedCallback?.(fallbackPath);
    } catch (err) {
      if (isStale()) return;
      sftpFiles = [];
      confirmedPath = null;
      snapshotHostId = undefined;
      snapshotSessionId = undefined;
      snapshotEpoch = -1;
      snapshotDirRevision = -1;
      snapshotPath = null;
      sftpLoading = false;
      sftpError = err instanceof Error ? err.message : String(err);
    }
  }

  async function loadAndConfirmDirectory(sessionId: string, path: string) {
    const requestToken = ++sftpRequestId;
    const capturedEpoch = sftpContextEpoch;
    const capturedDirRevision = ++sftpDirectoryRevision;
    resetSelection();
    closePreview();
    const capturedHostId = activeHostId;
    const capturedSessionId = sessionId;
    const capturedStatus = activeSessionStatus;
    const capturedCallback = onPathConfirmed;

    const isStale = () =>
      requestToken !== sftpRequestId ||
      capturedEpoch !== sftpContextEpoch ||
      capturedDirRevision !== sftpDirectoryRevision ||
      activeHostId !== capturedHostId ||
      activeSessionId !== capturedSessionId ||
      activeSessionStatus !== capturedStatus ||
      (activeSessionStatus !== undefined && activeSessionStatus !== 'connected');

    if (isStale() || !capturedHostId) return;

    sftpLoading = true;
    sftpError = null;
    sftpNotice = null;

    try {
      const list = await listSftpFiles(sessionId, path);
      if (isStale()) return;
      sftpFiles = list ?? [];
      confirmedPath = path;
      currentPath = path;
      snapshotHostId = capturedHostId;
      snapshotSessionId = capturedSessionId;
      snapshotEpoch = capturedEpoch;
      snapshotDirRevision = capturedDirRevision;
      snapshotPath = path;
      capturedCallback?.(path);
    } catch (err) {
      if (isStale()) return;
      sftpFiles = [];
      confirmedPath = null;
      snapshotHostId = undefined;
      snapshotSessionId = undefined;
      snapshotEpoch = -1;
      snapshotDirRevision = -1;
      snapshotPath = null;
      sftpError = err instanceof Error ? err.message : String(err);
    } finally {
      if (!isStale()) {
        sftpLoading = false;
      }
    }
  }

  async function reloadSftp(sessionId = activeSessionId, path = confirmedPath) {
    if (!sessionId) {
      sftpFiles = [];
      confirmedPath = null;
      sftpError = '未选择活动会话，无法浏览远端文件';
      return;
    }
    if (activeSessionStatus !== undefined && activeSessionStatus !== 'connected') {
      sftpFiles = [];
      confirmedPath = null;
      sftpLoading = false;
      sftpError = null;
      sftpNotice = activeSessionStatus === 'connecting'
        ? 'SSH 会话正在连接，连接成功后将自动读取目录'
        : 'SSH 会话尚未连接，文件管理将在重连后恢复';
      return;
    }
    if (!path || typeof path !== 'string' || !path.trim()) {
      sftpError = '未处于确认目录中，无法刷新远端文件';
      return;
    }
    const canon = canonicalizeRemotePath(path);
    if (!canon) {
      sftpError = '远端路径格式无效，必须是以 / 开头的绝对规范路径，禁止路径穿越及非法字符';
      return;
    }
    await loadAndConfirmDirectory(sessionId, canon);
  }

  function remoteChildPath(name: string, dir: string | null = confirmedPath): string {
    if (!dir) {
      throw new Error('未处于确认目录中，无法构造远端文件路径');
    }
    return dir === '/' ? `/${name}` : `${dir}/${name}`;
  }

  function openSftpReview(
    proposal: Awaited<ReturnType<typeof prepareSftpCreateFile>>,
    summary: string,
    originEpoch: number,
    originDirRevision: number,
    originPath: string,
    originSessionId: string,
    originHostId?: string
  ) {
    if (!onReviewCommand) return;
    onReviewCommand({
      hostId: proposal.hostId,
      sessionId: proposal.sessionId,
      proposalId: proposal.proposalId,
      digest: proposal.digest,
      command: proposal.command,
      summary,
      risk: proposal.riskLevel,
      capability: proposal.capability,
      onSuccess: () => {
        if (
          sftpContextEpoch === originEpoch &&
          sftpDirectoryRevision === originDirRevision &&
          confirmedPath === originPath &&
          activeSessionId === originSessionId &&
          activeHostId === originHostId &&
          sftpReady
        ) {
          void reloadSftp(originSessionId, originPath);
        }
      },
    });
  }

  async function handleUpload() {
    if (!isActionTargetValid || !activeSessionId || !confirmedPath) {
      sftpError = !activeSessionId ? '未选择活动会话，无法上传' : '未处于确认目录中，无法上传';
      return;
    }
    const capturedHostId = activeHostId;
    const capturedSessionId = activeSessionId;
    const capturedEpoch = sftpContextEpoch;
    const capturedDirRevision = sftpDirectoryRevision;
    const capturedDir = confirmedPath;

    sftpError = null;
    sftpNotice = null;
    try {
      const proposal = await prepareSftpUpload(capturedSessionId, capturedDir);
      if (
        sftpContextEpoch !== capturedEpoch ||
        sftpDirectoryRevision !== capturedDirRevision ||
        activeSessionId !== capturedSessionId ||
        activeHostId !== capturedHostId ||
        confirmedPath !== capturedDir ||
        !sftpReady
      ) {
        return;
      }
      openSftpReview(
        proposal,
        `上传文件到 ${capturedDir}`,
        capturedEpoch,
        capturedDirRevision,
        capturedDir,
        capturedSessionId,
        capturedHostId
      );
    } catch (err) {
      if (
        sftpContextEpoch !== capturedEpoch ||
        sftpDirectoryRevision !== capturedDirRevision ||
        activeSessionId !== capturedSessionId ||
        activeHostId !== capturedHostId ||
        confirmedPath !== capturedDir
      ) {
        return;
      }
      sftpError = err instanceof Error ? err.message : String(err);
    }
  }

  function resetSelection() {
    // Invalidates the remaining dialogs, including after navigating away and back.
    selectionRevision++;
    selectedFiles = new Set();
    downloadStep = null;
    selectionFeedback = null;
  }

  function selectFile(name: string, additive: boolean) {
    if (!isActionTargetValid || downloadStep || !downloadPaths.has(name)) return;
    const next = additive ? new Set(selectedFiles) : new Set<string>();
    if (next.has(name)) next.delete(name);
    else if (next.size < MAX_DOWNLOAD_SELECTION) next.add(name);
    else return;
    resetSelection();
    selectedFiles = next;
    sftpNotice = null;
  }

  function toggleAllFiles() {
    if (!isActionTargetValid || downloadStep || !canSelectAll) return;
    const clear = allSelected;
    resetSelection();
    if (!clear) selectedFiles = new Set(bulkNames);
    sftpNotice = null;
  }

  function captureSelection() {
    if (!canDownload || !activeSessionId || !sftpOwner || activeToolTab !== 'sftp') return;
    const targets = [...downloadPaths].filter(([name]) => selectedFiles.has(name));
    if (targets.length !== selectedFiles.size || targets.length > MAX_DOWNLOAD_SELECTION) return;
    const revision = ++selectionRevision;
    const owner = sftpOwner;
    const current = () => !isHostToolsDestroyed && revision === selectionRevision &&
      owner === sftpOwner && activeToolTab === 'sftp' && isActionTargetValid;
    selectionFeedback = null;
    return { targets, current, sessionId: activeSessionId };
  }

  async function copySelectedPaths() {
    const batch = captureSelection();
    if (!batch) return;
    try {
      await navigator.clipboard.writeText(batch.targets.map(([, path]) => path).join('\n'));
      if (batch.current()) selectionFeedback = { text: `已复制 ${batch.targets.length} 条远端路径`, error: false };
    } catch {
      if (batch.current()) selectionFeedback = { text: '复制失败，请检查剪贴板权限', error: true };
    }
  }

  async function handleDownload() {
    const batch = captureSelection();
    if (!batch) return;
    const { targets, current, sessionId } = batch;
    const total = targets.length;
    sftpError = null;
    sftpNotice = null;
    // Keep the native save dialog and overwrite decision for every individual file.
    for (const [index, [name, path]] of targets.entries()) {
      if (!current()) return;
      downloadStep = { index: index + 1, total, name, stopping: false };
      try {
        await downloadSftpFile(sessionId, path);
      } catch (err) {
        if (!current()) return;
        const reason = err instanceof Error ? err.message : String(err);
        const cancelled = reason === '用户取消了下载保存';
        const detail = cancelled ? '已取消保存' : `${name} 下载失败：${reason}`;
        selectionFeedback = { text: `${detail}。已完成 ${index}/${total}，可继续下载所选文件`, error: !cancelled };
        downloadStep = null;
        return;
      }
      if (!current()) return;
      const remaining = new Set(selectedFiles);
      remaining.delete(name);
      selectedFiles = remaining;
      if (downloadStep.stopping && remaining.size > 0) {
        selectionFeedback = { text: `已停止后续下载，已完成 ${index + 1}/${total}`, error: false };
        downloadStep = null;
        return;
      }
    }
    downloadStep = null;
    sftpNotice = total === 1 ? `已安全下载 ${targets[0]![0]}` : `已下载全部 ${total} 个文件`;
  }

  async function handleCreate(isDirectory: boolean) {
    if (!isActionTargetValid || !activeSessionId || !confirmedPath) {
      sftpError = !activeSessionId ? '未选择活动会话，无法新建' : '未处于确认目录中，无法新建';
      return;
    }
    const kind = isDirectory ? '目录' : '文件';
    const name = window.prompt(`请输入新${kind}名称`);
    if (name === null) return;
    if (!name || name !== name.trim() || name.includes('/') || name.includes('\\')) {
      sftpError = `${kind}名称无效，禁止首尾空白或路径分隔符`;
      return;
    }
    const capturedHostId = activeHostId;
    const capturedSessionId = activeSessionId;
    const capturedEpoch = sftpContextEpoch;
    const capturedDirRevision = sftpDirectoryRevision;
    const capturedDir = confirmedPath;
    const targetPath = remoteChildPath(name, capturedDir);

    sftpError = null;
    sftpNotice = null;
    try {
      const proposal = isDirectory
        ? await prepareSftpCreateDir(capturedSessionId, targetPath)
        : await prepareSftpCreateFile(capturedSessionId, targetPath);
      if (
        sftpContextEpoch !== capturedEpoch ||
        sftpDirectoryRevision !== capturedDirRevision ||
        activeSessionId !== capturedSessionId ||
        activeHostId !== capturedHostId ||
        confirmedPath !== capturedDir ||
        !sftpReady
      ) {
        return;
      }
      openSftpReview(
        proposal,
        `新建${kind} ${targetPath}`,
        capturedEpoch,
        capturedDirRevision,
        capturedDir,
        capturedSessionId,
        capturedHostId
      );
    } catch (err) {
      if (
        sftpContextEpoch !== capturedEpoch ||
        sftpDirectoryRevision !== capturedDirRevision ||
        activeSessionId !== capturedSessionId ||
        activeHostId !== capturedHostId ||
        confirmedPath !== capturedDir
      ) {
        return;
      }
      sftpError = err instanceof Error ? err.message : String(err);
    }
  }

  async function handleRename(file: SftpFileItem) {
    if (!isActionTargetValid || !activeSessionId || !confirmedPath) return;
    if (!sftpFiles.some((f) => f.name === file.name)) return;

    const nextName = window.prompt('请输入新名称', file.name);
    if (nextName === null || nextName === file.name) return;
    if (!nextName || nextName !== nextName.trim() || nextName.includes('/') || nextName.includes('\\')) {
      sftpError = '新名称无效，禁止首尾空白或路径分隔符';
      return;
    }

    const capturedHostId = activeHostId;
    const capturedSessionId = activeSessionId;
    const capturedEpoch = sftpContextEpoch;
    const capturedDirRevision = sftpDirectoryRevision;
    const capturedDir = confirmedPath;
    const oldPath = remoteChildPath(file.name, capturedDir);
    const newPath = remoteChildPath(nextName, capturedDir);

    sftpError = null;
    sftpNotice = null;
    try {
      const proposal = await prepareSftpRename(capturedSessionId, oldPath, newPath);
      if (
        sftpContextEpoch !== capturedEpoch ||
        sftpDirectoryRevision !== capturedDirRevision ||
        activeSessionId !== capturedSessionId ||
        activeHostId !== capturedHostId ||
        confirmedPath !== capturedDir ||
        !sftpReady
      ) {
        return;
      }
      openSftpReview(
        proposal,
        `重命名 ${file.name} 为 ${nextName}`,
        capturedEpoch,
        capturedDirRevision,
        capturedDir,
        capturedSessionId,
        capturedHostId
      );
    } catch (err) {
      if (
        sftpContextEpoch !== capturedEpoch ||
        sftpDirectoryRevision !== capturedDirRevision ||
        activeSessionId !== capturedSessionId ||
        activeHostId !== capturedHostId ||
        confirmedPath !== capturedDir
      ) {
        return;
      }
      sftpError = err instanceof Error ? err.message : String(err);
    }
  }

  async function handleDelete(file: SftpFileItem) {
    if (!isActionTargetValid || !activeSessionId || !confirmedPath) return;
    if (!sftpFiles.some((f) => f.name === file.name)) return;

    const capturedHostId = activeHostId;
    const capturedSessionId = activeSessionId;
    const capturedEpoch = sftpContextEpoch;
    const capturedDirRevision = sftpDirectoryRevision;
    const capturedDir = confirmedPath;
    const targetPath = remoteChildPath(file.name, capturedDir);
    const isDir = file.isDirectory;

    sftpError = null;
    sftpNotice = null;
    try {
      const proposal = await prepareSftpDelete(capturedSessionId, targetPath, isDir);
      if (
        sftpContextEpoch !== capturedEpoch ||
        sftpDirectoryRevision !== capturedDirRevision ||
        activeSessionId !== capturedSessionId ||
        activeHostId !== capturedHostId ||
        confirmedPath !== capturedDir ||
        !sftpReady
      ) {
        return;
      }
      openSftpReview(
        proposal,
        `删除${isDir ? '目录' : '文件'} ${file.name}`,
        capturedEpoch,
        capturedDirRevision,
        capturedDir,
        capturedSessionId,
        capturedHostId
      );
    } catch (err) {
      if (
        sftpContextEpoch !== capturedEpoch ||
        sftpDirectoryRevision !== capturedDirRevision ||
        activeSessionId !== capturedSessionId ||
        activeHostId !== capturedHostId ||
        confirmedPath !== capturedDir
      ) {
        return;
      }
      sftpError = err instanceof Error ? err.message : String(err);
    }
  }

  async function handlePreview(file: SftpFileItem) {
    if (!isActionTargetValid || !activeSessionId || !confirmedPath || file.isDirectory) return;
    if (!sftpFiles.some((f) => f.name === file.name)) return;

    previewEpoch += 1;
    const thisPreviewEpoch = previewEpoch;
    const capturedHostId = activeHostId;
    const capturedSessionId = activeSessionId;
    const capturedContextEpoch = sftpContextEpoch;
    const capturedDirRevision = sftpDirectoryRevision;
    const capturedDir = confirmedPath;
    const fileName = file.name;
    const targetPath = remoteChildPath(fileName, capturedDir);

    previewFileName = fileName;
    previewDirPath = capturedDir;
    previewContent = '';
    previewError = null;
    previewBinaryReason = null;
    previewTruncated = false;
    previewLoading = true;

    try {
      const raw = await readSftpFile(capturedSessionId, targetPath);
      if (
        thisPreviewEpoch !== previewEpoch ||
        sftpContextEpoch !== capturedContextEpoch ||
        sftpDirectoryRevision !== capturedDirRevision ||
        activeSessionId !== capturedSessionId ||
        activeHostId !== capturedHostId ||
        confirmedPath !== capturedDir ||
        !sftpReady
      ) {
        return;
      }
      const analysis = analyzePreviewContent(raw);
      previewBinaryReason = analysis.binaryReason;
      previewTruncated = analysis.truncated;
      previewContent = analysis.text;
    } catch (err) {
      if (
        thisPreviewEpoch !== previewEpoch ||
        sftpContextEpoch !== capturedContextEpoch ||
        sftpDirectoryRevision !== capturedDirRevision ||
        activeSessionId !== capturedSessionId ||
        activeHostId !== capturedHostId ||
        confirmedPath !== capturedDir
      ) {
        return;
      }
      previewError = err instanceof Error ? err.message : String(err);
    } finally {
      if (
        thisPreviewEpoch === previewEpoch &&
        sftpContextEpoch === capturedContextEpoch &&
        sftpDirectoryRevision === capturedDirRevision &&
        activeSessionId === capturedSessionId &&
        activeHostId === capturedHostId &&
        confirmedPath === capturedDir
      ) {
        previewLoading = false;
      }
    }
  }

  function closePreview() {
    previewEpoch += 1;
    previewFileName = null;
    previewDirPath = '';
    previewContent = '';
    previewError = null;
    previewBinaryReason = null;
    previewTruncated = false;
    previewLoading = false;
  }

  function openFullText() {
    if (editorTarget || !isActionTargetValid || !activeSessionId || !activeHostId || !confirmedPath
      || !previewFileName || previewDirPath !== confirmedPath
      || !sftpFiles.some(f => f.name === previewFileName && !f.isDirectory)) return;
    const owner = { hostId: activeHostId, hostName: activeHostName ?? activeHostId, sessionId: activeSessionId,
      path: remoteChildPath(previewFileName, confirmedPath), epoch: sftpContextEpoch, directory: sftpDirectoryRevision };
    closePreview();
    editorTarget = owner;
  }

  $effect(() => {
    const hostId = activeHostId;
    const sessionId = activeSessionId;
    const sessionStatus = activeSessionStatus;
    const tab = activeToolTab;

    const contextChanged =
      !observedHostToolsInitialized ||
      hostId !== observedHostToolsHostId ||
      sessionId !== observedHostToolsSessionId ||
      sessionStatus !== observedHostToolsSessionStatus;

    if (contextChanged) {
      observedHostToolsInitialized = true;
      observedHostToolsHostId = hostId;
      observedHostToolsSessionId = sessionId;
      observedHostToolsSessionStatus = sessionStatus;
      hostToolsContextEpoch += 1;
      snippetContextEpoch += 1;
      snippetViewRevision += 1;
      processRequestId += 1;
      dockerRequestId += 1;
      cronRequestId += 1;
      processViewRevision += 1;
      dockerViewRevision += 1;
      cronViewRevision += 1;

      // Invalidate old tool rows, errors, loading ownership
      processes = [];
      processesLoading = false;
      processesLoadedEpoch = -1;
      processesOriginContext = null;

      dockerContainers = [];
      dockerLoading = false;
      dockerLoadedEpoch = -1;
      dockerOriginContext = null;

      cronTasks = [];
      cronLoading = false;
      cronLoadedEpoch = -1;
      cronOriginContext = null;

      // Immediately close and reset Docker logs dialog on host/session/status transition
      closeDockerLogs();

      // If context is not ready, surface honest notices immediately
      const isReady = Boolean(hostId && sessionId && sessionStatus === 'connected');
      if (!isReady) {
        processesError = getToolNotReadyReason('processes');
        dockerError = getToolNotReadyReason('docker');
        cronError = getToolNotReadyReason('tasks');
        snippetError = getToolNotReadyReason('snippets');
      } else {
        processesError = null;
        dockerError = null;
        cronError = null;
        snippetError = null;
      }
    }

    const tabChanged = tab !== observedHostToolsTab;
    if (tabChanged) {
      const prevTab = observedHostToolsTab;
      observedHostToolsTab = tab;

      if (prevTab === 'processes') {
        processViewRevision += 1;
        processRequestId += 1;
        processesLoading = false;
      } else if (prevTab === 'docker') {
        dockerViewRevision += 1;
        dockerRequestId += 1;
        dockerLoading = false;
        closeDockerLogs();
      } else if (prevTab === 'tasks') {
        cronViewRevision += 1;
        cronRequestId += 1;
        cronLoading = false;
      } else if (prevTab === 'snippets') {
        snippetViewRevision += 1;
      }

      if (tab === 'snippets' && prevTab !== 'snippets') {
        snippetViewRevision += 1;
        const isReady = Boolean(hostId && sessionId && sessionStatus === 'connected');
        if (!isReady) {
          snippetError = getToolNotReadyReason('snippets');
        } else {
          snippetError = null;
        }
      }
    }

    // Only fetch the currently visible tool tab if context is ready
    const isReady = Boolean(hostId && sessionId && sessionStatus === 'connected');
    if (isReady) {
      if (tab === 'processes') {
        if (contextChanged || tabChanged) {
          reloadProcesses();
        }
      } else if (tab === 'docker') {
        if (contextChanged || tabChanged) {
          reloadDocker();
        }
      } else if (tab === 'tasks') {
        if (contextChanged || tabChanged) {
          reloadCronTasks();
        }
      }
    }
  });

  let observedPortHostId = $state<string | undefined>(undefined);
  let observedPortSessionId = $state<string | undefined>(undefined);
  let observedPortSessionStatus = $state<SessionStatus | undefined>(undefined);
  let observedPortTab = $state<typeof activeToolTab | undefined>(undefined);

  $effect(() => {
    const hostId = activeHostId;
    const sessionId = activeSessionId;
    const sessionStatus = activeSessionStatus;
    const tab = supportsSshTools ? activeToolTab : undefined;
    if (!supportsSshTools) showToolsMenu = false;

    const contextChanged =
      hostId !== observedPortHostId ||
      sessionId !== observedPortSessionId ||
      sessionStatus !== observedPortSessionStatus;

    if (contextChanged) {
      observedPortHostId = hostId;
      observedPortSessionId = sessionId;
      observedPortSessionStatus = sessionStatus;
      portContextEpoch += 1;
      portViewRevision += 1;
      viewAddToken = null;
      portSnapshotConfirmed = false;
      portSyncError = null;
    }

    const tabChanged = tab !== observedPortTab;
    if (tabChanged) {
      observedPortTab = tab;
      portViewRevision += 1;
      viewAddToken = null;
      if (tab === 'ports') {
        portSnapshotConfirmed = false;
        portSyncError = null;
      }
    }

    if (tab === 'ports') {
      if (tabChanged || contextChanged || portRegistryDirty) {
        portRegistryDirty = false;
        reloadPorts();
      }
    }
  });

  let observedSessionKey: string | null = null;
  let sftpLoadedSessionKey: string | null = null;
  $effect(() => {
    const sessionId = activeSessionId;
    const sessionStatus = activeSessionStatus;
    const hostId = activeHostId;
    const tab = activeToolTab;
    const storedPath = restoredPath;

    const isConnected =
      Boolean(sessionId) &&
      (sessionStatus === undefined || sessionStatus === 'connected');

    if (tab !== 'sftp') resetSelection();
    if (!isConnected || !sessionId || !sftpOwner) {
      observedSessionKey = null;
      sftpLoadedSessionKey = null;
      sftpContextEpoch += 1;
      sftpRequestId += 1;
      sftpDirectoryRevision += 1;
      sftpFiles = (!sessionId && files.length > 0) ? [...files] : [];
      resetSelection();
      confirmedPath = null;
      currentPath = '';
      snapshotHostId = undefined;
      snapshotSessionId = undefined;
      snapshotEpoch = -1;
      snapshotDirRevision = -1;
      snapshotPath = null;
      closePreview();
      sftpLoading = false;
      sftpError = null;
      sftpNotice =
        sessionStatus === 'connecting'
          ? 'SSH 会话正在连接，连接成功后将自动读取目录'
          : sessionId
          ? 'SSH 会话尚未连接，文件管理将在重连后恢复'
          : null;
      return;
    }

    const sessionKey = sftpOwner;
    if (observedSessionKey !== sessionKey) {
      observedSessionKey = sessionKey;
      sftpLoadedSessionKey = null;
      sftpContextEpoch += 1;
      sftpRequestId += 1;
      sftpDirectoryRevision += 1;
      sftpFiles = [];
      resetSelection();
      confirmedPath = null;
      currentPath = '';
      snapshotHostId = undefined;
      snapshotSessionId = undefined;
      snapshotEpoch = -1;
      snapshotDirRevision = -1;
      snapshotPath = null;
      closePreview();
      sftpError = null;
      sftpNotice = null;
      sftpLoading = false;
    }

    if (tab === 'sftp' && sftpLoadedSessionKey !== sessionKey) {
      sftpLoadedSessionKey = sessionKey;
      sftpLoading = true;
      void loadInitialSessionDirectory(hostId, sessionId, storedPath);
    }
  });

  $effect(() => {
    if (!activeSessionId) sftpFiles = [...files];
  });

  function handleTabChange(tab: typeof activeToolTab) {
    const valid = normalizeHostToolTab(tab);
    activeToolTab = valid;
    showToolsMenu = false;
    onTabChange?.(valid);
  }

  function getActionDisabledReason(pf: PortForwardRule, action: 'pause' | 'resume'): string | undefined {
    if (portsLoading) {
      return '正在刷新端口列表，请稍候...';
    }
    if (isPortUnconfirmed) {
      return '端口转发状态未确认，请重试刷新后再操作';
    }
    if (globalRuleLocks[pf.id]) {
      return '正在执行操作，请稍候...';
    }
    if (pf.sessionId === undefined) {
      return '规则所属会话信息未知，无法操作';
    }
    if (pf.sessionId !== '' && pf.sessionId !== activeSessionId) {
      return `规则所属会话 (${pf.sessionId}) 与当前会话不匹配`;
    }
    if (action === 'resume' && pf.sessionId !== '') {
      if (activeSessionStatus !== 'connected') {
        return `当前会话未处于已连接状态（${activeSessionStatus ?? '未知'}），无法恢复 SSH 隧道`;
      }
    }
    return undefined;
  }

  function getDeleteDisabledReason(pf: PortForwardRule): string | undefined {
    if (portsLoading) {
      return '正在刷新端口列表，请稍候...';
    }
    if (isPortUnconfirmed) {
      return '端口转发状态未确认，请重试刷新后再操作';
    }
    if (globalRuleLocks[pf.id]) {
      return '正在执行操作，请稍候...';
    }
    if (pf.sessionId === undefined) {
      return '规则所属会话信息未知，无法删除';
    }
    if (pf.sessionId !== '' && pf.sessionId !== activeSessionId) {
      return `规则所属会话 (${pf.sessionId}) 与当前会话不匹配`;
    }
    return undefined;
  }

  async function handleAddPortForward(e: Event) {
    e.preventDefault();
    if (portsLoading || isPortUnconfirmed || isAddingPort || globalAddLockToken !== 0) return;
    if (!newLocalPort || !newRemoteTarget) return;

    const thisAddToken = ++addLockSeq;
    globalAddLockToken = thisAddToken;
    viewAddToken = thisAddToken;
    portError = null;

    // Mutation invalidates pending list snapshots
    portRequestId += 1;

    const thisRevision = portViewRevision;
    const thisEpoch = portContextEpoch;
    const originHost = activeHostId;
    const originSession = activeSessionId;
    const originStatus = activeSessionStatus;

    const isSessionReady = Boolean(activeSessionId) && activeSessionStatus === 'connected';
    const targetSessionId = isSessionReady ? (activeSessionId ?? '') : '';

    const rule: PortForwardRule = {
      id: `pf-${Date.now()}`,
      name: newPortDesc.trim() || '自定义转发',
      type: 'Local (L)',
      localPort: Number(newLocalPort),
      remoteHost: newRemoteTarget.trim().split(':')[0] || '127.0.0.1',
      remotePort: Number(newRemoteTarget.trim().split(':')[1] || 80),
      remoteTarget: newRemoteTarget.trim(),
      status: 'active',
      desc: newPortDesc.trim() || '自定义转发',
      sessionId: targetSessionId,
    };

    try {
      const saved = await startPortForward(rule);
      nativeRegistryRevision += 1;

      if (
        thisRevision !== portViewRevision ||
        thisEpoch !== portContextEpoch ||
        activeHostId !== originHost ||
        activeSessionId !== originSession ||
        activeSessionStatus !== originStatus ||
        isPortDestroyed
      ) {
        portRegistryDirty = true;
        triggerPortReconciliation();
        return;
      }
      if (!portRegistryDirty) {
        confirmedNativeRevision = nativeRegistryRevision;
      }
      portForwards = [...portForwards, saved];
      if (portRegistryDirty) {
        triggerPortReconciliation();
      }
      showAddPort = false;
      newPortDesc = '';
    } catch (err) {
      if (
        thisRevision !== portViewRevision ||
        thisEpoch !== portContextEpoch ||
        activeHostId !== originHost ||
        activeSessionId !== originSession ||
        activeSessionStatus !== originStatus ||
        isPortDestroyed
      ) {
        return;
      }
      lastActionErrorSeq = ++actionErrorSeq;
      portError = err instanceof Error ? err.message : String(err);
    } finally {
      if (globalAddLockToken === thisAddToken) {
        globalAddLockToken = 0;
      }
      if (viewAddToken === thisAddToken) {
        viewAddToken = null;
      }
    }
  }

  async function togglePortStatus(id: string) {
    if (portsLoading || isPortUnconfirmed) return;
    const existing = portForwards.find((pf) => pf.id === id);
    if (!existing) return;

    if (globalRuleLocks[id]) return;

    if (existing.status === 'active') {
      // PAUSE
      if (existing.sessionId === undefined) {
        portError = '规则所属会话信息缺失或未知，无法暂停该规则';
        return;
      }
      if (existing.sessionId !== '' && existing.sessionId !== activeSessionId) {
        portError = `无法暂停其他会话 (${existing.sessionId}) 的端口转发规则`;
        return;
      }

      const opToken = ++ruleLockSeq;
      globalRuleLocks = { ...globalRuleLocks, [id]: opToken };
      portError = null;

      // Mutation invalidates pending list snapshots
      portRequestId += 1;

      const thisRevision = portViewRevision;
      const thisEpoch = portContextEpoch;
      const originHost = activeHostId;
      const originSession = activeSessionId;
      const originStatus = activeSessionStatus;

      try {
        const ok = await pausePortForward(id);
        if (!ok) {
          if (
            thisRevision === portViewRevision &&
            thisEpoch === portContextEpoch &&
            activeHostId === originHost &&
            activeSessionId === originSession &&
            activeSessionStatus === originStatus &&
            !isPortDestroyed
          ) {
            lastActionErrorSeq = ++actionErrorSeq;
            portError = '暂停端口转发失败：原生层未确认';
          }
          return;
        }

        nativeRegistryRevision += 1;

        if (
          thisRevision !== portViewRevision ||
          thisEpoch !== portContextEpoch ||
          activeHostId !== originHost ||
          activeSessionId !== originSession ||
          activeSessionStatus !== originStatus ||
          isPortDestroyed
        ) {
          portRegistryDirty = true;
          triggerPortReconciliation();
          return;
        }

        if (!portRegistryDirty) {
          confirmedNativeRevision = nativeRegistryRevision;
        }
        portForwards = portForwards.map((pf) =>
          pf.id === id ? { ...pf, status: 'paused' } : pf
        );
        if (portRegistryDirty) {
          triggerPortReconciliation();
        }
      } catch (err) {
        if (
          thisRevision === portViewRevision &&
          thisEpoch === portContextEpoch &&
          activeHostId === originHost &&
          activeSessionId === originSession &&
          activeSessionStatus === originStatus &&
          !isPortDestroyed
        ) {
          lastActionErrorSeq = ++actionErrorSeq;
          portError = err instanceof Error ? err.message : String(err);
        }
      } finally {
        if (globalRuleLocks[id] === opToken) {
          const next = { ...globalRuleLocks };
          delete next[id];
          globalRuleLocks = next;
        }
      }
    } else {
      // RESUME / RESTART
      // 1. Validation BEFORE delete
      if (existing.sessionId === undefined) {
        lastActionErrorSeq = ++actionErrorSeq;
        portError = '规则所属会话信息缺失或未知，无法恢复 SSH 隧道';
        return;
      }
      if (existing.sessionId !== '') {
        // Known SSH-owned rule
        if (existing.sessionId !== activeSessionId) {
          lastActionErrorSeq = ++actionErrorSeq;
          portError = `规则归属于会话 (${existing.sessionId})，当前会话 (${activeSessionId ?? '未连接'}) 不匹配，无法恢复转发`;
          return;
        }
        if (activeSessionStatus !== 'connected') {
          lastActionErrorSeq = ++actionErrorSeq;
          portError = `当前会话未处于已连接状态（${activeSessionStatus ?? '未知'}），无法恢复 SSH 隧道`;
          return;
        }
      }

      const opToken = ++ruleLockSeq;
      globalRuleLocks = { ...globalRuleLocks, [id]: opToken };
      portError = null;

      // Mutation invalidates pending list snapshots
      portRequestId += 1;

      const thisRevision = portViewRevision;
      const thisEpoch = portContextEpoch;
      const originHost = activeHostId;
      const originSession = activeSessionId;
      const originStatus = activeSessionStatus;
      const originRule = { ...existing };

      try {
        // Step 1: Delete
        const deleteOk = await deletePortForward(id);
        if (!deleteOk) {
          if (
            thisRevision === portViewRevision &&
            thisEpoch === portContextEpoch &&
            activeHostId === originHost &&
            activeSessionId === originSession &&
            activeSessionStatus === originStatus &&
            !isPortDestroyed
          ) {
            lastActionErrorSeq = ++actionErrorSeq;
            portError = '恢复转发失败：未能重置旧规则监听';
          }
          return;
        }

        nativeRegistryRevision += 1;

        // Step 2: Validate origin AGAIN between delete and restart!
        if (
          thisRevision !== portViewRevision ||
          thisEpoch !== portContextEpoch ||
          activeHostId !== originHost ||
          activeSessionId !== originSession ||
          activeSessionStatus !== originStatus ||
          isPortDestroyed
        ) {
          portRegistryDirty = true;
          triggerPortReconciliation();
          return;
        }

        // Step 3: Start with exact original owner
        const restartRule: PortForwardRule = {
          ...originRule,
          status: 'active',
          sessionId: originRule.sessionId,
        };

        let restarted: PortForwardRule;
        try {
          restarted = await startPortForward(restartRule);
          nativeRegistryRevision += 1;
        } catch (startErr) {
          const errMsg = startErr instanceof Error ? startErr.message : String(startErr);
          if (
            thisRevision === portViewRevision &&
            thisEpoch === portContextEpoch &&
            activeHostId === originHost &&
            activeSessionId === originSession &&
            activeSessionStatus === originStatus &&
            !isPortDestroyed
          ) {
            lastActionErrorSeq = ++actionErrorSeq;
            portError = `规则 ${originRule.name} (本地端口: ${originRule.localPort}, 目标: ${originRule.remoteTarget}) 恢复启动失败: ${errMsg}。旧规则已释放，请根据原参数重新创建。`;
            if (!portRegistryDirty) {
              confirmedNativeRevision = nativeRegistryRevision;
            }
            portForwards = portForwards.filter((pf) => pf.id !== id);
          } else {
            portRegistryDirty = true;
            triggerPortReconciliation();
          }
          return;
        }

        // Check context again after start
        if (
          thisRevision !== portViewRevision ||
          thisEpoch !== portContextEpoch ||
          activeHostId !== originHost ||
          activeSessionId !== originSession ||
          activeSessionStatus !== originStatus ||
          isPortDestroyed
        ) {
          portRegistryDirty = true;
          triggerPortReconciliation();
          return;
        }

        if (!portRegistryDirty) {
          confirmedNativeRevision = nativeRegistryRevision;
        }
        const existingIdx = portForwards.findIndex((pf) => pf.id === id);
        if (existingIdx !== -1) {
          portForwards = portForwards.map((pf) => (pf.id === id ? restarted : pf));
        } else {
          portForwards = [...portForwards, restarted];
        }
        if (portRegistryDirty) {
          triggerPortReconciliation();
        }
      } catch (err) {
        if (
          thisRevision === portViewRevision &&
          thisEpoch === portContextEpoch &&
          activeHostId === originHost &&
          activeSessionId === originSession &&
          activeSessionStatus === originStatus &&
          !isPortDestroyed
        ) {
          lastActionErrorSeq = ++actionErrorSeq;
          portError = err instanceof Error ? err.message : String(err);
        }
      } finally {
        if (globalRuleLocks[id] === opToken) {
          const next = { ...globalRuleLocks };
          delete next[id];
          globalRuleLocks = next;
        }
      }
    }
  }

  async function removePortForward(id: string) {
    if (portsLoading || isPortUnconfirmed) return;
    const existing = portForwards.find((pf) => pf.id === id);
    if (!existing) return;

    if (existing.sessionId === undefined) {
      lastActionErrorSeq = ++actionErrorSeq;
      portError = '规则所属会话信息缺失或未知，无法删除该规则';
      return;
    }
    if (existing.sessionId !== '' && existing.sessionId !== activeSessionId) {
      lastActionErrorSeq = ++actionErrorSeq;
      portError = `无法删除其他会话 (${existing.sessionId}) 的端口转发规则`;
      return;
    }

    if (globalRuleLocks[id]) return;
    const opToken = ++ruleLockSeq;
    globalRuleLocks = { ...globalRuleLocks, [id]: opToken };
    portError = null;

    // Mutation invalidates pending list snapshots
    portRequestId += 1;

    const thisRevision = portViewRevision;
    const thisEpoch = portContextEpoch;
    const originHost = activeHostId;
    const originSession = activeSessionId;
    const originStatus = activeSessionStatus;

    try {
      const ok = await deletePortForward(id);
      if (!ok) {
        if (
          thisRevision === portViewRevision &&
          thisEpoch === portContextEpoch &&
          activeHostId === originHost &&
          activeSessionId === originSession &&
          activeSessionStatus === originStatus &&
          !isPortDestroyed
        ) {
          lastActionErrorSeq = ++actionErrorSeq;
          portError = '删除端口规则失败：原生层未确认';
        }
        return;
      }

      nativeRegistryRevision += 1;

      if (
        thisRevision !== portViewRevision ||
        thisEpoch !== portContextEpoch ||
        activeHostId !== originHost ||
        activeSessionId !== originSession ||
        activeSessionStatus !== originStatus ||
        isPortDestroyed
      ) {
        portRegistryDirty = true;
        triggerPortReconciliation();
        return;
      }

      if (!portRegistryDirty) {
        confirmedNativeRevision = nativeRegistryRevision;
      }
      portForwards = portForwards.filter((pf) => pf.id !== id);
      if (portRegistryDirty) {
        triggerPortReconciliation();
      }
    } catch (err) {
      if (
        thisRevision === portViewRevision &&
        thisEpoch === portContextEpoch &&
        activeHostId === originHost &&
        activeSessionId === originSession &&
        activeSessionStatus === originStatus &&
        !isPortDestroyed
      ) {
        lastActionErrorSeq = ++actionErrorSeq;
        portError = err instanceof Error ? err.message : String(err);
      }
    } finally {
      if (globalRuleLocks[id] === opToken) {
        const next = { ...globalRuleLocks };
        delete next[id];
        globalRuleLocks = next;
      }
    }
  }

  function prefillSnippet(command: string) {
    // Fills the terminal input only. It never submits, so the user stays in
    // control of what actually runs.
    snippetError = null;
    if (onPrefillCommand) {
      onPrefillCommand(command);
    }
  }

  /**
   * Routes a snippet to a controlled operation.
   *
   * The command that ends up executing is assembled by the native side from the
   * snippet's typed capability — the displayed string is never sent. A snippet
   * with no typed capability cannot be reviewed at all, and says so instead of
   * opening a dialog that could never be approved.
   */
  async function reviewSnippet(snip: Snippet) {
    if (isSnippetDestroyed || activeToolTab !== 'snippets') {
      return;
    }

    const notReadyReason = getSnippetNotReadyReason();
    if (notReadyReason) {
      snippetError = notReadyReason;
      return;
    }

    if (!snip.capability) {
      snippetError = `片段「${snip.title}」没有对应的受控能力，请填入终端后自行确认执行`;
      return;
    }

    const capturedHostId = activeHostId!;
    const capturedSessionId = activeSessionId!;
    const capturedStatus = activeSessionStatus!;
    const capturedEpoch = snippetContextEpoch;
    const capturedViewRevision = snippetViewRevision;
    const capturedCapabilityType = snip.capability.kind;
    const capturedTarget = snip.capability.serviceName;
    const capturedAction = snip.capability.kind === 'service_control' ? snip.capability.action : undefined;
    const capturedSummary = snip.title;
    const capturedReviewCallback = onReviewCommand;

    const opKey = `${capturedHostId}:${capturedSessionId}:${snip.id}`;
    if (activeSnippetReviewOps[opKey]) {
      return;
    }

    const opToken = ++snippetOpSeq;
    activeSnippetReviewOps = { ...activeSnippetReviewOps, [opKey]: opToken };
    snippetError = null;

    try {
      const evalRes = await evaluateOperationProposal({
        hostId: capturedHostId,
        sessionId: capturedSessionId,
        capabilityType: capturedCapabilityType,
        target: capturedTarget,
        action: capturedAction,
        summary: capturedSummary,
      });

      if (
        isSnippetDestroyed ||
        snippetContextEpoch !== capturedEpoch ||
        snippetViewRevision !== capturedViewRevision ||
        activeToolTab !== 'snippets' ||
        activeHostId !== capturedHostId ||
        activeSessionId !== capturedSessionId ||
        activeSessionStatus !== capturedStatus
      ) {
        return;
      }

      if (evalRes.hostId !== capturedHostId || evalRes.sessionId !== capturedSessionId) {
        snippetError = `原生评估返回的主机或会话元数据不匹配 (请求: ${capturedHostId}/${capturedSessionId}, 返回: ${evalRes.hostId}/${evalRes.sessionId})`;
        return;
      }

      if (capturedReviewCallback) {
        capturedReviewCallback({
          hostId: evalRes.hostId,
          sessionId: evalRes.sessionId,
          proposalId: evalRes.proposalId,
          digest: evalRes.digest,
          command: evalRes.command,
          summary: capturedSummary,
          risk: evalRes.riskLevel,
          capability: evalRes.capability,
        });
      }
    } catch (err) {
      if (
        isSnippetDestroyed ||
        snippetContextEpoch !== capturedEpoch ||
        snippetViewRevision !== capturedViewRevision ||
        activeToolTab !== 'snippets' ||
        activeHostId !== capturedHostId ||
        activeSessionId !== capturedSessionId ||
        activeSessionStatus !== capturedStatus
      ) {
        return;
      }
      snippetError = err instanceof Error ? err.message : String(err);
    } finally {
      if (activeSnippetReviewOps[opKey] === opToken) {
        const nextOps = { ...activeSnippetReviewOps };
        delete nextOps[opKey];
        activeSnippetReviewOps = nextOps;
      }
    }
  }

  async function handleKillProcess(proc: HostProcessItem) {
    if (
      !isProcessSnapshotOwned() ||
      !processes.includes(proc) ||
      !activeSessionId ||
      !activeHostId ||
      activeSessionStatus !== 'connected'
    ) {
      processesError = '未处于已连接主机与会话中，无法发起终止进程操作';
      return;
    }

    const targetPid = proc.pid;
    const targetCommand = proc.command;
    const capturedHostId = activeHostId;
    const capturedSessionId = activeSessionId;
    const capturedStatus = activeSessionStatus;
    const capturedEpoch = hostToolsContextEpoch;
    const capturedViewRevision = processViewRevision;
    const capturedReviewCallback = onReviewCommand;

    const opKey = `${capturedHostId}:${capturedSessionId}:${targetPid}`;
    if (activeProcessKillOps[opKey]) {
      return;
    }

    const opToken = ++proposalOpSeq;
    activeProcessKillOps = { ...activeProcessKillOps, [opKey]: opToken };

    try {
      const prop = await proposeKillProcess(capturedHostId, capturedSessionId, targetPid, targetCommand);

      if (
        isHostToolsDestroyed ||
        capturedEpoch !== hostToolsContextEpoch ||
        capturedViewRevision !== processViewRevision ||
        activeToolTab !== 'processes' ||
        activeHostId !== capturedHostId ||
        activeSessionId !== capturedSessionId ||
        activeSessionStatus !== capturedStatus
      ) {
        return;
      }

      if (capturedReviewCallback) {
        capturedReviewCallback({
          hostId: capturedHostId,
          sessionId: capturedSessionId,
          proposalId: prop.proposalId,
          digest: prop.digest,
          command: prop.command,
          summary: `终止进程 PID ${targetPid} (${targetCommand})`,
          risk: prop.riskLevel,
          capability: prop.capability,
          onSuccess: () => {
            if (
              !isHostToolsDestroyed &&
              hostToolsContextEpoch === capturedEpoch &&
              processViewRevision === capturedViewRevision &&
              activeHostId === capturedHostId &&
              activeSessionId === capturedSessionId &&
              activeSessionStatus === capturedStatus &&
              activeToolTab === 'processes'
            ) {
              reloadProcesses();
            }
          },
        });
      }
    } catch (err) {
      if (
        isHostToolsDestroyed ||
        capturedEpoch !== hostToolsContextEpoch ||
        capturedViewRevision !== processViewRevision ||
        activeToolTab !== 'processes' ||
        activeHostId !== capturedHostId ||
        activeSessionId !== capturedSessionId ||
        activeSessionStatus !== capturedStatus
      ) {
        return;
      }
      processesError = err instanceof Error ? err.message : String(err);
    } finally {
      if (activeProcessKillOps[opKey] === opToken) {
        const nextPending = { ...activeProcessKillOps };
        delete nextPending[opKey];
        activeProcessKillOps = nextPending;
      }
    }
  }

  async function handleRestartContainer(container: DockerContainerItem) {
    if (
      !isDockerSnapshotOwned() ||
      !dockerContainers.includes(container) ||
      !activeSessionId ||
      !activeHostId ||
      activeSessionStatus !== 'connected'
    ) {
      dockerError = '未处于已连接主机与会话中，无法发起重启容器操作';
      return;
    }

    const targetContainerId = container.id;
    const targetContainerName = container.name;
    const capturedHostId = activeHostId;
    const capturedSessionId = activeSessionId;
    const capturedStatus = activeSessionStatus;
    const capturedEpoch = hostToolsContextEpoch;
    const capturedViewRevision = dockerViewRevision;
    const capturedReviewCallback = onReviewCommand;

    const opKey = `${capturedHostId}:${capturedSessionId}:${targetContainerId}`;
    if (activeContainerRestartOps[opKey]) {
      return;
    }

    const opToken = ++proposalOpSeq;
    activeContainerRestartOps = { ...activeContainerRestartOps, [opKey]: opToken };

    try {
      const prop = await proposeRestartContainer(capturedHostId, capturedSessionId, targetContainerId);

      if (
        isHostToolsDestroyed ||
        capturedEpoch !== hostToolsContextEpoch ||
        capturedViewRevision !== dockerViewRevision ||
        activeToolTab !== 'docker' ||
        activeHostId !== capturedHostId ||
        activeSessionId !== capturedSessionId ||
        activeSessionStatus !== capturedStatus
      ) {
        return;
      }

      if (capturedReviewCallback) {
        capturedReviewCallback({
          hostId: capturedHostId,
          sessionId: capturedSessionId,
          proposalId: prop.proposalId,
          digest: prop.digest,
          command: prop.command,
          summary: `安全审查：重启容器 ${targetContainerName} (${targetContainerId})`,
          risk: prop.riskLevel,
          capability: prop.capability,
          onSuccess: () => {
            if (
              !isHostToolsDestroyed &&
              hostToolsContextEpoch === capturedEpoch &&
              dockerViewRevision === capturedViewRevision &&
              activeHostId === capturedHostId &&
              activeSessionId === capturedSessionId &&
              activeSessionStatus === capturedStatus &&
              activeToolTab === 'docker'
            ) {
              reloadDocker();
            }
          },
        });
      }
    } catch (err) {
      if (
        isHostToolsDestroyed ||
        capturedEpoch !== hostToolsContextEpoch ||
        capturedViewRevision !== dockerViewRevision ||
        activeToolTab !== 'docker' ||
        activeHostId !== capturedHostId ||
        activeSessionId !== capturedSessionId ||
        activeSessionStatus !== capturedStatus
      ) {
        return;
      }
      dockerError = err instanceof Error ? err.message : String(err);
    } finally {
      if (activeContainerRestartOps[opKey] === opToken) {
        const nextPending = { ...activeContainerRestartOps };
        delete nextPending[opKey];
        activeContainerRestartOps = nextPending;
      }
    }
  }

  async function viewDockerLogs(container: DockerContainerItem) {
    if (
      !isDockerSnapshotOwned() ||
      !dockerContainers.includes(container) ||
      !activeHostId ||
      !activeSessionId ||
      activeSessionStatus !== 'connected'
    ) {
      dockerError = '当前会话未就绪或容器列表快照已失效，无法获取容器日志';
      return;
    }

    if (showDockerLogs && dockerLogsLoading && dockerLogsContainerId === container.id) {
      return;
    }

    const thisRequestId = ++dockerLogsRequestId;
    const thisDialogToken = ++dockerLogsDialogToken;
    const thisViewRevision = dockerViewRevision;
    const capturedContainerId = container.id;
    const capturedContainerName = container.name;
    const capturedEpoch = hostToolsContextEpoch;
    const capturedHostId = activeHostId;
    const capturedSessionId = activeSessionId;
    const capturedStatus = activeSessionStatus;

    dockerLogsContainerId = capturedContainerId;
    dockerLogsContainerName = capturedContainerName;
    dockerLogsContent = '';
    dockerLogsError = null;
    dockerLogsLoading = true;
    showDockerLogs = true;

    try {
      const res = await getDockerLogs(capturedHostId, capturedSessionId, capturedContainerId, 50);

      if (
        isHostToolsDestroyed ||
        !showDockerLogs ||
        thisRequestId !== dockerLogsRequestId ||
        thisDialogToken !== dockerLogsDialogToken ||
        thisViewRevision !== dockerViewRevision ||
        activeToolTab !== 'docker' ||
        dockerLogsContainerId !== capturedContainerId ||
        capturedEpoch !== hostToolsContextEpoch ||
        activeHostId !== capturedHostId ||
        activeSessionId !== capturedSessionId ||
        activeSessionStatus !== capturedStatus
      ) {
        return;
      }

      dockerLogsContent = res.logs;
      dockerLogsError = null;
    } catch (err) {
      if (
        isHostToolsDestroyed ||
        !showDockerLogs ||
        thisRequestId !== dockerLogsRequestId ||
        thisDialogToken !== dockerLogsDialogToken ||
        thisViewRevision !== dockerViewRevision ||
        activeToolTab !== 'docker' ||
        dockerLogsContainerId !== capturedContainerId ||
        capturedEpoch !== hostToolsContextEpoch ||
        activeHostId !== capturedHostId ||
        activeSessionId !== capturedSessionId ||
        activeSessionStatus !== capturedStatus
      ) {
        return;
      }

      dockerLogsError = err instanceof Error ? err.message : String(err);
    } finally {
      if (
        !isHostToolsDestroyed &&
        showDockerLogs &&
        thisRequestId === dockerLogsRequestId &&
        thisDialogToken === dockerLogsDialogToken &&
        thisViewRevision === dockerViewRevision &&
        activeToolTab === 'docker' &&
        dockerLogsContainerId === capturedContainerId &&
        capturedEpoch === hostToolsContextEpoch &&
        activeHostId === capturedHostId &&
        activeSessionId === capturedSessionId &&
        activeSessionStatus === capturedStatus
      ) {
        dockerLogsLoading = false;
      }
    }
  }

  function closeDockerLogs() {
    dockerLogsRequestId += 1;
    dockerLogsDialogToken += 1;
    showDockerLogs = false;
    dockerLogsContainerId = null;
    dockerLogsContainerName = null;
    dockerLogsContent = '';
    dockerLogsError = null;
    dockerLogsLoading = false;
  }

  function handleKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape' && showDockerLogs) {
      closeDockerLogs();
    }
  }

  function handleFolderClick(file: SftpFileItem, additive: boolean) {
    if (!activeSessionId) {
      if (file.isDirectory) {
        let next: string;
        const base = currentPath || '/';
        if (file.name === '..') {
          const parts = base.split('/').filter(Boolean);
          parts.pop();
          next = '/' + parts.join('/');
        } else {
          next = base === '/' ? `/${file.name}` : `${base}/${file.name}`;
        }
        const canon = canonicalizeRemotePath(next);
        if (canon) {
          resetSelection();
          currentPath = canon;
        }
      } else {
        selectedFiles = new Set([file.name]);
      }
      return;
    }

    if (!isActionTargetValid) return;
    if (!sftpFiles.some((f) => f.name === file.name)) return;
    if (file.isDirectory) {
      let next: string;
      const base = confirmedPath;
      if (!base) return;
      if (file.name === '..') {
        const parts = base.split('/').filter(Boolean);
        parts.pop();
        next = '/' + parts.join('/');
      } else {
        next = base === '/' ? `/${file.name}` : `${base}/${file.name}`;
      }
      const canon = canonicalizeRemotePath(next);
      if (!canon) {
        sftpError = '远端路径格式无效，必须是以 / 开头的绝对规范路径，禁止路径穿越及非法字符';
        return;
      }
      currentPath = canon;
      if (sftpReady && activeSessionId) {
        void loadAndConfirmDirectory(activeSessionId, canon);
      }
    } else {
      selectFile(file.name, additive);
      if (previewFileName && previewFileName !== file.name) {
        closePreview();
      }
    }
  }

  function handleGoParent() {
    if (!activeSessionId) {
      const base = currentPath || '/';
      if (base === '/') return;
      const parts = base.split('/').filter(Boolean);
      parts.pop();
      const next = '/' + parts.join('/');
      const canon = canonicalizeRemotePath(next);
      if (canon) {
        resetSelection();
        currentPath = canon;
      }
      return;
    }
    if (!isActionTargetValid) return;
    const base = confirmedPath;
    if (!base || base === '/') return;
    const parts = base.split('/').filter(Boolean);
    parts.pop();
    const next = '/' + parts.join('/');
    const canon = canonicalizeRemotePath(next);
    if (!canon) {
      sftpError = '远端路径格式无效，必须是以 / 开头的绝对规范路径，禁止路径穿越及非法字符';
      return;
    }
    currentPath = canon;
    if (sftpReady && activeSessionId) {
      void loadAndConfirmDirectory(activeSessionId, canon);
    }
  }

  function handleUserPathSubmit() {
    if (!sftpReady || !activeSessionId) return;
    if (!currentPath) {
      void loadInitialSessionDirectory(activeHostId, activeSessionId, restoredPath);
      return;
    }
    const canon = canonicalizeRemotePath(currentPath);
    if (!canon) {
      sftpError = '远端路径格式无效，必须是以 / 开头的绝对规范路径，禁止路径穿越及非法字符';
      return;
    }
    currentPath = canon;
    void loadAndConfirmDirectory(activeSessionId, canon);
  }
</script>

<svelte:window onkeydown={handleKeydown} />

<div
  class="sftp-panel"
  id="sftp-panel"
  style={height !== undefined ? `height: ${height}px;` : undefined}
>
  <!-- Tool Tabs -->
  <div class="tool-tab-bar" role={supportsSshTools ? 'tablist' : 'group'}>
    {#if !supportsSshTools}
      <span class="active-tool-name">主机工具</span>
    {:else}
      <button
        class="tool-tab"
        class:active={activeToolTab === 'sftp'}
        onclick={() => handleTabChange('sftp')}
        role="tab"
        aria-selected={activeToolTab === 'sftp'}
        data-testid="tool-tab-sftp"
      >SFTP</button>
      {#if activeToolTab !== 'sftp'}
        <span class="active-tool-name">
          {activeToolTab === 'ports' ? '端口转发' : activeToolTab === 'processes' ? '进程' : activeToolTab === 'docker' ? 'Docker' : activeToolTab === 'snippets' ? '命令片段' : '定时任务'}
        </span>
      {/if}
      <div class="tools-menu-wrap">
        <button
          class="tools-menu-trigger"
          class:active={activeToolTab !== 'sftp'}
          onclick={() => (showToolsMenu = !showToolsMenu)}
          aria-expanded={showToolsMenu}
          aria-haspopup="menu"
        >主机工具 ▾</button>
        <div class="advanced-tool-tabs" class:open={showToolsMenu} role="menu">
          <button class="tool-tab" class:active={activeToolTab === 'processes'} onclick={() => handleTabChange('processes')} role="tab" aria-selected={activeToolTab === 'processes'} data-testid="tool-tab-processes">进程</button>
          <button class="tool-tab" class:active={activeToolTab === 'docker'} onclick={() => handleTabChange('docker')} role="tab" aria-selected={activeToolTab === 'docker'} data-testid="tool-tab-docker">Docker</button>
          <button class="tool-tab" class:active={activeToolTab === 'snippets'} onclick={() => handleTabChange('snippets')} role="tab" aria-selected={activeToolTab === 'snippets'} data-testid="tool-tab-snippets">命令片段</button>
          <button class="tool-tab" class:active={activeToolTab === 'ports'} onclick={() => handleTabChange('ports')} role="tab" aria-selected={activeToolTab === 'ports'} data-testid="tool-tab-ports">端口转发</button>
          <button class="tool-tab" class:active={activeToolTab === 'tasks'} onclick={() => handleTabChange('tasks')} role="tab" aria-selected={activeToolTab === 'tasks'} data-testid="tool-tab-tasks">定时任务</button>
        </div>
      </div>
    {/if}
    <button
      class="collapse-tool-btn"
      title="隐藏主机工具面板"
      aria-label="隐藏主机工具面板"
      onclick={onCollapse}
      data-testid="btn-collapse-sftp"
    >
      <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2">
        <polyline points="6 9 12 15 18 9" />
      </svg>
    </button>
  </div>

  {#if !supportsSshTools}
    <div class="tool-status-box empty" role="status" data-testid="ssh-tools-unavailable">
      {activeHostProtocol === 'TIL' ? '本地终端' : activeHostProtocol === 'Serial' ? '串口' : '远程桌面'}不支持 SFTP 和主机工具。请选择 SSH 主机。
    </div>
  {:else if activeToolTab === 'sftp'}
    <!-- SFTP Navigation and Toolbar -->
    <div class="sftp-toolbar">
      <div class="nav-controls">
        <button
          class="nav-btn"
          title="上级目录"
          aria-label="上级目录"
          onclick={handleGoParent}
          disabled={!isActionTargetValid || confirmedPath === '/'}
        >
          <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2">
            <polyline points="18 15 12 9 6 15" />
          </svg>
        </button>
      </div>

      <div class="path-bar">
        <input
          type="text"
          bind:value={currentPath}
          oninput={resetSelection}
          aria-label="SFTP 路径"
          title={currentPath}
          onkeydown={(event) => {
            if (event.key === 'Enter') void handleUserPathSubmit();
          }}
        />
      </div>

      <div class="action-controls">
        <button
          class="nav-btn"
          title="刷新"
          aria-label="刷新目录"
          onclick={() => void handleUserPathSubmit()}
          disabled={!sftpReady || sftpLoading}
        >
          <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2">
            <polyline points="23 4 23 10 17 10" />
            <path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10" />
          </svg>
        </button>
        <button
          class="sftp-action-btn"
          title="安全上传"
          onclick={handleUpload}
          disabled={!isActionTargetValid}
        >
          <svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
            <polyline points="17 8 12 3 7 8" />
            <line x1="12" y1="3" x2="12" y2="15" />
          </svg>
          <span>上传</span>
        </button>
        <button
          class="sftp-action-btn"
          title="下载选中文件"
          aria-label={selectedFiles.size > 1 ? `下载选中的 ${selectedFiles.size} 个文件` : '下载选中文件'}
          onclick={handleDownload}
          disabled={!canDownload}
        >
          <svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
            <polyline points="7 10 12 15 17 10" />
            <line x1="12" y1="15" x2="12" y2="3" />
          </svg>
          <span>下载{selectedFiles.size > 1 ? ` (${selectedFiles.size})` : ''}</span>
        </button>
        <details class="sftp-secondary-details">
          <summary class="sftp-secondary-summary" title="新建操作" aria-label="新建操作">
            <span>新建 ▾</span>
          </summary>
          <div class="sftp-secondary-menu">
            <button
              class="sftp-action-btn"
              title="新建文件"
              onclick={() => handleCreate(false)}
              disabled={!isActionTargetValid}
            >
              <svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2">
                <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" />
                <line x1="12" y1="11" x2="12" y2="17" />
                <line x1="9" y1="14" x2="15" y2="14" />
              </svg>
              <span>新建文件</span>
            </button>
            <button
              class="sftp-action-btn"
              title="新建目录"
              onclick={() => handleCreate(true)}
              disabled={!isActionTargetValid}
            >
              <svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2">
                <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" />
              </svg>
              <span>新建目录</span>
            </button>
          </div>
        </details>
      </div>
    </div>

    <div class="sftp-body">
      {#if sftpError}
        <div class="tool-status-box error" role="alert">
          <span>SFTP 操作失败：{sftpError}</span>
          {#if sftpReady}
            <button class="btn-refresh-mini" onclick={() => void handleUserPathSubmit()} disabled={sftpLoading}>重试刷新</button>
          {/if}
        </div>
      {:else if sftpNotice}
        <div class="tool-status-box notice">{sftpNotice}</div>
      {:else if sftpLoading}
        <div class="tool-status-box loading">正在读取远端目录…</div>
      {:else if !activeHostId}
        <div class="tool-status-box empty" data-testid="sftp-no-host">尚未选择主机 / 请从「主机」中选择并连接服务器后浏览文件</div>
      {:else if !sftpReady}
        <div class="tool-status-box notice" data-testid="sftp-unready">等待 SSH 连接就绪后浏览文件…</div>
      {:else if isActionTargetValid && sftpFiles.length === 0}
        <div class="tool-status-box empty" data-testid="sftp-empty-dir">当前目录为空</div>
      {/if}

      {#if downloadStep}
        <div class="selection-bar" role="status">
          <strong>下载 {downloadStep.index}/{downloadStep.total}</strong>
          <span class="selection-name" title={downloadStep.name}>{downloadStep.name}</span>
          {#if downloadStep.index < downloadStep.total}
            <button
              class="inline-btn"
              onclick={() => { if (downloadStep) downloadStep.stopping = true; }}
              disabled={downloadStep.stopping}
            >{downloadStep.stopping ? '当前文件结束后停止' : '停止后续下载'}</button>
          {/if}
        </div>
      {:else if selectedFiles.size > 0 && isActionTargetValid}
        <div class="selection-bar">
          <strong aria-live="polite">已选 {selectedFiles.size} 个文件</strong>
          {#if selectedFiles.size === MAX_DOWNLOAD_SELECTION}
            <span>已达上限</span>
          {/if}
          {#if selectedFiles.size > 1}
            <span>逐个确认保存位置</span>
          {/if}
          <button class="inline-btn copy-paths" onclick={copySelectedPaths}>复制路径</button>
          <button class="inline-btn" onclick={resetSelection}>清空选择</button>
        </div>
        {#if selectionFeedback}
          <div class="tool-status-box" class:error={selectionFeedback.error} class:notice={!selectionFeedback.error}
            role={selectionFeedback.error ? 'alert' : 'status'}>{selectionFeedback.text}</div>
        {/if}
      {/if}

      <!-- SFTP Table -->
      <div class="sftp-table-wrap">
        <table class="sftp-table">
          <thead>
            <tr>
              <th class="col-name">
                <div class="name-cell">
                  <input
                    type="checkbox"
                    class="file-check"
                    aria-label="全选当前目录的文件，跳过符号链接"
                    title={bulkNames.length > MAX_DOWNLOAD_SELECTION ? `每次最多选择 ${MAX_DOWNLOAD_SELECTION} 个文件，请逐项勾选` : '全选当前目录的文件，跳过符号链接'}
                    checked={allSelected}
                    indeterminate={selectedFiles.size > 0 && !allSelected}
                    disabled={!isActionTargetValid || !!downloadStep || !canSelectAll}
                    onchange={toggleAllFiles}
                  />
                  名称
                  {#if bulkNames.length > MAX_DOWNLOAD_SELECTION}
                    <span>单次最多 {MAX_DOWNLOAD_SELECTION} 个</span>
                  {/if}
                </div>
              </th>
              <th class="col-size">大小</th>
              <th class="col-perm">权限</th>
              <th class="col-date">修改时间</th>
            </tr>
          </thead>
          <tbody>
            {#each sftpFiles as file (file.name)}
              <tr
                class:selected={selectedFiles.has(file.name)}
                onclick={(event) => handleFolderClick(file, event.ctrlKey || event.metaKey)}
              >
                <td class="col-name">
                  <div class="name-cell">
                    {#if file.isDirectory}
                      <span class="file-check" aria-hidden="true"></span>
                      <svg class="file-icon folder" viewBox="0 0 24 24" width="14" height="14" fill="currentColor">
                        <path d="M10 4H4c-1.1 0-1.99.9-1.99 2L2 18c0 1.1.9 2 2 2h16c1.1 0 2-.9 2-2V8c0-1.1-.9-2-2-2h-8l-2-2z" />
                      </svg>
                    {:else}
                      <input
                        type="checkbox"
                        class="file-check"
                        aria-label={`选择文件 ${file.name}`}
                        checked={selectedFiles.has(file.name)}
                        disabled={!isActionTargetValid || !!downloadStep || !downloadPaths.has(file.name) ||
                          (!selectedFiles.has(file.name) && selectedFiles.size >= MAX_DOWNLOAD_SELECTION)}
                        onclick={(event) => event.stopPropagation()}
                        onchange={() => selectFile(file.name, true)}
                      />
                      <svg class="file-icon file" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2">
                        <path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z" />
                        <polyline points="13 2 13 9 20 9" />
                      </svg>
                    {/if}
                    <span class="file-name" title={file.name}>{file.name}</span>
                    {#if file.isSymlink}
                      <span class="file-link" title="符号链接，需单独选择">链接</span>
                    {/if}

                    <div class="row-actions">
                      {#if !file.isDirectory}
                        <button class="inline-btn" onclick={(event) => { event.stopPropagation(); void handlePreview(file); }} disabled={!isActionTargetValid}>预览</button>
                      {/if}
                      <button class="inline-btn" onclick={(event) => { event.stopPropagation(); void handleRename(file); }} disabled={!isActionTargetValid}>重命名</button>
                      <button class="inline-btn danger" onclick={(event) => { event.stopPropagation(); void handleDelete(file); }} disabled={!isActionTargetValid}>删除</button>
                    </div>
                  </div>
                </td>
                <td class="col-size">{file.size}</td>
                <td class="col-perm">{file.permissions}</td>
                <td class="col-date">{file.modifiedAt}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>

      <!-- Transfer Queue Strip: driven by real native progress events -->
      {#if liveTransfers.length > 0}
        <details class="transfer-strip" open data-testid="transfer-queue">
          <summary class="transfer-header">
            <span class="transfer-header-title">传输队列 ({liveTransfers.length})</span>
            {#if liveTransfers.some((t) => t.status !== 'in_progress')}
              <button
                class="transfer-clear"
                onclick={(event) => { event.preventDefault(); event.stopPropagation(); clearFinishedTransfers(); }}
                data-testid="btn-clear-transfers"
              >
                清除已结束
              </button>
            {/if}
          </summary>
          <div class="transfer-items-list">
            {#if cancelFeedback}
              <div class="tool-status-box error" role="alert">{cancelFeedback.message}</div>
            {/if}
            {#each liveTransfers as transfer (transfer.transferId)}
              {@const direction = transfer.direction === 'upload' ? '上传' : '下载'}
              {@const bytes = `${transfer.bytesCompleted} / ${transfer.bytesTotal} 字节`}
              <div class="transfer-item" data-testid={`transfer-${transfer.transferId}`}>
                <svg class="file-icon file" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2">
                  <path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z" />
                  <polyline points="13 2 13 9 20 9" />
                </svg>
                <span class="transfer-filename" title={transfer.filename}>
                  {transfer.direction === 'upload' ? '↑' : '↓'} {transfer.filename}
                </span>
                <div
                  class="progress-bar-bg"
                  role="progressbar"
                  aria-label={`${direction} ${transfer.filename}`}
                  aria-valuenow={transfer.progressPercent}
                  aria-valuetext={`${transfer.progressPercent}% · ${bytes}`}
                  title={bytes}
                >
                  <div
                    class="progress-bar-fill"
                    class:transfer-failed={transfer.status === 'failed'}
                    class:transfer-cancelled={transfer.status === 'cancelled'}
                    style={`width: ${transfer.progressPercent}%`}
                  ></div>
                </div>
                {#if transfer.status === 'failed'}
                  <span class="transfer-percent transfer-error" title={transfer.errorMessage ?? ''}>失败</span>
                  {#if transfer.errorMessage}
                    <span class="transfer-fail-reason" title={transfer.errorMessage}>({transfer.errorMessage})</span>
                  {/if}
                {:else if transfer.status === 'cancelled'}
                  <span class="transfer-percent transfer-cancelled">已取消</span>
                {:else if transfer.status === 'completed'}
                  <span class="transfer-percent transfer-done">完成</span>
                {:else}
                  <span class="transfer-percent">{transfer.progressPercent}%</span>
                  {@const cancelling = cancelRequests.includes(transfer.transferId)}
                  <span class="transfer-speed">{cancelling ? '已请求取消' : transfer.speedFormatted}</span>
                  <button
                    class="transfer-action"
                    title="取消传输"
                    aria-label={`取消${direction} ${transfer.filename}`}
                    disabled={cancelling}
                    onclick={() => handleCancelTransfer(transfer.transferId)}
                  >
                    <svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2">
                      <line x1="18" y1="6" x2="6" y2="18" />
                      <line x1="6" y1="6" x2="18" y2="18" />
                    </svg>
                  </button>
                {/if}
              </div>
            {/each}
          </div>
        </details>
      {/if}
    </div>

  {:else if activeToolTab === 'ports'}
    <!-- Port Forwarding Tab -->
    <div class="tab-inner-container">
      <div class="tool-status-box warning">
        转发规则均绑定到当前 SSH 会话：本地 (Local) 与动态 (SOCKS5) 只监听 127.0.0.1；
        远程 (Remote) 由服务器监听其 127.0.0.1 并回连本机 127.0.0.1 目标。未连接时保存的规则
        不会转发任何流量，也不会自动启动监听。
      </div>

      <!-- Primary Saved Persistent Port Forwarding Section -->
      <SavedPortForwardPanel
        {activeHostId}
        {activeHostName}
        {activeSessionId}
        {activeSessionStatus}
        {activeSessionGeneration}
        onConfirmedSavedIds={(ids) => {
          if (isPortDestroyed) return;
          confirmedSavedRuleIds = new Set(ids);
        }}
        onMutationSettled={() => {
          if (isPortDestroyed) return;
          nativeRegistryRevision += 1;
          portRegistryDirty = true;
          portSnapshotConfirmed = false;
          triggerPortReconciliation();
        }}
      />

      <div class="transient-pf-section" data-testid="transient-pf-section">
      {#if portError}
        <div class="tool-status-box error" role="alert">
          端口规则操作失败：{portError}
        </div>
      {/if}
      {#if portSyncError || (isPortUnconfirmed && !portsLoading)}
        <div class="tool-status-box warning" role="alert">
          端口转发状态未确认（最后已知状态）：{portSyncError ?? '存在未确认的后台变更'}
          <button class="btn-refresh-mini" onclick={() => reloadPorts({ isRetry: true })} style="margin-left: 8px;">重试刷新</button>
        </div>
      {/if}
      {#if portsLoading}<div class="tool-status-box loading">正在获取端口转发规则...</div>{/if}
      <div class="tool-subhead">
        <span class="title">SSH 端口隧道与转发映射</span>
        <span class="subhead-meta font-xs" style="margin-left: 8px; opacity: 0.85;">临时转发（仅本次运行）</span>
        <div class="subhead-actions">
          <button
            class="btn-refresh-mini"
            onclick={() => reloadPorts()}
            disabled={portsLoading}
            title="刷新端口转发规则"
            aria-label="刷新端口转发规则"
          >
            刷新
          </button>
          <button class="btn-sub-action" onclick={() => (showAddPort = !showAddPort)} disabled={portsLoading || isPortUnconfirmed}>
            {showAddPort ? '取消添加' : '+ 新建端口转发'}
          </button>
        </div>
      </div>

      {#if showAddPort}
        <form class="add-port-form" onsubmit={handleAddPortForward}>
          <div class="form-row">
            <label>
              本地端口:
              <input type="number" bind:value={newLocalPort} min="1024" max="65535" required />
            </label>
            <label>
              远端目标:
              <input type="text" bind:value={newRemoteTarget} placeholder="127.0.0.1:3000" required />
            </label>
            <label>
              描述:
              <input type="text" bind:value={newPortDesc} placeholder="例如：后端调试端口" />
            </label>
            <button type="submit" class="btn-confirm-mini" disabled={portsLoading || isAddingPort || globalAddLockToken !== 0 || isPortUnconfirmed}>
              {isAddingPort ? '正在保存...' : '保存规则'}
            </button>
          </div>
        </form>
      {/if}

      <div class="table-scroll-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>模式</th>
              <th>本地端口</th>
              <th>目标地址</th>
              <th>描述</th>
              <th>状态</th>
              <th>连接 / 流量</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            {#each transientPortForwards as pf (pf.id)}
              <tr>
                <td><span class="badge-type">{pf.type}</span></td>
                <td class="mono font-bold">{pf.localPort}</td>
                <td class="mono">{pf.remoteTarget}</td>
                <td>
                  <div>{pf.desc}</div>
                  <div class="pf-owner-meta font-xs mono">
                    {#if pf.sessionId === ''}
                      <span class="badge-owner reservation">本地预留</span>
                    {:else if pf.sessionId !== undefined}
                      <span class="badge-owner session" class:current={pf.sessionId === activeSessionId}>
                        {pf.sessionId === activeSessionId ? '当前会话' : `会话: ${pf.sessionId}`}
                      </span>
                    {:else}
                      <span class="badge-owner unknown">所有者未知</span>
                    {/if}
                  </div>
                </td>
                <td>
                  {#if pf.status === 'active' && pf.isTunnel}
                    <span class="status-indicator-tag active" data-testid={`pf-state-${pf.id}`}>
                      隧道转发中
                    </span>
                  {:else if pf.status === 'active'}
                    <!-- Bound but carrying nothing: must not read as a tunnel. -->
                    <span class="status-indicator-tag" data-testid={`pf-state-${pf.id}`}>
                      端口已预留（未转发）
                    </span>
                  {:else if pf.status === 'paused'}
                    <span class="status-indicator-tag" data-testid={`pf-state-${pf.id}`}>已暂停</span>
                  {:else if pf.status === 'error' || pf.errorMessage}
                    <span class="status-indicator-tag error" data-testid={`pf-state-${pf.id}`}>
                      规则异常{pf.errorMessage ? `: ${pf.errorMessage}` : ''}
                    </span>
                  {:else}
                    <span class="status-indicator-tag" data-testid={`pf-state-${pf.id}`}>{pf.status}</span>
                  {/if}
                </td>
                <td class="mono">
                  {#if pf.isTunnel}
                    {pf.activeConnections ?? 0} 活动 · {pf.totalConnections ?? 0} 累计
                    · ↑{pf.bytesSent ?? 0}B ↓{pf.bytesReceived ?? 0}B
                  {:else}
                    —
                  {/if}
                </td>
                <td>
                  <div class="row-actions">
                    <button
                      class="action-link"
                      onclick={() => togglePortStatus(pf.id)}
                      disabled={portsLoading || isPortUnconfirmed || Boolean(getActionDisabledReason(pf, pf.status === 'active' ? 'pause' : 'resume'))}
                      title={getActionDisabledReason(pf, pf.status === 'active' ? 'pause' : 'resume')}
                    >
                      {globalRuleLocks[pf.id]
                        ? (pf.status === 'active' ? '正在暂停...' : '正在启动...')
                        : (pf.status === 'active' ? '暂停' : '启动')}
                    </button>
                    <button
                      class="action-link danger"
                      onclick={() => removePortForward(pf.id)}
                      disabled={portsLoading || isPortUnconfirmed || Boolean(getDeleteDisabledReason(pf))}
                      title={getDeleteDisabledReason(pf)}
                    >
                      {globalRuleLocks[pf.id] ? '正在删除...' : '删除'}
                    </button>
                  </div>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
      </div>
    </div>

  {:else if activeToolTab === 'processes'}
    <!-- Process Viewer Tab -->
    <div class="tab-inner-container">
      <div class="tool-subhead">
        <div class="search-box-mini">
          <input type="text" bind:value={processSearch} placeholder="按 PID、用户或命令搜索进程..." />
        </div>
        <div class="subhead-actions">
          <span class="subhead-meta">显示 {filteredProcesses.length} 个活跃进程</span>
          <button class="btn-refresh-mini" onclick={reloadProcesses} title="刷新进程列表" aria-label="刷新进程列表">
            刷新
          </button>
        </div>
      </div>

      {#if processesLoading}
        <div class="tool-status-box loading">正在获取活跃进程列表...</div>
      {:else if processesError}
        <div class="tool-status-box error" role="alert">获取进程列表失败: {processesError}</div>
      {:else if filteredProcesses.length === 0}
        <div class="tool-status-box empty">未找到匹配的活跃进程</div>
      {:else}
        <div class="table-scroll-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>PID</th>
                <th>USER</th>
                <th>%CPU</th>
                <th>%MEM</th>
                <th>STAT</th>
                <th>COMMAND</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              {#each filteredProcesses as proc (proc.pid)}
                <tr>
                  <td class="mono">{proc.pid}</td>
                  <td>{proc.user}</td>
                  <td class="mono">{proc.cpu}</td>
                  <td class="mono">{proc.mem}</td>
                  <td><span class="badge-type">{proc.status}</span></td>
                  <td class="mono command-col">{proc.command}</td>
                  <td>
                    <button
                      class="action-link danger"
                      disabled={!isProcessSnapshotOwned() || isProcessKillPending(proc.pid)}
                      onclick={() => handleKillProcess(proc)}
                    >{isProcessKillPending(proc.pid) ? '正在准备提案...' : '安全终止'}</button>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </div>

  {:else if activeToolTab === 'docker'}
    <!-- Docker Containers Tab -->
    <div class="tab-inner-container">
      <div class="tool-subhead">
        <span class="title">Docker 容器列表 (宿主机环境)</span>
        <button class="btn-refresh-mini" onclick={reloadDocker} title="刷新容器列表" aria-label="刷新容器列表">
          刷新
        </button>
      </div>

      {#if dockerLoading}
        <div class="tool-status-box loading">正在获取 Docker 容器列表...</div>
      {:else if dockerError}
        <div class="tool-status-box error" role="alert">获取 Docker 容器列表失败: {dockerError}</div>
      {:else if dockerContainers.length === 0}
        <div class="tool-status-box empty">暂无运行或停止的 Docker 容器</div>
      {:else}
        <div class="table-scroll-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>容器名称</th>
                <th>镜像</th>
                <th>状态</th>
                <th>端口映射</th>
                <th>安全操作</th>
              </tr>
            </thead>
            <tbody>
              {#each dockerContainers as container (container.id)}
                <tr>
                  <td class="font-bold">{container.name}</td>
                  <td class="mono">{container.image}</td>
                  <td><span class="status-indicator-tag active">{container.status}</span></td>
                  <td class="mono text-muted">{container.ports}</td>
                  <td>
                    <div class="row-actions">
                      <button
                        class="action-link"
                        disabled={!isDockerSnapshotOwned() || (showDockerLogs && dockerLogsLoading && dockerLogsContainerId === container.id)}
                        onclick={() => viewDockerLogs(container)}
                      >查看日志</button>
                      <button
                        class="action-link danger"
                        disabled={!isDockerSnapshotOwned() || isContainerRestartPending(container.id)}
                        onclick={() => handleRestartContainer(container)}
                      >{isContainerRestartPending(container.id) ? '正在准备提案...' : '安全重启'}</button>
                    </div>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </div>

  {:else if activeToolTab === 'snippets'}
    <!-- Command Snippets Tab -->
    <div class="tab-inner-container">
      <div class="tool-subhead">
        <span class="title">常用运维与诊断命令片段</span>
        <span class="subhead-meta">只读片段填入终端由你自行确认；受控片段经原生安全审查后执行</span>
      </div>

      <div class="snippet-search-row">
        <label for="snippet-search-input" class="snippet-search-label">搜索命令片段</label>
        <div class="snippet-search-box">
          <input
            id="snippet-search-input"
            type="search"
            bind:this={snippetSearchInput}
            bind:value={snippetSearch}
            placeholder="搜索命令片段..."
            aria-label="搜索命令片段"
            data-testid="snippet-search-input"
          />
          <button
            type="button"
            class="btn-snippet-clear"
            onclick={clearSnippetSearch}
            title="清空命令片段搜索"
            aria-label="清空命令片段搜索"
            data-testid="snippet-search-clear"
          >
            清空
          </button>
        </div>
        <span
          class="snippet-search-count"
          data-testid="snippet-search-count"
          aria-live="polite"
          aria-atomic="true"
        >
          {filteredSnippets.length} / {snippets.length}
        </span>
      </div>

      {#if snippetError}
        <div class="tool-status-box error" role="alert" data-testid="snippet-error">{snippetError}</div>
      {/if}

      {#if filteredSnippets.length === 0}
        <div class="tool-status-box empty" role="status" data-testid="snippet-empty-status">未找到匹配的命令片段</div>
      {:else}
        <div class="snippets-grid">
          {#each filteredSnippets as snip (snip.id)}
            <div class="snippet-card">
              <div class="snippet-card-head">
                <span class="snip-title">{snip.title}</span>
                <span class="badge-type">{snip.category}</span>
              </div>
              <code class="snippet-code">{snip.command}</code>
              <div class="snippet-card-actions">
                {#if snip.capability}
                  <button
                    class="btn-snip-action review"
                    disabled={!isSnippetReviewReady || isSnippetProposalPending(snip.id)}
                    title={isSnippetProposalPending(snip.id)
                      ? '正在准备操作提案...'
                      : !isSnippetReviewReady
                        ? (getSnippetNotReadyReason() ?? '需要已连接的会话才能发起受控操作')
                        : '经原生安全审查后执行'}
                    onclick={() => reviewSnippet(snip)}
                    data-testid={`snippet-review-${snip.id}`}
                  >
                    {isSnippetProposalPending(snip.id) ? '正在准备提案...' : '🛡️ 安全审查执行'}
                  </button>
                {:else}
                  <button
                    class="btn-snip-action execute"
                    disabled={!activeHostId}
                    onclick={() => prefillSnippet(snip.command)}
                  >
                    填入终端
                  </button>
                {/if}
                <button
                  class="btn-snip-copy"
                  onclick={() => navigator.clipboard?.writeText(snip.command)}
                  title="复制命令"
                >
                  复制
                </button>
              </div>
            </div>
          {/each}
        </div>
      {/if}
    </div>

  {:else if activeToolTab === 'tasks'}
    <!-- Scheduled Tasks Tab -->
    <div class="tab-inner-container">
      <div class="tool-subhead">
        <span class="title">Crontab 定时任务</span>
        <div class="subhead-actions">
          <span class="subhead-meta">当前用户 · 只读</span>
          <button class="btn-refresh-mini" onclick={reloadCronTasks}>刷新</button>
        </div>
      </div>

      {#if cronLoading}
        <div class="tool-status-box loading">正在读取当前用户的 crontab…</div>
      {:else if cronError}
        <div class="tool-status-box error" role="alert">读取 crontab 失败：{cronError}</div>
      {:else if cronTasks.length === 0}
        <div class="tool-status-box empty">当前用户没有 crontab 任务。</div>
      {:else}
        <div class="table-scroll-wrap">
          <table class="data-table">
            <thead><tr><th>调度表达式</th><th>执行命令</th><th>来源</th></tr></thead>
            <tbody>
              {#each cronTasks as task, index (`${task.schedule}-${index}`)}
                <tr><td class="mono font-bold">{task.schedule}</td><td class="mono command-col">{task.command}</td><td>{task.source}</td></tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </div>
  {/if}

  {#if editorTarget}
    {@const owner = editorTarget}
    {#key owner}
      <SftpTextEditor hostId={owner.hostId} hostLabel={owner.hostName}
        sessionId={activeHostId === owner.hostId && activeSessionId ? activeSessionId : owner.sessionId} path={owner.path}
        ownerActive={activeHostId === owner.hostId && Boolean(activeSessionId)
          && (activeSessionStatus === undefined || activeSessionStatus === 'connected')}
        currentGeneration={activeHostId === owner.hostId ? activeSessionGeneration : undefined}
        onReview={onReviewCommand}
        onClose={() => { if (editorTarget === owner) editorTarget = null; }}
        onSaved={(saved) => {
          if (editorTarget === owner && activeSessionId === saved.sessionId && activeHostId === saved.hostId && confirmedPath
            && (activeSessionGeneration === undefined || activeSessionGeneration === saved.generation)
            && confirmedPath === (owner.path.slice(0, owner.path.lastIndexOf('/')) || '/') && sftpReady) {
            void reloadSftp(saved.sessionId, confirmedPath);
          }
        }}
        onReleaseError={(released) => {
          if (editorTarget === owner && activeHostId === released.hostId && activeSessionId === released.sessionId
            && (activeSessionGeneration === undefined || activeSessionGeneration === released.generation)) {
            sftpNotice = '文本版本释放失败，将在有效期结束后自动失效';
          }
        }} />
    {/key}
  {/if}

  {#if previewFileName}
    <div class="file-preview-overlay" role="presentation">
      <button type="button" class="file-preview-backdrop" onclick={closePreview} aria-label="关闭文件预览" tabindex="-1"></button>
      <div class="file-preview-panel" role="dialog" aria-modal="true" aria-labelledby="file-preview-title" tabindex="-1">
        <header>
          <div>
            <h3 id="file-preview-title">{previewFileName}</h3>
            <span>{previewDirPath || currentPath} · 只读预览 · 最多 8 KB</span>
          </div>
          <div class="preview-header-actions">
            <button class="inline-btn" onclick={openFullText} disabled={!isActionTargetValid}>完整文本</button>
            <button class="close-btn" onclick={closePreview} aria-label="关闭文件预览">×</button>
          </div>
        </header>
        {#if previewLoading}
          <div class="preview-state">正在安全读取远端文件…</div>
        {:else if previewError}
          <div class="preview-state error">读取失败：{previewError}</div>
        {:else if previewBinaryReason}
          <div class="preview-state error" data-testid="preview-binary">
            {previewBinaryReason}
          </div>
        {:else}
          {#if previewTruncated}
            <div class="preview-state notice" data-testid="preview-truncated">
              文件较大，仅显示前 8 KB 内容
            </div>
          {/if}
          <pre><code>{previewContent}</code></pre>
        {/if}
      </div>
    </div>
  {/if}

  {#if showDockerLogs}
    <div class="docker-logs-overlay" role="presentation">
      <button
        type="button"
        class="docker-logs-backdrop"
        onclick={closeDockerLogs}
        aria-label="关闭日志查看"
        tabindex="-1"
      ></button>
      <div
        class="docker-logs-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="docker-logs-title"
        tabindex="-1"
      >
        <header class="docker-logs-header">
          <div class="header-info">
            <h3 id="docker-logs-title">容器日志: {dockerLogsContainerName}</h3>
            <span class="mono text-muted container-id-badge">{dockerLogsContainerId}</span>
          </div>
          <button class="close-btn" onclick={closeDockerLogs} aria-label="关闭日志">
            ✕
          </button>
        </header>
        <div class="docker-logs-body">
          {#if dockerLogsLoading}
            <div class="logs-status-box loading">正在读取容器日志...</div>
          {:else if dockerLogsError}
            <div class="logs-status-box error" role="alert">获取日志失败: {dockerLogsError}</div>
          {:else if !dockerLogsContent || dockerLogsContent.trim() === ''}
            <div class="logs-status-box empty">容器暂无日志输出</div>
          {:else}
            <pre class="docker-logs-pre"><code>{dockerLogsContent}</code></pre>
          {/if}
        </div>
      </div>
    </div>
  {/if}
</div>

<style>
  .sftp-panel {
    height: 250px;
    background: var(--bg-panel);
    display: flex;
    flex-direction: column;
    flex-shrink: 0;
    min-height: 0;
    border-top: 1px solid var(--border-subtle);
    position: relative;
  }

  .tool-tab-bar {
    height: 32px;
    min-height: 32px;
    display: flex;
    align-items: center;
    gap: 4px;
    padding: 0 10px;
    background: var(--bg-sidebar);
    border-bottom: 1px solid var(--border-subtle);
    position: relative;
    z-index: 25;
  }

  .tool-tab {
    padding: 3px 10px;
    font-size: 11px;
    color: var(--text-muted);
    border-radius: var(--radius-sm);
    cursor: pointer;
    background: transparent;
    border: none;
    transition: color 0.15s ease, background 0.15s ease;
  }

  .tool-tab:hover {
    color: var(--text-secondary);
  }

  .tool-tab.active {
    background: var(--bg-panel);
    color: var(--text-primary);
    font-weight: 500;
  }

  .active-tool-name {
    padding-left: 2px;
    color: var(--text-primary);
    font-size: 11px;
    font-weight: 600;
  }

  .tools-menu-wrap {
    margin-left: auto;
    position: relative;
    z-index: 50;
  }

  .tools-menu-trigger {
    padding: 3px 9px;
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    color: var(--text-secondary);
    font-size: 11px;
    background: transparent;
    cursor: pointer;
    transition: color 0.15s ease, border-color 0.15s ease, background 0.15s ease;
  }

  .tools-menu-trigger:hover,
  .tools-menu-trigger.active {
    color: var(--accent-teal);
    border-color: rgba(45, 212, 191, 0.45);
    background: rgba(45, 212, 191, 0.06);
  }

  .collapse-tool-btn {
    width: 22px;
    height: 22px;
    display: grid;
    place-items: center;
    border-radius: var(--radius-sm);
    color: var(--text-muted);
    background: transparent;
    border: none;
    cursor: pointer;
  }

  .collapse-tool-btn:hover {
    color: var(--accent-teal);
    background: var(--bg-surface-hover);
  }

  .advanced-tool-tabs {
    display: none;
    position: absolute;
    right: 0;
    top: calc(100% + 4px);
    min-width: 180px;
    padding: 6px;
    background: var(--bg-surface-elevated);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-md);
    box-shadow: 0 14px 30px rgba(0, 0, 0, 0.45);
    z-index: 100;
  }

  .advanced-tool-tabs.open {
    display: grid;
    gap: 2px;
  }

  .advanced-tool-tabs .tool-tab {
    display: flex;
    align-items: center;
    justify-content: space-between;
    width: 100%;
    padding: 7px 9px;
    text-align: left;
  }

  .sftp-toolbar {
    min-height: 34px;
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 4px 10px;
    border-bottom: 1px solid var(--border-subtle);
    background: var(--bg-panel);
    flex-wrap: wrap;
    position: relative;
    z-index: 15;
  }

  .nav-controls, .action-controls {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }

  .nav-btn {
    width: 24px;
    height: 24px;
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--text-secondary);
    background: transparent;
    border: 1px solid transparent;
    border-radius: var(--radius-sm);
    cursor: pointer;
    transition: background 0.15s ease, color 0.15s ease;
  }

  .nav-btn:hover:not(:disabled) {
    background: var(--bg-surface-hover);
    color: var(--text-primary);
    border-color: var(--border-default);
  }

  .nav-btn:disabled {
    opacity: 0.4;
    cursor: not-allowed;
  }

  .path-bar {
    flex: 1 1 180px;
    min-width: 120px;
  }

  .path-bar input {
    width: 100%;
    height: 24px;
    padding: 0 8px;
    background: var(--bg-input);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-sm);
    font-family: var(--font-mono);
    font-size: 11px;
    color: var(--text-primary);
    outline: none;
    transition: border-color 0.15s ease;
  }

  .path-bar input:focus {
    border-color: var(--border-focus);
    box-shadow: 0 0 0 1px var(--border-focus);
  }

  .sftp-action-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 3px 8px;
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-sm);
    font-size: 11px;
    color: var(--text-secondary);
    cursor: pointer;
    transition: background 0.15s ease, color 0.15s ease, border-color 0.15s ease;
  }

  .sftp-action-btn:hover:not(:disabled) {
    background: var(--bg-surface-hover);
    color: var(--text-primary);
    border-color: var(--border-strong);
  }

  .sftp-action-btn:disabled {
    opacity: 0.4;
    cursor: not-allowed;
  }

  .sftp-secondary-details {
    position: relative;
    display: inline-block;
  }

  .sftp-secondary-summary {
    list-style: none;
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 3px 8px;
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-sm);
    font-size: 11px;
    color: var(--text-secondary);
    cursor: pointer;
    user-select: none;
  }

  .sftp-secondary-summary::-webkit-details-marker {
    display: none;
  }

  .sftp-secondary-summary:hover {
    background: var(--bg-surface-hover);
    color: var(--text-primary);
  }

  .sftp-secondary-summary:focus-visible {
    outline: 2px solid var(--border-focus);
    outline-offset: 1px;
  }

  .sftp-secondary-menu {
    position: absolute;
    right: 0;
    top: calc(100% + 4px);
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 6px;
    background: var(--bg-surface-elevated);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-md);
    box-shadow: 0 8px 24px rgba(0, 0, 0, 0.4);
    z-index: 50;
    min-width: 110px;
  }

  .sftp-secondary-menu .sftp-action-btn {
    width: 100%;
    justify-content: flex-start;
    padding: 4px 8px;
    white-space: nowrap;
  }

  .sftp-secondary-menu .sftp-action-btn span {
    display: inline;
  }

  .sftp-body {
    flex: 1 1 0;
    min-height: 0;
    display: flex;
    flex-direction: column;
    overflow-y: auto;
    position: relative;
  }

  .sftp-body .tool-status-box {
    padding: 6px 12px;
    font-size: 11px;
    flex-shrink: 0;
  }

  .sftp-table-wrap {
    flex: 1 1 54px;
    min-height: 48px;
    overflow-y: auto;
  }

  .selection-bar {
    display: flex;
    flex-shrink: 0;
    align-items: center;
    flex-wrap: wrap;
    gap: 4px 10px;
    padding: 5px 12px;
    background: var(--accent-teal-soft);
    border-bottom: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    font-size: 11px;
  }

  .selection-bar strong {
    color: var(--text-primary);
    font-weight: 500;
    font-variant-numeric: tabular-nums;
  }

  .selection-name {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .copy-paths { margin-left: auto; }

  .file-check {
    flex: 0 0 13px;
    width: 13px;
    height: 13px;
    margin: 0;
    accent-color: var(--accent-teal);
  }

  .file-check:enabled { cursor: pointer; }
  .file-check:focus-visible { outline: 2px solid var(--border-focus); outline-offset: 2px; }

  .tool-status-box.warning {
    color: var(--status-amber);
    background: rgba(245, 158, 11, 0.08);
    border-color: rgba(245, 158, 11, 0.22);
  }

  .tool-status-box.notice {
    color: var(--text-secondary);
    background: rgba(100, 116, 139, 0.08);
  }

  .file-preview-overlay {
    position: fixed;
    inset: 0;
    z-index: 1300;
    display: flex;
    align-items: stretch;
    justify-content: flex-end;
  }

  .preview-header-actions { display: flex; align-items: center; gap: 12px; flex-shrink: 0; }

  .file-preview-backdrop {
    position: absolute;
    inset: 0;
    background: rgba(1, 5, 11, 0.64);
  }

  .file-preview-panel {
    position: relative;
    width: min(660px, 60vw);
    margin: 42px 0 0;
    background: var(--bg-panel);
    border-left: 1px solid var(--border-strong);
    box-shadow: -20px 0 48px rgba(0, 0, 0, 0.45);
    display: flex;
    flex-direction: column;
  }

  .file-preview-panel header {
    min-height: 58px;
    padding: 10px 14px;
    border-bottom: 1px solid var(--border-subtle);
    display: flex;
    align-items: center;
    justify-content: space-between;
  }

  .file-preview-panel h3 {
    margin: 0 0 3px;
    font-size: 13px;
  }

  .file-preview-panel header span {
    color: var(--text-muted);
    font-size: 10px;
  }

  .file-preview-panel pre {
    flex: 1;
    overflow: auto;
    margin: 0;
    padding: 16px;
    background: #090d13;
    color: var(--text-secondary);
    font: 11px/1.6 var(--font-mono);
    white-space: pre-wrap;
  }

  .preview-state {
    margin: 16px;
    padding: 12px;
    color: var(--text-secondary);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
  }

  .preview-state.error {
    color: var(--status-red);
  }

  .preview-state.notice {
    color: var(--text-secondary);
    font-style: italic;
    margin-bottom: 0;
  }

  .sftp-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 11px;
  }

  .sftp-table th {
    text-align: left;
    padding: 5px 12px;
    color: var(--text-muted);
    font-weight: 500;
    border-bottom: 1px solid var(--border-subtle);
    background: var(--bg-panel);
    position: sticky;
    top: 0;
    z-index: 5;
  }

  .sftp-table td {
    padding: 5px 12px;
    border-bottom: 1px solid rgba(255, 255, 255, 0.03);
    color: var(--text-secondary);
  }

  .sftp-table tr:hover {
    background: var(--bg-surface-hover);
  }

  .sftp-table tr.selected {
    background: var(--accent-teal-soft);
    border-left: 2px solid var(--accent-teal);
  }

  .sftp-table tr.selected td {
    color: var(--text-primary);
  }

  .name-cell {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }

  .file-icon.folder {
    color: #60a5fa;
  }

  .file-icon.file {
    color: var(--text-muted);
  }

  .file-link {
    color: var(--text-muted);
    font-size: 10px;
    white-space: nowrap;
  }

  .file-name {
    font-family: var(--font-mono);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    max-width: 380px;
  }

  .row-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    margin-left: auto;
    opacity: 0.6;
    transition: opacity 0.12s ease;
  }

  .sftp-table tr:hover .row-actions,
  .sftp-table tr.selected .row-actions,
  .sftp-table tr:focus-within .row-actions {
    opacity: 1;
  }

  .inline-btn {
    font-size: 10px;
    padding: 1px 6px;
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-sm);
    color: var(--text-secondary);
    cursor: pointer;
  }

  .inline-btn:hover:not(:disabled) {
    background: var(--bg-surface-hover);
    color: var(--text-primary);
  }

  .inline-btn:disabled {
    opacity: 0.4;
    cursor: not-allowed;
  }

  .inline-btn:focus-visible {
    outline: 2px solid var(--border-focus);
    outline-offset: 1px;
  }

  .inline-btn.danger {
    color: var(--status-danger);
    border-color: rgba(239, 68, 68, 0.3);
  }

  .inline-btn.danger:hover:not(:disabled) {
    background: rgba(239, 68, 68, 0.15);
    color: #f87171;
  }

  @media (max-width: 1150px) {
    .action-controls > .sftp-action-btn span { display: none; }
    .action-controls > .sftp-action-btn { padding: 4px 6px; }
    .sftp-secondary-menu .sftp-action-btn span { display: inline !important; }
    .col-perm, .col-date { display: none; }
    .file-name { max-width: 200px; }
  }

  .col-size, .col-perm, .col-date {
    color: var(--text-muted);
    font-family: var(--font-mono);
  }

  .transfer-strip {
    flex: 0 1 auto;
    max-height: 96px;
    min-height: 26px;
    overflow-y: auto;
    background: var(--bg-app);
    border-top: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    padding: 3px 10px;
    font-size: 11px;
    gap: 3px;
  }

  .transfer-strip:not([open]) {
    max-height: 28px;
    padding: 2px 10px;
  }

  .transfer-header {
    color: var(--text-secondary);
    font-weight: 500;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 2px 0;
    cursor: pointer;
    user-select: none;
    list-style: none;
  }

  .transfer-header::-webkit-details-marker {
    display: none;
  }

  .transfer-header-title {
    font-size: 11px;
    color: var(--text-muted);
  }

  .transfer-clear {
    font-size: 10px;
    color: var(--text-muted);
    background: transparent;
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    cursor: pointer;
    padding: 1px 6px;
  }

  .transfer-clear:hover {
    color: var(--text-primary);
    border-color: var(--border-default);
    background: var(--bg-surface-hover);
  }

  .transfer-items-list {
    display: flex;
    flex-direction: column;
    gap: 4px;
    overflow-y: auto;
    min-height: 0;
    flex: 1 1 auto;
  }

  .transfer-item {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 2px 6px;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
  }

  .transfer-filename {
    font-family: var(--font-mono);
    color: var(--text-primary);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    max-width: 200px;
  }

  .progress-bar-bg {
    width: 120px;
    height: 5px;
    background: var(--bg-surface-elevated);
    border-radius: 3px;
    overflow: hidden;
    flex-shrink: 0;
  }

  .progress-bar-fill {
    height: 100%;
    background: var(--accent-teal);
    border-radius: 3px;
  }

  .progress-bar-fill.transfer-failed {
    background: var(--status-danger);
  }

  .progress-bar-fill.transfer-cancelled {
    background: var(--text-muted);
  }

  .transfer-percent {
    font-family: var(--font-mono);
    color: var(--accent-teal);
    font-size: 11px;
    flex-shrink: 0;
  }

  .transfer-percent.transfer-error {
    color: var(--status-danger);
  }

  .transfer-percent.transfer-cancelled {
    color: var(--text-muted);
  }

  .transfer-percent.transfer-done {
    color: var(--accent-teal);
  }

  .transfer-fail-reason {
    font-size: 10px;
    color: var(--status-danger);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    max-width: 160px;
  }

  .transfer-speed {
    color: var(--text-muted);
    font-family: var(--font-mono);
    font-size: 10px;
    flex-shrink: 0;
  }

  .transfer-action {
    width: 20px;
    height: 20px;
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--text-muted);
    background: transparent;
    border: none;
    border-radius: var(--radius-sm);
    cursor: pointer;
    margin-left: auto;
  }

  .transfer-action:hover {
    color: var(--text-primary);
    background: var(--bg-surface-hover);
  }

  /* Inner tool container for other tabs */
  .tab-inner-container {
    flex: 1;
    display: flex;
    flex-direction: column;
    overflow: hidden;
    padding: 8px 12px;
    gap: 8px;
  }

  .tool-subhead {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }

  .tool-subhead .title {
    font-size: 12px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .subhead-meta {
    font-size: 11px;
    color: var(--text-muted);
  }

  .btn-sub-action {
    font-size: 11px;
    padding: 3px 8px;
    background: var(--accent-teal-soft);
    color: var(--accent-teal);
    border: 1px solid rgba(20, 184, 166, 0.3);
    border-radius: var(--radius-sm);
  }

  .btn-sub-action:hover {
    background: rgba(20, 184, 166, 0.25);
  }

  .add-port-form {
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    padding: 8px;
    border-radius: var(--radius-sm);
  }

  .form-row {
    display: flex;
    align-items: center;
    gap: 10px;
    font-size: 11px;
  }

  .form-row label {
    display: flex;
    align-items: center;
    gap: 6px;
    color: var(--text-secondary);
  }

  .form-row input {
    padding: 2px 6px;
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    color: var(--text-primary);
    font-size: 11px;
  }

  .btn-confirm-mini {
    padding: 3px 10px;
    background: var(--accent-teal);
    color: #fff;
    border-radius: var(--radius-sm);
    font-size: 11px;
    font-weight: 500;
  }

  .table-scroll-wrap {
    flex: 1;
    overflow-y: auto;
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
  }

  .data-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 11px;
  }

  .data-table th {
    text-align: left;
    padding: 5px 10px;
    background: var(--bg-surface);
    color: var(--text-muted);
    font-weight: 500;
    border-bottom: 1px solid var(--border-subtle);
  }

  .data-table td {
    padding: 5px 10px;
    border-bottom: 1px solid rgba(255, 255, 255, 0.02);
    color: var(--text-secondary);
  }

  .data-table tr:hover {
    background: var(--bg-surface-hover);
  }

  .mono {
    font-family: var(--font-mono);
  }

  .font-bold {
    font-weight: 600;
  }

  .badge-type {
    font-size: 10px;
    padding: 1px 5px;
    background: var(--bg-surface-elevated);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    color: var(--text-muted);
  }

  .status-indicator-tag {
    font-size: 10px;
    padding: 1px 6px;
    border-radius: 10px;
    background: rgba(107, 114, 128, 0.2);
    color: #9ca3af;
  }

  .status-indicator-tag.active {
    background: rgba(16, 185, 129, 0.15);
    color: #34d399;
  }

  .action-link {
    font-size: 11px;
    color: var(--accent-teal);
    background: none;
    border: none;
    cursor: pointer;
    padding: 0;
  }

  .action-link.danger {
    color: #ef4444;
  }

  .action-link:hover {
    text-decoration: underline;
  }

  .search-box-mini input {
    padding: 3px 8px;
    width: 260px;
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    color: var(--text-primary);
    font-size: 11px;
  }

  .command-col {
    max-width: 320px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  /* Snippets search toolbar */
  .snippet-search-row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 8px;
    min-width: 0;
  }

  .snippet-search-label {
    font-size: 11px;
    color: var(--text-secondary);
    white-space: nowrap;
  }

  .snippet-search-box {
    display: flex;
    align-items: center;
    gap: 4px;
    flex: 1;
    min-width: 140px;
  }

  .snippet-search-box input {
    flex: 1;
    min-width: 0;
    width: auto;
    padding: 3px 8px;
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    color: var(--text-primary);
    font-size: 11px;
  }

  .snippet-search-box input:focus {
    outline: none;
    border-color: var(--border-focus);
  }

  .btn-snippet-clear {
    font-size: 10px;
    padding: 2px 6px;
    background: var(--bg-surface-elevated);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    color: var(--text-muted);
    cursor: pointer;
    white-space: nowrap;
    flex-shrink: 0;
  }

  .btn-snippet-clear:hover {
    color: var(--text-primary);
    background: var(--bg-surface-hover);
  }

  .snippet-search-count {
    font-size: 11px;
    color: var(--text-muted);
    font-family: var(--font-mono);
    white-space: nowrap;
    flex-shrink: 0;
  }

  /* Snippets grid */
  .snippets-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(240px, 1fr));
    gap: 8px;
    overflow-y: auto;
    flex: 1;
  }

  .snippet-card {
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    padding: 8px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .snippet-card-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }

  .snip-title {
    font-size: 11px;
    font-weight: 500;
    color: var(--text-primary);
  }

  .snippet-code {
    font-family: var(--font-mono);
    font-size: 10px;
    background: var(--bg-app);
    padding: 4px 6px;
    border-radius: var(--radius-sm);
    color: #67e8f9;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .snippet-card-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    margin-top: 2px;
  }

  .btn-snip-action {
    font-size: 10px;
    padding: 2px 6px;
    border-radius: var(--radius-sm);
    cursor: pointer;
  }

  .btn-snip-action:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .btn-snip-action.execute {
    background: var(--accent-teal-soft);
    color: var(--accent-teal);
    border: 1px solid rgba(20, 184, 166, 0.3);
  }

  .btn-snip-action.review {
    background: rgba(239, 68, 68, 0.15);
    color: #f87171;
    border: 1px solid rgba(239, 68, 68, 0.3);
  }

  .btn-snip-copy {
    font-size: 10px;
    padding: 2px 6px;
    background: var(--bg-surface-elevated);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    color: var(--text-muted);
    cursor: pointer;
  }

  .btn-snip-copy:hover {
    color: var(--text-primary);
  }

  .subhead-actions {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .btn-refresh-mini {
    font-size: 10px;
    padding: 2px 6px;
    background: var(--bg-surface-elevated);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    color: var(--text-muted);
    cursor: pointer;
  }

  .btn-refresh-mini:hover {
    color: var(--text-primary);
    background: var(--bg-hover);
  }

  .tool-status-box {
    padding: 16px;
    text-align: center;
    font-size: 12px;
    color: var(--text-muted);
  }

  .tool-status-box.loading {
    color: var(--accent-teal);
  }

  .tool-status-box.error {
    color: #f87171;
  }

  .tool-status-box.empty {
    color: var(--text-muted);
  }

  /* Docker Logs Modal */
  .docker-logs-overlay {
    position: fixed;
    inset: 0;
    z-index: 1000;
    display: flex;
    align-items: center;
    justify-content: center;
    background: rgba(0, 0, 0, 0.5);
  }

  .docker-logs-backdrop {
    position: absolute;
    inset: 0;
    background: transparent;
    border: none;
    cursor: default;
    width: 100%;
    height: 100%;
  }

  .docker-logs-modal {
    position: relative;
    z-index: 1;
    width: 90%;
    max-width: 720px;
    max-height: 80vh;
    background: var(--bg-panel);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    box-shadow: 0 16px 32px rgba(0, 0, 0, 0.4);
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .docker-logs-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 10px 14px;
    border-bottom: 1px solid var(--border-subtle);
    background: var(--bg-sidebar);
  }

  .docker-logs-header .header-info {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .docker-logs-header h3 {
    margin: 0;
    font-size: 13px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .container-id-badge {
    font-size: 11px;
    background: var(--bg-surface-elevated);
    padding: 1px 5px;
    border-radius: var(--radius-sm);
  }

  .docker-logs-header .close-btn {
    background: transparent;
    border: none;
    color: var(--text-muted);
    font-size: 14px;
    cursor: pointer;
    padding: 2px 6px;
    border-radius: var(--radius-sm);
  }

  .docker-logs-header .close-btn:hover {
    color: var(--text-primary);
    background: var(--bg-hover);
  }

  .docker-logs-body {
    flex: 1;
    padding: 12px;
    overflow-y: auto;
    background: var(--bg-surface);
    min-height: 180px;
    max-height: 60vh;
  }

  .docker-logs-pre {
    margin: 0;
    padding: 8px;
    background: #0d1117;
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    font-family: var(--font-mono, monospace);
    font-size: 11px;
    line-height: 1.45;
    color: #c9d1d9;
    white-space: pre-wrap;
    word-break: break-all;
  }

  .logs-status-box {
    padding: 24px;
    text-align: center;
    font-size: 12px;
  }

  .logs-status-box.loading {
    color: var(--accent-teal);
  }

  .logs-status-box.error {
    color: #f87171;
  }

  .logs-status-box.empty {
    color: var(--text-muted);
  }
</style>
