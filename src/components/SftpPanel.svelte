<script lang="ts">
  import { onMount, onDestroy } from 'svelte';
  import type { SftpFileItem, TransferQueueItem, PortForwardRule, HostProcessItem, DockerContainerItem, CronTaskItem, SessionStatus } from '../types/workspace';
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
    }) => void;
    activeHostId?: string;
    activeSessionId?: string;
    activeSessionStatus?: SessionStatus;
    onCollapse?: () => void;
  }

  let {
    files,
    transfers,
    onPrefillCommand,
    onReviewCommand,
    activeHostId,
    activeSessionId,
    activeSessionStatus,
    onCollapse,
  }: Props = $props();

  let activeToolTab = $state<'sftp' | 'ports' | 'processes' | 'docker' | 'snippets' | 'tasks'>('sftp');
  let showToolsMenu = $state(false);
  /**
   * Current remote directory.
   *
   * Empty until the server tells us where the user's home is. A hardcoded default
   * would make a healthy connection look broken on any host that does not happen
   * to have that exact path.
   */
  let currentPath = $state('');
  /** No file is selected until the user selects one. */
  let selectedFile = $state<string | null>(null);
  let sftpFiles = $state<SftpFileItem[]>([]);
  let sftpLoading = $state(false);
  let sftpError = $state<string | null>(null);
  let sftpNotice = $state<string | null>(null);
  let sftpRequestId = 0;
  const sftpReady = $derived(
    Boolean(activeSessionId) &&
      (activeSessionStatus === undefined || activeSessionStatus === 'connected')
  );
  let firstTransfer = $derived(transfers[0]);
  let selectedEntry = $derived(sftpFiles.find((file) => file.name === selectedFile) ?? null);

  // ---------------------------------------------------------------------------
  // Transfer queue (driven by real native progress events)
  // ---------------------------------------------------------------------------

  /** Transfers observed for the current session, newest first. */
  let liveTransfers = $state<SftpTransferProgressEvent[]>([]);
  let unlistenTransferProgress: (() => void) | null = null;
  /** Session id the queue belongs to, so a switch clears stale rows. */
  let transferQueueSessionId: string | null = null;

  /** Maximum rows kept, so a long transfer history cannot grow without bound. */
  const MAX_TRANSFER_ROWS = 50;

  function applyTransferProgress(event: SftpTransferProgressEvent) {
    // Ignore anything not belonging to the session on screen. Without this check a
    // transfer from a previous connection would keep animating after a reconnect.
    if (activeSessionId && event.sessionId && event.sessionId !== activeSessionId) {
      return;
    }

    const existingIndex = liveTransfers.findIndex((t) => t.transferId === event.transferId);
    if (existingIndex >= 0) {
      const existing = liveTransfers[existingIndex]!;
      // A superseded generation must not overwrite the current row.
      if (event.generation < existing.generation) return;
      const next = [...liveTransfers];
      next[existingIndex] = event;
      liveTransfers = next;
      return;
    }

    liveTransfers = [event, ...liveTransfers].slice(0, MAX_TRANSFER_ROWS);
  }

  function clearFinishedTransfers() {
    liveTransfers = liveTransfers.filter((t) => t.status === 'in_progress');
  }

  /** Requests cancellation of an in-flight transfer. */
  async function handleCancelTransfer(transferId: string) {
    if (!activeSessionId) return;
    try {
      await cancelSftpTransfer(activeSessionId, transferId);
    } catch (err) {
      sftpError = err instanceof Error ? err.message : String(err);
    }
  }

  onMount(async () => {
    try {
      unlistenTransferProgress = await listenSftpTransferProgress(applyTransferProgress);
    } catch {
      // Event subsystem unavailable; the queue simply stays empty.
    }
  });

  onDestroy(() => {
    if (unlistenTransferProgress) {
      unlistenTransferProgress();
      unlistenTransferProgress = null;
    }
  });

  // A new session owns a new queue.
  $effect(() => {
    const sessionId = activeSessionId ?? null;
    if (sessionId !== transferQueueSessionId) {
      transferQueueSessionId = sessionId;
      liveTransfers = [];
    }
  });

  /**
   * Resolves the remote home directory once per connected session.
   *
   * Runs before the first listing so the browser opens a path that exists.
   */
  $effect(() => {
    const sessionId = activeSessionId;
    const status = activeSessionStatus;
    if (!sessionId) {
      currentPath = '';
      return;
    }
    if (status !== undefined && status !== 'connected') {
      // Do not keep showing the previous host's directory while connecting.
      currentPath = '';
      return;
    }

    let cancelled = false;
    void (async () => {
      try {
        const home = await resolveSftpHome(sessionId);
        if (!cancelled) currentPath = home;
      } catch {
        // Leave the path empty; the listing effect reports the real error.
      }
    })();

    return () => {
      cancelled = true;
    };
  });

  // Port Forwarding state
  let portForwards = $state<PortForwardRule[]>([]);
  let showAddPort = $state(false);
  let portError = $state<string | null>(null);
  let newLocalPort = $state(8081);
  let newRemoteTarget = $state('127.0.0.1:3000');
  let newPortDesc = $state('API 后端服务代理');

  // Processes state - truthful dynamic initialization (empty array by default)
  let processSearch = $state('');
  let processes = $state<HostProcessItem[]>([]);
  let processesLoading = $state(false);
  let processesError = $state<string | null>(null);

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
  ]);

  /** Surfaced when a snippet cannot be routed to a controlled operation. */
  let snippetError = $state<string | null>(null);

  // Docker containers state - truthful dynamic initialization (empty array by default)
  let dockerContainers = $state<DockerContainerItem[]>([]);
  let dockerLoading = $state(false);
  let dockerError = $state<string | null>(null);
  let cronTasks = $state<CronTaskItem[]>([]);
  let cronLoading = $state(false);
  let cronError = $state<string | null>(null);

  // Docker logs modal state
  let showDockerLogs = $state(false);
  let dockerLogsContainerId = $state<string | null>(null);
  let dockerLogsContainerName = $state<string | null>(null);
  let dockerLogsContent = $state('');
  let dockerLogsLoading = $state(false);
  let dockerLogsError = $state<string | null>(null);

  // In-panel text preview avoids leaking remote file contents through a global
  // browser alert and keeps the active host/path visible to the user.
  let previewFileName = $state<string | null>(null);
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
  async function reloadPorts() {
    portError = null;
    try {
      const list = await listPortForwards();
      portForwards = list ?? [];
    } catch (err) {
      portForwards = [];
      portError = err instanceof Error ? err.message : String(err);
    }
  }

  async function reloadProcesses() {
    if (!activeHostId || !activeSessionId) {
      processes = [];
      processesLoading = false;
      processesError = !activeSessionId
        ? '未选择活动会话，无法查询进程列表'
        : '未选择活动主机，无法查询进程列表';
      return;
    }
    processesLoading = true;
    processesError = null;
    try {
      const list = await listHostProcesses(activeHostId, activeSessionId);
      processes = list ?? [];
    } catch (e) {
      processesError = e instanceof Error ? e.message : String(e);
      processes = [];
    } finally {
      processesLoading = false;
    }
  }

  async function reloadDocker() {
    if (!activeHostId || !activeSessionId) {
      dockerContainers = [];
      dockerLoading = false;
      dockerError = !activeSessionId
        ? '未选择活动会话，无法查询容器列表'
        : '未选择活动主机，无法查询容器列表';
      return;
    }
    dockerLoading = true;
    dockerError = null;
    try {
      const list = await listDockerContainers(activeHostId, activeSessionId);
      dockerContainers = list ?? [];
    } catch (e) {
      dockerError = e instanceof Error ? e.message : String(e);
      dockerContainers = [];
    } finally {
      dockerLoading = false;
    }
  }

  async function reloadCronTasks() {
    if (!activeHostId || !activeSessionId) {
      cronTasks = [];
      cronLoading = false;
      cronError = '未选择活动会话，无法读取 crontab';
      return;
    }
    cronLoading = true;
    cronError = null;
    try {
      cronTasks = await listCronTasks(activeHostId, activeSessionId);
    } catch (err) {
      cronTasks = [];
      cronError = err instanceof Error ? err.message : String(err);
    } finally {
      cronLoading = false;
    }
  }

  async function reloadSftp(sessionId = activeSessionId, path = currentPath) {
    if (!sessionId) {
      sftpFiles = [];
      sftpError = '未选择活动会话，无法浏览远端文件';
      return;
    }
    if (activeSessionStatus !== undefined && activeSessionStatus !== 'connected') {
      sftpFiles = [];
      sftpLoading = false;
      sftpError = null;
      sftpNotice = activeSessionStatus === 'connecting'
        ? 'SSH 会话正在连接，连接成功后将自动读取目录'
        : 'SSH 会话尚未连接，文件管理将在重连后恢复';
      return;
    }
    const requestId = ++sftpRequestId;
    sftpLoading = true;
    sftpError = null;
    sftpNotice = null;
    try {
      const nextFiles = await listSftpFiles(sessionId, path);
      if (requestId !== sftpRequestId) return;
      sftpFiles = nextFiles;
      if (!sftpFiles.some((file) => file.name === selectedFile)) selectedFile = null;
    } catch (err) {
      if (requestId !== sftpRequestId) return;
      sftpFiles = [];
      sftpError = err instanceof Error ? err.message : String(err);
    } finally {
      if (requestId === sftpRequestId) sftpLoading = false;
    }
  }

  function remoteChildPath(name: string) {
    return currentPath === '/' ? `/${name}` : `${currentPath}/${name}`;
  }

  function openSftpReview(
    proposal: Awaited<ReturnType<typeof prepareSftpCreateFile>>,
    summary: string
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
      onSuccess: () => void reloadSftp(),
    });
  }

  async function handleUpload() {
    if (!activeSessionId) {
      sftpError = '未选择活动会话，无法上传';
      return;
    }
    sftpError = null;
    sftpNotice = null;
    try {
      const proposal = await prepareSftpUpload(activeSessionId, currentPath);
      openSftpReview(proposal, `上传文件到 ${currentPath}`);
    } catch (err) {
      sftpError = err instanceof Error ? err.message : String(err);
    }
  }

  async function handleDownload() {
    if (!activeSessionId || !selectedEntry || selectedEntry.isDirectory) {
      sftpError = '请选择一个文件后再下载';
      return;
    }
    sftpError = null;
    sftpNotice = null;
    try {
      await downloadSftpFile(activeSessionId, remoteChildPath(selectedEntry.name));
      sftpNotice = `已安全下载 ${selectedEntry.name}`;
    } catch (err) {
      sftpError = err instanceof Error ? err.message : String(err);
    }
  }

  async function handleCreate(isDirectory: boolean) {
    if (!activeSessionId) {
      sftpError = '未选择活动会话，无法新建';
      return;
    }
    const kind = isDirectory ? '目录' : '文件';
    const name = window.prompt(`请输入新${kind}名称`);
    if (name === null) return;
    if (!name || name !== name.trim() || name.includes('/') || name.includes('\\')) {
      sftpError = `${kind}名称无效，禁止首尾空白或路径分隔符`;
      return;
    }
    try {
      const path = remoteChildPath(name);
      const proposal = isDirectory
        ? await prepareSftpCreateDir(activeSessionId, path)
        : await prepareSftpCreateFile(activeSessionId, path);
      openSftpReview(proposal, `新建${kind} ${path}`);
    } catch (err) {
      sftpError = err instanceof Error ? err.message : String(err);
    }
  }

  async function handleRename(file: SftpFileItem) {
    if (!activeSessionId) return;
    const nextName = window.prompt('请输入新名称', file.name);
    if (nextName === null || nextName === file.name) return;
    if (!nextName || nextName !== nextName.trim() || nextName.includes('/') || nextName.includes('\\')) {
      sftpError = '新名称无效，禁止首尾空白或路径分隔符';
      return;
    }
    try {
      const proposal = await prepareSftpRename(
        activeSessionId,
        remoteChildPath(file.name),
        remoteChildPath(nextName)
      );
      openSftpReview(proposal, `重命名 ${file.name} 为 ${nextName}`);
    } catch (err) {
      sftpError = err instanceof Error ? err.message : String(err);
    }
  }

  async function handleDelete(file: SftpFileItem) {
    if (!activeSessionId) return;
    try {
      const proposal = await prepareSftpDelete(
        activeSessionId,
        remoteChildPath(file.name),
        file.isDirectory
      );
      openSftpReview(proposal, `删除${file.isDirectory ? '目录' : '文件'} ${file.name}`);
    } catch (err) {
      sftpError = err instanceof Error ? err.message : String(err);
    }
  }

  async function handlePreview(file: SftpFileItem) {
    if (!activeSessionId || file.isDirectory) return;
    previewFileName = file.name;
    previewContent = '';
    previewError = null;
    previewBinaryReason = null;
    previewTruncated = false;
    previewLoading = true;
    try {
      const raw = await readSftpFile(activeSessionId, remoteChildPath(file.name));
      const analysis = analyzePreviewContent(raw);
      previewBinaryReason = analysis.binaryReason;
      previewTruncated = analysis.truncated;
      previewContent = analysis.text;
    } catch (err) {
      previewError = err instanceof Error ? err.message : String(err);
    } finally {
      previewLoading = false;
    }
  }

  function closePreview() {
    previewFileName = null;
    previewContent = '';
    previewError = null;
    previewLoading = false;
  }

  $effect(() => {
    if (activeToolTab === 'processes') {
      reloadProcesses();
    } else if (activeToolTab === 'docker') {
      reloadDocker();
    } else if (activeToolTab === 'ports') {
      reloadPorts();
    } else if (activeToolTab === 'tasks') {
      reloadCronTasks();
    }
  });

  $effect(() => {
    const sessionId = activeSessionId;
    const sessionStatus = activeSessionStatus;
    const path = currentPath;
    if (activeToolTab !== 'sftp' || !sessionId) return;

    // Callers outside App may omit status (for example isolated demo/tests).
    // The real workspace always supplies it and must not query SFTP until the
    // underlying SSH transport is connected. Reading sessionStatus here also
    // makes a reconnect of the same session ID trigger a fresh directory load.
    if (sessionStatus !== undefined && sessionStatus !== 'connected') {
      sftpRequestId += 1;
      sftpFiles = [];
      sftpLoading = false;
      sftpError = null;
      sftpNotice = sessionStatus === 'connecting'
        ? 'SSH 会话正在连接，连接成功后将自动读取目录'
        : 'SSH 会话尚未连接，文件管理将在重连后恢复';
      return;
    }

    // Wait for the home directory to resolve. Listing "" would be a request for a
    // path that does not exist.
    if (!path) {
      sftpLoading = true;
      sftpError = null;
      sftpNotice = '正在解析远端主目录…';
      return;
    }

    void reloadSftp(sessionId, path);
  });

  $effect(() => {
    if (!activeSessionId) sftpFiles = [...files];
  });

  function handleTabChange(tab: typeof activeToolTab) {
    activeToolTab = tab;
    showToolsMenu = false;
    if (tab === 'ports') reloadPorts();
    if (tab === 'processes') reloadProcesses();
    if (tab === 'docker') reloadDocker();
    if (tab === 'tasks') reloadCronTasks();
  }

  async function handleAddPortForward(e: Event) {
    e.preventDefault();
    if (!newLocalPort || !newRemoteTarget) return;
    portError = null;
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
      // Without a live session the native side can only reserve the port, and the
      // status column will say so rather than claiming a tunnel.
      sessionId: activeSessionId ?? '',
    };
    try {
      const saved = await startPortForward(rule);
      portForwards = [...portForwards, saved];
      showAddPort = false;
      newPortDesc = '';
    } catch (err) {
      portError = err instanceof Error ? err.message : String(err);
    }
  }

  async function togglePortStatus(id: string) {
    const existing = portForwards.find((pf) => pf.id === id);
    if (!existing) return;
    portError = null;
    try {
      if (existing.status === 'active') {
        await pausePortForward(id);
        portForwards = portForwards.map((pf) => pf.id === id ? { ...pf, status: 'paused' } : pf);
      } else {
        await deletePortForward(id);
        const restarted = await startPortForward(existing);
        portForwards = portForwards.map((pf) => pf.id === id ? restarted : pf);
      }
    } catch (err) {
      portError = err instanceof Error ? err.message : String(err);
      await reloadPorts();
    }
  }

  async function removePortForward(id: string) {
    portError = null;
    try {
      await deletePortForward(id);
      portForwards = portForwards.filter((pf) => pf.id !== id);
    } catch (err) {
      portError = err instanceof Error ? err.message : String(err);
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
    snippetError = null;

    if (!activeHostId || !activeSessionId) {
      snippetError = '未处于已连接主机与会话中，无法发起操作审查';
      return;
    }
    if (!snip.capability) {
      snippetError = `片段「${snip.title}」没有对应的受控能力，请填入终端后自行确认执行`;
      return;
    }

    try {
      const evalRes = await evaluateOperationProposal({
        hostId: activeHostId,
        sessionId: activeSessionId,
        capabilityType: snip.capability.kind,
        target: snip.capability.serviceName,
        action: snip.capability.kind === 'service_control' ? snip.capability.action : undefined,
        summary: snip.title,
      });

      if (onReviewCommand) {
        onReviewCommand({
          hostId: evalRes.hostId,
          sessionId: evalRes.sessionId,
          proposalId: evalRes.proposalId,
          digest: evalRes.digest,
          // The authoritative command from the native side, not the display string.
          command: evalRes.command,
          summary: snip.title,
          risk: evalRes.riskLevel,
          capability: evalRes.capability,
        });
      }
    } catch (err) {
      snippetError = err instanceof Error ? err.message : String(err);
    }
  }

  async function handleKillProcess(proc: HostProcessItem) {
    if (!activeSessionId || !activeHostId) {
      processesError = '未处于已连接主机与会话中，无法发起终止进程操作';
      return;
    }
    try {
      const prop = await proposeKillProcess(activeHostId, activeSessionId, proc.pid, proc.command);
      if (onReviewCommand) {
        onReviewCommand({
          hostId: activeHostId,
          sessionId: activeSessionId,
          proposalId: prop.proposalId,
          digest: prop.digest,
          command: prop.command,
          summary: `终止进程 PID ${proc.pid} (${proc.command})`,
          risk: prop.riskLevel,
          capability: prop.capability,
          onSuccess: () => {
            reloadProcesses();
          },
        });
      }
    } catch (err) {
      processesError = err instanceof Error ? err.message : String(err);
    }
  }

  async function handleRestartContainer(container: DockerContainerItem) {
    if (!activeSessionId || !activeHostId) {
      dockerError = '未处于已连接主机与会话中，无法发起重启容器操作';
      return;
    }
    try {
      const prop = await proposeRestartContainer(activeHostId, activeSessionId, container.id);
      if (onReviewCommand) {
        onReviewCommand({
          hostId: activeHostId,
          sessionId: activeSessionId,
          proposalId: prop.proposalId,
          digest: prop.digest,
          command: prop.command,
          summary: `安全审查：重启容器 ${container.name} (${container.id})`,
          risk: prop.riskLevel,
          capability: prop.capability,
          onSuccess: () => {
            reloadDocker();
          },
        });
      }
    } catch (err) {
      dockerError = err instanceof Error ? err.message : String(err);
    }
  }

  async function viewDockerLogs(container: DockerContainerItem) {
    dockerLogsContainerId = container.id;
    dockerLogsContainerName = container.name;
    dockerLogsContent = '';
    dockerLogsError = null;
    dockerLogsLoading = true;
    showDockerLogs = true;

    if (!activeHostId || !activeSessionId) {
      dockerLogsError = '未处于已连接会话中，无法获取容器日志';
      dockerLogsLoading = false;
      return;
    }

    try {
      const res = await getDockerLogs(activeHostId, activeSessionId, container.id, 50);
      dockerLogsContent = res.logs;
    } catch (err) {
      dockerLogsError = err instanceof Error ? err.message : String(err);
    } finally {
      dockerLogsLoading = false;
    }
  }

  function closeDockerLogs() {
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

  function handleFolderClick(file: SftpFileItem) {
    if (file.isDirectory) {
      if (file.name === '..') {
        const parts = currentPath.split('/').filter(Boolean);
        parts.pop();
        currentPath = '/' + parts.join('/');
      } else {
        currentPath = currentPath.endsWith('/') ? `${currentPath}${file.name}` : `${currentPath}/${file.name}`;
      }
      selectedFile = null;
    } else {
      selectedFile = file.name;
    }
  }
</script>

<svelte:window onkeydown={handleKeydown} />

<div class="sftp-panel">
  <!-- Tool Tabs -->
  <div class="tool-tab-bar" role="tablist">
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

  {#if activeToolTab === 'sftp'}
    <!-- SFTP Navigation and Toolbar -->
    <div class="sftp-toolbar">
      <div class="nav-controls">
        <button class="nav-btn" title="上级目录" aria-label="上级目录" onclick={() => {
          const parts = currentPath.split('/').filter(Boolean);
          parts.pop();
          currentPath = '/' + parts.join('/');
        }}>
          <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2">
            <polyline points="18 15 12 9 6 15" />
          </svg>
        </button>
      </div>

      <div class="path-bar">
        <input
          type="text"
          bind:value={currentPath}
          aria-label="SFTP 路径"
          onkeydown={(event) => {
            if (event.key === 'Enter') void reloadSftp();
          }}
        />
      </div>

      <div class="action-controls">
        <button class="sftp-action-btn" title="安全上传" onclick={handleUpload} disabled={!sftpReady}>
          <svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
            <polyline points="17 8 12 3 7 8" />
            <line x1="12" y1="3" x2="12" y2="15" />
          </svg>
          <span>上传</span>
        </button>
        <button class="sftp-action-btn" title="下载选中文件" onclick={handleDownload} disabled={!sftpReady || !selectedEntry || selectedEntry.isDirectory}>
          <svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
            <polyline points="7 10 12 15 17 10" />
            <line x1="12" y1="15" x2="12" y2="3" />
          </svg>
          <span>下载</span>
        </button>
        <button class="sftp-action-btn" title="新建文件" onclick={() => handleCreate(false)} disabled={!sftpReady}>
          <svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" />
            <line x1="12" y1="11" x2="12" y2="17" />
            <line x1="9" y1="14" x2="15" y2="14" />
          </svg>
          <span>新建文件</span>
        </button>
        <button class="sftp-action-btn" title="新建目录" onclick={() => handleCreate(true)} disabled={!sftpReady}>
          <svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" />
          </svg>
          <span>新建目录</span>
        </button>
        <button class="nav-btn" title="刷新" aria-label="刷新目录" onclick={() => reloadSftp()} disabled={!sftpReady}>
          <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2">
            <polyline points="23 4 23 10 17 10" />
            <path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10" />
          </svg>
        </button>
      </div>
    </div>

    {#if sftpError}
      <div class="tool-status-box error" role="alert">SFTP 操作失败：{sftpError}</div>
    {:else if sftpNotice}
      <div class="tool-status-box">{sftpNotice}</div>
    {:else if sftpLoading}
      <div class="tool-status-box loading">正在读取远端目录…</div>
    {/if}

    <!-- SFTP Table -->
    <div class="sftp-table-wrap">
      <table class="sftp-table">
        <thead>
          <tr>
            <th class="col-name">名称</th>
            <th class="col-size">大小</th>
            <th class="col-perm">权限</th>
            <th class="col-date">修改时间</th>
          </tr>
        </thead>
        <tbody>
          {#each sftpFiles as file (file.name)}
            <tr
              class:selected={selectedFile === file.name}
              onclick={() => handleFolderClick(file)}
            >
              <td class="col-name">
                <div class="name-cell">
                  {#if file.isDirectory}
                    <svg class="file-icon folder" viewBox="0 0 24 24" width="14" height="14" fill="currentColor">
                      <path d="M10 4H4c-1.1 0-1.99.9-1.99 2L2 18c0 1.1.9 2 2 2h16c1.1 0 2-.9 2-2V8c0-1.1-.9-2-2-2h-8l-2-2z" />
                    </svg>
                  {:else}
                    <svg class="file-icon file" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2">
                      <path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z" />
                      <polyline points="13 2 13 9 20 9" />
                    </svg>
                  {/if}
                  <span class="file-name">{file.name}</span>

                  <div class="row-actions">
                    {#if !file.isDirectory}
                      <button class="inline-btn" onclick={(event) => { event.stopPropagation(); void handlePreview(file); }}>预览</button>
                    {/if}
                    <button class="inline-btn" onclick={(event) => { event.stopPropagation(); void handleRename(file); }}>重命名</button>
                    <button class="inline-btn danger" onclick={(event) => { event.stopPropagation(); void handleDelete(file); }}>删除</button>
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
      <div class="transfer-strip" data-testid="transfer-queue">
        <div class="transfer-header">
          <span>传输队列 ({liveTransfers.length})</span>
          {#if liveTransfers.some((t) => t.status !== 'in_progress')}
            <button
              class="transfer-clear"
              onclick={clearFinishedTransfers}
              data-testid="btn-clear-transfers"
            >
              清除已完成
            </button>
          {/if}
        </div>
        {#each liveTransfers as transfer (transfer.transferId)}
          <div class="transfer-item" data-testid={`transfer-${transfer.transferId}`}>
            <svg class="file-icon file" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2">
              <path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z" />
              <polyline points="13 2 13 9 20 9" />
            </svg>
            <span class="transfer-filename">
              {transfer.direction === 'upload' ? '↑' : '↓'} {transfer.filename}
            </span>
            <div class="progress-bar-bg">
              <div
                class="progress-bar-fill"
                class:transfer-failed={transfer.status === 'failed'}
                class:transfer-done={transfer.status === 'completed'}
                style={`width: ${transfer.status === 'failed' ? 100 : transfer.progressPercent}%`}
              ></div>
            </div>
            {#if transfer.status === 'failed'}
              <span class="transfer-percent transfer-error" title={transfer.errorMessage ?? ''}>失败</span>
            {:else if transfer.status === 'cancelled'}
              <span class="transfer-percent">已取消</span>
            {:else if transfer.status === 'completed'}
              <span class="transfer-percent">完成</span>
            {:else}
              <span class="transfer-percent">{transfer.progressPercent}%</span>
              <span class="transfer-speed">{transfer.speedFormatted}</span>
              <button
                class="transfer-action"
                title="取消传输"
                aria-label="取消传输"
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
    {/if}

  {:else if activeToolTab === 'ports'}
    <!-- Port Forwarding Tab -->
    <div class="tab-inner-container">
      <div class="tool-status-box warning">
        仅支持本地 (Local) 转发且只监听 127.0.0.1。远程 (Remote) 与动态 (SOCKS) 转发尚未实现。
        连接真实主机后创建的规则会经 SSH 建立数据通道；未连接时规则仅占用本地端口，不会转发任何流量。
      </div>
      {#if portError}<div class="tool-status-box error" role="alert">端口规则操作失败：{portError}</div>{/if}
      <div class="tool-subhead">
        <span class="title">SSH 端口隧道与转发映射</span>
        <button class="btn-sub-action" onclick={() => (showAddPort = !showAddPort)}>
          {showAddPort ? '取消添加' : '+ 新建端口转发'}
        </button>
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
            <button type="submit" class="btn-confirm-mini">保存规则</button>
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
            {#each portForwards as pf (pf.id)}
              <tr>
                <td><span class="badge-type">{pf.type}</span></td>
                <td class="mono font-bold">{pf.localPort}</td>
                <td class="mono">{pf.remoteTarget}</td>
                <td>{pf.desc}</td>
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
                  {:else}
                    <span class="status-indicator-tag" data-testid={`pf-state-${pf.id}`}>已暂停</span>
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
                    <button class="action-link" onclick={() => togglePortStatus(pf.id)}>
                      {pf.status === 'active' ? '暂停' : '启动'}
                    </button>
                    <button class="action-link danger" onclick={() => removePortForward(pf.id)}>删除</button>
                  </div>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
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
                      onclick={() => handleKillProcess(proc)}
                    >安全终止</button>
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
                        onclick={() => viewDockerLogs(container)}
                      >查看日志</button>
                      <button
                        class="action-link danger"
                        onclick={() => handleRestartContainer(container)}
                      >安全重启</button>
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

      {#if snippetError}
        <div class="tool-status-box error" role="alert" data-testid="snippet-error">{snippetError}</div>
      {/if}
      <div class="snippets-grid">
        {#each snippets as snip (snip.id)}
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
                  disabled={!activeHostId || !activeSessionId}
                  title={!activeSessionId ? '需要已连接的会话才能发起受控操作' : '经原生安全审查后执行'}
                  onclick={() => reviewSnippet(snip)}
                  data-testid={`snippet-review-${snip.id}`}
                >
                  🛡️ 安全审查执行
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

  {#if previewFileName}
    <div class="file-preview-overlay" role="presentation">
      <button type="button" class="file-preview-backdrop" onclick={closePreview} aria-label="关闭文件预览" tabindex="-1"></button>
      <div class="file-preview-panel" role="dialog" aria-modal="true" aria-labelledby="file-preview-title" tabindex="-1">
        <header>
          <div>
            <h3 id="file-preview-title">{previewFileName}</h3>
            <span>{currentPath} · 只读预览 · 最多 8 KB</span>
          </div>
          <button class="close-btn" onclick={closePreview} aria-label="关闭文件预览">×</button>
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
  }

  .tool-tab-bar {
    height: 28px;
    display: flex;
    align-items: center;
    gap: 4px;
    padding: 0 10px;
    background: var(--bg-sidebar);
    border-bottom: 1px solid var(--border-subtle);
    position: relative;
  }

  .tool-tab {
    padding: 3px 10px;
    font-size: 11px;
    color: var(--text-muted);
    border-radius: var(--radius-sm);
    cursor: pointer;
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
    z-index: 20;
  }

  .tools-menu-trigger {
    padding: 3px 9px;
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    color: var(--text-secondary);
    font-size: 11px;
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
  }

  .collapse-tool-btn:hover {
    color: var(--accent-teal);
    background: var(--bg-surface-hover);
  }

  .advanced-tool-tabs {
    display: none;
    position: absolute;
    right: 0;
    top: 26px;
    min-width: 180px;
    padding: 6px;
    background: var(--bg-surface-elevated);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-md);
    box-shadow: 0 14px 30px rgba(0, 0, 0, 0.45);
  }

  .advanced-tool-tabs.open {
    display: grid;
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
    height: 34px;
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 0 10px;
    border-bottom: 1px solid var(--border-subtle);
  }

  .nav-controls, .action-controls {
    display: flex;
    align-items: center;
    gap: 4px;
  }

  .nav-btn {
    width: 22px;
    height: 22px;
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--text-secondary);
    border-radius: var(--radius-sm);
  }

  .nav-btn:hover {
    background: var(--bg-surface-hover);
    color: var(--text-primary);
  }

  .path-bar {
    flex: 1;
  }

  .path-bar input {
    width: 100%;
    height: 22px;
    padding: 0 8px;
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    font-family: var(--font-mono);
    font-size: 11px;
    color: var(--text-primary);
  }

  .sftp-action-btn {
    display: flex;
    align-items: center;
    gap: 4px;
    padding: 3px 8px;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    font-size: 11px;
    color: var(--text-secondary);
  }

  .sftp-action-btn:hover {
    background: var(--bg-surface-hover);
    color: var(--text-primary);
  }

  .sftp-table-wrap {
    flex: 1;
    overflow-y: auto;
  }

  .tool-status-box.warning {
    color: var(--status-amber);
    background: rgba(245, 158, 11, 0.08);
    border-color: rgba(245, 158, 11, 0.22);
  }

  .file-preview-overlay {
    position: fixed;
    inset: 0;
    z-index: 1300;
    display: flex;
    align-items: stretch;
    justify-content: flex-end;
  }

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
    padding: 4px 12px;
    color: var(--text-muted);
    font-weight: 500;
    border-bottom: 1px solid var(--border-subtle);
  }

  .sftp-table td {
    padding: 5px 12px;
    border-bottom: 1px solid rgba(255, 255, 255, 0.02);
  }

  .sftp-table tr:hover {
    background: var(--bg-surface-hover);
  }

  .sftp-table tr.selected {
    background: var(--accent-teal-soft);
  }

  .name-cell {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .file-icon.folder {
    color: #60a5fa;
  }

  .file-icon.file {
    color: var(--text-muted);
  }

  .file-name {
    font-family: var(--font-mono);
  }

  .row-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    opacity: 0;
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
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    color: var(--text-secondary);
  }

  @media (max-width: 1150px) {
    .sftp-action-btn span { display: none; }
    .sftp-action-btn { padding: 4px 6px; }
    .col-perm, .col-date { display: none; }
  }

  .col-size, .col-perm, .col-date {
    color: var(--text-muted);
    font-family: var(--font-mono);
  }

  .transfer-strip {
    height: 38px;
    background: var(--bg-app);
    border-top: 1px solid var(--border-subtle);
    display: flex;
    align-items: center;
    gap: 16px;
    padding: 0 12px;
    font-size: 11px;
  }

  .transfer-header {
    color: var(--text-secondary);
    font-weight: 500;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .transfer-clear {
    font-size: 10px;
    color: var(--text-muted);
    background: transparent;
    border: none;
    cursor: pointer;
    padding: 0 4px;
  }

  .transfer-clear:hover {
    color: var(--text-primary);
  }

  .progress-bar-fill.transfer-failed {
    background: var(--danger-text, #f09595);
  }

  .progress-bar-fill.transfer-done {
    background: var(--accent-teal);
  }

  .transfer-error {
    color: var(--danger-text, #f09595);
  }

  .transfer-item {
    display: flex;
    align-items: center;
    gap: 8px;
    flex: 1;
  }

  .transfer-filename {
    font-family: var(--font-mono);
    color: var(--text-primary);
  }

  .progress-bar-bg {
    width: 140px;
    height: 5px;
    background: var(--bg-surface-elevated);
    border-radius: 3px;
    overflow: hidden;
  }

  .progress-bar-fill {
    height: 100%;
    background: var(--accent-teal);
    border-radius: 3px;
  }

  .transfer-percent {
    font-family: var(--font-mono);
    color: var(--accent-teal);
  }

  .transfer-speed {
    color: var(--text-muted);
  }

  .transfer-action {
    width: 20px;
    height: 20px;
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--text-muted);
  }

  .transfer-action:hover {
    color: var(--text-primary);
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
