import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';
import SftpPanel from '../components/SftpPanel.svelte';
import SftpConnectionHarness from './fixtures/SftpConnectionHarness.svelte';
import type { SftpFileItem } from '../types/workspace';
import {
  emitMockSftpTransferProgress,
  clearMockSftpProgressListeners,
  type SftpTransferProgressEvent,
} from '../services/tauriClient';

/**
 * SFTP listing used by these tests.
 *
 * Defined locally so the tests do not depend on the demo fixture, which is kept
 * deliberately minimal. The panel needs a directory to navigate into, so this
 * fixture carries one.
 */
const TEST_SFTP_FILES: SftpFileItem[] = [
  { name: 'logs', isDirectory: true, size: '-', permissions: 'drwxr-xr-x', modifiedAt: '2024-05-14 09:12' },
  { name: 'config', isDirectory: true, size: '-', permissions: 'drwxr-xr-x', modifiedAt: '2024-05-12 16:08' },
  { name: 'nginx.conf', isDirectory: false, size: '2.4 KB', permissions: 'rw-r--r--', modifiedAt: '2024-05-14 09:40' },
  { name: 'app.service', isDirectory: false, size: '1.2 KB', permissions: 'rw-r--r--', modifiedAt: '2024-05-10 11:21' },
];

async function flushUi() {
  for (let i = 0; i < 5; i++) {
    await Promise.resolve();
    await tick();
  }
}

describe('SftpPanel & Auxiliary Tools Workflow', () => {
  let target: HTMLElement;

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(() => {
    document.body.innerHTML = '';
  });

  it('renders SFTP file browser, supports folder navigation and selection', async () => {
    const component = mount(SftpPanel, {
      target,
      props: {
        files: TEST_SFTP_FILES,
        transfers: [],
        activeHostId: 'web-prod-01',
      },
    });

    await flushUi();

    // Check SFTP tab is active by default
    expect(target.querySelector('[data-testid="tool-tab-sftp"]')).not.toBeNull();

    // Check files rendered
    const fullText = target.textContent ?? '';
    expect(fullText).toContain('nginx.conf');
    expect(fullText).toContain('app.service');

    // Click on logs folder
    const logsRow = Array.from(target.querySelectorAll('tr')).find((tr) =>
      tr.textContent?.includes('logs')
    );
    expect(logsRow).not.toBeUndefined();
    logsRow?.click();
    await flushUi();

    // Path input reflects the navigation. The panel no longer hardcodes a demo
    // root: with no session it starts from the filesystem root, so the assertion
    // is on the absolute result rather than on a fixture-specific path.
    const pathInput = target.querySelector('.path-bar input') as HTMLInputElement;
    expect(pathInput.value.startsWith('/')).toBe(true);
    expect(pathInput.value.endsWith('/logs')).toBe(true);

    unmount(component);
  });

  it('retries SFTP automatically when the same SSH session becomes connected', async () => {
    const component = mount(SftpConnectionHarness, { target });
    await flushUi();

    expect(target.textContent).toContain('SSH 会话尚未连接');
    expect(target.textContent).not.toContain('readme.txt');

    component.setSessionStatus('connected');
    await flushUi();

    expect(target.textContent).not.toContain('SSH 会话尚未连接');
    // The browser-preview listing now resolves from the demo fixture.
    expect(target.textContent).toContain('readme.txt');

    unmount(component);
  });

  it('previews a user-selected file without creating a mutation proposal', async () => {
    const onReviewCommand = vi.fn();
    const component = mount(SftpPanel, {
      target,
      props: {
        files: TEST_SFTP_FILES,
        transfers: [],
        activeHostId: 'web-prod-01',
        activeSessionId: 'sess-demo-01',
        onReviewCommand,
      },
    });

    await flushUi();

    // With a session id present the panel loads its listing from the client, so
    // the row to preview is the one the browser-preview backend actually serves.
    const fileRow = Array.from(target.querySelectorAll('tr')).find((row) =>
      row.textContent?.includes('readme.txt')
    );
    expect(fileRow).toBeDefined();
    const previewBtn = fileRow?.querySelector('.inline-btn') as HTMLButtonElement | undefined;
    expect(previewBtn).toBeDefined();

    previewBtn!.click();
    await flushUi();

    const previewPanel = target.querySelector('.file-preview-panel');
    expect(previewPanel).not.toBeNull();
    // No remote filesystem in the browser preview: the panel must show the honest
    // response rather than fixture content that looks like a real file.
    expect(previewPanel?.textContent).toContain('浏览器预览');
    expect(previewPanel?.textContent).toContain('只读预览');
    expect(onReviewCommand).not.toHaveBeenCalled();

    unmount(component);
  });

  it('manages port forwarding: adds rule, toggles status, and deletes rule', async () => {
    const component = mount(SftpPanel, {
      target,
      props: {
        files: TEST_SFTP_FILES,
        transfers: [],
        activeHostId: 'web-prod-01',
      },
    });

    await flushUi();

    // Switch to ports tab
    const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement;
    portsTab.click();
    await flushUi();

    expect(target.textContent).toContain('SSH 端口隧道与转发映射');
    expect(target.textContent).toContain('Web 前端服务代理');

    // Toggle add form
    const addBtn = target.querySelector('.btn-sub-action') as HTMLButtonElement;
    addBtn.click();
    await flushUi();

    const form = target.querySelector('.add-port-form') as HTMLFormElement;
    expect(form).not.toBeNull();

    // Submit new port forward rule
    form.dispatchEvent(new Event('submit'));
    await flushUi();

    expect(target.textContent).toContain('API 后端服务代理');

    // Toggle status on a port rule
    const actionLinks = target.querySelectorAll('.action-link');
    const pauseBtn = Array.from(actionLinks).find((b) => b.textContent?.includes('暂停')) as HTMLButtonElement;
    expect(pauseBtn).not.toBeUndefined();
    pauseBtn.click();
    await flushUi();

    expect(target.textContent).toContain('已暂停');

    unmount(component);
  });

  it('filters process list by search query and triggers review on kill', async () => {
    const onReviewCommand = vi.fn();
    const component = mount(SftpPanel, {
      target,
      props: {
        files: TEST_SFTP_FILES,
        transfers: [],
        activeHostId: 'web-prod-01',
        activeSessionId: 'sess-demo-01',
        activeSessionStatus: 'connected',
        onReviewCommand,
      },
    });

    await flushUi();

    // Switch to processes tab
    const procTab = target.querySelector('[data-testid="tool-tab-processes"]') as HTMLButtonElement;
    procTab.click();
    await flushUi();

    expect(target.textContent).toContain('nginx: worker process');
    expect(target.textContent).toContain('mysqld');

    // Filter processes
    const searchInput = target.querySelector('.search-box-mini input') as HTMLInputElement;
    searchInput.value = 'node';
    searchInput.dispatchEvent(new Event('input'));
    await flushUi();

    expect(target.textContent).toContain('node /var/www/app/server.js');
    expect(target.textContent).not.toContain('mysqld');

    // Trigger 安全终止
    const killBtn = target.querySelector('.action-link.danger') as HTMLButtonElement;
    expect(killBtn).not.toBeNull();
    killBtn.click();
    await flushUi();

    expect(onReviewCommand).toHaveBeenCalledTimes(1);
    expect(onReviewCommand).toHaveBeenCalledWith(
      expect.objectContaining({
        command: expect.stringContaining('kill'),
        risk: 'high',
      })
    );

    unmount(component);
  });

  it('runs command snippets and triggers high-risk security review', async () => {
    const onPrefillCommand = vi.fn();
    const onReviewCommand = vi.fn();
    const component = mount(SftpPanel, {
      target,
      props: {
        files: TEST_SFTP_FILES,
        transfers: [],
        activeHostId: 'web-prod-01',
        // A controlled operation requires a live session: without one the panel
        // must refuse rather than build a proposal for a session that is not there.
        activeSessionId: 'sess-prod-01',
        activeSessionStatus: 'connected',
        onPrefillCommand,
        onReviewCommand,
      },
    });

    await flushUi();

    // Switch to snippets tab
    const snipTab = target.querySelector('[data-testid="tool-tab-snippets"]') as HTMLButtonElement;
    snipTab.click();
    await flushUi();

    expect(target.textContent).toContain('常用运维与诊断命令片段');

    // Low risk snippet: prefill to terminal
    const execBtn = target.querySelector('.btn-snip-action.execute') as HTMLButtonElement;
    expect(execBtn).not.toBeNull();
    expect(execBtn.textContent).toContain('填入终端');
    execBtn.click();
    await flushUi();

    expect(onPrefillCommand).toHaveBeenCalledTimes(1);
    expect(onPrefillCommand).toHaveBeenCalledWith(expect.stringContaining('nginx'));

    // Prefill must never submit anything by itself.
    expect(onReviewCommand).not.toHaveBeenCalled();

    // High risk snippet: routed through the native proposal builder so the
    // command that would run is the authoritative one, not the display string.
    const reviewBtn = target.querySelector('.btn-snip-action.review') as HTMLButtonElement;
    expect(reviewBtn).not.toBeNull();
    reviewBtn.click();
    await flushUi();

    expect(onReviewCommand).toHaveBeenCalledTimes(1);
    expect(onReviewCommand).toHaveBeenCalledWith(
      expect.objectContaining({
        command: 'sudo systemctl restart app',
        risk: 'high',
        capability: 'service:control',
      })
    );

    unmount(component);
  });

  it('refuses to review a snippet that has no controlled capability', async () => {
    const onReviewCommand = vi.fn();
    const component = mount(SftpPanel, {
      target,
      props: {
        files: TEST_SFTP_FILES,
        transfers: [],
        activeHostId: 'prod-01',
        activeSessionId: 'sess-prod-01',
        activeSessionStatus: 'connected',
        onReviewCommand,
      },
    });

    try {
      await flushUi();

      const snipTab = target.querySelector('[data-testid="tool-tab-snippets"]') as HTMLButtonElement;
      snipTab.click();
      await flushUi();

      // Catalog entries without a typed capability (manual prefill commands like snip-1)
      // expose only manual execution/prefill and never render a review button.
      // Only snippets carrying a controlled capability (snip-3 service_control and
      // snip-7 service_inspect) expose the review button in catalog order.
      const reviewButtons = target.querySelectorAll('.btn-snip-action.review');
      expect(reviewButtons.length).toBe(2);
      expect(Array.from(reviewButtons).map((btn) => btn.getAttribute('data-testid'))).toEqual([
        'snippet-review-snip-3',
        'snippet-review-snip-7',
      ]);

      const cards = Array.from(target.querySelectorAll('.snippet-card'));
      const nginxCard = cards.find(
        (card) => card.querySelector('.snip-title')?.textContent?.trim() === '检查 Nginx 状态'
      ) ?? null;
      expect(nginxCard).not.toBeNull();
      if (!nginxCard) throw new Error('Expected "检查 Nginx 状态" card to be present');

      expect(nginxCard.querySelector('.btn-snip-action.review')).toBeNull();
      const prefillBtn = nginxCard.querySelector('.btn-snip-action.execute');
      expect(prefillBtn).not.toBeNull();
      if (!prefillBtn) throw new Error('Expected manual prefill button on "检查 Nginx 状态" card');

      expect(onReviewCommand).not.toHaveBeenCalled();
    } finally {
      await unmount(component);
    }
  });

  it('displays docker containers, safe logs viewer modal, and crontab tasks', async () => {
    const onPrefillCommand = vi.fn();
    const onReviewCommand = vi.fn();
    const component = mount(SftpPanel, {
      target,
      props: {
        files: TEST_SFTP_FILES,
        transfers: [],
        activeHostId: 'web-prod-01',
        activeSessionId: 'sess-demo-01',
        activeSessionStatus: 'connected',
        onPrefillCommand,
        onReviewCommand,
      },
    });

    await flushUi();

    // Docker Tab
    const dockerTab = target.querySelector('[data-testid="tool-tab-docker"]') as HTMLButtonElement;
    dockerTab.click();
    await flushUi();

    expect(target.textContent).toContain('web-frontend');
    expect(target.textContent).toContain('postgres-db');

    // Safe Docker logs viewer modal
    const logBtn = target.querySelector('.action-link') as HTMLButtonElement;
    expect(logBtn).not.toBeNull();
    expect(logBtn.textContent).toContain('查看日志');
    logBtn.click();
    await flushUi();

    const logsModal = target.querySelector('.docker-logs-modal');
    expect(logsModal).not.toBeNull();
    const preTag = target.querySelector('.docker-logs-pre code');
    expect(preTag).not.toBeNull();
    expect(preTag?.textContent).toContain('Container started successfully');

    // Press Escape to close modal
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    await flushUi();
    expect(target.querySelector('.docker-logs-modal')).toBeNull();

    // Safe Docker restart proposal trigger
    const restartBtn = target.querySelector('.action-link.danger') as HTMLButtonElement;
    expect(restartBtn).not.toBeNull();
    restartBtn.click();
    await flushUi();

    expect(onReviewCommand).toHaveBeenCalledWith(
      expect.objectContaining({
        command: expect.stringContaining('docker restart'),
        risk: 'high',
      })
    );

    // Tasks Tab
    const tasksTab = target.querySelector('[data-testid="tool-tab-tasks"]') as HTMLButtonElement;
    tasksTab.click();
    await flushUi();

    expect(target.textContent).toContain('Crontab 定时任务');
    expect(target.textContent).toContain('/opt/scripts/backup_db.sh');
    expect(target.textContent).toContain('Demo 样本');

    unmount(component);
  });

  it('invokes native SFTP and port forward client methods deterministically', async () => {
    const {
      listPortForwards,
      startPortForward,
      pausePortForward,
      deletePortForward,
      listSftpFiles,
      readSftpFile,
      createSftpFile,
      deleteSftpFile,
      renameSftpFile,
      confirmHostKeyTrust,
    } = await import('../services/tauriClient');

    // SFTP file list and read
    const files = await listSftpFiles('sess-demo-01', '/var/www/app');
    expect(files.length).toBeGreaterThan(0);
    expect(files.some((f) => f.name === 'readme.txt')).toBe(true);

    const content = await readSftpFile('sess-demo-01', '/var/www/app/readme.txt');
    // The browser preview has no remote filesystem and must say so rather than
    // returning fixture content that looks real.
    expect(content).toContain('浏览器预览');

    // SFTP mutations
    const created = await createSftpFile({ sessionId: 'sess-demo-01', path: '/var/www/app/test.txt' });
    expect(created).toBe(true);

    const renamed = await renameSftpFile({
      sessionId: 'sess-demo-01',
      path: '/var/www/app/test.txt',
      newPath: '/var/www/app/renamed.txt',
    });
    expect(renamed).toBe(true);

    const deleted = await deleteSftpFile({ sessionId: 'sess-demo-01', path: '/var/www/app/renamed.txt' });
    expect(deleted).toBe(true);

    // Port forward lifecycle
    const initialRules = await listPortForwards();
    expect(initialRules.length).toBeGreaterThan(0);

    const newRule = await startPortForward({
      id: 'pf-test-unit',
      name: 'Test Tunnel',
      localPort: 18080,
      remoteHost: '127.0.0.1',
      remotePort: 8080,
      status: 'active',
    });
    expect(newRule.id).toBe('pf-test-unit');
    expect(newRule.localPort).toBe(18080);

    const paused = await pausePortForward('pf-test-unit');
    expect(paused).toBe(true);

    const removed = await deletePortForward('pf-test-unit');
    expect(removed).toBe(true);

    // Confirm host key trust
    const trusted = await confirmHostKeyTrust('hkc-test-01');
    expect(trusted).toBe(true);
  });

  it('generates broker proposals for host process and docker container operations', async () => {
    const {
      listHostProcesses,
      listDockerContainers,
      getDockerLogs,
      proposeKillProcess,
      proposeRestartContainer,
      approveOperationProposal,
    } = await import('../services/tauriClient');

    const procs = await listHostProcesses('web-prod-01', 'sess-demo-01');
    expect(procs.length).toBeGreaterThan(0);
    expect(procs.some((p) => p.command.includes('nginx'))).toBe(true);

    const containers = await listDockerContainers('web-prod-01', 'sess-demo-01');
    expect(containers.length).toBeGreaterThan(0);
    expect(containers.some((c) => c.name === 'web-frontend')).toBe(true);

    // Get docker logs
    const logRes = await getDockerLogs('web-prod-01', 'sess-demo-01', '1a2b3c4d5e01', 30);
    expect(logRes.containerId).toBe('1a2b3c4d5e01');
    expect(logRes.logs).toContain('Container started successfully');

    // Propose kill process -> generates browser visual preview proposal
    const killProposal = await proposeKillProcess('web-prod-01', 'sess-demo-01', 1204, 'nginx: worker process');
    expect(killProposal.permitted).toBe(false);
    expect(killProposal.previewOnly).toBe(true);
    expect(killProposal.nativeBrokerVerified).toBe(false);
    expect(killProposal.riskLevel).toBe('high');
    expect(killProposal.policyMode).toBe('SuggestOnly');

    // Propose restart container -> generates browser visual preview proposal
    const restartProposal = await proposeRestartContainer('web-prod-01', 'sess-demo-01', '1a2b3c4d5e01');
    expect(restartProposal.permitted).toBe(false);
    expect(restartProposal.previewOnly).toBe(true);
    expect(restartProposal.nativeBrokerVerified).toBe(false);
    expect(restartProposal.riskLevel).toBe('high');
    expect(restartProposal.policyMode).toBe('SuggestOnly');

    // Approve operation proposal in browser preview fails safe with no grant created
    const approval = await approveOperationProposal({
      proposalId: restartProposal.proposalId,
      digest: restartProposal.digest,
    });
    expect(approval).toBeDefined();
    expect(approval.success).toBe(false);
    expect(approval.nativeBrokerVerified).toBe(false);
    expect(approval.demoOnly).toBe(true);

    // Validate local grammar: invalid PID rejected
    await expect(proposeKillProcess('web-prod-01', 'sess-demo-01', 1, 'init')).rejects.toThrow('无效的 PID');
    await expect(proposeKillProcess('web-prod-01', 'sess-demo-01', -10, 'bad')).rejects.toThrow('无效的 PID');

    // Validate local grammar: invalid Docker ID rejected
    await expect(proposeRestartContainer('web-prod-01', 'sess-demo-01', 'not-valid-hex-docker-id')).rejects.toThrow('无效的 Docker 容器 ID');
    await expect(proposeRestartContainer('web-prod-01', 'sess-demo-01', 'short')).rejects.toThrow('无效的 Docker 容器 ID');
  });

  it('handles missing session ID gracefully with explicit error states in process and docker tabs', async () => {
    const component = mount(SftpPanel, {
      target,
      props: {
        files: TEST_SFTP_FILES,
        transfers: [],
        activeHostId: 'web-prod-01',
        activeSessionId: undefined,
      },
    });

    await flushUi();

    // Switch to processes tab without active session
    const procTab = target.querySelector('[data-testid="tool-tab-processes"]') as HTMLButtonElement;
    procTab.click();
    await flushUi();

    expect(target.textContent).toContain('未选择活动会话，无法查询进程列表');
    expect(target.querySelector('.data-table')).toBeNull();

    // Switch to docker tab without active session
    const dockerTab = target.querySelector('[data-testid="tool-tab-docker"]') as HTMLButtonElement;
    dockerTab.click();
    await flushUi();

    expect(target.textContent).toContain('未选择活动会话，无法查询容器列表');
    expect(target.querySelector('.data-table')).toBeNull();

    unmount(component);
  });

  it('binds sessionId to proposals and passes onSuccess refresh callbacks', async () => {
    const onReviewCommand = vi.fn();
    const component = mount(SftpPanel, {
      target,
      props: {
        files: TEST_SFTP_FILES,
        transfers: [],
        activeHostId: 'web-prod-01',
        activeSessionId: 'sess-demo-01',
        activeSessionStatus: 'connected',
        onReviewCommand,
      },
    });

    await flushUi();

    // 1. Process kill proposal binds session and passes onSuccess callback
    const procTab = target.querySelector('[data-testid="tool-tab-processes"]') as HTMLButtonElement;
    procTab.click();
    await flushUi();

    const killBtns = target.querySelectorAll('.action-link.danger');
    // Row 0 is PID 1 (init, protected PID < 2), Row 1 is PID 1204 (nginx worker)
    const killBtn = (killBtns[1] ?? killBtns[0]) as HTMLButtonElement;
    expect(killBtn).not.toBeNull();
    killBtn.click();
    await flushUi();

    expect(onReviewCommand).toHaveBeenCalledWith(
      expect.objectContaining({
        hostId: 'web-prod-01',
        sessionId: 'sess-demo-01',
        capability: 'process:terminate',
        onSuccess: expect.any(Function),
      })
    );

    // Call the onSuccess callback to verify it runs reloadProcesses cleanly
    const lastProcCall = onReviewCommand.mock.calls[onReviewCommand.mock.calls.length - 1]![0];
    expect(typeof lastProcCall.onSuccess).toBe('function');
    lastProcCall.onSuccess();
    await flushUi();

    // 2. Docker restart proposal binds session and passes onSuccess callback
    const dockerTab = target.querySelector('[data-testid="tool-tab-docker"]') as HTMLButtonElement;
    dockerTab.click();
    await flushUi();

    const restartBtn = target.querySelector('.action-link.danger') as HTMLButtonElement;
    expect(restartBtn).not.toBeNull();
    restartBtn.click();
    await flushUi();

    expect(onReviewCommand).toHaveBeenCalledWith(
      expect.objectContaining({
        hostId: 'web-prod-01',
        sessionId: 'sess-demo-01',
        capability: 'docker:restart',
        onSuccess: expect.any(Function),
      })
    );

    const lastDockerCall = onReviewCommand.mock.calls[onReviewCommand.mock.calls.length - 1]![0];
    expect(typeof lastDockerCall.onSuccess).toBe('function');
    lastDockerCall.onSuccess();
    await flushUi();

    unmount(component);
  });
});

/**
 * The transfer queue must reflect real native progress events.
 *
 * Before this, the strip rendered a fixture row labelled "模拟演示" and nothing
 * subscribed to `shellaxon://sftp-transfer-progress`, so a real upload showed no
 * progress at all.
 */
describe('SFTP transfer queue', () => {
  let target: HTMLElement;

  const baseEvent = (
    overrides: Partial<SftpTransferProgressEvent> = {}
  ): SftpTransferProgressEvent => ({
    transferId: 't-1',
    sessionId: 'sess-prod-01',
    generation: 1,
    direction: 'upload',
    filename: 'backup.tar.gz',
    bytesCompleted: 512,
    bytesTotal: 1024,
    progressPercent: 50,
    speedFormatted: '1.2 MB/s',
    status: 'in_progress',
    ...overrides,
  });

  function mountPanel(sessionId: string | undefined = 'sess-prod-01') {
    return mount(SftpPanel, {
      target,
      props: {
        files: TEST_SFTP_FILES,
        transfers: [],
        activeHostId: 'prod-01',
        activeSessionId: sessionId,
        activeSessionStatus: 'connected',
      },
    });
  }

  beforeEach(() => {
    clearMockSftpProgressListeners();
    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(() => {
    clearMockSftpProgressListeners();
    document.body.innerHTML = '';
  });

  it('renders a row for a real progress event', async () => {
    const component = mountPanel();
    await flushUi();

    expect(target.querySelector('[data-testid="transfer-queue"]')).toBeNull();

    emitMockSftpTransferProgress(baseEvent());
    await flushUi();

    const queue = target.querySelector('[data-testid="transfer-queue"]');
    expect(queue).not.toBeNull();
    expect(queue?.textContent).toContain('backup.tar.gz');
    expect(queue?.textContent).toContain('50%');

    unmount(component);
  });

  it('updates an existing row instead of duplicating it', async () => {
    const component = mountPanel();
    await flushUi();

    emitMockSftpTransferProgress(baseEvent());
    await flushUi();
    emitMockSftpTransferProgress(baseEvent({ progressPercent: 80, bytesCompleted: 819 }));
    await flushUi();

    expect(target.querySelectorAll('[data-testid^="transfer-t-1"]').length).toBe(1);
    expect(target.querySelector('[data-testid="transfer-queue"]')?.textContent).toContain('80%');

    unmount(component);
  });

  it('ignores events belonging to another session', async () => {
    const component = mountPanel('sess-prod-01');
    await flushUi();

    emitMockSftpTransferProgress(baseEvent({ sessionId: 'sess-other-99' }));
    await flushUi();

    // A transfer from a different host must not appear in this host's queue.
    expect(target.querySelector('[data-testid="transfer-queue"]')).toBeNull();

    unmount(component);
  });

  it('does not let a superseded generation overwrite the current row', async () => {
    const component = mountPanel();
    await flushUi();

    emitMockSftpTransferProgress(baseEvent({ generation: 5, progressPercent: 90 }));
    await flushUi();
    // A late event from the previous connection attempt.
    emitMockSftpTransferProgress(baseEvent({ generation: 4, progressPercent: 10 }));
    await flushUi();

    expect(target.querySelector('[data-testid="transfer-queue"]')?.textContent).toContain('90%');

    unmount(component);
  });

  it('shows completed and failed states, and can clear finished rows', async () => {
    const component = mountPanel();
    await flushUi();

    emitMockSftpTransferProgress(baseEvent({ transferId: 't-done', status: 'completed', progressPercent: 100 }));
    emitMockSftpTransferProgress(baseEvent({ transferId: 't-fail', status: 'failed', errorMessage: 'disk full' }));
    emitMockSftpTransferProgress(baseEvent({ transferId: 't-live' }));
    await flushUi();

    const text = target.querySelector('[data-testid="transfer-queue"]')?.textContent ?? '';
    expect(text).toContain('完成');
    expect(text).toContain('失败');

    const clearBtn = target.querySelector('[data-testid="btn-clear-transfers"]') as HTMLButtonElement;
    expect(clearBtn).not.toBeNull();
    clearBtn.click();
    await flushUi();

    // Only the in-flight transfer survives.
    const after = target.querySelector('[data-testid="transfer-queue"]')?.textContent ?? '';
    expect(after).not.toContain('完成');
    expect(after).toContain('backup.tar.gz');

    unmount(component);
  });
});

/**
 * Remote file content is untrusted input: a binary file must be reported rather
 * than rendered into the DOM.
 */
describe('SFTP preview safety', () => {
  let target: HTMLElement;

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  async function openPreviewFor(content: string) {
    const client = await import('../services/tauriClient');
    vi.spyOn(client, 'readSftpFile').mockResolvedValue(content);

    const component = mount(SftpPanel, {
      target,
      props: {
        files: TEST_SFTP_FILES,
        transfers: [],
        activeHostId: 'prod-01',
        activeSessionId: 'sess-prod-01',
        activeSessionStatus: 'connected',
      },
    });
    await flushUi();

    // With a session id present the panel loads its listing from the client, so
    // the previewable row is the one the browser-preview backend serves.
    const row = Array.from(target.querySelectorAll('tr')).find((r) =>
      r.textContent?.includes('readme.txt')
    );
    expect(row).toBeDefined();
    const btn = row?.querySelector('.inline-btn') as HTMLButtonElement | undefined;
    expect(btn).toBeDefined();
    btn!.click();
    await flushUi();
    return component;
  }

  it('refuses to render a binary file and says why', async () => {
    const component = await openPreviewFor('ELF\u0000\u0001\u0002\u0003binary payload');
    await flushUi();

    expect(target.querySelector('[data-testid="preview-binary"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="preview-binary"]')?.textContent).toContain(
      '二进制'
    );
    // The payload must not have reached the DOM.
    expect(target.textContent).not.toContain('binary payload');

    unmount(component);
  });

  it('renders text and flags truncation for a large file', async () => {
    const component = await openPreviewFor('line\n'.repeat(5000));
    await flushUi();

    expect(target.querySelector('[data-testid="preview-binary"]')).toBeNull();
    expect(target.querySelector('[data-testid="preview-truncated"]')).not.toBeNull();
    expect(target.querySelector('.file-preview-panel')?.textContent).toContain('只读预览');

    unmount(component);
  });

  it('renders a small text file without a truncation notice', async () => {
    const component = await openPreviewFor('server {\n  listen 80;\n}\n');
    await flushUi();

    expect(target.querySelector('[data-testid="preview-truncated"]')).toBeNull();
    expect(target.querySelector('[data-testid="preview-binary"]')).toBeNull();
    expect(target.querySelector('.file-preview-panel')?.textContent).toContain('listen 80');

    unmount(component);
  });
});
