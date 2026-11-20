import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';
import SftpPanel from '../components/SftpPanel.svelte';
import SftpPanelHarness from './fixtures/SftpPanelHarness.svelte';
import type { SftpFileItem } from '../types/workspace';
import * as tauriClient from '../services/tauriClient';
import {
  emitMockSftpTransferProgress,
  clearMockSftpProgressListeners,
  type SftpTransferProgressEvent,
} from '../services/tauriClient';

async function flushUi(rounds = 6) {
  for (let i = 0; i < rounds; i++) {
    await new Promise((resolve) => setTimeout(resolve, 10));
    await tick();
  }
}

const TEST_FILES: SftpFileItem[] = [
  { name: 'nginx.conf', isDirectory: false, size: '2.4 KB', permissions: 'rw-r--r--', modifiedAt: '2026-10-29 11:20' },
  { name: 'app.service', isDirectory: false, size: '1.2 KB', permissions: 'rw-r--r--', modifiedAt: '2026-10-29 09:10' },
  { name: 'logs', isDirectory: true, size: '-', permissions: 'drwxr-xr-x', modifiedAt: '2026-10-29 08:30' },
];

function baseProgressEvent(overrides: Partial<SftpTransferProgressEvent> = {}): SftpTransferProgressEvent {
  return {
    transferId: 'transfer-1',
    sessionId: 'sess-alpha',
    generation: 1,
    direction: 'upload',
    filename: 'nginx.conf',
    bytesCompleted: 1200,
    bytesTotal: 2400,
    progressPercent: 50,
    speedFormatted: '200 KB/s',
    status: 'in_progress',
    errorMessage: undefined,
    ...overrides,
  };
}

describe('UI Redesign Phase 5: SFTP Tool Drawer & Shared Header Presentation', () => {
  let target: HTMLElement;
  const mountedInstances: any[] = [];
  const deferredSettleList: Array<() => Promise<unknown>> = [];

  function mountComponent<T extends Record<string, any>>(Component: any, props: T) {
    const inst = mount(Component, { target, props });
    mountedInstances.push(inst);
    return inst;
  }

  function defer<T = any>() {
    let resolve!: (value: T) => void;
    let reject!: (reason?: any) => void;
    let settled = false;
    const promise = new Promise<T>((res, rej) => {
      resolve = (val) => {
        if (!settled) {
          settled = true;
          res(val);
        }
      };
      reject = (err) => {
        if (!settled) {
          settled = true;
          rej(err);
        }
      };
    });
    promise.catch(() => {});
    deferredSettleList.push(() => {
      resolve(undefined as T);
      return promise;
    });
    return { promise, resolve, reject };
  }

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
    clearMockSftpProgressListeners();
  });

  afterEach(async () => {
    try {
      while (mountedInstances.length > 0) {
        const inst = mountedInstances.pop();
        if (inst) await unmount(inst);
      }
    } finally {
      await Promise.allSettled(deferredSettleList.splice(0).map((settle) => settle()));
      clearMockSftpProgressListeners();
      document.body.innerHTML = '';
      vi.restoreAllMocks();
      await tick();
    }
  });

  describe('1. Compact Drawer Header & Host-Tools Access', () => {
    it('renders SFTP tab active by default and preserves all test hooks', async () => {
      const onCollapse = vi.fn();
      mountComponent(SftpPanel, {
        files: TEST_FILES,
        transfers: [],
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected',
        onCollapse,
      });
      await flushUi();

      const sftpTab = target.querySelector('[data-testid="tool-tab-sftp"]') as HTMLButtonElement;
      expect(sftpTab).not.toBeNull();
      expect(sftpTab.classList.contains('active')).toBe(true);

      const collapseBtn = target.querySelector('[data-testid="btn-collapse-sftp"]') as HTMLButtonElement;
      expect(collapseBtn).not.toBeNull();
      collapseBtn.click();
      expect(onCollapse).toHaveBeenCalledTimes(1);
    });

    it('toggles tools menu and switches between host tools without accidental RPC dispatch', async () => {
      const listSpy = vi.spyOn(tauriClient, 'listSftpFiles').mockResolvedValue(TEST_FILES);
      const prepareUploadSpy = vi.spyOn(tauriClient, 'prepareSftpUpload');
      const onReviewCommand = vi.fn();

      mountComponent(SftpPanel, {
        files: TEST_FILES,
        transfers: [],
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected',
        onReviewCommand,
      });
      await flushUi();

      const trigger = target.querySelector('.tools-menu-trigger') as HTMLButtonElement;
      expect(trigger).not.toBeNull();
      expect(trigger.textContent).toContain('主机工具 ▾');

      const menu = target.querySelector('.advanced-tool-tabs') as HTMLElement;
      expect(menu.classList.contains('open')).toBe(false);

      // Open menu
      trigger.click();
      await flushUi();
      expect(menu.classList.contains('open')).toBe(true);

      // All 5 tools exist and are reachable
      expect(target.querySelector('[data-testid="tool-tab-processes"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="tool-tab-docker"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="tool-tab-snippets"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="tool-tab-ports"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="tool-tab-tasks"]')).not.toBeNull();

      // Switch to ports tool
      (target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement).click();
      await flushUi();

      const activeName = target.querySelector('.active-tool-name');
      expect(activeName?.textContent?.trim()).toBe('端口转发');

      // Decorative navigation and tool switching trigger 0 mutation RPCs / proposals
      expect(prepareUploadSpy).not.toHaveBeenCalled();
      expect(onReviewCommand).not.toHaveBeenCalled();

      // Switch back to SFTP
      (target.querySelector('[data-testid="tool-tab-sftp"]') as HTMLButtonElement).click();
      await flushUi();
      expect(target.querySelector('.sftp-toolbar')).not.toBeNull();
    });
  });

  describe('2. Concise Navigation & Action Band', () => {
    it('presents concise toolbar with path bar, refresh, upload, download, and progressive secondary disclosure', async () => {
      vi.spyOn(tauriClient, 'listSftpFiles').mockResolvedValue(TEST_FILES);

      mountComponent(SftpPanelHarness, {
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected',
        restoredPath: '/var/www/app',
      });
      await flushUi();

      const goParentBtn = target.querySelector('button[title="上级目录"]') as HTMLButtonElement;
      const pathInput = target.querySelector('.path-bar input') as HTMLInputElement;
      const refreshBtn = target.querySelector('button[title="刷新"]') as HTMLButtonElement;
      const uploadBtn = target.querySelector('button[title="安全上传"]') as HTMLButtonElement;
      const downloadBtn = target.querySelector('button[title="下载选中文件"]') as HTMLButtonElement;

      expect(goParentBtn).not.toBeNull();
      expect(pathInput).not.toBeNull();
      expect(pathInput.getAttribute('aria-label')).toBe('SFTP 路径');
      expect(pathInput.value).toBe('/var/www/app');
      expect(refreshBtn).not.toBeNull();
      expect(uploadBtn).not.toBeNull();
      expect(downloadBtn).not.toBeNull();

      // Secondary actions grouped in semantic details disclosure
      const details = target.querySelector('.sftp-secondary-details') as HTMLDetailsElement;
      expect(details).not.toBeNull();
      expect(details.open).toBe(false);

      const summary = details.querySelector('.sftp-secondary-summary') as HTMLElement;
      expect(summary.textContent).toContain('新建');

      // Buttons inside disclosure
      const newFileBtn = details.querySelector('button[title="新建文件"]') as HTMLButtonElement;
      const newDirBtn = details.querySelector('button[title="新建目录"]') as HTMLButtonElement;
      expect(newFileBtn).not.toBeNull();
      expect(newDirBtn).not.toBeNull();

      // Menu labels maintain visible text and accessible names
      const fileSpan = newFileBtn.querySelector('span');
      const dirSpan = newDirBtn.querySelector('span');
      expect(fileSpan).not.toBeNull();
      expect(fileSpan?.textContent).toBe('新建文件');
      expect(dirSpan).not.toBeNull();
      expect(dirSpan?.textContent).toBe('新建目录');
    });

    it('requires actually opening the disclosure before clicking secondary create actions, and dispatches exact proposals', async () => {
      vi.spyOn(tauriClient, 'listSftpFiles').mockResolvedValue(TEST_FILES);
      vi.spyOn(tauriClient, 'prepareSftpCreateFile').mockResolvedValue({
        proposalId: 'p-file',
        digest: 'd-file',
        hostId: 'host-alpha',
        sessionId: 'sess-alpha',
        command: 'touch /var/www/app/new-script.sh',
        capability: 'sftp:write',
      } as any);
      vi.spyOn(tauriClient, 'prepareSftpCreateDir').mockResolvedValue({
        proposalId: 'p-dir',
        digest: 'd-dir',
        hostId: 'host-alpha',
        sessionId: 'sess-alpha',
        command: 'mkdir -p /var/www/app/subfolder',
        capability: 'sftp:write',
      } as any);
      const onReviewCommand = vi.fn();

      mountComponent(SftpPanelHarness, {
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected',
        restoredPath: '/var/www/app',
        onReviewCommand,
      });
      await flushUi();

      const details = target.querySelector('.sftp-secondary-details') as HTMLDetailsElement;
      const summary = details.querySelector('.sftp-secondary-summary') as HTMLElement;

      // Real initial state: closed
      expect(details.open).toBe(false);

      // Real user workflow: native toggle click open
      summary.click();
      await flushUi();
      expect(details.open).toBe(true);

      // Real user workflow: native toggle click closed
      summary.click();
      await flushUi();
      expect(details.open).toBe(false);

      // Zero mutation on disclosure toggle alone
      expect(onReviewCommand).not.toHaveBeenCalled();

      // Actually open before clicking create actions
      summary.click();
      await flushUi();
      expect(details.open).toBe(true);

      // Create file
      vi.spyOn(window, 'prompt').mockReturnValue('new-script.sh');
      const newFileBtn = details.querySelector('button[title="新建文件"]') as HTMLButtonElement;
      expect(newFileBtn.disabled).toBe(false);
      newFileBtn.click();
      await flushUi();

      expect(onReviewCommand).toHaveBeenCalledTimes(1);
      const fileProposal = onReviewCommand.mock.calls[0]![0];
      expect(fileProposal.hostId).toBe('host-alpha');
      expect(fileProposal.sessionId).toBe('sess-alpha');
      expect(fileProposal.command).toBe('touch /var/www/app/new-script.sh');
      expect(fileProposal.capability).toBe('sftp:write');

      // Create directory
      vi.spyOn(window, 'prompt').mockReturnValue('subfolder');
      const newDirBtn = details.querySelector('button[title="新建目录"]') as HTMLButtonElement;
      expect(newDirBtn.disabled).toBe(false);
      newDirBtn.click();
      await flushUi();

      expect(onReviewCommand).toHaveBeenCalledTimes(2);
      const dirProposal = onReviewCommand.mock.calls[1]![0];
      expect(dirProposal.hostId).toBe('host-alpha');
      expect(dirProposal.sessionId).toBe('sess-alpha');
      expect(dirProposal.command).toBe('mkdir -p /var/www/app/subfolder');
      expect(dirProposal.capability).toBe('sftp:write');
    });

    it('supports go parent directory navigation and enter-key path submission', async () => {
      const listSpy = vi.spyOn(tauriClient, 'listSftpFiles').mockResolvedValue(TEST_FILES);
      const onPathConfirmed = vi.fn();

      mountComponent(SftpPanelHarness, {
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected',
        restoredPath: '/var/www/app',
        onPathConfirmed,
      });
      await flushUi();

      // Go Parent navigation
      const goParentBtn = target.querySelector('button[title="上级目录"]') as HTMLButtonElement;
      expect(goParentBtn.disabled).toBe(false);
      goParentBtn.click();
      await flushUi();

      expect(listSpy).toHaveBeenCalledWith('sess-alpha', '/var/www');
      const pathInput = target.querySelector('.path-bar input') as HTMLInputElement;
      expect(pathInput.value).toBe('/var/www');

      // Enter key path submission
      pathInput.value = '/etc/nginx';
      pathInput.dispatchEvent(new Event('input'));
      pathInput.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
      await flushUi();

      expect(listSpy).toHaveBeenCalledWith('sess-alpha', '/etc/nginx');
      expect(pathInput.value).toBe('/etc/nginx');
    });
  });

  describe('3. Quiet File Table, Selected Row, & Action Target Invalidation', () => {
    it('marks selected file row, enables download only when a file is selected, and sets native titles', async () => {
      vi.spyOn(tauriClient, 'listSftpFiles').mockResolvedValue(TEST_FILES);

      mountComponent(SftpPanelHarness, {
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected',
        restoredPath: '/var/www/app',
      });
      await flushUi();

      const downloadBtn = target.querySelector('button[title="下载选中文件"]') as HTMLButtonElement;
      expect(downloadBtn.disabled).toBe(true);

      const rows = Array.from(target.querySelectorAll('tbody tr'));
      expect(rows.length).toBe(3);

      // Select nginx.conf file row
      const nginxRow = rows.find((r) => r.textContent?.includes('nginx.conf')) as HTMLTableRowElement;
      const fileNameSpan = nginxRow.querySelector('.file-name') as HTMLElement;
      expect(fileNameSpan.getAttribute('title')).toBe('nginx.conf');
      expect(fileNameSpan.textContent).toBe('nginx.conf');

      nginxRow.click();
      await flushUi();

      expect(nginxRow.classList.contains('selected')).toBe(true);
      expect(downloadBtn.disabled).toBe(false);

      // Select directory row: folder navigation click
      const logsRow = rows.find((r) => r.textContent?.includes('logs')) as HTMLTableRowElement;
      logsRow.click();
      await flushUi();

      // Folder navigation resets selection, and folder is not downloadable
      expect(downloadBtn.disabled).toBe(true);
    });

    it('editing draft path immediately invalidates action target and disables all mutation controls until confirmed', async () => {
      vi.spyOn(tauriClient, 'listSftpFiles').mockResolvedValue(TEST_FILES);

      mountComponent(SftpPanelHarness, {
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected',
        restoredPath: '/var/www/app',
      });
      await flushUi();

      const uploadBtn = target.querySelector('button[title="安全上传"]') as HTMLButtonElement;
      const goParentBtn = target.querySelector('button[title="上级目录"]') as HTMLButtonElement;
      const details = target.querySelector('.sftp-secondary-details') as HTMLDetailsElement;
      const newFileBtn = details.querySelector('button[title="新建文件"]') as HTMLButtonElement;
      const newDirBtn = details.querySelector('button[title="新建目录"]') as HTMLButtonElement;

      expect(uploadBtn.disabled).toBe(false);
      expect(goParentBtn.disabled).toBe(false);
      expect(newFileBtn.disabled).toBe(false);
      expect(newDirBtn.disabled).toBe(false);

      // Edit draft path without pressing Enter
      const pathInput = target.querySelector('.path-bar input') as HTMLInputElement;
      pathInput.value = '/unconfirmed/draft/path';
      pathInput.dispatchEvent(new Event('input'));
      await flushUi();

      // Editing draft path invalidates snapshot authority: controls disabled
      expect(uploadBtn.disabled).toBe(true);
      expect(goParentBtn.disabled).toBe(true);
      expect(newFileBtn.disabled).toBe(true);
      expect(newDirBtn.disabled).toBe(true);

      const rowActions = target.querySelectorAll('tbody tr .inline-btn') as NodeListOf<HTMLButtonElement>;
      for (const btn of Array.from(rowActions)) {
        expect(btn.disabled).toBe(true);
      }
    });

    it('row actions provide preview, rename, and distinct delete handlers with exact arguments', async () => {
      vi.spyOn(tauriClient, 'listSftpFiles').mockResolvedValue(TEST_FILES);
      const readSpy = vi.spyOn(tauriClient, 'readSftpFile').mockResolvedValue('server { listen 80; }');
      vi.spyOn(tauriClient, 'prepareSftpRename').mockResolvedValue({
        proposalId: 'p-ren',
        digest: 'd-ren',
        hostId: 'host-alpha',
        sessionId: 'sess-alpha',
        command: 'mv /var/www/app/nginx.conf /var/www/app/nginx.conf.bak',
        capability: 'sftp:write',
      } as any);
      vi.spyOn(tauriClient, 'prepareSftpDelete').mockResolvedValue({
        proposalId: 'p-del',
        digest: 'd-del',
        hostId: 'host-alpha',
        sessionId: 'sess-alpha',
        command: 'rm -f /var/www/app/nginx.conf',
        capability: 'sftp:write',
      } as any);
      const onReviewCommand = vi.fn();

      mountComponent(SftpPanelHarness, {
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected',
        restoredPath: '/var/www/app',
        onReviewCommand,
      });
      await flushUi();

      const nginxRow = Array.from(target.querySelectorAll('tbody tr')).find((r) =>
        r.textContent?.includes('nginx.conf')
      ) as HTMLTableRowElement;

      // Preview
      const previewBtn = nginxRow.querySelector('.inline-btn') as HTMLButtonElement;
      expect(previewBtn.textContent?.trim()).toBe('预览');
      previewBtn.click();
      await flushUi();

      expect(readSpy).toHaveBeenCalledWith('sess-alpha', '/var/www/app/nginx.conf');
      const previewPanel = target.querySelector('.file-preview-panel');
      expect(previewPanel).not.toBeNull();
      expect(previewPanel?.textContent).toContain('server { listen 80; }');

      // Close preview
      (previewPanel?.querySelector('.close-btn') as HTMLButtonElement).click();
      await flushUi();
      expect(target.querySelector('.file-preview-panel')).toBeNull();

      // Rename
      vi.spyOn(window, 'prompt').mockReturnValue('nginx.conf.bak');
      const renameBtn = nginxRow.querySelectorAll('.inline-btn')[1] as HTMLButtonElement;
      renameBtn.click();
      await flushUi();

      expect(onReviewCommand).toHaveBeenCalledTimes(1);
      const renameProposal = onReviewCommand.mock.calls[0]![0];
      expect(renameProposal.command).toBe('mv /var/www/app/nginx.conf /var/www/app/nginx.conf.bak');
      expect(renameProposal.capability).toBe('sftp:write');

      // Delete (distinct danger button)
      const deleteBtn = nginxRow.querySelector('.inline-btn.danger') as HTMLButtonElement;
      expect(deleteBtn).not.toBeNull();
      vi.spyOn(window, 'confirm').mockReturnValue(true);
      deleteBtn.click();
      await flushUi();

      expect(onReviewCommand).toHaveBeenCalledTimes(2);
      const deleteProposal = onReviewCommand.mock.calls[1]![0];
      expect(deleteProposal.command).toBe('rm -f /var/www/app/nginx.conf');
      expect(deleteProposal.capability).toBe('sftp:write');
    });
  });

  describe('4. State Hierarchy (Loading / Error / Disconnected / Confirmed Empty)', () => {
    it('renders confirmed empty state only when confirmed directory is genuinely empty', async () => {
      vi.spyOn(tauriClient, 'listSftpFiles').mockResolvedValue([]);

      mountComponent(SftpPanelHarness, {
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected',
        restoredPath: '/var/empty',
      });
      await flushUi();

      // Confirmed empty directory renders peaceful empty state
      const emptyBox = target.querySelector('[data-testid="sftp-empty-dir"]');
      expect(emptyBox).not.toBeNull();
      expect(emptyBox?.textContent).toContain('当前目录为空');
      expect(target.querySelectorAll('tbody tr').length).toBe(0);
    });

    it('does not render confirmed empty state while disconnected or loading', async () => {
      const pendingList = defer<SftpFileItem[]>();
      vi.spyOn(tauriClient, 'listSftpFiles').mockReturnValue(pendingList.promise);

      const harness = mountComponent(SftpPanelHarness, {
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected',
        restoredPath: '/var/loading',
      });
      await flushUi();

      // In loading state: shows loading box, NOT empty box
      expect(target.querySelector('.tool-status-box.loading')).not.toBeNull();
      expect(target.querySelector('[data-testid="sftp-empty-dir"]')).toBeNull();

      // Transition to disconnected
      harness.setSessionStatus('disconnected');
      await flushUi();

      // In disconnected state: shows notice box, NOT empty box
      expect(target.querySelector('.tool-status-box.notice')?.textContent).toContain('SSH 会话尚未连接');
      expect(target.querySelector('[data-testid="sftp-empty-dir"]')).toBeNull();

      pendingList.resolve([]);
    });

    it('renders error state with retry refresh button when listing fails', async () => {
      const listSpy = vi.spyOn(tauriClient, 'listSftpFiles')
        .mockRejectedValue(new Error('Permission denied on remote host'));

      mountComponent(SftpPanelHarness, {
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected',
        restoredPath: '/root/restricted',
      });
      await flushUi();

      const errorBox = target.querySelector('.tool-status-box.error');
      expect(errorBox).not.toBeNull();
      expect(errorBox?.textContent).toContain('Permission denied on remote host');

      const retryBtn = errorBox?.querySelector('.btn-refresh-mini') as HTMLButtonElement;
      expect(retryBtn).not.toBeNull();
      expect(retryBtn.textContent).toContain('重试刷新');

      // Now mock successful listing for retry
      listSpy.mockReset();
      listSpy.mockResolvedValue(TEST_FILES);

      // Click retry
      retryBtn.click();
      await flushUi();

      expect(listSpy).toHaveBeenCalled();
      expect(target.querySelector('.tool-status-box.error')).toBeNull();
      expect(target.querySelectorAll('tbody tr').length).toBe(3);
    });

    it('distinguishes no-host and unready states from confirmed-empty and blocks accidental RPC', async () => {
      const listSpy = vi.spyOn(tauriClient, 'listSftpFiles').mockResolvedValue([]);

      // 1. No host selected: renders concise no-host guidance and does NOT claim confirmed-empty
      const noHostInstance = mountComponent(SftpPanel, {
        files: [],
        transfers: [],
        activeHostId: undefined,
        activeSessionId: undefined,
        activeSessionStatus: undefined,
      });
      await flushUi();

      expect(listSpy).not.toHaveBeenCalled();
      expect(target.querySelector('[data-testid="sftp-empty-dir"]')).toBeNull();
      const noHostBox = target.querySelector('[data-testid="sftp-no-host"]');
      expect(noHostBox).not.toBeNull();
      expect(noHostBox?.textContent).toContain('尚未选择主机');
      expect(noHostBox?.textContent).toContain('浏览文件');
      expect(target.querySelectorAll('tbody tr').length).toBe(0);

      // Clean up first mount
      const unmountIdx = mountedInstances.indexOf(noHostInstance);
      if (unmountIdx >= 0) mountedInstances.splice(unmountIdx, 1);
      await unmount(noHostInstance);
      await flushUi();

      // 2. Existing host selected but SSH not ready: shows unready guidance and does NOT claim confirmed-empty
      mountComponent(SftpPanel, {
        files: [],
        transfers: [],
        activeHostId: 'host-alpha',
        activeSessionId: undefined,
        activeSessionStatus: undefined,
      });
      await flushUi();

      expect(listSpy).not.toHaveBeenCalled();
      expect(target.querySelector('[data-testid="sftp-empty-dir"]')).toBeNull();
      const unreadyBox = target.querySelector('[data-testid="sftp-unready"]');
      expect(unreadyBox).not.toBeNull();
      expect(unreadyBox?.textContent).toContain('等待 SSH 连接就绪');
      expect(target.querySelectorAll('tbody tr').length).toBe(0);
    });
  });

  describe('5. Real liveTransfers Queue Behavior & Session Scoping', () => {
    it('renders real transfers queue with progress and speed on active events', async () => {
      mountComponent(SftpPanel, {
        files: TEST_FILES,
        transfers: [],
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected',
      });
      await flushUi();

      expect(target.querySelector('[data-testid="transfer-queue"]')).toBeNull();

      emitMockSftpTransferProgress(baseProgressEvent());
      await flushUi();

      const queue = target.querySelector('[data-testid="transfer-queue"]');
      expect(queue).not.toBeNull();
      expect(queue?.textContent).toContain('nginx.conf');
      expect(queue?.textContent).toContain('50%');
      expect(queue?.textContent).toContain('200 KB/s');
    });

    it('renders readable failure reason on failed transfer, cancelled transfer rendering, and supports cancel and clear finished', async () => {
      const cancelSpy = vi.spyOn(tauriClient, 'cancelSftpTransfer').mockResolvedValue(true);

      mountComponent(SftpPanel, {
        files: TEST_FILES,
        transfers: [],
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected',
      });
      await flushUi();

      // Failed transfer with error message
      emitMockSftpTransferProgress(baseProgressEvent({
        transferId: 't-fail',
        filename: 'fail.log',
        status: 'failed',
        errorMessage: 'Remote disk full quota exceeded',
      }));

      // Cancelled transfer
      emitMockSftpTransferProgress(baseProgressEvent({
        transferId: 't-cancelled',
        filename: 'cancelled.tar',
        status: 'cancelled',
        progressPercent: 20,
      }));

      // In-flight transfer
      emitMockSftpTransferProgress(baseProgressEvent({
        transferId: 't-active',
        filename: 'active.tar',
        status: 'in_progress',
        progressPercent: 35,
      }));

      // Completed transfer
      emitMockSftpTransferProgress(baseProgressEvent({
        transferId: 't-done',
        filename: 'done.txt',
        status: 'completed',
        progressPercent: 100,
      }));
      await flushUi();

      const queue = target.querySelector('[data-testid="transfer-queue"]');
      expect(queue).not.toBeNull();

      // Failed status and readable reason
      const failRow = target.querySelector('[data-testid="transfer-t-fail"]');
      expect(failRow?.textContent).toContain('失败');
      expect(failRow?.textContent).toContain('Remote disk full quota exceeded');

      // Cancelled status rendering
      const cancelRow = target.querySelector('[data-testid="transfer-t-cancelled"]');
      expect(cancelRow?.textContent).toContain('已取消');

      // Cancel in-flight transfer
      const activeRow = target.querySelector('[data-testid="transfer-t-active"]');
      const cancelBtn = activeRow?.querySelector('.transfer-action') as HTMLButtonElement;
      expect(cancelBtn).not.toBeNull();
      cancelBtn.click();
      await flushUi();

      expect(cancelSpy).toHaveBeenCalledWith('sess-alpha', 't-active');

      // Clear finished transfers (clears completed, failed, and cancelled; keeps in-flight)
      const clearBtn = target.querySelector('[data-testid="btn-clear-transfers"]') as HTMLButtonElement;
      expect(clearBtn).not.toBeNull();
      clearBtn.click();
      await flushUi();

      expect(target.querySelector('[data-testid="transfer-t-fail"]')).toBeNull();
      expect(target.querySelector('[data-testid="transfer-t-cancelled"]')).toBeNull();
      expect(target.querySelector('[data-testid="transfer-t-done"]')).toBeNull();
      expect(target.querySelector('[data-testid="transfer-t-active"]')).not.toBeNull();
    });

    it('supports progressive disclosure collapse and expansion for transfer queue without affecting clear action', async () => {
      mountComponent(SftpPanel, {
        files: TEST_FILES,
        transfers: [],
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected',
      });
      await flushUi();

      emitMockSftpTransferProgress(baseProgressEvent({
        transferId: 't-done',
        status: 'completed',
        progressPercent: 100,
      }));
      await flushUi();

      const queueDetails = target.querySelector('details[data-testid="transfer-queue"]') as HTMLDetailsElement;
      expect(queueDetails).not.toBeNull();
      expect(queueDetails.open).toBe(true);

      const queueSummary = queueDetails.querySelector('summary.transfer-header') as HTMLElement;
      expect(queueSummary).not.toBeNull();

      // Click to collapse
      queueSummary.click();
      await flushUi();
      expect(queueDetails.open).toBe(false);

      // Click to expand
      queueSummary.click();
      await flushUi();
      expect(queueDetails.open).toBe(true);

      // Clear button click does not toggle disclosure state
      const clearBtn = target.querySelector('[data-testid="btn-clear-transfers"]') as HTMLButtonElement;
      expect(clearBtn).not.toBeNull();
      clearBtn.click();
      await flushUi();
      expect(queueDetails.open).toBe(true);
    });

    it('ignores transfer events belonging to a different session ID', async () => {
      mountComponent(SftpPanel, {
        files: TEST_FILES,
        transfers: [],
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected',
      });
      await flushUi();

      emitMockSftpTransferProgress(baseProgressEvent({
        sessionId: 'sess-other-foreign',
        transferId: 't-foreign',
        filename: 'secret-file.dat',
      }));
      await flushUi();

      expect(target.querySelector('[data-testid="transfer-queue"]')).toBeNull();
    });
  });
});
