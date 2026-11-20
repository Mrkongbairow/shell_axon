import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';
import SftpPanel from '../components/SftpPanel.svelte';
import SftpPanelHarness from './fixtures/SftpPanelHarness.svelte';
import type { SftpFileItem } from '../types/workspace';
import * as tauriClient from '../services/tauriClient';

async function flushUi(rounds = 6) {
  for (let i = 0; i < rounds; i++) {
    await new Promise((resolve) => setTimeout(resolve, 10));
    await tick();
  }
}

const FILES_ALPHA: SftpFileItem[] = [
  { name: 'app.log', isDirectory: false, size: '1.2 KB', permissions: 'rw-r--r--', modifiedAt: '2026-10-10 10:00' },
  { name: 'nginx.conf', isDirectory: false, size: '2.4 KB', permissions: 'rw-r--r--', modifiedAt: '2026-10-10 10:05' },
  { name: 'data', isDirectory: true, size: '-', permissions: 'drwxr-xr-x', modifiedAt: '2026-10-10 10:10' },
];

const FILES_BETA: SftpFileItem[] = [
  { name: 'beta-server.js', isDirectory: false, size: '800 B', permissions: 'rw-r--r--', modifiedAt: '2026-10-10 11:00' },
];

describe('SFTP Context Isolation & Confirmed Directory Ownership', () => {
  let target: HTMLElement;
  const mountedInstances: any[] = [];
  const deferredSettleList: Array<() => Promise<unknown>> = [];

  function mountHarness(props: any) {
    const harness = mount(SftpPanelHarness, {
      target,
      props,
    });
    mountedInstances.push(harness);
    return harness;
  }

  async function unmountHarness(harness: any) {
    const idx = mountedInstances.indexOf(harness);
    if (idx === -1) return;
    mountedInstances.splice(idx, 1);
    await unmount(harness);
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

  async function cleanupHarnesses() {
    try {
      while (mountedInstances.length > 0) {
        await unmountHarness(mountedInstances[mountedInstances.length - 1]);
      }
    } finally {
      await Promise.allSettled(deferredSettleList.splice(0).map((settle) => settle()));
      await tick();
    }
  }

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(async () => {
    try {
      await cleanupHarnesses();
    } finally {
      document.body.innerHTML = '';
      vi.restoreAllMocks();
    }
  });

  it('deferred cleanup settles pending mocks once without overwriting completed outcomes', async () => {
    const pending = defer<string>();
    const completed = defer<string>();
    const rejected = defer<string>();
    const pendingSettled = vi.fn();
    const completedSettled = vi.fn();
    const failure = new Error('already rejected');

    pending.promise.then(pendingSettled);
    completed.promise.then(completedSettled);
    completed.resolve('completed value');
    rejected.reject(failure);
    await expect(rejected.promise).rejects.toBe(failure);

    for (const settle of deferredSettleList) {
      settle();
      settle();
    }
    await tick();

    expect(pendingSettled).toHaveBeenCalledExactlyOnceWith(undefined);
    expect(completedSettled).toHaveBeenCalledExactlyOnceWith('completed value');
    await expect(rejected.promise).rejects.toBe(failure);
  });

  it('cleanup awaits owned unmount before settling pending requests and retains mocks until completion', async () => {
    const read = defer<string>();
    const upload = defer<Awaited<ReturnType<typeof tauriClient.prepareSftpUpload>>>();
    const onReviewCommand = vi.fn();
    const settlementState = vi.fn();

    vi.spyOn(tauriClient, 'listSftpFiles').mockResolvedValue(FILES_ALPHA);
    const readSpy = vi.spyOn(tauriClient, 'readSftpFile').mockReturnValue(read.promise);
    const uploadSpy = vi.spyOn(tauriClient, 'prepareSftpUpload').mockReturnValue(upload.promise);
    read.promise.then(() => settlementState({
      mounted: mountedInstances.length,
      rendered: target.childElementCount,
      readMockRetained: tauriClient.readSftpFile === readSpy,
      uploadMockRetained: tauriClient.prepareSftpUpload === uploadSpy,
    }));

    const harness = mountHarness({
      activeHostId: 'host-alpha',
      activeSessionId: 'sess-alpha',
      activeSessionStatus: 'connected',
      restoredPath: '/var/log',
      onReviewCommand,
    });
    await flushUi(8);

    (target.querySelector('tbody tr .inline-btn') as HTMLButtonElement).click();
    (target.querySelector('button[title="安全上传"]') as HTMLButtonElement).click();
    await flushUi(2);
    expect(target.querySelector('.file-preview-panel')).not.toBeNull();
    expect(readSpy).toHaveBeenCalledTimes(1);
    expect(uploadSpy).toHaveBeenCalledTimes(1);

    await cleanupHarnesses();

    expect(settlementState).toHaveBeenCalledExactlyOnceWith({
      mounted: 0,
      rendered: 0,
      readMockRetained: true,
      uploadMockRetained: true,
    });
    expect(deferredSettleList).toHaveLength(0);
    expect(onReviewCommand).not.toHaveBeenCalled();
    expect(target.querySelector('.file-preview-panel')).toBeNull();

    await unmountHarness(harness);
    await cleanupHarnesses();
    expect(settlementState).toHaveBeenCalledTimes(1);
  });

  it('connected populated directory -> disconnected/error/connecting clears old rows, selection, preview immediately, disables actions, and reconnect restores normally', async () => {
    vi.spyOn(tauriClient, 'listSftpFiles').mockResolvedValue(FILES_ALPHA);
    vi.spyOn(tauriClient, 'readSftpFile').mockResolvedValue('log file content');

    const harness = mountHarness({
      activeHostId: 'host-alpha',
      activeSessionId: 'sess-alpha',
      activeSessionStatus: 'connected',
      restoredPath: '/var/log',
    });

    await flushUi(8);

    // Initial load populated rows
    expect(target.querySelectorAll('tbody tr').length).toBe(3);
    expect(target.textContent).toContain('app.log');

    // Select a file and open preview
    const firstRow = target.querySelectorAll('tbody tr')[0] as HTMLTableRowElement;
    firstRow.click();
    await flushUi(2);

    const previewBtn = firstRow.querySelector('.inline-btn') as HTMLButtonElement;
    expect(previewBtn).not.toBeNull();
    previewBtn.click();
    await flushUi(4);

    expect(target.querySelector('.file-preview-panel')).not.toBeNull();
    expect(target.querySelector('.file-preview-panel')?.textContent).toContain('log file content');

    // Transition: connected -> disconnected
    harness.setSessionStatus('disconnected');
    await flushUi(6);

    // Rows, preview, and selection cleared immediately
    expect(target.querySelectorAll('tbody tr').length).toBe(0);
    expect(target.querySelector('.file-preview-panel')).toBeNull();
    expect(target.textContent).toContain('SSH 会话尚未连接');

    // Toolbar buttons are disabled
    const uploadBtn = target.querySelector('button[title="安全上传"]') as HTMLButtonElement;
    const downloadBtn = target.querySelector('button[title="下载选中文件"]') as HTMLButtonElement;
    const newFileBtn = target.querySelector('button[title="新建文件"]') as HTMLButtonElement;
    const newDirBtn = target.querySelector('button[title="新建目录"]') as HTMLButtonElement;
    const goParentBtn = target.querySelector('button[title="上级目录"]') as HTMLButtonElement;

    expect(uploadBtn.disabled).toBe(true);
    expect(downloadBtn.disabled).toBe(true);
    expect(newFileBtn.disabled).toBe(true);
    expect(newDirBtn.disabled).toBe(true);
    expect(goParentBtn.disabled).toBe(true);

    // Transition: disconnected -> connecting
    harness.setSessionStatus('connecting');
    await flushUi(6);

    expect(target.querySelectorAll('tbody tr').length).toBe(0);
    expect(target.textContent).toContain('SSH 会话正在连接');
    expect(uploadBtn.disabled).toBe(true);

    // Transition: connecting -> connected restores directory
    harness.setSessionStatus('connected');
    await flushUi(8);

    expect(target.querySelectorAll('tbody tr').length).toBe(3);
    expect(target.textContent).toContain('app.log');
    expect(uploadBtn.disabled).toBe(false);

    await unmountHarness(harness);
  });

  it('connected A -> B removes A rows before B completes; no old file target can be constructed for B', async () => {
    const { promise: betaPromise, resolve: resolveBetaList } = defer<SftpFileItem[]>();

    vi.spyOn(tauriClient, 'listSftpFiles').mockImplementation((sess) => {
      if (sess === 'sess-alpha') return Promise.resolve(FILES_ALPHA);
      if (sess === 'sess-beta') return betaPromise;
      return Promise.resolve([]);
    });

    const harness = mountHarness({
      activeHostId: 'host-alpha',
      activeSessionId: 'sess-alpha',
      activeSessionStatus: 'connected',
      restoredPath: '/var/log/alpha',
    });

    await flushUi(8);
    expect(target.querySelectorAll('tbody tr').length).toBe(3);
    expect(target.textContent).toContain('app.log');

    // Switch to Host B with deferred initial load
    harness.updateSession('host-beta', 'sess-beta', 'connected', '/var/log/beta');
    await flushUi(4);

    // A's rows removed before B completes
    expect(target.querySelectorAll('tbody tr').length).toBe(0);
    expect(target.textContent).not.toContain('app.log');

    // Actions disabled, no file targets can be constructed
    const uploadBtn = target.querySelector('button[title="安全上传"]') as HTMLButtonElement;
    expect(uploadBtn.disabled).toBe(true);

    // Resolve B's load
    resolveBetaList!(FILES_BETA);
    await flushUi(8);

    // B's rows appear
    expect(target.querySelectorAll('tbody tr').length).toBe(1);
    expect(target.textContent).toContain('beta-server.js');
    expect(target.textContent).not.toContain('app.log');

    await unmountHarness(harness);
  });

  it('pending directory success/error after disconnect or A -> B -> A cannot repopulate wrong list or persist wrong path', async () => {
    const { promise: alphaStalePromise, resolve: resolveAlphaStale } = defer<SftpFileItem[]>();
    const { promise: alphaFreshPromise, resolve: resolveAlphaFresh } = defer<SftpFileItem[]>();

    let alphaCallCount = 0;
    vi.spyOn(tauriClient, 'listSftpFiles').mockImplementation((sess, path) => {
      if (sess === 'sess-alpha') {
        alphaCallCount += 1;
        if (alphaCallCount === 1) return alphaStalePromise;
        return alphaFreshPromise;
      }
      if (sess === 'sess-beta') return Promise.resolve(FILES_BETA);
      return Promise.resolve([]);
    });

    const onPathConfirmed = vi.fn();

    const harness = mountHarness({
      activeHostId: 'host-alpha',
      activeSessionId: 'sess-alpha',
      activeSessionStatus: 'connected',
      restoredPath: '/host-alpha/stale',
      onPathConfirmed,
    });

    await flushUi(2);

    // Switch to Host B
    harness.updateSession('host-beta', 'sess-beta', 'connected', '/host-beta/path');
    await flushUi(6);
    expect(onPathConfirmed).toHaveBeenCalledWith('/host-beta/path');
    onPathConfirmed.mockClear();

    // Switch back to Host A (A -> B -> A)
    harness.updateSession('host-alpha', 'sess-alpha', 'connected', '/host-alpha/fresh');
    await flushUi(2);

    // Now stale call finishes late
    resolveAlphaStale!([
      { name: 'stale-corrupted.txt', isDirectory: false, size: '10 B', permissions: 'rw-r--r--', modifiedAt: '2026-10-10' },
    ]);
    await flushUi(6);

    // Stale result must NOT repopulate list or confirm path
    expect(target.textContent).not.toContain('stale-corrupted.txt');
    expect(onPathConfirmed).not.toHaveBeenCalledWith('/host-alpha/stale');

    // Fresh call finishes
    resolveAlphaFresh!(FILES_ALPHA);
    await flushUi(6);

    expect(target.textContent).toContain('app.log');
    expect(onPathConfirmed).toHaveBeenCalledWith('/host-alpha/fresh');

    await unmountHarness(harness);
  });

  it('editing a path draft while an old snapshot is shown cannot retarget preview/download/rename/delete; root path is valid; empty confirmed directory remains usable', async () => {
    vi.spyOn(tauriClient, 'listSftpFiles').mockResolvedValue(FILES_ALPHA);
    const readSpy = vi.spyOn(tauriClient, 'readSftpFile').mockResolvedValue('file data');
    const downloadSpy = vi.spyOn(tauriClient, 'downloadSftpFile').mockResolvedValue('download-done');
    const renameSpy = vi.spyOn(tauriClient, 'prepareSftpRename').mockResolvedValue({
      proposalId: 'p-ren',
      digest: 'd-ren',
      command: 'mv /var/log/app.log /var/log/renamed.log',
      hostId: 'host-alpha',
      sessionId: 'sess-alpha',
      riskLevel: 'medium',
      capability: 'sftp:rename',
    } as any);
    const deleteSpy = vi.spyOn(tauriClient, 'prepareSftpDelete').mockResolvedValue({
      proposalId: 'p-del',
      digest: 'd-del',
      command: 'rm /var/log/app.log',
      hostId: 'host-alpha',
      sessionId: 'sess-alpha',
      riskLevel: 'high',
      capability: 'sftp:delete',
    } as any);
    const uploadSpy = vi.spyOn(tauriClient, 'prepareSftpUpload').mockResolvedValue({
      proposalId: 'p-up',
      digest: 'd-up',
      command: 'upload /var/log',
      hostId: 'host-alpha',
      sessionId: 'sess-alpha',
      riskLevel: 'medium',
      capability: 'sftp:upload',
    } as any);

    const onReviewCommand = vi.fn();

    const harness = mountHarness({
      activeHostId: 'host-alpha',
      activeSessionId: 'sess-alpha',
      activeSessionStatus: 'connected',
      restoredPath: '/var/log',
      onReviewCommand,
    });

    await flushUi(8);
    expect(target.textContent).toContain('app.log');

    // User edits the path draft in the input without submitting
    const pathInput = target.querySelector('.path-bar input') as HTMLInputElement;
    pathInput.value = '/etc/shadow';
    pathInput.dispatchEvent(new Event('input', { bubbles: true }));
    await tick();

    // 1. Actions are disabled while displayed draft differs from confirmed directory
    const rows = target.querySelectorAll('tbody tr');
    const appLogRow = rows[0] as HTMLTableRowElement;
    const previewBtn = appLogRow.querySelector('.inline-btn') as HTMLButtonElement;
    const renameBtn = appLogRow.querySelectorAll('.inline-btn')[1] as HTMLButtonElement;
    const deleteBtn = appLogRow.querySelector('.inline-btn.danger') as HTMLButtonElement;
    const uploadBtn = target.querySelector('button[title="安全上传"]') as HTMLButtonElement;
    const downloadBtn = target.querySelector('button[title="下载选中文件"]') as HTMLButtonElement;
    const newFileBtn = target.querySelector('button[title="新建文件"]') as HTMLButtonElement;
    const newDirBtn = target.querySelector('button[title="新建目录"]') as HTMLButtonElement;
    const goParentBtn = target.querySelector('button[title="上级目录"]') as HTMLButtonElement;

    expect(previewBtn.disabled).toBe(true);
    expect(renameBtn.disabled).toBe(true);
    expect(deleteBtn.disabled).toBe(true);
    expect(uploadBtn.disabled).toBe(true);
    expect(downloadBtn.disabled).toBe(true);
    expect(newFileBtn.disabled).toBe(true);
    expect(newDirBtn.disabled).toBe(true);
    expect(goParentBtn.disabled).toBe(true);

    // Clicking guarded actions does not dispatch requests
    previewBtn.click();
    uploadBtn.click();
    downloadBtn.click();
    renameBtn.click();
    deleteBtn.click();
    await flushUi(4);

    expect(readSpy).not.toHaveBeenCalled();
    expect(downloadSpy).not.toHaveBeenCalled();
    expect(renameSpy).not.toHaveBeenCalled();
    expect(deleteSpy).not.toHaveBeenCalled();
    expect(uploadSpy).not.toHaveBeenCalled();

    // 2. Malformed / empty draft also leaves actions disabled without creating root targets
    pathInput.value = '';
    pathInput.dispatchEvent(new Event('input', { bubbles: true }));
    await tick();
    expect(uploadBtn.disabled).toBe(true);
    uploadBtn.click();
    await flushUi(2);
    expect(uploadSpy).not.toHaveBeenCalled();

    pathInput.value = '/..';
    pathInput.dispatchEvent(new Event('input', { bubbles: true }));
    await tick();
    expect(uploadBtn.disabled).toBe(true);
    uploadBtn.click();
    await flushUi(2);
    expect(uploadSpy).not.toHaveBeenCalled();

    // 3. Canonical equivalent draft (/var/log/) re-enables actions and targets confirmed directory
    pathInput.value = '/var/log/';
    pathInput.dispatchEvent(new Event('input', { bubbles: true }));
    await tick();
    expect(uploadBtn.disabled).toBe(false);
    expect(previewBtn.disabled).toBe(false);

    // Row preview works and targets /var/log/app.log, never /etc/shadow
    previewBtn.click();
    await flushUi(4);
    expect(readSpy).toHaveBeenCalledWith('sess-alpha', '/var/log/app.log');
    expect(readSpy).not.toHaveBeenCalledWith('sess-alpha', '/etc/shadow/app.log');

    // Close preview
    const closeBtn = target.querySelector('.file-preview-panel .close-btn') as HTMLButtonElement;
    closeBtn?.click();
    await flushUi(2);

    // Download action targets confirmed directory /var/log
    appLogRow.click(); // select app.log
    await flushUi(2);
    expect(downloadBtn.disabled).toBe(false);
    downloadBtn.click();
    await flushUi(4);
    expect(downloadSpy).toHaveBeenCalledWith('sess-alpha', '/var/log/app.log');
    expect(downloadSpy).not.toHaveBeenCalledWith('sess-alpha', '/etc/shadow/app.log');

    // Rename action targets confirmed directory /var/log
    vi.spyOn(window, 'prompt').mockReturnValueOnce('renamed.log');
    renameBtn.click();
    await flushUi(4);
    expect(renameSpy).toHaveBeenCalledWith('sess-alpha', '/var/log/app.log', '/var/log/renamed.log');

    // Delete action targets confirmed directory /var/log
    deleteBtn.click();
    await flushUi(4);
    expect(deleteSpy).toHaveBeenCalledWith('sess-alpha', '/var/log/app.log', false);

    // Upload action targets confirmed directory /var/log
    uploadBtn.click();
    await flushUi(4);
    expect(uploadSpy).toHaveBeenCalledWith('sess-alpha', '/var/log');
    expect(uploadSpy).not.toHaveBeenCalledWith('sess-alpha', '/etc/shadow');

    await unmountHarness(harness);
  });

  it('genuinely confirmed root directory "/" builds valid targets without blanket ban', async () => {
    vi.spyOn(tauriClient, 'listSftpFiles').mockResolvedValue([
      { name: 'root-file.txt', isDirectory: false, size: '100 B', permissions: 'rw-r--r--', modifiedAt: '2026-10-10' },
    ]);
    const readSpy = vi.spyOn(tauriClient, 'readSftpFile').mockResolvedValue('root content');
    const uploadSpy = vi.spyOn(tauriClient, 'prepareSftpUpload').mockResolvedValue({
      proposalId: 'p-up-root',
      digest: 'd-up-root',
      command: 'upload /',
      hostId: 'host-alpha',
      sessionId: 'sess-alpha',
      riskLevel: 'high',
      capability: 'sftp:upload',
    } as any);

    const onReviewCommand = vi.fn();
    const harness = mountHarness({
      activeHostId: 'host-alpha',
      activeSessionId: 'sess-alpha',
      activeSessionStatus: 'connected',
      restoredPath: '/',
      onReviewCommand,
    });

    await flushUi(8);
    expect(target.textContent).toContain('root-file.txt');

    // Row preview targets /root-file.txt
    const row = target.querySelector('tbody tr') as HTMLTableRowElement;
    const previewBtn = row.querySelector('.inline-btn') as HTMLButtonElement;
    previewBtn.click();
    await flushUi(4);

    expect(readSpy).toHaveBeenCalledWith('sess-alpha', '/root-file.txt');

    // Upload targets '/'
    const uploadBtn = target.querySelector('button[title="安全上传"]') as HTMLButtonElement;
    expect(uploadBtn.disabled).toBe(false);
    uploadBtn.click();
    await flushUi(4);

    expect(uploadSpy).toHaveBeenCalledWith('sess-alpha', '/');

    // Go parent is disabled at root
    const goParentBtn = target.querySelector('button[title="上级目录"]') as HTMLButtonElement;
    expect(goParentBtn.disabled).toBe(true);

    await unmountHarness(harness);
  });

  it('confirmed empty directory allows upload and create but disables download', async () => {
    vi.spyOn(tauriClient, 'listSftpFiles').mockResolvedValue([]);

    const harness = mountHarness({
      activeHostId: 'host-alpha',
      activeSessionId: 'sess-alpha',
      activeSessionStatus: 'connected',
      restoredPath: '/empty-folder',
    });

    await flushUi(8);
    expect(target.querySelectorAll('tbody tr').length).toBe(0);

    const uploadBtn = target.querySelector('button[title="安全上传"]') as HTMLButtonElement;
    const newFileBtn = target.querySelector('button[title="新建文件"]') as HTMLButtonElement;
    const newDirBtn = target.querySelector('button[title="新建目录"]') as HTMLButtonElement;
    const downloadBtn = target.querySelector('button[title="下载选中文件"]') as HTMLButtonElement;

    // Supported create and upload are enabled
    expect(uploadBtn.disabled).toBe(false);
    expect(newFileBtn.disabled).toBe(false);
    expect(newDirBtn.disabled).toBe(false);
    // Download disabled because no file selected
    expect(downloadBtn.disabled).toBe(true);

    await unmountHarness(harness);
  });

  it('delayed preview/preparation/download callbacks across switch/close/unmount are invalidated; download completion does not crash when selection cleared', async () => {
    const { promise: readPromise, resolve: resolveRead } = defer<string>();
    const { promise: uploadPromise, resolve: resolveUpload } = defer<any>();
    const { promise: downloadPromise, resolve: resolveDownload } = defer<string>();

    vi.spyOn(tauriClient, 'listSftpFiles').mockResolvedValue(FILES_ALPHA);
    vi.spyOn(tauriClient, 'readSftpFile').mockReturnValue(readPromise);
    vi.spyOn(tauriClient, 'prepareSftpUpload').mockReturnValue(uploadPromise);
    vi.spyOn(tauriClient, 'downloadSftpFile').mockReturnValue(downloadPromise);

    const onReviewCommand = vi.fn();
    const harness = mountHarness({
      activeHostId: 'host-alpha',
      activeSessionId: 'sess-alpha',
      activeSessionStatus: 'connected',
      restoredPath: '/var/log',
      onReviewCommand,
    });

    await flushUi(8);

    // 1. Delayed preview closed before completion
    const rows = target.querySelectorAll('tbody tr');
    const firstRow = rows[0] as HTMLTableRowElement;
    const previewBtn = firstRow.querySelector('.inline-btn') as HTMLButtonElement;
    previewBtn.click();
    await flushUi(2);

    expect(target.querySelector('.file-preview-panel')).not.toBeNull();

    // Close preview while read is still in flight
    const closeBtn = target.querySelector('.file-preview-panel .close-btn') as HTMLButtonElement;
    closeBtn.click();
    await flushUi(2);

    expect(target.querySelector('.file-preview-panel')).toBeNull();

    // Now deferred read resolves
    resolveRead!('delayed content should not show');
    await flushUi(4);

    // Preview panel must remain closed
    expect(target.querySelector('.file-preview-panel')).toBeNull();

    // 2. Delayed upload preparation switched before completion
    const uploadBtn = target.querySelector('button[title="安全上传"]') as HTMLButtonElement;
    uploadBtn.click();
    await flushUi(2);

    // Switch host while preparation in flight
    harness.updateSession('host-beta', 'sess-beta', 'connected', '/var/log/beta');
    await flushUi(4);

    // Now upload promise resolves
    resolveUpload!({
      proposalId: 'p-alpha-late',
      digest: 'd-alpha-late',
      command: 'upload /var/log',
      hostId: 'host-alpha',
      sessionId: 'sess-alpha',
      riskLevel: 'medium',
      capability: 'sftp:upload',
    });
    await flushUi(4);

    // Review dialog must NOT be opened for the stale proposal
    expect(onReviewCommand).not.toHaveBeenCalled();

    // 3. Switch back to host-alpha and test download completion when selection is cleared
    harness.updateSession('host-alpha', 'sess-alpha', 'connected', '/var/log');
    await flushUi(8);

    const reloadedRows = target.querySelectorAll('tbody tr');
    const reloadedFirstRow = reloadedRows[0] as HTMLTableRowElement;
    reloadedFirstRow.click();
    await flushUi(2);

    const downloadBtn = target.querySelector('button[title="下载选中文件"]') as HTMLButtonElement;
    expect(downloadBtn.disabled).toBe(false);
    downloadBtn.click();
    await flushUi(2);

    // Clear selection while download is in flight by disconnecting
    harness.setSessionStatus('disconnected');
    await flushUi(4);

    // Now download finishes late
    expect(() => {
      resolveDownload!('download-ok');
    }).not.toThrow();
    await flushUi(4);

    // No crash occurred, disconnect notice maintained
    expect(target.textContent).toContain('SSH 会话尚未连接');

    await unmountHarness(harness);
  });

  it('proposal onSuccess callback does not reload different view across context switch', async () => {
    const listSpy = vi.spyOn(tauriClient, 'listSftpFiles').mockResolvedValue(FILES_ALPHA);
    vi.spyOn(tauriClient, 'prepareSftpUpload').mockResolvedValue({
      proposalId: 'p-up',
      digest: 'd-up',
      command: 'upload /var/log',
      hostId: 'host-alpha',
      sessionId: 'sess-alpha',
      riskLevel: 'medium',
      capability: 'sftp:upload',
    } as any);

    let capturedOnSuccess: (() => void) | undefined;
    const onReviewCommand = vi.fn((op: any) => {
      capturedOnSuccess = op.onSuccess;
    });

    const harness = mountHarness({
      activeHostId: 'host-alpha',
      activeSessionId: 'sess-alpha',
      activeSessionStatus: 'connected',
      restoredPath: '/var/log',
      onReviewCommand,
    });

    await flushUi(8);

    const uploadBtn = target.querySelector('button[title="安全上传"]') as HTMLButtonElement;
    uploadBtn.click();
    await flushUi(4);

    expect(onReviewCommand).toHaveBeenCalledTimes(1);
    expect(capturedOnSuccess).toBeDefined();

    // Switch context to host-beta
    harness.updateSession('host-beta', 'sess-beta', 'connected', '/var/log/beta');
    await flushUi(6);

    listSpy.mockClear();

    // Now trigger the old proposal's onSuccess callback
    capturedOnSuccess!();
    await flushUi(6);

    // Stale onSuccess must NOT have triggered a reload in the new context
    expect(listSpy).not.toHaveBeenCalled();

    await unmountHarness(harness);
  });

  it('tool tab switching: connected A -> another tool tab -> B -> A invalidates pending callbacks without hidden SFTP fetches, and returning to SFTP loads current directory', async () => {
    vi.spyOn(tauriClient, 'listPortForwards').mockResolvedValue([]);
    const listSpy = vi.spyOn(tauriClient, 'listSftpFiles').mockImplementation((sess, path) => {
      if (sess === 'sess-alpha') return Promise.resolve(FILES_ALPHA);
      if (sess === 'sess-beta') return Promise.resolve(FILES_BETA);
      return Promise.resolve([]);
    });

    const { promise: uploadPromiseAlpha, resolve: resolveUploadAlpha } = defer();
    vi.spyOn(tauriClient, 'prepareSftpUpload').mockReturnValue(uploadPromiseAlpha);

    const onReviewCommand = vi.fn();
    const harness = mountHarness({
      activeHostId: 'host-alpha',
      activeSessionId: 'sess-alpha',
      activeSessionStatus: 'connected',
      restoredPath: '/var/log/alpha',
      onReviewCommand,
    });

    await flushUi(8);
    expect(target.textContent).toContain('app.log');

    // 1. Initiate upload in SFTP tab (preparation in flight)
    const uploadBtn = target.querySelector('button[title="安全上传"]') as HTMLButtonElement;
    uploadBtn.click();
    await flushUi(2);

    // 2. Switch to Ports tool tab using actual DOM click
    const portsTabBtn = target.querySelector('button[data-testid="tool-tab-ports"]') as HTMLButtonElement;
    expect(portsTabBtn).not.toBeNull();
    portsTabBtn.click();
    await flushUi(4);

    expect(target.textContent).toContain('SSH 端口隧道与转发映射');
    listSpy.mockClear();

    // 3. While on Ports tab, transition host: Alpha -> Beta -> Alpha
    harness.updateSession('host-beta', 'sess-beta', 'connected', '/var/log/beta');
    await flushUi(4);
    // Crucial: No hidden SFTP load while another tool tab is active
    expect(listSpy).not.toHaveBeenCalled();

    harness.updateSession('host-alpha', 'sess-alpha', 'connected', '/var/log/alpha');
    await flushUi(4);
    expect(listSpy).not.toHaveBeenCalled();

    // 4. Resolve the old upload preparation from host-alpha visit 1
    resolveUploadAlpha({
      proposalId: 'p-alpha-old',
      digest: 'd-alpha-old',
      command: 'upload /var/log/alpha',
      hostId: 'host-alpha',
      sessionId: 'sess-alpha',
      riskLevel: 'medium',
      capability: 'sftp:upload',
    });
    await flushUi(4);

    // Stale preparation callback must be rejected even though host/session ID match
    expect(onReviewCommand).not.toHaveBeenCalled();

    // 5. Switch back to SFTP tab using actual DOM click
    const sftpTabBtn = target.querySelector('button[data-testid="tool-tab-sftp"]') as HTMLButtonElement;
    sftpTabBtn.click();
    await flushUi(8);

    // Returning to SFTP loads the current directory for host-alpha
    expect(listSpy).toHaveBeenCalledWith('sess-alpha', '/var/log/alpha');
    expect(target.textContent).toContain('app.log');

    await unmountHarness(harness);
  });

  it('same session directory navigation A -> B -> A invalidates old preview/error/review/onSuccess callbacks while preserving unchanged-origin success', async () => {
    const listSpy = vi.spyOn(tauriClient, 'listSftpFiles').mockImplementation((sess, path) => {
      if (path === '/dir-a') {
        return Promise.resolve([
          { name: 'file-a.txt', isDirectory: false, size: '1 KB', permissions: 'rw-r--', modifiedAt: '2026-10-10' },
        ]);
      }
      if (path === '/dir-b') {
        return Promise.resolve([
          { name: 'file-b.txt', isDirectory: false, size: '2 KB', permissions: 'rw-r--', modifiedAt: '2026-10-10' },
        ]);
      }
      return Promise.resolve([]);
    });

    const { promise: readPromiseA, resolve: resolveReadA } = defer<string>();
    vi.spyOn(tauriClient, 'readSftpFile').mockReturnValue(readPromiseA);

    let capturedOnSuccessA: (() => void) | undefined;
    const onReviewCommand = vi.fn((op: any) => {
      capturedOnSuccessA = op.onSuccess;
    });

    vi.spyOn(tauriClient, 'prepareSftpUpload').mockResolvedValueOnce({
      proposalId: 'p-a1',
      digest: 'd-a1',
      command: 'upload /dir-a',
      hostId: 'host-alpha',
      sessionId: 'sess-alpha',
      riskLevel: 'medium',
      capability: 'sftp:upload',
    } as any);

    const harness = mountHarness({
      activeHostId: 'host-alpha',
      activeSessionId: 'sess-alpha',
      activeSessionStatus: 'connected',
      restoredPath: '/dir-a',
      onReviewCommand,
    });

    await flushUi(8);
    expect(target.textContent).toContain('file-a.txt');

    // 1. In /dir-a (revision 1), open preview for file-a.txt (read in flight)
    const row = target.querySelector('tbody tr') as HTMLTableRowElement;
    const previewBtn = row.querySelector('.inline-btn') as HTMLButtonElement;
    previewBtn.click();
    await flushUi(2);
    expect(target.querySelector('.file-preview-panel')).not.toBeNull();

    // 2. Prepare upload in /dir-a and capture its onSuccess
    const uploadBtn = target.querySelector('button[title="安全上传"]') as HTMLButtonElement;
    uploadBtn.click();
    await flushUi(4);
    expect(onReviewCommand).toHaveBeenCalledTimes(1);
    expect(capturedOnSuccessA).toBeDefined();

    // Close preview before navigating
    const closeBtn = target.querySelector('.file-preview-panel .close-btn') as HTMLButtonElement;
    closeBtn?.click();
    await flushUi(2);

    // 3. Navigate directory: /dir-a -> /dir-b
    const pathInput = target.querySelector('.path-bar input') as HTMLInputElement;
    pathInput.value = '/dir-b';
    pathInput.dispatchEvent(new Event('input', { bubbles: true }));
    pathInput.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await flushUi(6);
    expect(target.textContent).toContain('file-b.txt');

    // 4. Navigate back: /dir-b -> /dir-a (A -> B -> A cycle)
    pathInput.value = '/dir-a';
    pathInput.dispatchEvent(new Event('input', { bubbles: true }));
    pathInput.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await flushUi(6);
    expect(target.textContent).toContain('file-a.txt');

    // 5. Late read callback resolves from visit 1
    resolveReadA('stale preview text from visit 1');
    await flushUi(4);
    // Stale preview must NOT display
    expect(target.querySelector('.file-preview-panel')).toBeNull();

    // 6. Old onSuccess from visit 1 is invoked
    listSpy.mockClear();
    capturedOnSuccessA!();
    await flushUi(4);
    // Old onSuccess must NOT issue a list reload for the newer snapshot
    expect(listSpy).not.toHaveBeenCalled();

    // 7. Unchanged-origin success still works normally
    let freshOnSuccess: (() => void) | undefined;
    onReviewCommand.mockImplementationOnce((op: any) => {
      freshOnSuccess = op.onSuccess;
    });
    vi.spyOn(tauriClient, 'prepareSftpUpload').mockResolvedValueOnce({
      proposalId: 'p-a2',
      digest: 'd-a2',
      command: 'upload /dir-a',
      hostId: 'host-alpha',
      sessionId: 'sess-alpha',
      riskLevel: 'medium',
      capability: 'sftp:upload',
    } as any);

    uploadBtn.click();
    await flushUi(4);
    expect(freshOnSuccess).toBeDefined();

    freshOnSuccess!();
    await flushUi(4);
    expect(listSpy).toHaveBeenCalledWith('sess-alpha', '/dir-a');

    await unmountHarness(harness);
  });

  it('selecting a different file resets an in-flight loading preview without leaving it stuck', async () => {
    vi.spyOn(tauriClient, 'listSftpFiles').mockResolvedValue(FILES_ALPHA);
    const { promise: readPromise1, resolve: resolveRead1 } = defer<string>();
    vi.spyOn(tauriClient, 'readSftpFile').mockReturnValue(readPromise1);

    const harness = mountHarness({
      activeHostId: 'host-alpha',
      activeSessionId: 'sess-alpha',
      activeSessionStatus: 'connected',
      restoredPath: '/var/log',
    });

    await flushUi(8);

    // Open preview for row 0 (app.log)
    const rows = target.querySelectorAll('tbody tr');
    const row0 = rows[0] as HTMLTableRowElement;
    const previewBtn0 = row0.querySelector('.inline-btn') as HTMLButtonElement;
    previewBtn0.click();
    await flushUi(2);

    expect(target.querySelector('.file-preview-panel')).not.toBeNull();
    expect(target.querySelector('.file-preview-panel')?.textContent).toContain('正在安全读取远端文件');

    // Click row 1 (nginx.conf) to select another file
    const row1 = rows[1] as HTMLTableRowElement;
    row1.click();
    await flushUi(2);

    // Old preview for app.log is closed/reset, not left permanently loading
    expect(target.querySelector('.file-preview-panel')).toBeNull();

    // Late resolution does not reopen preview
    resolveRead1('app.log content');
    await flushUi(4);
    expect(target.querySelector('.file-preview-panel')).toBeNull();

    await unmountHarness(harness);
  });

  it('reloadSftp rejects unconfirmed or invalid empty path without silent substitution, while preserving explicit "/"', async () => {
    const listSpy = vi.spyOn(tauriClient, 'listSftpFiles').mockResolvedValue(FILES_ALPHA);
    const uploadSpy = vi.spyOn(tauriClient, 'prepareSftpUpload').mockResolvedValue({} as any);

    const harness = mountHarness({
      activeHostId: 'host-alpha',
      activeSessionId: 'sess-alpha',
      activeSessionStatus: 'connected',
      restoredPath: '/var/log',
    });

    await flushUi(8);
    expect(target.textContent).toContain('app.log');

    // Clear draft and refresh: handleUserPathSubmit recovers via remote-home / restored path
    const pathInput = target.querySelector('.path-bar input') as HTMLInputElement;
    pathInput.value = '';
    pathInput.dispatchEvent(new Event('input', { bubbles: true }));
    await tick();

    const refreshBtn = target.querySelector('button[title="刷新"]') as HTMLButtonElement;
    expect(refreshBtn.disabled).toBe(false);

    // Actions are disabled for blank draft
    const uploadBtn = target.querySelector('button[title="安全上传"]') as HTMLButtonElement;
    expect(uploadBtn.disabled).toBe(true);
    uploadBtn.click();
    await flushUi(2);
    // Blank draft does not invent root or upload to '/'
    expect(uploadSpy).not.toHaveBeenCalled();

    // Refreshing blank input triggers supported recovery workflow
    listSpy.mockClear();
    refreshBtn.click();
    await flushUi(8);
    expect(listSpy).toHaveBeenCalledWith('sess-alpha', '/var/log');

    await unmountHarness(harness);
  });

  describe('stale preview completion and lifecycle invalidation regressions', () => {
    describe.each([
      { settleType: 'success', replacementTiming: 'while_replacement_loading' },
      { settleType: 'rejection', replacementTiming: 'while_replacement_loading' },
      { settleType: 'success', replacementTiming: 'after_replacement_completed' },
      { settleType: 'rejection', replacementTiming: 'after_replacement_completed' },
    ])('close/reopen same file ($settleType, $replacementTiming)', ({ settleType, replacementTiming }) => {
      it(`settling old ${settleType} ${replacementTiming} preserves replacement preview and does not close or overwrite it`, async () => {
        const { promise: p1Promise, resolve: resolveP1, reject: rejectP1 } = defer<string>();
        const { promise: p2Promise, resolve: resolveP2 } = defer<string>();

        let callCount = 0;
        vi.spyOn(tauriClient, 'listSftpFiles').mockResolvedValue(FILES_ALPHA);
        vi.spyOn(tauriClient, 'readSftpFile').mockImplementation(() => {
          callCount += 1;
          if (callCount === 1) return p1Promise;
          return p2Promise;
        });

        const harness = mountHarness({
          activeHostId: 'host-alpha',
          activeSessionId: 'sess-alpha',
          activeSessionStatus: 'connected',
          restoredPath: '/var/log',
        });

        await flushUi(8);

        // 1. Open preview for app.log (p1 starts)
        const row0 = target.querySelectorAll('tbody tr')[0] as HTMLTableRowElement;
        const previewBtn0 = row0.querySelector('.inline-btn') as HTMLButtonElement;
        previewBtn0.click();
        await flushUi(2);

        expect(target.querySelector('.file-preview-panel')).not.toBeNull();
        expect(callCount).toBe(1);

        // 2. Explicitly close preview
        const closeBtn = target.querySelector('.file-preview-panel .close-btn') as HTMLButtonElement;
        closeBtn.click();
        await flushUi(2);
        expect(target.querySelector('.file-preview-panel')).toBeNull();

        // 3. Reopen preview for the exact same file (p2 starts)
        previewBtn0.click();
        await flushUi(2);
        expect(target.querySelector('.file-preview-panel')).not.toBeNull();
        expect(callCount).toBe(2);

        if (replacementTiming === 'while_replacement_loading') {
          // p2 is currently loading
          expect(target.querySelector('.preview-state')?.textContent).toContain('正在安全读取远端文件');

          // Now old p1 settles (while p2 is loading)
          if (settleType === 'success') {
            resolveP1('stale p1 content');
          } else {
            rejectP1(new Error('stale p1 error'));
          }
          await flushUi(4);

          // Replacement p2 MUST remain open and still loading!
          expect(target.querySelector('.file-preview-panel')).not.toBeNull();
          expect(target.querySelector('.preview-state')?.textContent).toContain('正在安全读取远端文件');
          expect(target.querySelector('.file-preview-panel')?.textContent).not.toContain('stale p1 content');
          expect(target.querySelector('.file-preview-panel')?.textContent).not.toContain('stale p1 error');

          // Now fresh p2 resolves
          resolveP2('fresh p2 content');
          await flushUi(4);

          // Replacement p2 displays its own content
          expect(target.querySelector('.file-preview-panel')).not.toBeNull();
          expect(target.querySelector('.file-preview-panel')?.textContent).toContain('fresh p2 content');
          expect(target.querySelector('.file-preview-panel')?.textContent).not.toContain('stale p1 content');
          expect(target.querySelector('.file-preview-panel')?.textContent).not.toContain('stale p1 error');
        } else {
          // replacementTiming === 'after_replacement_completed'
          // p2 completes before p1 settles
          resolveP2('fresh p2 content');
          await flushUi(4);

          expect(target.querySelector('.file-preview-panel')).not.toBeNull();
          expect(target.querySelector('.file-preview-panel')?.textContent).toContain('fresh p2 content');

          // Now old p1 settles
          if (settleType === 'success') {
            resolveP1('stale p1 content');
          } else {
            rejectP1(new Error('stale p1 error'));
          }
          await flushUi(4);

          // Completed replacement p2 MUST NOT be erased or closed by old p1!
          expect(target.querySelector('.file-preview-panel')).not.toBeNull();
          expect(target.querySelector('.file-preview-panel')?.textContent).toContain('fresh p2 content');
          expect(target.querySelector('.file-preview-panel')?.textContent).not.toContain('stale p1 content');
          expect(target.querySelector('.file-preview-panel')?.textContent).not.toContain('stale p1 error');
        }

        await unmountHarness(harness);
      });
    });

    it('selecting the same file while its preview is in flight does not strand preview loading', async () => {
      const { promise: p1Promise, resolve: resolveP1 } = defer<string>();
      vi.spyOn(tauriClient, 'listSftpFiles').mockResolvedValue(FILES_ALPHA);
      vi.spyOn(tauriClient, 'readSftpFile').mockReturnValue(p1Promise);

      const harness = mountHarness({
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected',
        restoredPath: '/var/log',
      });

      await flushUi(8);

      // Open preview for row 0 (app.log)
      const row0 = target.querySelectorAll('tbody tr')[0] as HTMLTableRowElement;
      const previewBtn0 = row0.querySelector('.inline-btn') as HTMLButtonElement;
      previewBtn0.click();
      await flushUi(2);

      expect(target.querySelector('.file-preview-panel')).not.toBeNull();
      expect(target.querySelector('.preview-state')?.textContent).toContain('正在安全读取远端文件');

      // Click row 0 to select the same file while preview read is in flight
      row0.click();
      await flushUi(2);

      // Preview should not be closed or stranded
      expect(target.querySelector('.file-preview-panel')).not.toBeNull();

      // Read resolves
      resolveP1('app.log row content');
      await flushUi(4);

      // Preview content displays normally, not closed or stranded loading
      expect(target.querySelector('.file-preview-panel')).not.toBeNull();
      expect(target.querySelector('.file-preview-panel')?.textContent).toContain('app.log row content');

      await unmountHarness(harness);
    });

    it('navigating to another directory immediately closes/resets pending preview; old read does not close fresh same-name preview', async () => {
      const { promise: p1Promise, resolve: resolveP1 } = defer<string>();
      const { promise: p2Promise, resolve: resolveP2 } = defer<string>();

      let readCallCount = 0;
      vi.spyOn(tauriClient, 'readSftpFile').mockImplementation(() => {
        readCallCount += 1;
        if (readCallCount === 1) return p1Promise;
        return p2Promise;
      });

      vi.spyOn(tauriClient, 'listSftpFiles').mockImplementation((sess, path) => {
        if (path === '/dir-a') {
          return Promise.resolve([
            { name: 'app.log', isDirectory: false, size: '1 KB', permissions: 'rw-r--', modifiedAt: '2026-10-10' },
          ]);
        }
        if (path === '/dir-b') {
          return Promise.resolve([
            { name: 'app.log', isDirectory: false, size: '2 KB', permissions: 'rw-r--', modifiedAt: '2026-10-10' },
          ]);
        }
        return Promise.resolve([]);
      });

      const harness = mountHarness({
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected',
        restoredPath: '/dir-a',
      });

      await flushUi(8);

      // 1. In /dir-a, start preview for app.log
      const row0 = target.querySelectorAll('tbody tr')[0] as HTMLTableRowElement;
      const previewBtn0 = row0.querySelector('.inline-btn') as HTMLButtonElement;
      previewBtn0.click();
      await flushUi(2);

      expect(target.querySelector('.file-preview-panel')).not.toBeNull();
      expect(target.querySelector('.preview-state')?.textContent).toContain('正在安全读取远端文件');

      // 2. Navigate to /dir-b while p1 read is still pending
      const pathInput = target.querySelector('.path-bar input') as HTMLInputElement;
      pathInput.value = '/dir-b';
      pathInput.dispatchEvent(new Event('input', { bubbles: true }));
      pathInput.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
      await flushUi(6);

      // Invalidation/reset is immediate at view-lifecycle transition without waiting for old read!
      expect(target.querySelector('.file-preview-panel')).toBeNull();

      // 3. In /dir-b, start a fresh preview for app.log (p2 starts)
      const bRow = target.querySelectorAll('tbody tr')[0] as HTMLTableRowElement;
      const bPreviewBtn = bRow.querySelector('.inline-btn') as HTMLButtonElement;
      bPreviewBtn.click();
      await flushUi(2);

      expect(target.querySelector('.file-preview-panel')).not.toBeNull();
      expect(target.querySelector('.preview-state')?.textContent).toContain('正在安全读取远端文件');

      // 4. Old p1 from /dir-a resolves late
      resolveP1('old dir-a content');
      await flushUi(4);

      // p1 must NOT close /dir-b's preview
      expect(target.querySelector('.file-preview-panel')).not.toBeNull();

      // 5. Fresh p2 resolves
      resolveP2('fresh dir-b content');
      await flushUi(4);

      expect(target.querySelector('.file-preview-panel')).not.toBeNull();
      expect(target.querySelector('.file-preview-panel')?.textContent).toContain('fresh dir-b content');
      expect(target.querySelector('.file-preview-panel')?.textContent).not.toContain('old dir-a content');

      await unmountHarness(harness);
    });

    it('old operation rejection after directory/context invalidation cannot replace current notice/error', async () => {
      const { promise: uploadPromise, reject: rejectUpload } = defer<any>();
      vi.spyOn(tauriClient, 'listSftpFiles').mockResolvedValue(FILES_ALPHA);
      vi.spyOn(tauriClient, 'prepareSftpUpload').mockReturnValue(uploadPromise);

      const harness = mountHarness({
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected',
        restoredPath: '/var/log',
      });

      await flushUi(8);

      // Start upload preparation
      const uploadBtn = target.querySelector('button[title="安全上传"]') as HTMLButtonElement;
      uploadBtn.click();
      await flushUi(2);

      // Transition context: disconnect
      harness.setSessionStatus('disconnected');
      await flushUi(6);

      // Notice should be disconnected notice
      expect(target.textContent).toContain('SSH 会话尚未连接');

      // Now old upload rejects
      rejectUpload(new Error('fatal disk failure on old session'));
      await flushUi(4);

      // Stale rejection must NOT replace or overwrite current notice/error
      expect(target.textContent).toContain('SSH 会话尚未连接');
      expect(target.textContent).not.toContain('fatal disk failure on old session');

      await unmountHarness(harness);
    });

    it('pending directory listing disables toolbar and prevents dispatching requests', async () => {
      const { promise: dirListPromise, resolve: resolveDirList } = defer<SftpFileItem[]>();
      let listCount = 0;
      vi.spyOn(tauriClient, 'listSftpFiles').mockImplementation(() => {
        listCount += 1;
        if (listCount === 1) return Promise.resolve(FILES_ALPHA);
        return dirListPromise;
      });

      const uploadSpy = vi.spyOn(tauriClient, 'prepareSftpUpload');
      const downloadSpy = vi.spyOn(tauriClient, 'downloadSftpFile');

      const harness = mountHarness({
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected',
        restoredPath: '/var/log',
      });

      await flushUi(8);
      expect(target.textContent).toContain('app.log');

      // Navigate to /pending-dir (listing deferred)
      const pathInput = target.querySelector('.path-bar input') as HTMLInputElement;
      pathInput.value = '/pending-dir';
      pathInput.dispatchEvent(new Event('input', { bubbles: true }));
      pathInput.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
      await flushUi(2);

      // Listing is pending (sftpLoading is true)
      const uploadBtn = target.querySelector('button[title="安全上传"]') as HTMLButtonElement;
      const downloadBtn = target.querySelector('button[title="下载选中文件"]') as HTMLButtonElement;
      const newFileBtn = target.querySelector('button[title="新建文件"]') as HTMLButtonElement;
      const newDirBtn = target.querySelector('button[title="新建目录"]') as HTMLButtonElement;
      const goParentBtn = target.querySelector('button[title="上级目录"]') as HTMLButtonElement;

      expect(uploadBtn.disabled).toBe(true);
      expect(downloadBtn.disabled).toBe(true);
      expect(newFileBtn.disabled).toBe(true);
      expect(newDirBtn.disabled).toBe(true);
      expect(goParentBtn.disabled).toBe(true);

      // Clicks do not dispatch
      uploadBtn.click();
      downloadBtn.click();
      await flushUi(2);

      expect(uploadSpy).not.toHaveBeenCalled();
      expect(downloadSpy).not.toHaveBeenCalled();

      // Resolve pending listing
      resolveDirList([]);
      await flushUi(6);

      await unmountHarness(harness);
    });

    it('component teardown followed by late completion cannot reopen UI or dispatch review/reload', async () => {
      const { promise: readPromise, resolve: resolveRead } = defer<string>();
      const { promise: uploadPromise, resolve: resolveUpload } = defer<any>();

      vi.spyOn(tauriClient, 'listSftpFiles').mockResolvedValue(FILES_ALPHA);
      vi.spyOn(tauriClient, 'readSftpFile').mockReturnValue(readPromise);
      vi.spyOn(tauriClient, 'prepareSftpUpload').mockReturnValue(uploadPromise);

      const onReviewCommand = vi.fn();
      const onPathConfirmed = vi.fn();

      const harness = mountHarness({
        activeHostId: 'host-alpha',
        activeSessionId: 'sess-alpha',
        activeSessionStatus: 'connected',
        restoredPath: '/var/log',
        onReviewCommand,
        onPathConfirmed,
      });

      await flushUi(8);

      // In-flight preview
      const row0 = target.querySelectorAll('tbody tr')[0] as HTMLTableRowElement;
      const previewBtn0 = row0.querySelector('.inline-btn') as HTMLButtonElement;
      previewBtn0.click();
      await flushUi(2);

      expect(target.querySelector('.file-preview-panel')).not.toBeNull();

      // In-flight upload
      const uploadBtn = target.querySelector('button[title="安全上传"]') as HTMLButtonElement;
      uploadBtn.click();
      await flushUi(2);

      // Now teardown component
      await unmountHarness(harness);
      await flushUi(2);

      expect(target.querySelector('.file-preview-panel')).toBeNull();

      // Late completions occur after unmount
      resolveRead('late read after unmount');
      resolveUpload({
        proposalId: 'p-late',
        digest: 'd-late',
        command: 'upload /var/log',
        hostId: 'host-alpha',
        sessionId: 'sess-alpha',
        riskLevel: 'medium',
        capability: 'sftp:upload',
      });
      await flushUi(4);

      // Late completion must NOT reopen UI or call review/confirmation callbacks
      expect(target.querySelector('.file-preview-panel')).toBeNull();
      expect(onReviewCommand).not.toHaveBeenCalled();
    });
  });
});
