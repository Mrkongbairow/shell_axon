import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mount, tick, unmount } from 'svelte';
import SftpPanelHarness from './fixtures/SftpPanelHarness.svelte';
import * as ipc from '../services/tauriClient';
import { MAX_DOWNLOAD_SELECTION } from '../services/sftpTransfers';
import type { SftpFileItem } from '../types/workspace';

const invokeMock = vi.hoisted(() => vi.fn());
vi.mock('@tauri-apps/api/core', () => ({ invoke: invokeMock }));

function entry(name: string, isDirectory = false): SftpFileItem {
  return { name, isDirectory, size: '10 B', permissions: 'rw-r--r--', modifiedAt: '2026-12-16' };
}

const files = [entry('alpha.txt'), entry('folder', true), entry('配置 2.txt'), entry('last.log')];
let target: HTMLElement;
let dispose: (() => Promise<void>) | undefined;
const pending: (() => void)[] = [];

function deferred<T>(fallback: T) {
  let resolve!: (value: T) => void;
  let reject!: (error: unknown) => void;
  const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej; });
  pending.push(() => resolve(fallback));
  return { promise, resolve, reject };
}

function get<T extends HTMLElement = HTMLButtonElement>(selector: string) {
  const result = target.querySelector<T>(selector);
  if (!result) throw new Error('Missing element ' + selector);
  return result;
}

const download = () => get('button[title="下载选中文件"]');
const selectAll = () => get<HTMLInputElement>('thead input[type="checkbox"]');
const check = (name: string) => get<HTMLInputElement>(`input[aria-label="选择文件 ${name}"]`);
const selected = () => Array.from(target.querySelectorAll('tr.selected .file-name'), el => el.textContent);
const queue = () => target.querySelector('[data-testid="transfer-queue"]');

// Let the entire chain of mocked IPC promises settle before checking the rendered state.
async function flushRequests() {
  await new Promise<void>(resolve => setTimeout(resolve, 0));
  await tick();
}

async function open(list = files, restoredPath = '/logs') {
  vi.spyOn(ipc, 'listSftpFiles').mockResolvedValue(list);
  const harness = mount(SftpPanelHarness, { target, props: { restoredPath } });
  dispose = () => unmount(harness);
  harness.setGeneration(7);
  await tick();
  await tick();
  expect(target.querySelectorAll('tbody tr')).toHaveLength(list.length);
  return harness;
}

async function close() {
  const teardown = dispose;
  dispose = undefined;
  await teardown?.();
}

function emit(patch: Partial<ipc.SftpTransferProgressEvent> = {}) {
  ipc.emitMockSftpTransferProgress({
    transferId: 't-1', sessionId: 'sess-alpha', generation: 7, direction: 'download',
    filename: 'alpha.txt', bytesCompleted: 40, bytesTotal: 100, progressPercent: 40,
    speedFormatted: '40 B/s', status: 'in_progress', ...patch,
  });
}

beforeEach(() => {
  target = document.createElement('div');
  document.body.appendChild(target);
});

afterEach(async () => {
  try {
    await close();
  } finally {
    pending.splice(0).forEach(settle => settle());
    await tick();
    vi.restoreAllMocks();
    target.remove();
  }
});

describe('SFTP download selection', () => {
  it('retains link flags across native IPC and excludes links from select all', async () => {
    const descriptor = Object.getOwnPropertyDescriptor(window, '__TAURI_INTERNALS__');
    let listing: SftpFileItem[];
    try {
      Object.defineProperty(window, '__TAURI_INTERNALS__', { value: {}, configurable: true });
      invokeMock.mockResolvedValueOnce([
        { name: 'regular', is_directory: false, is_symlink: false },
        { name: 'alias', is_directory: false, is_symlink: true },
        { name: 'other-alias', isDirectory: false, isSymlink: true },
      ]);
      listing = await ipc.listSftpFiles('sess-alpha', '/logs');
      expect(invokeMock).toHaveBeenCalledWith('list_sftp_files', { req: { sessionId: 'sess-alpha', path: '/logs' } });
    } finally {
      if (descriptor) Object.defineProperty(window, '__TAURI_INTERNALS__', descriptor);
      else Reflect.deleteProperty(window, '__TAURI_INTERNALS__');
      invokeMock.mockReset();
    }
    await open(listing);
    expect(target.querySelectorAll('.file-link')).toHaveLength(2);
    selectAll().click();
    await tick();
    expect(selected()).toEqual(['regular']);
    check('alias').click();
    await tick();
    expect(selected()).toEqual(['regular', 'alias']);
  });

  it('mixes single click, checkboxes and Ctrl-click; excludes folders and malformed names', async () => {
    await open([...files, ...['..', '.', 'a/b', 'bad\\name', 'file '].map(name => entry(name))]);
    const rows = target.querySelectorAll<HTMLTableRowElement>('tbody tr');
    expect(rows[1]?.querySelector('input')).toBeNull();
    for (const name of ['..', '.', 'a/b', 'file ']) expect(check(name).disabled).toBe(true);
    expect(rows[7]?.querySelector('input')?.disabled).toBe(true);
    rows[0]?.click();
    await tick();
    expect(check('alpha.txt').checked).toBe(true);
    expect(selectAll().indeterminate).toBe(true);
    check('配置 2.txt').click();
    await tick();
    expect(selected()).toEqual(['alpha.txt', '配置 2.txt']);
    rows[3]?.dispatchEvent(new MouseEvent('click', { bubbles: true, ctrlKey: true }));
    await tick();
    expect(selectAll().checked).toBe(true);
    expect(selectAll().indeterminate).toBe(false);
    check('配置 2.txt').click();
    await tick();
    expect(selected()).toEqual(['alpha.txt', 'last.log']);
    selectAll().click();
    await tick();
    expect(selected()).toEqual(['alpha.txt', '配置 2.txt', 'last.log']);
    expect(download().textContent).toContain('(3)');
    get('.selection-bar button:last-child').click();
    await tick();
    expect(selected()).toEqual([]);
    expect(download().disabled).toBe(true);
  });

  it('never silently selects a subset of a large listing', async () => {
    await open(Array.from({ length: MAX_DOWNLOAD_SELECTION + 1 }, (_, index) => entry(String(index))));
    expect(selectAll().disabled).toBe(true);
    expect(selectAll().title).toContain(String(MAX_DOWNLOAD_SELECTION));
    for (let index = 0; index < MAX_DOWNLOAD_SELECTION; index++) check(String(index)).click();
    await tick();
    expect(selected()).toHaveLength(MAX_DOWNLOAD_SELECTION);
    expect(check(String(MAX_DOWNLOAD_SELECTION)).disabled).toBe(true);
    check('0').click();
    await tick();
    expect(check(String(MAX_DOWNLOAD_SELECTION)).disabled).toBe(false);
  });

  it('copies absolute paths in listing order on demand and surfaces clipboard rejection', async () => {
    const original = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
    const writeText = vi.fn().mockResolvedValueOnce(undefined).mockRejectedValueOnce(new Error('denied'));
    try {
      Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
      await open(files, '/');
      check('配置 2.txt').click();
      check('alpha.txt').click();
      await tick();
      expect(writeText).not.toHaveBeenCalled();
      get('.copy-paths').click();
      await flushRequests();
      expect(writeText).toHaveBeenCalledWith('/alpha.txt\n/配置 2.txt');
      expect(target.textContent).toContain('已复制 2 条远端路径');
      get('.copy-paths').click();
      await flushRequests();
      expect(get('[role="alert"]').textContent).toContain('复制失败');
      expect(selected()).toHaveLength(2);
    } finally {
      if (original) Object.defineProperty(navigator, 'clipboard', original);
      else Reflect.deleteProperty(navigator, 'clipboard');
    }
  });
});

describe('SFTP native dialog sequencing', () => {
  it('opens one dialog per file, ignores duplicate clicks and removes only confirmed successes', async () => {
    const first = deferred('ok');
    const second = deferred('ok');
    const save = vi.spyOn(ipc, 'downloadSftpFile').mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
    await open(files, '/');
    check('配置 2.txt').click();
    check('alpha.txt').click();
    await tick();
    download().click();
    download().click();
    await tick();
    expect(save.mock.calls).toEqual([['sess-alpha', '/alpha.txt']]);
    expect(download().disabled).toBe(true);
    expect(check('last.log').disabled).toBe(true);
    expect(get('.selection-bar').textContent).toContain('下载 1/2');
    expect(queue()).toBeNull();
    first.resolve('t-1');
    await flushRequests();
    expect(save.mock.calls[1]).toEqual(['sess-alpha', '/配置 2.txt']);
    expect(selected()).toEqual(['配置 2.txt']);
    expect(get('.selection-bar').textContent).toContain('下载 2/2');
    second.resolve('t-2');
    await flushRequests();
    expect(selected()).toEqual([]);
    expect(target.textContent).toContain('已下载全部 2 个文件');
    expect(queue()).toBeNull();
  });

  it.each(['用户取消了下载保存', '本地磁盘已满', '下载已被取消或连接已断开'])(
    'stops after %s and retries just the remaining paths on explicit request', async reason => {
      const save = vi.spyOn(ipc, 'downloadSftpFile').mockResolvedValueOnce('t-1')
        .mockRejectedValueOnce(reason).mockResolvedValue('t-next');
      await open();
      selectAll().click();
      await tick();
      download().click();
      await flushRequests();
      expect(save).toHaveBeenCalledTimes(2);
      expect(selected()).toEqual(['配置 2.txt', 'last.log']);
      expect(target.textContent).toContain('已完成 1/3');
      if (reason === '用户取消了下载保存') {
        expect(target.querySelector('[role="alert"]')).toBeNull();
        expect(target.textContent).toContain('已取消保存');
      } else {
        expect(get('[role="alert"]').textContent).toContain(reason);
      }
      download().click();
      await flushRequests();
      expect(save.mock.calls.slice(2)).toEqual([['sess-alpha', '/logs/配置 2.txt'], ['sess-alpha', '/logs/last.log']]);
      expect(target.textContent).toContain('已下载全部 2 个文件');
      expect(selected()).toEqual([]);
    }
  );

  it('stops after the current file without claiming the active transfer was cancelled', async () => {
    const first = deferred('done');
    const save = vi.spyOn(ipc, 'downloadSftpFile').mockReturnValue(first.promise);
    const cancel = vi.spyOn(ipc, 'cancelSftpTransfer').mockResolvedValue(true);
    await open();
    selectAll().click();
    await tick();
    download().click();
    await tick();
    get('.selection-bar button').click();
    await tick();
    expect(get('.selection-bar button').disabled).toBe(true);
    expect(cancel).not.toHaveBeenCalled();
    first.resolve('t-1');
    await flushRequests();
    expect(save).toHaveBeenCalledTimes(1);
    expect(selected()).toEqual(['配置 2.txt', 'last.log']);
    expect(target.textContent).toContain('已停止后续下载，已完成 1/3');
  });

  it.each(['draft', 'refresh', 'folder', 'tab', 'disconnect', 'generation', 'host', 'unmount'])(
    'discards pending dialogs and stale completion after %s', async change => {
      const first = deferred('done');
      const save = vi.spyOn(ipc, 'downloadSftpFile').mockReturnValue(first.promise);
      const harness = await open();
      selectAll().click();
      await tick();
      download().click();
      await tick();
      expect(save).toHaveBeenCalledTimes(1);
      switch (change) {
        case 'draft': {
          const path = get<HTMLInputElement>('.path-bar input');
          path.value = '/new';
          path.dispatchEvent(new Event('input', { bubbles: true }));
          await tick();
          path.value = '/logs';
          path.dispatchEvent(new Event('input', { bubbles: true }));
          break;
        }
        case 'refresh':
          get('button[aria-label="刷新目录"]').click();
          expect(ipc.listSftpFiles).toHaveBeenLastCalledWith('sess-alpha', '/logs');
          break;
        case 'folder':
          get('tbody tr:nth-child(2)').click();
          expect(ipc.listSftpFiles).toHaveBeenLastCalledWith('sess-alpha', '/logs/folder');
          break;
        case 'tab':
          get('[data-testid="tool-tab-snippets"]').click();
          await tick();
          get('[data-testid="tool-tab-sftp"]').click();
          break;
        case 'disconnect':
          harness.setSessionStatus('disconnected');
          await tick();
          harness.setSessionStatus('connected');
          break;
        case 'generation':
          harness.setGeneration(8);
          break;
        case 'host':
          harness.updateSession('host-beta', 'sess-beta', 'connected', '/logs');
          await tick();
          harness.updateSession('host-alpha', 'sess-alpha', 'connected', '/logs');
          break;
        case 'unmount':
          await close();
          break;
      }
      await tick();
      await tick();
      expect(target.querySelector('.selection-bar')).toBeNull();
      expect(selected()).toEqual([]);
      if (change !== 'unmount') {
        expect(download().disabled).toBe(true);
        check('last.log').click();
        await tick();
        expect(download().disabled).toBe(false);
      }
      first.resolve('t-stale');
      await flushRequests();
      expect(save).toHaveBeenCalledTimes(1);
      expect(target.textContent).not.toContain('已下载');
      if (change !== 'unmount') expect(selected()).toEqual(['last.log']);
    }
  );

  it('cannot replace a new batch with the old session’s late rejection', async () => {
    const first = deferred('done');
    const second = deferred('done');
    vi.spyOn(ipc, 'downloadSftpFile').mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
    const harness = await open();
    selectAll().click();
    await tick();
    download().click();
    await tick();
    harness.setGeneration(8);
    await tick();
    await tick();
    check('last.log').click();
    await tick();
    download().click();
    await tick();
    first.reject(new Error('obsolete download'));
    await flushRequests();
    expect(target.textContent).not.toContain('obsolete download');
    expect(download().disabled).toBe(true);
    expect(get('.selection-bar').textContent).toContain('last.log');
    second.resolve('t-new');
    await flushRequests();
    expect(target.textContent).toContain('已安全下载 last.log');
  });
});

describe('SFTP native transfer progress', () => {
  it('retains the actual byte count and fraction on failure, including the accessible label', async () => {
    await open();
    emit();
    emit({ status: 'failed', errorMessage: '写入失败' });
    await tick();
    const bar = get<HTMLDivElement>('[role="progressbar"]');
    expect(bar.getAttribute('aria-label')).toBe('下载 alpha.txt');
    expect(bar.getAttribute('aria-valuenow')).toBe('40');
    expect(bar.getAttribute('aria-valuetext')).toContain('40 / 100 字节');
    expect(get<HTMLDivElement>('.progress-bar-fill').style.width).toBe('40%');
    expect(get('.transfer-fail-reason').textContent).toContain('写入失败');
    expect(target.querySelector('.transfer-action')).toBeNull();
  });

  it('drops unowned events and clears the queue on disconnect or a generation change', async () => {
    const harness = await open();
    emit({ sessionId: '' });
    emit({ transferId: '' });
    emit({ generation: 6 });
    emit({ generation: 8 });
    emit({ sessionId: 'sess-beta' });
    await tick();
    expect(queue()).toBeNull();
    emit();
    await tick();
    expect(queue()).not.toBeNull();
    harness.setGeneration(8);
    await tick();
    emit();
    await tick();
    expect(queue()).toBeNull();
    emit({ generation: 8 });
    await tick();
    expect(queue()).not.toBeNull();
    harness.setSessionStatus('disconnected');
    await tick();
    emit({ generation: 8 });
    await tick();
    expect(queue()).toBeNull();
  });

  it('retains active transfers under history pressure and rejects late regression and resurrection', async () => {
    await open();
    emit();
    emit({ bytesCompleted: 10, progressPercent: 10 });
    for (let i = 0; i < 60; i++) emit({ transferId: 'finished-' + i, status: 'completed' });
    await tick();
    expect(target.querySelectorAll('.transfer-item')).toHaveLength(51);
    expect(get('[data-testid="transfer-t-1"]').textContent).toContain('40%');
    emit({ status: 'completed' });
    emit({ progressPercent: 75, bytesCompleted: 75 });
    await tick();
    expect(get('[data-testid="transfer-t-1"]').textContent).toContain('完成');
    get('[data-testid="btn-clear-transfers"]').click();
    await tick();
    emit();
    await tick();
    expect(queue()).toBeNull();
  });

  it('prevents double cancel, reports rejected requests and waits for a terminal event', async () => {
    const request = deferred(false);
    const cancel = vi.spyOn(ipc, 'cancelSftpTransfer').mockReturnValueOnce(request.promise)
      .mockRejectedValueOnce(new Error('request unavailable')).mockResolvedValue(true);
    await open();
    emit();
    await tick();
    get('.transfer-action').click();
    get('.transfer-action').click();
    await tick();
    expect(cancel.mock.calls).toEqual([['sess-alpha', 't-1']]);
    expect(get('.transfer-action').disabled).toBe(true);
    request.resolve(false);
    await flushRequests();
    expect(get('[role="alert"]').textContent).toContain('未找到正在进行的传输');
    get('.transfer-action').click();
    await flushRequests();
    expect(get('[role="alert"]').textContent).toContain('request unavailable');
    get('.transfer-action').click();
    await flushRequests();
    expect(queue()?.textContent).toContain('已请求取消');
    expect(queue()?.textContent).not.toContain('已取消');
    expect(target.querySelector('[role="alert"]')).toBeNull();
    emit({ status: 'cancelled' });
    await tick();
    expect(queue()?.textContent).toContain('已取消');
    expect(target.querySelector('.transfer-action')).toBeNull();
  });

  it.each(['terminal', 'reconnect'])('ignores late cancel rejection after %s', async change => {
    const request = deferred(false);
    vi.spyOn(ipc, 'cancelSftpTransfer').mockReturnValue(request.promise);
    const harness = await open();
    emit();
    await tick();
    get('.transfer-action').click();
    if (change === 'terminal') emit({ status: 'completed' });
    else {
      harness.setGeneration(8);
      await tick();
      emit({ generation: 8 });
    }
    request.reject(new Error('late cancellation'));
    await flushRequests();
    expect(queue()?.textContent).not.toContain('late cancellation');
    if (change === 'reconnect') expect(get('.transfer-action').disabled).toBe(false);
    else expect(queue()?.textContent).toContain('完成');
  });
});
