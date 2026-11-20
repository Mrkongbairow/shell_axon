import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mount, unmount, tick, flushSync } from 'svelte';
const { invokeMock } = vi.hoisted(() => ({ invokeMock: vi.fn() }));
vi.mock('@tauri-apps/api/core', () => ({ invoke: invokeMock }));
import SftpTextEditor from '../components/SftpTextEditor.svelte';
import SftpPanelHarness from './fixtures/SftpPanelHarness.svelte';
import * as client from '../services/tauriClient';
import type { SftpEditorDocument } from '../services/tauriClient';

const realDocument = (overrides: Partial<SftpEditorDocument> = {}): SftpEditorDocument => ({
  hostId: 'host-alpha', sessionId: 'sess-alpha', generation: 3, path: '/host-alpha/path/file.txt',
  content: 'original\n', revisionToken: 'native-opaque-revision', isDemo: false, saveSupported: false,
  ...overrides,
});
const demoDocument = (overrides: Partial<SftpEditorDocument> = {}) => realDocument({
  isDemo: true, saveSupported: true, revisionToken: null, ...overrides,
});
const proposal = {
  hostId: 'host-alpha', sessionId: 'sess-alpha', proposalId: 'prop-text', digest: 'digest-text',
  command: 'sftp write text /host-alpha/path/file.txt', capability: 'sftp:write_text', riskLevel: 'high',
};
async function flush() {
  for (let i = 0; i < 5; i++) { await new Promise(resolve => setTimeout(resolve, 0)); flushSync(); await tick(); }
}

describe('SFTP complete text editor and native revision contract', () => {
  let target: HTMLDivElement;
  let descriptor: PropertyDescriptor | undefined;
  const instances: ReturnType<typeof mount>[] = [];
  const settle: Array<() => void> = [];
  function deferred<T>(fallback: T) {
    let resolve!: (v: T) => void;
    let reject!: (e: unknown) => void;
    const promise = new Promise<T>((r, j) => { resolve = r; reject = j; });
    settle.push(() => resolve(fallback));
    return { promise, resolve, reject };
  }
  function show(props: Record<string, unknown> = {}) {
    const callbacks = { onClose: vi.fn(), onSaved: vi.fn(), onReleaseError: vi.fn(), onReview: vi.fn() };
    const inst = mount(SftpTextEditor, { target, props: {
      hostId: 'host-alpha', sessionId: 'sess-alpha', path: '/host-alpha/path/file.txt', ...callbacks, ...props,
    } });
    instances.push(inst);
    return { inst, ...callbacks };
  }
  async function dispose(inst: ReturnType<typeof mount>) {
    const index = instances.indexOf(inst);
    await unmount(inst);
    if (index >= 0) instances.splice(index, 1);
    await flush();
  }
  function button(text: string) {
    const result = [...target.querySelectorAll<HTMLButtonElement>('button')].find(b => b.textContent?.trim() === text);
    expect(result, `required button: ${text}`).toBeDefined();
    return result!;
  }
  function edit(text: string) {
    const input = target.querySelector<HTMLTextAreaElement>('textarea');
    expect(input).not.toBeNull();
    input!.value = text;
    input!.dispatchEvent(new Event('input', { bubbles: true }));
    flushSync();
  }
  function reviewed(mock: { mock: { calls: unknown[][] } }) {
    expect(mock.mock.calls).toHaveLength(1);
    const call = mock.mock.calls[0];
    if (!call) throw new Error('Review callback was not delivered');
    const op = call[0] as { proposalId: string; digest: string; onSuccess: () => void; onDismiss: () => void };
    expect(typeof op?.onSuccess).toBe('function');
    expect(typeof op?.onDismiss).toBe('function');
    return op;
  }
  beforeEach(() => {
    descriptor = Object.getOwnPropertyDescriptor(window, '__TAURI_INTERNALS__');
    Object.defineProperty(window, '__TAURI_INTERNALS__', { value: {}, configurable: true });
    invokeMock.mockReset().mockImplementation(async (command: string) => {
      if (command === 'read_sftp_editor_text') return realDocument();
      if (command === 'prepare_sftp_write_text') return proposal;
      if (command === 'release_sftp_editor_revision') return true;
      throw new Error(`Unexpected IPC: ${command}`);
    });
    target = document.createElement('div'); document.body.appendChild(target);
  });
  afterEach(async () => {
    const cleanupErrors: unknown[] = [];
    try {
      while (instances.length) {
        const inst = instances.pop()!;
        try { await unmount(inst); } catch (e) { cleanupErrors.push(e); }
      }
    } finally {
      try {
      settle.splice(0).forEach(fn => fn());
      await flush();
      } finally {
      target.remove();
      if (descriptor) Object.defineProperty(window, '__TAURI_INTERNALS__', descriptor);
      else Reflect.deleteProperty(window, '__TAURI_INTERNALS__');
      vi.restoreAllMocks();
      }
    }
    if (cleanupErrors.length) throw cleanupErrors[0];
  });

  it.each([
    { generation: 0 }, { generation: 1.5 }, { hostId: '' }, { sessionId: 'other' }, { path: '/other' },
    { content: 'x\0y' }, { content: '界'.repeat(180000) }, { revisionToken: null },
    { isDemo: 'false' }, { saveSupported: 'true' },
  ].map((bad, index) => ({ name: `case ${index + 1} (${Object.keys(bad)[0]})`, bad })))('rejects invalid native editor response: $name', async ({ bad }) => {
    invokeMock.mockResolvedValueOnce({ ...realDocument(), ...bad });
    await expect(client.readSftpEditorText('sess-alpha', '/host-alpha/path/file.txt')).rejects.toThrow('响应无效');
  });

  it('keeps the browser preview honest without pretending to open an editor', async () => {
    Reflect.deleteProperty(window, '__TAURI_INTERNALS__');
    await expect(client.readSftpEditorText('sess-alpha', '/file.txt')).rejects.toThrow('桌面应用');
    expect(invokeMock).not.toHaveBeenCalled();
  });

  it('reads over 8 KB without truncation and falls back to read-only when save is unsupported', async () => {
    const content = '一行\n'.repeat(4000);
    invokeMock.mockResolvedValueOnce(realDocument({ content, saveSupported: false }));
    const { inst } = show(); await flush();
    const input = target.querySelector<HTMLTextAreaElement>('textarea')!;
    expect(input.value).toBe(content); expect(input.readOnly).toBe(true);
    expect(target.textContent).toContain('覆盖保存尚未开放');
    expect(target.querySelector('.primary')).toBeNull();
    expect(invokeMock).toHaveBeenCalledWith('read_sftp_editor_text', { req: { sessionId: 'sess-alpha', path: '/host-alpha/path/file.txt' } });
    await dispose(inst);
    expect(invokeMock).toHaveBeenCalledWith('release_sftp_editor_revision', { req: {
      hostId: 'host-alpha', sessionId: 'sess-alpha', generation: 3, path: '/host-alpha/path/file.txt', revisionToken: 'native-opaque-revision',
    } });
  });

  it('allows editing and dispatches review proposal when native save is supported', async () => {
    invokeMock.mockResolvedValueOnce(realDocument({ saveSupported: true }));
    const ui = show(); await flush();
    const input = target.querySelector<HTMLTextAreaElement>('textarea')!;
    expect(input.readOnly).toBe(false);
    expect(target.textContent).toContain('真实文件 · 保存需审查');
    edit('modified content\n');
    button('审查并保存').click(); await flush();
    expect(ui.onReview).toHaveBeenCalledTimes(1);
    expect(invokeMock).toHaveBeenCalledWith('prepare_sftp_write_text', {
      req: {
        sessionId: 'sess-alpha',
        path: '/host-alpha/path/file.txt',
        content: 'modified content\n',
        revisionToken: 'native-opaque-revision',
      },
    });
    const op = reviewed(ui.onReview);
    expect(op.proposalId).toBe('prop-text');
    expect(op.digest).toBe('digest-text');
    expect(ui.onSaved).not.toHaveBeenCalled();
    expect(invokeMock.mock.calls.map(([command]) => command)).toEqual([
      'read_sftp_editor_text', 'prepare_sftp_write_text',
    ]);
    await dispose(ui.inst);
  });

  it('retains draft and shows error without review or approval when real prepare refuses', async () => {
    invokeMock.mockResolvedValueOnce(realDocument({ saveSupported: true }));
    invokeMock.mockRejectedValueOnce(new Error('Remote content SHA-256 hash changed'));
    const ui = show(); await flush();
    const input = target.querySelector<HTMLTextAreaElement>('textarea')!;
    expect(input.readOnly).toBe(false);
    edit('retained draft\n');
    button('审查并保存').click(); await flush();
    expect(ui.onReview).not.toHaveBeenCalled();
    expect(ui.onSaved).not.toHaveBeenCalled();
    expect(target.querySelector('[role="alert"]')?.textContent).toContain('Remote content SHA-256 hash changed');
    expect(target.querySelector<HTMLTextAreaElement>('textarea')?.value).toBe('retained draft\n');
    expect(button('审查并保存').disabled).toBe(false);
    expect(invokeMock.mock.calls.map(([command]) => command)).toEqual([
      'read_sftp_editor_text', 'prepare_sftp_write_text',
    ]);
    await dispose(ui.inst);
  });

  it('shows the initial wait and offers an actual retry after a failed read', async () => {
    const read = deferred(realDocument());
    invokeMock.mockImplementationOnce(() => read.promise);
    show(); await flush();
    expect(target.querySelector('[role="status"]')?.textContent).toContain('正在读取');
    read.reject(new Error('read denied')); await flush();
    expect(target.querySelector('[role="alert"]')?.textContent).toContain('read denied');
    button('重新读取').click(); await flush();
    expect(target.querySelector('textarea')).not.toBeNull();
    expect(invokeMock.mock.calls.filter(c => c[0] === 'read_sftp_editor_text')).toHaveLength(2);
  });

  it('preserves a demo draft on review dismissal, prevents duplicates, and handles retry errors', async () => {
    invokeMock.mockResolvedValueOnce(demoDocument());
    const ui = show(); await flush(); edit('new text\n');
    button('审查并保存').click(); button('审查并保存').click(); await flush();
    expect(ui.onReview).toHaveBeenCalledTimes(1);
    expect(invokeMock.mock.calls.filter(c => c[0] === 'prepare_sftp_write_text')).toHaveLength(1);
    expect(invokeMock).toHaveBeenCalledWith('prepare_sftp_write_text', { req: {
      sessionId: 'sess-alpha', path: '/host-alpha/path/file.txt', content: 'new text\n',
    } });
    const op = reviewed(ui.onReview);
    expect(op.proposalId).toBe('prop-text'); expect(op.digest).toBe('digest-text');
    const escape = new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true });
    target.querySelector('[role="dialog"]')!.dispatchEvent(escape); await flush();
    expect(escape.defaultPrevented).toBe(false);
    expect(target.textContent).not.toContain('放弃未保存的修改');
    expect(ui.onClose).not.toHaveBeenCalled();
    op.onDismiss(); await flush();
    expect(target.querySelector('textarea')?.value).toBe('new text\n');
    invokeMock.mockRejectedValueOnce(new Error('proposal denied'));
    button('审查并保存').click(); await flush();
    expect(target.querySelector('[role="alert"]')?.textContent).toContain('proposal denied');
    expect(target.querySelector('textarea')?.value).toBe('new text\n');
    expect(button('审查并保存').disabled).toBe(false);
  });

  it('keeps CRLF in the saved bytes and waits for success before refreshing', async () => {
    invokeMock.mockResolvedValueOnce(demoDocument({ content: 'old\r\n' }));
    const ui = show(); await flush(); edit('new\n'); button('审查并保存').click(); await flush();
    expect(invokeMock).toHaveBeenCalledWith('prepare_sftp_write_text', { req: {
      sessionId: 'sess-alpha', path: '/host-alpha/path/file.txt', content: 'new\r\n',
    } });
    expect(ui.onSaved).not.toHaveBeenCalled();
    reviewed(ui.onReview).onSuccess();
    expect(ui.onSaved).toHaveBeenCalledTimes(1); expect(ui.onClose).toHaveBeenCalledTimes(1);
  });

  it('refuses mixed line endings and uses UTF-8 byte limits', async () => {
    invokeMock.mockResolvedValueOnce(demoDocument({ content: 'a\r\nb\n' }));
    const ui = show(); await flush();
    expect(target.querySelector('textarea')?.readOnly).toBe(true);
    expect(target.textContent).toContain('混合或特殊换行符');
    await dispose(ui.inst);
    invokeMock.mockResolvedValueOnce(demoDocument()); show(); await flush(); edit('界'.repeat(180000));
    expect(button('审查并保存').disabled).toBe(true);
    expect(invokeMock.mock.calls.some(c => c[0] === 'prepare_sftp_write_text')).toBe(false);
  });

  it('asks before discarding a changed draft', async () => {
    invokeMock.mockResolvedValueOnce(demoDocument()); const ui = show(); await flush(); edit('draft');
    button('关闭').click(); await flush(); expect(ui.onClose).not.toHaveBeenCalled();
    button('继续编辑').click(); await flush(); expect(target.querySelector('textarea')?.value).toBe('draft');
    button('关闭').click(); await flush(); button('放弃修改').click(); expect(ui.onClose).toHaveBeenCalledTimes(1);
  });

  it('releases a late read after unmount instead of resurrecting the document', async () => {
    const read = deferred(realDocument()); invokeMock.mockImplementationOnce(() => read.promise);
    const ui = show(); await flush(); await dispose(ui.inst);
    read.resolve(realDocument()); await flush();
    expect(target.querySelector('[role="dialog"]')).toBeNull();
    expect(invokeMock.mock.calls.filter(c => c[0] === 'release_sftp_editor_revision')).toHaveLength(1);
    expect(ui.onReview).not.toHaveBeenCalled();
  });

  it('does not submit a late proposal or run stale review callbacks after unmount', async () => {
    const prepared = deferred(proposal);
    invokeMock.mockResolvedValueOnce(demoDocument());
    const ui = show(); await flush(); edit('draft');
    invokeMock.mockImplementationOnce(() => prepared.promise);
    button('审查并保存').click(); await flush(); await dispose(ui.inst);
    prepared.resolve(proposal); await flush(); expect(ui.onReview).not.toHaveBeenCalled();
    invokeMock.mockResolvedValueOnce(demoDocument()); const next = show(); await flush(); edit('draft');
    button('审查并保存').click(); await flush(); const op = reviewed(next.onReview);
    await dispose(next.inst); op.onDismiss(); op.onSuccess(); await flush();
    expect(next.onSaved).not.toHaveBeenCalled(); expect(next.onClose).not.toHaveBeenCalled();
  });

  it('rejects a document owned by a different host and reports release failures', async () => {
    invokeMock.mockResolvedValueOnce(realDocument({ hostId: 'other-host' }));
    invokeMock.mockRejectedValueOnce(new Error('release busy'));
    const ui = show(); await flush();
    expect(target.querySelector('[role="alert"]')?.textContent).toContain('所属主机');
    expect(ui.onReleaseError).toHaveBeenCalledTimes(1);
    expect(target.querySelector('textarea')).toBeNull();
  });

  it('retains the original text drawer on host changes and rejects a pending old read', async () => {
    vi.spyOn(client, 'listSftpFiles').mockResolvedValue([{ name: 'file.txt', isDirectory: false, size: '1 KB', permissions: 'rw-r--r--', modifiedAt: '' }]);
    vi.spyOn(client, 'listenSftpTransferProgress').mockResolvedValue(() => {});
    vi.spyOn(client, 'readSftpFile').mockResolvedValue('preview');
    const read = deferred(realDocument()); invokeMock.mockImplementationOnce(() => read.promise);
    const harness = mount(SftpPanelHarness, { target }); instances.push(harness); await flush();
    button('预览').click(); await flush(); button('完整文本').click(); await flush();
    expect(target.querySelector('[aria-label="文件文本"]')).not.toBeNull();
    harness.updateSession('host-beta', 'sess-beta', 'connected', '/beta'); await flush();
    read.resolve(realDocument()); await flush();
    expect(target.querySelector('[aria-label="文件文本"]')).not.toBeNull();
    expect(target.querySelector('[role="alert"]')?.textContent).toContain('所属会话');
    expect(target.querySelector('textarea')).toBeNull();
    expect(button('重新读取').disabled).toBe(true);
    expect(invokeMock).toHaveBeenCalledWith('release_sftp_editor_revision', { req: {
      hostId: 'host-alpha', sessionId: 'sess-alpha', generation: 3, path: '/host-alpha/path/file.txt', revisionToken: 'native-opaque-revision',
    } });
  });
});
