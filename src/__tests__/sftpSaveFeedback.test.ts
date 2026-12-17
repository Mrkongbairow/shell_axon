import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mount, tick, unmount, flushSync } from 'svelte';
const { invokeMock } = vi.hoisted(() => ({ invokeMock: vi.fn() }));
vi.mock('@tauri-apps/api/core', () => ({ invoke: invokeMock }));
import SftpTextEditor from '../components/SftpTextEditor.svelte';
import EditorStateHarness from './fixtures/SftpTextEditorStateHarness.svelte';
import SaveReviewHarness from './fixtures/SaveReviewHarness.svelte';
import SftpPanelHarness from './fixtures/SftpPanelHarness.svelte';
import * as client from '../services/tauriClient';
import { approveOperationProposal, validateSftpTextSaveResult, type SftpEditorDocument } from '../services/tauriClient';
import type { DemoApprovalResult, SftpTextSaveResult } from '../types/security';

const path = '/host-alpha/path/file.txt';
const digest = 'a'.repeat(64);
const nativeDoc = (override: Partial<SftpEditorDocument> = {}): SftpEditorDocument => ({
  hostId: 'host-alpha', sessionId: 'sess-alpha', generation: 3, path, content: 'original\n',
  revisionToken: 'native-revision-1', isDemo: false, saveSupported: true, ...override,
});
const feedback = (override: Partial<SftpTextSaveResult> = {}): SftpTextSaveResult => ({
  status: 'failed', hostId: 'host-alpha', sessionId: 'sess-alpha', generation: 3, path,
  reconnectRequired: false, rereadRequired: true, temporaryPath: null, ...override,
});
const result = (save = feedback()): DemoApprovalResult => ({
  success: save.status === 'confirmed', message: `native ${save.status}`, demoOnly: false,
  auditRecorded: true, nativeBrokerVerified: true, sftpSaveResult: save,
});
const proposal = { hostId: 'host-alpha', sessionId: 'sess-alpha', proposalId: 'prop-text', digest,
  command: 'sftp:write_text /host-alpha/path/file.txt', capability: 'sftp:write_text', riskLevel: 'high' };
function reviewed(id = 'prop-text') {
  return { ...proposal, proposalId: id, sessionGeneration: 3, displaySummary: '保存文本', reason: '', permitted: true,
    policyMode: 'ConfirmPerOperation', isDemo: false, expiresAtUtc: Date.now() / 1000 + 300, isExpired: false };
}
async function flush() {
  for (let i = 0; i < 5; i++) { await new Promise(resolve => setTimeout(resolve, 0)); flushSync(); await tick(); }
}

describe('Native text save feedback and editor recovery', () => {
  let target: HTMLDivElement;
  let descriptor: PropertyDescriptor | undefined;
  const instances: ReturnType<typeof mount>[] = [];
  const settle: Array<() => void> = [];
  function deferred<T>(fallback: T) {
    let resolve!: (value: T) => void;
    let reject!: (reason: unknown) => void;
    const promise = new Promise<T>((r, j) => { resolve = r; reject = j; });
    settle.push(() => resolve(fallback)); return { promise, resolve, reject };
  }
  function callbacks() { return { onClose: vi.fn(), onSaved: vi.fn(), onReleaseError: vi.fn(), onReview: vi.fn() }; }
  function show() {
    const cb = callbacks();
    instances.push(mount(SftpTextEditor, { target, props: {
      hostId: 'host-alpha', sessionId: 'sess-alpha', path, currentGeneration: 3, ...cb,
    } }));
    return cb;
  }
  function button(text: string) {
    const b = [...target.querySelectorAll<HTMLButtonElement>('button')].find(el => el.textContent?.trim() === text);
    expect(b, `required button ${text}`).toBeDefined(); return b!;
  }
  function edit(text = 'my draft\n') {
    const area = target.querySelector<HTMLTextAreaElement>('[aria-label="文件内容"]');
    expect(area).not.toBeNull(); area!.value = text; area!.dispatchEvent(new Event('input', { bubbles: true })); flushSync();
  }
  function draft() { return target.querySelector<HTMLTextAreaElement>('[aria-label="文件内容"]')?.value; }
  function operation(cb: ReturnType<typeof callbacks>) {
    const call = cb.onReview.mock.calls[0]; expect(call).toBeDefined();
    const op = call![0] as { onApprovalStarted: () => void; onResult: (r: DemoApprovalResult) => void;
      onApprovalError: (m: string) => void; onDismiss: () => void; onSuccess: () => void };
    expect(typeof op.onApprovalStarted).toBe('function'); expect(typeof op.onResult).toBe('function'); return op;
  }
  async function submit(cb: ReturnType<typeof callbacks>) {
    edit(); button('审查并保存').click(); await flush(); return operation(cb);
  }
  beforeEach(() => {
    descriptor = Object.getOwnPropertyDescriptor(window, '__TAURI_INTERNALS__');
    Object.defineProperty(window, '__TAURI_INTERNALS__', { value: {}, configurable: true });
    invokeMock.mockReset().mockImplementation(async (command: string, args: any) => {
      if (command === 'read_sftp_editor_text') return nativeDoc();
      if (command === 'release_sftp_editor_revision') return true;
      if (command === 'prepare_sftp_write_text') return proposal;
      if (command === 'get_pending_proposal_review') return reviewed(args.proposalId);
      if (command === 'approve_operation_proposal') return result(feedback({ status: 'confirmed' }));
      throw new Error(`Unexpected IPC ${command}`);
    });
    target = document.createElement('div'); document.body.appendChild(target);
  });
  afterEach(async () => {
    const errors: unknown[] = [];
    try { while (instances.length) { try { await unmount(instances.pop()!); } catch (e) { errors.push(e); } } }
    finally {
      try { settle.splice(0).forEach(fn => fn()); await flush(); }
      finally {
        target.remove();
        if (descriptor) Object.defineProperty(window, '__TAURI_INTERNALS__', descriptor);
        else Reflect.deleteProperty(window, '__TAURI_INTERNALS__');
        vi.restoreAllMocks();
      }
    }
    if (errors.length) throw errors[0];
  });

  it.each(['confirmed', 'conflict', 'refused', 'failed', 'uncertain'] as const)('accepts the native %s contract', async (status) => {
    const r = result(feedback({ status, reconnectRequired: status === 'uncertain' }));
    invokeMock.mockResolvedValueOnce({ ...r, sftpSaveResult: undefined, sftp_save_result: r.sftpSaveResult });
    expect(await approveOperationProposal({ proposalId: 'prop-text', digest })).toEqual(r);
  });

  it.each([
    { status: 'unexpected' }, { hostId: '' }, { sessionId: '' }, { generation: 0 }, { generation: 2.5 },
    { path: 'relative' }, { path: '/a/../b' }, { reconnectRequired: 'false' }, { rereadRequired: false },
    { temporaryPath: 'relative' }, { status: 'confirmed', reconnectRequired: true },
    { status: 'uncertain', reconnectRequired: false },
  ].map((bad, i) => ({ bad, name: `case ${i + 1}` })))('rejects invalid save metadata: $name', ({ bad }) => {
    expect(() => validateSftpTextSaveResult({ ...feedback(), ...bad })).toThrow('保存结果');
  });

  it.each([
    { success: false }, { demoOnly: true }, { nativeBrokerVerified: false }, { success: 'true' },
  ].map((bad, i) => ({ bad, name: `case ${i + 1}` })))('rejects inconsistent approval envelope: $name', async ({ bad }) => {
    invokeMock.mockResolvedValueOnce({ ...result(feedback({ status: 'confirmed' })), ...bad });
    await expect(approveOperationProposal({ proposalId: 'prop-text', digest })).rejects.toThrow('保存结果不一致');
  });

  it('retains a failed draft and requires an explicit reread before another proposal', async () => {
    const cb = show(); await flush(); const op = await submit(cb);
    op.onApprovalStarted(); op.onResult(result()); op.onDismiss(); await flush();
    expect(draft()).toBe('my draft\n'); expect(cb.onClose).not.toHaveBeenCalled();
    expect(button('审查并保存').disabled).toBe(true);
    invokeMock.mockResolvedValueOnce(nativeDoc({ content: 'changed on server\n', revisionToken: 'native-revision-2' }));
    button('重新读取').click(); await flush();
    expect(draft()).toBe('my draft\n'); expect(target.textContent).toContain('服务器文件已变化');
    expect(target.querySelector<HTMLTextAreaElement>('[aria-label="服务器版本"]')?.value).toBe('changed on server\n');
    expect(button('审查并保存').disabled).toBe(false);
    button('审查并保存').click(); await flush();
    expect(invokeMock).toHaveBeenLastCalledWith('prepare_sftp_write_text', { req: {
      sessionId: 'sess-alpha', path, content: 'my draft\n', revisionToken: 'native-revision-2',
    } });
  });

  it('keeps a submitted save pending when the review window is dismissed', async () => {
    const cb = show(); await flush(); const op = await submit(cb);
    op.onApprovalStarted(); op.onDismiss(); await flush();
    expect(button('等待审查完成…').disabled).toBe(true);
    expect(target.querySelector<HTMLTextAreaElement>('[aria-label="文件内容"]')?.readOnly).toBe(true);
    op.onResult(result()); await flush();
    expect(draft()).toBe('my draft\n'); expect(button('审查并保存').disabled).toBe(true);
    expect(button('重新读取').disabled).toBe(false);
  });

  it.each([
    { sessionId: 'sess-alpha', generation: 4 },
    { sessionId: 'sess-alpha-reconnected', generation: 3 },
  ])('retains uncertainty until a fresh connection is explicitly reread: $sessionId', async (connection) => {
    const cb = callbacks(); const harness = mount(EditorStateHarness, { target, props: { callbacks: cb } }); instances.push(harness);
    await flush(); const op = await submit(cb); op.onApprovalStarted();
    op.onResult(result(feedback({ status: 'uncertain', reconnectRequired: true }))); op.onDismiss(); await flush();
    expect(draft()).toBe('my draft\n'); expect(button('重新读取').disabled).toBe(true);
    expect(button('审查并保存').disabled).toBe(true); expect(target.textContent).toContain('不要直接重试');
    harness.setOwner(false); await flush(); expect(draft()).toBe('my draft\n');
    harness.setOwner(true, connection.generation, connection.sessionId); await flush(); expect(button('重新读取').disabled).toBe(false);
    invokeMock.mockResolvedValueOnce(nativeDoc({ ...connection, content: 'my draft\n', revisionToken: 'new-generation' }));
    button('重新读取').click(); await flush();
    expect(draft()).toBe('my draft\n'); expect(button('审查并保存').disabled).toBe(true);
    edit('next change'); expect(button('审查并保存').disabled).toBe(false);
  });

  it('accepts confirmed ownership once, releases the old lease and renews before further saving', async () => {
    const cb = show(); await flush(); const op = await submit(cb);
    op.onApprovalStarted(); op.onResult(result(feedback({ status: 'confirmed' }))); op.onSuccess(); op.onSuccess(); await flush();
    expect(cb.onSaved).toHaveBeenCalledTimes(1); expect(cb.onClose).not.toHaveBeenCalled();
    expect(draft()).toBe('my draft\n'); expect(button('审查并保存').disabled).toBe(true);
    expect(invokeMock.mock.calls.filter(c => c[0] === 'release_sftp_editor_revision')).toHaveLength(1);
    invokeMock.mockResolvedValueOnce(nativeDoc({ content: 'my draft\n', revisionToken: 'fresh-after-commit' }));
    button('重新读取').click(); await flush(); edit('next change'); button('审查并保存').click(); await flush();
    expect(invokeMock).toHaveBeenLastCalledWith('prepare_sftp_write_text', { req: {
      sessionId: 'sess-alpha', path, content: 'next change', revisionToken: 'fresh-after-commit',
    } });
  });

  it.each([{ hostId: 'other' }, { sessionId: 'other' }, { generation: 4 }, { path: '/other' }])('rejects another save owner: %j', async (bad) => {
    const cb = show(); await flush(); const op = await submit(cb);
    op.onResult(result(feedback({ status: 'confirmed', ...bad }))); op.onSuccess(); await flush();
    expect(cb.onSaved).not.toHaveBeenCalled(); expect(cb.onClose).not.toHaveBeenCalled();
    expect(draft()).toBe('my draft\n'); expect(button('审查并保存').disabled).toBe(true);
  });

  it('preserves the draft when the native result is missing or its RPC rejects', async () => {
    const cb = show(); await flush(); const op = await submit(cb);
    op.onResult({ success: true, message: 'no metadata', demoOnly: false, auditRecorded: true, nativeBrokerVerified: true });
    op.onSuccess(); await flush(); expect(cb.onSaved).not.toHaveBeenCalled(); expect(button('审查并保存').disabled).toBe(true);
    button('重新读取').click(); await flush(); button('审查并保存').click(); await flush();
    const call = cb.onReview.mock.calls[1]; expect(call).toBeDefined();
    const second = call![0] as { onApprovalStarted: () => void; onApprovalError: (e: string) => void; onDismiss: () => void };
    second.onApprovalStarted(); second.onApprovalError('IPC result lost'); second.onDismiss(); await flush();
    expect(draft()).toBe('my draft\n'); expect(button('审查并保存').disabled).toBe(true);
    expect(target.textContent).toContain('IPC result lost'); expect(button('重新读取').disabled).toBe(false);
  });

  it('keeps the draft byte convention when a reread discovers different line endings', async () => {
    const cb = show(); await flush(); const op = await submit(cb); op.onResult(result()); await flush();
    invokeMock.mockResolvedValueOnce(nativeDoc({ content: 'server\r\n', revisionToken: 'crlf-server' }));
    button('重新读取').click(); await flush(); edit('LF draft\n'); button('审查并保存').click(); await flush();
    expect(invokeMock).toHaveBeenLastCalledWith('prepare_sftp_write_text', { req: {
      sessionId: 'sess-alpha', path, content: 'LF draft\n', revisionToken: 'crlf-server',
    } });
  });

  it('retains the panel draft and explicitly renews its revision in the original host new session', async () => {
    const listing = vi.spyOn(client, 'listSftpFiles').mockResolvedValue([{ name: 'file.txt', isDirectory: false, size: '1 KB', permissions: 'rw-r--r--', modifiedAt: '' }]);
    vi.spyOn(client, 'readSftpFile').mockResolvedValue('preview');
    vi.spyOn(client, 'listenSftpTransferProgress').mockResolvedValue(() => {});
    const cb = callbacks();
    const harness = mount(SftpPanelHarness, { target, props: { onReviewCommand: cb.onReview } }); instances.push(harness); await flush();
    button('预览').click(); await flush(); button('完整文本').click(); await flush(); edit();
    harness.setSessionStatus('disconnected'); await flush();
    expect(draft()).toBe('my draft\n'); expect(button('审查并保存').disabled).toBe(true);
    expect(target.querySelector<HTMLTextAreaElement>('[aria-label="文件内容"]')?.readOnly).toBe(true);
    harness.updateSession('host-beta', 'sess-beta', 'connected', '/beta'); await flush();
    expect(draft()).toBe('my draft\n'); expect(target.textContent).toContain('原主机会话当前不可用');
    expect(button('审查并保存').disabled).toBe(true);
    expect(invokeMock.mock.calls.some(c => c[0] === 'prepare_sftp_write_text')).toBe(false);
    expect(cb.onReview).not.toHaveBeenCalled();
    const reconnectedSession = 'sess-alpha-reconnected';
    harness.updateSession('host-alpha', reconnectedSession, 'connected', '/host-alpha/path'); await flush();
    expect(draft()).toBe('my draft\n'); expect(button('审查并保存').disabled).toBe(true);
    invokeMock.mockResolvedValueOnce(nativeDoc({ sessionId: reconnectedSession, revisionToken: 'new-session-revision' }));
    button('重新读取').click(); await flush();
    expect(invokeMock).toHaveBeenCalledWith('read_sftp_editor_text', { req: { sessionId: reconnectedSession, path } });
    expect(draft()).toBe('my draft\n'); expect(button('审查并保存').disabled).toBe(false);
    invokeMock.mockResolvedValueOnce({ ...proposal, sessionId: reconnectedSession });
    button('审查并保存').click(); await flush();
    expect(invokeMock).toHaveBeenLastCalledWith('prepare_sftp_write_text', { req: {
      sessionId: reconnectedSession, path, content: 'my draft\n', revisionToken: 'new-session-revision',
    } });
    const op = operation(cb); op.onResult(result(feedback({ status: 'confirmed', sessionId: reconnectedSession }))); await flush();
    expect(listing).toHaveBeenLastCalledWith(reconnectedSession, '/host-alpha/path');
    expect(draft()).toBe('my draft\n'); expect(target.textContent).toContain('保存已确认');
  });

  it('keeps an earlier confirmed result bound to its captured connection after reconnect', async () => {
    const cb = callbacks(); const harness = mount(EditorStateHarness, { target, props: { callbacks: cb } }); instances.push(harness);
    await flush(); const op = await submit(cb); op.onApprovalStarted();
    harness.setOwner(true, 1, 'sess-replaced'); await flush();
    op.onResult(result(feedback({ status: 'confirmed' }))); await flush();
    expect(cb.onSaved).toHaveBeenCalledTimes(1);
    expect(cb.onSaved).toHaveBeenCalledWith(expect.objectContaining({ sessionId: 'sess-alpha', generation: 3, content: 'my draft\n' }));
    expect(target.textContent).toContain('原会话保存已确认'); expect(target.textContent).not.toContain('归属不一致');
    expect(button('审查并保存').disabled).toBe(true); expect(draft()).toBe('my draft\n');
    invokeMock.mockResolvedValueOnce(nativeDoc({ sessionId: 'sess-replaced', generation: 1, content: 'my draft\n', revisionToken: 'fresh-replacement' }));
    button('重新读取').click(); await flush();
    expect(draft()).toBe('my draft\n'); expect(button('审查并保存').disabled).toBe(true);
  });

  it('releases a late read for the replaced session without adopting it', async () => {
    const pending = deferred(nativeDoc()); invokeMock.mockImplementationOnce(() => pending.promise);
    const cb = callbacks(); const harness = mount(EditorStateHarness, { target, props: { callbacks: cb } }); instances.push(harness);
    await flush(); harness.setOwner(true, 3, 'sess-replaced'); await flush(); pending.resolve(nativeDoc()); await flush();
    expect(target.querySelector('[aria-label="文件内容"]')).toBeNull(); expect(target.textContent).toContain('会话已变化');
    expect(invokeMock).toHaveBeenCalledWith('release_sftp_editor_revision', { req: {
      hostId: 'host-alpha', sessionId: 'sess-alpha', generation: 3, path, revisionToken: 'native-revision-1',
    } });
    invokeMock.mockResolvedValueOnce(nativeDoc({ sessionId: 'sess-replaced', revisionToken: 'replacement' }));
    button('重新读取').click(); await flush(); expect(draft()).toBe('original\n');
    expect(cb.onReview).not.toHaveBeenCalled();
  });

  it('isolates late review fetches after switching operation', async () => {
    const oldRead = deferred(reviewed('prop-old'));
    invokeMock.mockImplementationOnce(() => oldRead.promise);
    const old = { ...proposal, proposalId: 'prop-old' }; const next = { ...proposal, proposalId: 'prop-next' };
    const harness = mount(SaveReviewHarness, { target, props: { initialOperation: old } }); instances.push(harness);
    await flush(); harness.showReview(next); await flush(); oldRead.resolve(reviewed('prop-old')); await flush();
    expect(target.querySelector('[data-testid="dialog-proposal-id"]')?.textContent).toBe('prop-next');
    expect(target.querySelector('[data-testid="dialog-capability"]')?.textContent ?? target.textContent).toContain('sftp');
  });

  it('routes an old approval only to its captured callbacks and leaves the new dialog unchanged', async () => {
    const pending = deferred(result(feedback({ status: 'confirmed' })));
    const first = { ...proposal, proposalId: 'prop-old', onApprovalStarted: vi.fn(), onResult: vi.fn(), onSuccess: vi.fn(), onDismiss: vi.fn() };
    const second = { ...proposal, proposalId: 'prop-next', onResult: vi.fn(), onSuccess: vi.fn() };
    invokeMock.mockImplementation(async (command: string, args: any) => {
      if (command === 'get_pending_proposal_review') return reviewed(args.proposalId);
      if (command === 'approve_operation_proposal') return pending.promise;
      throw new Error(`Unexpected ${command}`);
    });
    const harness = mount(SaveReviewHarness, { target, props: { initialOperation: first } }); instances.push(harness); await flush();
    const confirm = target.querySelector<HTMLButtonElement>('[data-testid="btn-confirm-review"]')!;
    expect(confirm.disabled).toBe(false); confirm.click(); await flush(); expect(first.onApprovalStarted).toHaveBeenCalledTimes(1);
    target.querySelector<HTMLButtonElement>('[data-testid="btn-cancel"]')!.click(); await flush();
    expect(first.onDismiss).toHaveBeenCalledTimes(1); harness.showReview(second); await flush();
    pending.resolve(result(feedback({ status: 'confirmed' }))); await flush();
    expect(first.onResult).toHaveBeenCalledTimes(1); expect(first.onSuccess).toHaveBeenCalledTimes(1);
    expect(second.onResult).not.toHaveBeenCalled(); expect(second.onSuccess).not.toHaveBeenCalled();
    expect(target.querySelector('[data-testid="approval-result-card"]')).toBeNull();
    expect(target.querySelector('[data-testid="dialog-proposal-id"]')?.textContent).toBe('prop-next');
  });

  it('suppresses callbacks after the review component is actually unmounted', async () => {
    const pending = deferred(result()); const cb = { ...proposal, onResult: vi.fn(), onApprovalError: vi.fn(), onSuccess: vi.fn() };
    invokeMock.mockImplementation(async (command: string) => command === 'get_pending_proposal_review' ? reviewed() : pending.promise);
    const harness = mount(SaveReviewHarness, { target, props: { initialOperation: cb } }); instances.push(harness); await flush();
    target.querySelector<HTMLButtonElement>('[data-testid="btn-confirm-review"]')!.click(); await flush();
    await unmount(harness); instances.splice(instances.indexOf(harness), 1); pending.resolve(result()); await flush();
    expect(cb.onResult).not.toHaveBeenCalled(); expect(cb.onApprovalError).not.toHaveBeenCalled(); expect(cb.onSuccess).not.toHaveBeenCalled();
  });
});
