import { afterEach, describe, expect, it, vi } from 'vitest';
import { mount, unmount, tick } from 'svelte';
import App from '../App.svelte';
import * as client from '../services/tauriClient';
import type { HostItem, SessionInfo } from '../types/workspace';

const host: HostItem = {
  id: 'alpha', name: 'Alpha', host: 'alpha.invalid', port: 22, protocol: 'SSH',
  os: 'Linux', latencyMs: 0, group: '', isFavorite: false, isDemo: true,
};
const session: SessionInfo = {
  sessionId: 'alpha-session', hostId: host.id, hostName: host.name, isDemo: true,
  status: 'connected', lastActivityUtc: 10, generation: 3,
};
const other: HostItem = { ...host, id: 'local', name: 'Local', host: 'default', port: 0, protocol: 'TIL', isDemo: false };

describe('Workspace SFTP text drafts', () => {
  let target: HTMLDivElement;
  let instance: ReturnType<typeof mount> | undefined;
  afterEach(async () => {
    try {
      if (instance) await unmount(instance);
    } finally {
      instance = undefined;
      target?.remove();
      vi.restoreAllMocks();
    }
  });

  const editor = () => target.querySelector<HTMLTextAreaElement>('textarea[aria-label="文件内容"]');
  const button = (name: string) =>
    [...target.querySelectorAll('button')].find((b) => b.textContent?.trim() === name);

  async function palette(id: string, label?: string) {
    (editor() ?? target).dispatchEvent(new KeyboardEvent('keydown', {
      key: 'p', ctrlKey: true, shiftKey: true, bubbles: true, cancelable: true,
    }));
    await tick();
    const option = target.querySelector<HTMLButtonElement>('[data-palette-id="' + id + '"]');
    expect(option, 'command palette action ' + id).not.toBeNull();
    if (label) expect(option!.textContent).toContain(label);
    option!.click();
    await tick();
  }

  async function startDraft(protocol: HostItem['protocol'] = 'TIL') {
    target = document.createElement('div');
    document.body.appendChild(target);
    vi.spyOn(client, 'listHosts').mockResolvedValue([host, { ...other, protocol }]);
    const connect = vi.spyOn(client, 'connectSession');
    vi.spyOn(client, 'listActiveSessions').mockResolvedValue([session]);
    vi.spyOn(client, 'getWorkspaceLayout').mockResolvedValue({
      ...client.DEFAULT_WORKSPACE_LAYOUT, openHostIds: [host.id, other.id], activeHostId: host.id,
      sftpPanelVisible: true, sftpLastPaths: { alpha: '/var/www' }, hostToolTab: 'sftp',
    });
    vi.spyOn(client, 'saveWorkspaceLayout').mockImplementation(async layout => layout);
    vi.spyOn(client, 'listSftpFiles').mockResolvedValue([
      { name: 'file.txt', isDirectory: false, size: '1 KB', permissions: 'rw-r--r--', modifiedAt: '' },
    ]);
    vi.spyOn(client, 'listenSftpTransferProgress').mockResolvedValue(() => {});
    vi.spyOn(client, 'readSftpFile').mockResolvedValue('preview');
    const read = vi.spyOn(client, 'readSftpEditorText').mockResolvedValue({
      hostId: host.id, sessionId: session.sessionId, generation: session.generation,
      path: '/var/www/file.txt', content: 'original', revisionToken: null, isDemo: true, saveSupported: true,
    });
    const prepare = vi.spyOn(client, 'prepareSftpWriteText');
    instance = mount(App, { target });
    await vi.waitFor(() => expect(button('预览')).toBeDefined());
    button('预览')!.click();
    await vi.waitFor(() => expect(button('完整文本')).toBeDefined());
    button('完整文本')!.click();
    await vi.waitFor(() => expect(editor()?.value).toBe('original'));
    editor()!.value = 'my unsaved draft';
    editor()!.dispatchEvent(new Event('input', { bubbles: true }));
    await tick();
    expect(button('审查并保存')?.disabled).toBe(false);
    return { read, prepare, connect };
  }

  it.each(['TIL', 'Serial', 'RDP'] as const)('preserves the draft across a palette switch to %s and back', async (protocol) => {
    const { read, prepare, connect } = await startDraft(protocol);
    await palette('host:local');
    expect(editor()?.value).toBe('my unsaved draft');
    expect(editor()?.readOnly).toBe(true);
    expect(button('审查并保存')?.disabled).toBe(true);
    await palette('host:alpha');
    expect(button('审查并保存')?.disabled).toBe(true);
    expect(button('重新读取')?.disabled).toBe(false);
    button('重新读取')!.click();
    await vi.waitFor(() => expect(button('审查并保存')?.disabled).toBe(false));
    expect(read).toHaveBeenCalledTimes(2);
    expect(editor()?.value).toBe('my unsaved draft');
    expect(connect).not.toHaveBeenCalled();
    expect(prepare).not.toHaveBeenCalled();
  });

  it('keeps the draft focused across shortcuts, a stacked palette and background focus attempts', async () => {
    const { connect, prepare } = await startDraft();
    const area = editor()!;
    area.focus();
    area.setSelectionRange(3, 10);
    const key = (value: string, options: KeyboardEventInit = {}) => {
      const event = new KeyboardEvent('keydown', { key: value, bubbles: true, cancelable: true, ...options });
      document.activeElement!.dispatchEvent(event);
      return event;
    };
    expect(key('k', { ctrlKey: true }).defaultPrevented).toBe(true);
    expect(document.activeElement).toBe(area);
    const search = target.querySelector<HTMLInputElement>('[aria-label="向 AI 提问"]')!;
    search.focus();
    expect(document.activeElement).toBe(area);

    key('p', { ctrlKey: true, shiftKey: true });
    await tick();
    const input = target.querySelector<HTMLInputElement>('[data-testid="command-palette-input"]')!;
    expect(document.activeElement).toBe(input);
    expect(target.querySelector('[data-palette-id="focus:ai-search"]')).toBeNull();
    area.focus();
    expect(document.activeElement).toBe(input);
    key('Escape');
    await tick();
    expect(document.activeElement).toBe(area);
    expect(target.textContent).not.toContain('放弃未保存的修改');
    key('p', { ctrlKey: true, shiftKey: true });
    await tick();
    const defer = target.querySelector<HTMLButtonElement>('[data-palette-id="panel:sftp"]')!;
    defer.focus();
    await tick();
    expect(defer.getAttribute('aria-selected')).toBe('true');
    key('Enter');
    await tick();
    expect(document.activeElement).toBe(area);
    expect([area.selectionStart, area.selectionEnd]).toEqual([3, 10]);
    expect(prepare).not.toHaveBeenCalled();
    expect(connect).not.toHaveBeenCalled();

    key('Escape');
    await tick();
    button('放弃修改')!.click();
    await tick();
    expect(editor()).toBeNull();
    expect(target.querySelector('#sftp-panel')).toBeNull();
    search.focus();
    expect(document.activeElement).toBe(search);
  });

  it('returns the keyboard to the draft when an overlaid review is dismissed', async () => {
    const { prepare } = await startDraft();
    const proposal = {
      hostId: host.id, sessionId: session.sessionId, sessionGeneration: session.generation,
      proposalId: 'review-draft', digest: 'a'.repeat(64), capability: 'sftp:write_text',
      command: 'sftp write text /var/www/file.txt', displaySummary: '保存测试文本',
      riskLevel: 'high' as const, permitted: false, reason: '仅检查审查对话框',
      policyMode: 'ConfirmPerOperation', isDemo: true, isExpired: false,
      expiresAtUtc: Math.floor(Date.now() / 1000) + 300,
    };
    prepare.mockResolvedValueOnce(proposal);
    vi.spyOn(client, 'getPendingProposalReview').mockResolvedValueOnce(proposal);
    const approve = vi.spyOn(client, 'approveOperationProposal');
    const demo = vi.spyOn(client, 'approveDemoProposal');
    editor()!.focus();
    button('审查并保存')!.click();
    await vi.waitFor(() => expect(target.textContent).toContain(proposal.reason));
    const review = target.querySelector('[role="dialog"][aria-labelledby="dialog-title"]')!;
    expect(document.activeElement).toBe(review);
    editor()!.focus();
    expect(document.activeElement).toBe(review);
    review.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab', shiftKey: true, bubbles: true, cancelable: true }));
    expect(document.activeElement).toBe(button('取消并关闭'));
    document.activeElement!.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    await tick();
    expect(review.isConnected).toBe(false);
    expect(editor()!.closest('[role="dialog"]')!.contains(document.activeElement)).toBe(true);
    expect(editor()!.value).toBe('my unsaved draft');
    expect(button('放弃修改')).toBeUndefined();
    expect(approve).not.toHaveBeenCalled();
    expect(demo).not.toHaveBeenCalled();
  });

  it('cannot lose a draft by hiding the SFTP panel from the command palette', async () => {
    const { read, prepare } = await startDraft();
    await palette('panel:sftp', '关闭编辑器后隐藏');
    expect(editor()?.value).toBe('my unsaved draft');
    for (let i = 0; i < 2; i++) {
      editor()!.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
      await tick();
    }
    expect(editor()?.value).toBe('my unsaved draft');
    expect(button('放弃修改')).toBeUndefined();
    button('关闭')!.click();
    await tick();
    expect(button('放弃修改')).toBeDefined();
    button('继续编辑')!.click();
    await tick();
    expect(editor()?.value).toBe('my unsaved draft');
    button('关闭')!.click();
    await tick();
    button('放弃修改')!.click();
    await tick();
    expect(editor()).toBeNull();
    expect(target.querySelector('#sftp-panel')).toBeNull();
    expect(read).toHaveBeenCalledTimes(1);
    expect(prepare).not.toHaveBeenCalled();
  });

  it('can cancel a deferred collapse without reopening the file', async () => {
    const { read, prepare } = await startDraft();
    await palette('panel:sftp');
    await palette('panel:sftp', '取消隐藏');
    expect(editor()?.value).toBe('my unsaved draft');
    button('关闭')!.click();
    await tick();
    button('放弃修改')!.click();
    await tick();
    expect(editor()).toBeNull();
    expect(target.querySelector('#sftp-panel')).not.toBeNull();
    await palette('panel:sftp', '隐藏 SFTP 与主机工具');
    expect(target.querySelector('#sftp-panel')).toBeNull();
    expect(read).toHaveBeenCalledTimes(1);
    expect(prepare).not.toHaveBeenCalled();
  });
});
