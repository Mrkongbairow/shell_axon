import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mount, tick, unmount } from 'svelte';
import LocalTerminal from '../components/LocalTerminal.svelte';

// The window owns its own Tauri channel. Exercise the real component without
// starting a process or borrowing the workspace's terminal event listeners.
const io = vi.hoisted(() => ({
  invoke: vi.fn<(command: string, payload: Record<string, unknown>) => Promise<void>>(),
  options: {} as Record<string, unknown>,
  input: (_data: string) => {},
  resize: () => {},
  write: vi.fn(),
  fit: vi.fn(),
  focus: vi.fn(),
  clear: vi.fn(),
  disposeInput: vi.fn(),
  disconnect: vi.fn(),
  dispose: vi.fn(),
}));

vi.mock('@tauri-apps/api/core', () => ({
  invoke: io.invoke,
  Channel: class {
    constructor(public onmessage: (event: unknown) => void) {}
  },
}));
vi.mock('@xterm/xterm', () => ({
  Terminal: class {
    cols = 100;
    rows = 30;
    write = io.write;
    clear = io.clear;
    focus = io.focus;
    dispose = io.dispose;
    constructor(public options: Record<string, unknown>) { io.options = options; }
    loadAddon() {}
    open() {}
    onData(listener: (data: string) => void) {
      io.input = listener;
      return { dispose: io.disposeInput };
    }
  },
}));
vi.mock('@xterm/addon-fit', () => ({ FitAddon: class { fit = io.fit; } }));

describe('dedicated local terminal window', () => {
  let target: HTMLElement;
  let component: ReturnType<typeof mount> | undefined;
  let attach: () => void;
  let fail: (error: Error) => void;
  let emit: (message: unknown) => void;
  const status = () => target.querySelector('[role="status"]')?.textContent;
  const clear = () => target.querySelector<HTMLButtonElement>('[aria-label="清空终端"]')!;
  const connect = () => emit({ kind: 'state', event: { state: 'connected' } });

  beforeEach(async () => {
    vi.clearAllMocks();
    const pending = new Promise<void>((resolve, reject) => {
      attach = resolve;
      fail = reject;
    });
    io.invoke.mockImplementation(async (command, payload) => {
      if (command === 'attach_local_terminal') {
        emit = (payload.events as { onmessage: typeof emit }).onmessage;
        return pending;
      }
    });
    vi.stubGlobal('ResizeObserver', class {
      constructor(resize: () => void) { io.resize = resize; }
      observe() {}
      disconnect = io.disconnect;
    });
    target = document.createElement('div');
    document.body.appendChild(target);
    component = mount(LocalTerminal, { target });
    await tick();
  });

  afterEach(async () => {
    try {
      if (component) await unmount(component);
    } finally {
      component = undefined;
      attach();
      target.remove();
      vi.unstubAllGlobals();
    }
  });

  it.each(['channel', 'attachment'])('requires both signals when %s arrives first', async (first) => {
    expect(io.invoke).toHaveBeenCalledExactlyOnceWith('attach_local_terminal', { events: expect.anything() });
    if (first === 'channel') connect();
    else attach();
    await tick();
    io.input('early');
    io.resize();
    expect(io.options.disableStdin).toBe(true);
    expect(clear().disabled).toBe(true);
    expect(io.invoke).toHaveBeenCalledTimes(1);

    if (first === 'channel') attach();
    else connect();
    await vi.waitFor(() => expect(status()).toBe('已连接'));
    expect(io.options.disableStdin).toBe(false);
    expect(io.focus).toHaveBeenCalledOnce();
    expect(io.invoke).toHaveBeenLastCalledWith('resize_local_terminal', { cols: 100, rows: 30 });
    emit({ kind: 'preferences', font_size: 18, scrollback: 5000 });
    expect(io.options).toMatchObject({ fontSize: 18, scrollback: 5000 });
    emit({ kind: 'output', data_base64: 'YQ0K' });
    expect(io.write).toHaveBeenCalledWith(Uint8Array.of(97, 13, 10));
    io.input('x');
    expect(io.invoke).toHaveBeenLastCalledWith('write_local_terminal', { input: 'x' });
    clear().click();
    expect(io.clear).toHaveBeenCalledOnce();
    expect(io.focus).toHaveBeenCalledTimes(2);
    expect(io.invoke.mock.calls.map(([cmd]) => cmd)).toEqual([
      'attach_local_terminal', 'resize_local_terminal', 'resize_local_terminal', 'write_local_terminal',
    ]);
  });

  it('keeps a failed attachment closed even after a late connected event', async () => {
    fail(new Error('本地终端授权已失效'));
    await vi.waitFor(() => expect(status()).toContain('本地终端授权已失效'));
    connect();
    io.input('ignored');
    io.resize();
    await tick();
    expect(clear().disabled).toBe(true);
    expect(io.invoke).toHaveBeenCalledOnce();
    expect(status()).toContain('本地终端授权已失效');
  });

  it('keeps input failure feedback until a new write succeeds, without replaying input', async () => {
    connect();
    attach();
    await vi.waitFor(() => expect(status()).toBe('已连接'));
    io.invoke.mockRejectedValueOnce(new Error('输入过长'));
    io.input('first');
    await tick();
    io.resize();
    await tick();
    expect(status()).toContain('输入未送达');
    expect(status()).toContain('输入过长');
    io.input('second');
    await vi.waitFor(() => expect(status()).toBe('已连接'));
    expect(io.invoke.mock.calls.filter(([cmd]) => cmd === 'write_local_terminal')).toEqual([
      ['write_local_terminal', { input: 'first' }],
      ['write_local_terminal', { input: 'second' }],
    ]);
  });

  it('preserves the exit code and ignores delayed command failures and channel events', async () => {
    connect();
    attach();
    await vi.waitFor(() => expect(status()).toBe('已连接'));
    io.invoke.mockRejectedValueOnce(new Error('late input rejection'));
    io.input('last');
    emit({ kind: 'state', event: { state: 'exit', exitStatus: 0 } });
    emit({ kind: 'state', event: { state: 'disconnected' } });
    connect();
    emit({ kind: 'output', data_base64: 'YQ0K' });
    io.input('ignored');
    io.resize();
    await tick();
    expect(status()).toBe('已退出（退出码 0）');
    expect(io.options.disableStdin).toBe(true);
    expect(clear().disabled).toBe(true);
    expect(io.invoke).toHaveBeenCalledTimes(3);
    expect(io.write).not.toHaveBeenCalled();
  });

  it('does not reactivate a terminal that exited while attaching', async () => {
    connect();
    emit({ kind: 'state', event: { state: 'error', errorMessage: '启动失败' } });
    attach();
    await tick();
    await tick();
    expect(status()).toBe('启动失败');
    expect(io.focus).not.toHaveBeenCalled();
    expect(io.invoke).toHaveBeenCalledOnce();
  });

  it('releases the terminal and ignores pending work after window teardown', async () => {
    connect();
    await unmount(component!);
    component = undefined;
    attach();
    io.resize();
    io.input('ignored');
    emit({ kind: 'output', data_base64: 'YQ0K' });
    await tick();
    await tick();
    expect(io.disconnect).toHaveBeenCalledOnce();
    expect(io.disposeInput).toHaveBeenCalledOnce();
    expect(io.dispose).toHaveBeenCalledOnce();
    expect(io.focus).not.toHaveBeenCalled();
    expect(io.fit).not.toHaveBeenCalled();
    expect(io.write).not.toHaveBeenCalled();
    expect(io.invoke).toHaveBeenCalledOnce();
  });
});
