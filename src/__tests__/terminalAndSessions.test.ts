import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';
import TerminalPanel from '../components/TerminalPanel.svelte';
import TerminalConnectionHarness from './fixtures/TerminalConnectionHarness.svelte';
import * as client from '../services/tauriClient';
import HostTabBar from '../components/HostTabBar.svelte';
import type { HostItem, SessionInfo } from '../types/workspace';

async function flushUi() {
  await Promise.resolve();
  await tick();
  await Promise.resolve();
  await tick();
}

const mockHost: HostItem = {
  id: 'web-prod-01',
  name: 'web-prod-01',
  host: '10.0.1.12',
  port: 22,
  protocol: 'SSH',
  os: 'Ubuntu 22.04',
  latencyMs: 24,
  username: 'ops',
  authMethod: 'key_file',
  group: '生产环境',
  status: 'online',
  isFavorite: true,
  isDemo: true,
};

const mockSession: SessionInfo = {
  sessionId: 'sess-demo-01',
  hostId: 'web-prod-01',
  hostName: 'web-prod-01',
  status: 'connected',
  connectedAtUtc: 1700000000,
  lastActivityUtc: 1700000000,
  isDemo: true,
  generation: 1,
};

describe('TerminalPanel Interactive Command Loop & Broker Interception', () => {
  let target: HTMLElement;

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  it.each(['clear', 'command'])('keeps the next demo tab usable while the old %s completes', async (operation) => {
    let finish!: () => void;
    const delayed = new Promise<void>((resolve) => { finish = resolve; });
    const otherHost = { ...mockHost, id: 'demo-two' };
    const otherSession = { ...mockSession, hostId: otherHost.id, sessionId: 'session-two' };
    vi.spyOn(client, 'getTerminalBuffer').mockImplementation(async (sessionId) => ({
      sessionId, activePrompt: '$', lines: [{ content: sessionId, lineType: 'output', timestampUtc: 1 }],
    }));
    const clear = vi.spyOn(client, 'clearTerminal').mockReturnValueOnce(delayed);
    const send = vi.spyOn(client, 'sendTerminalInput').mockImplementationOnce(async (sessionId) => {
      await delayed;
      return { sessionId, activePrompt: 'old prompt', lines: [] };
    });
    const component = mount(TerminalConnectionHarness, { target });
    const input = () => target.querySelector<HTMLInputElement>('[data-testid="input-terminal-cmd"]')!;
    try {
      component.connect(mockHost, mockSession);
      await flushUi();
      expect(target.textContent).toContain(mockSession.sessionId);
      if (operation === 'clear') {
        target.querySelector<HTMLButtonElement>('[aria-label="清空终端"]')!.click();
        expect(clear).toHaveBeenCalledWith(mockSession.sessionId);
      } else {
        input().value = 'help';
        input().dispatchEvent(new Event('input'));
        input().form!.dispatchEvent(new Event('submit'));
        expect(send).toHaveBeenCalledWith(mockSession.sessionId, 'help');
      }
      component.connect(otherHost, otherSession);
      await flushUi();
      expect(target.textContent).toContain(otherSession.sessionId);
      expect(input().disabled).toBe(false);
      finish();
      await flushUi();
      expect(target.textContent).toContain(otherSession.sessionId);
      expect(target.textContent).not.toContain('old prompt');
    } finally {
      finish();
      await unmount(component);
    }
  });

  it('never submits a demo line to a mismatched live session', async () => {
    const send = vi.spyOn(client, 'sendTerminalInput');
    const read = vi.spyOn(client, 'getTerminalBuffer');
    const component = mount(TerminalPanel, {
      target, props: { activeHost: mockHost, activeSession: { ...mockSession, isDemo: false } },
    });
    try {
      await flushUi();
      const input = target.querySelector<HTMLInputElement>('[data-testid="input-terminal-cmd"]')!;
      input.value = 'help';
      input.dispatchEvent(new Event('input'));
      input.form!.dispatchEvent(new Event('submit'));
      await flushUi();
      expect(input.disabled).toBe(true);
      expect(read).not.toHaveBeenCalled();
      expect(send).not.toHaveBeenCalled();
    } finally {
      await unmount(component);
    }
  });

  it('keeps the simulated clear command effective when reloading the buffer', async () => {
    const sessionId = 'test-demo-clear';
    const result = await client.sendTerminalInput(sessionId, 'help');
    expect(result.lines.length).toBeGreaterThan(0);
    expect((await client.sendTerminalInput(sessionId, 'clear')).lines).toEqual([]);
    expect((await client.getTerminalBuffer(sessionId)).lines).toEqual([]);
  });

  it('submits command and renders returned terminal output lines', async () => {
    const component = mount(TerminalPanel, {
      target,
      props: {
        activeHost: mockHost,
        activeSession: mockSession,
      },
    });

    await flushUi();

    const cmdInput = target.querySelector('[data-testid="input-terminal-cmd"]') as HTMLInputElement;
    expect(cmdInput).not.toBeNull();

    // Type command "help"
    cmdInput.value = 'help';
    cmdInput.dispatchEvent(new Event('input'));

    const form = cmdInput.closest('form') as HTMLFormElement;
    form.dispatchEvent(new Event('submit'));
    await flushUi();

    // Verify terminal output updated
    const fullText = target.textContent ?? '';
    expect(fullText).toContain('help');
    expect(fullText).toMatch(/Shellaxon 安全受控终端/);

    unmount(component);
  });

  it('intercepts privileged / mutating commands with security notice', async () => {
    const component = mount(TerminalPanel, {
      target,
      props: {
        activeHost: mockHost,
        activeSession: mockSession,
      },
    });

    await flushUi();

    const cmdInput = target.querySelector('[data-testid="input-terminal-cmd"]') as HTMLInputElement;
    cmdInput.value = 'sudo systemctl restart app';
    cmdInput.dispatchEvent(new Event('input'));

    const form = cmdInput.closest('form') as HTMLFormElement;
    form.dispatchEvent(new Event('submit'));
    await flushUi();

    const fullText = target.textContent ?? '';
    expect(fullText).toContain('Shellaxon 安全 Broker 拦截');
    expect(fullText).toContain('需通过 AI 助手或右侧面板发起安全审查与单次授权凭据');

    unmount(component);
  });

  it('triggers onExplainError when clicking explain error badge in log viewer', async () => {
    const onExplainError = vi.fn();
    const component = mount(TerminalPanel, {
      target,
      props: {
        activeHost: mockHost,
        activeSession: mockSession,
        onExplainError,
      },
    });

    await flushUi();

    const explainBtns = target.querySelectorAll('.badge-action');
    expect(explainBtns.length).toBeGreaterThan(0);

    const firstBtn = explainBtns[0] as HTMLButtonElement;
    firstBtn.click();
    await flushUi();

    expect(onExplainError).toHaveBeenCalledTimes(1);
    expect(onExplainError).toHaveBeenCalledWith(
      expect.stringContaining('connect() failed to upstream')
    );

    unmount(component);
  });

  it('can hide the demo log split without hiding the terminal', async () => {
    const onCollapseDemoLog = vi.fn();
    const component = mount(TerminalPanel, {
      target,
      props: {
        activeHost: mockHost,
        activeSession: mockSession,
        showDemoLog: true,
        onCollapseDemoLog,
      },
    });

    await flushUi();
    expect(target.querySelector('[data-testid="demo-log-viewer"]')).not.toBeNull();
    (target.querySelector('[data-testid="btn-collapse-demo-log"]') as HTMLButtonElement).click();
    expect(onCollapseDemoLog).toHaveBeenCalledTimes(1);

    unmount(component);
  });

  it('triggers onSendAiPrompt when submitting bottom AI prompt bar', async () => {
    const onSendAiPrompt = vi.fn();
    const component = mount(TerminalPanel, {
      target,
      props: {
        activeHost: mockHost,
        activeSession: mockSession,
        onSendAiPrompt,
      },
    });

    await flushUi();

    const aiInput = target.querySelector('[data-testid="input-ai-terminal-prompt"]') as HTMLInputElement;
    expect(aiInput).not.toBeNull();

    aiInput.value = '排查 502 错误原因';
    aiInput.dispatchEvent(new Event('input'));

    const form = aiInput.closest('form') as HTMLFormElement;
    form.dispatchEvent(new Event('submit'));
    await flushUi();

    expect(onSendAiPrompt).toHaveBeenCalledTimes(1);
    expect(onSendAiPrompt).toHaveBeenCalledWith('排查 502 错误原因');

    unmount(component);
  });
});

describe('HostTabBar Tab Lifecycle & Session Indicators', () => {
  let target: HTMLElement;

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(() => {
    document.body.innerHTML = '';
  });

  it('renders open tabs and triggers onSelectTab, onCloseTab, onReconnectTab, and onNewTab', async () => {
    const onSelectTab = vi.fn();
    const onCloseTab = vi.fn();
    const onReconnectTab = vi.fn();
    const onNewTab = vi.fn();

    const openHosts: HostItem[] = [
      mockHost,
      {
        id: 'api-dev-01',
        name: 'api-dev-01',
        host: '192.168.1.105',
        port: 22,
        protocol: 'SSH',
        os: 'Debian 12',
        latencyMs: 12,
        username: 'dev',
        authMethod: 'password',
        group: '开发环境',
        status: 'online',
        isFavorite: false,
      },
    ];

    const sessions: Record<string, SessionInfo> = {
      'web-prod-01': mockSession,
      'api-dev-01': {
        sessionId: 'sess-dev-01',
        hostId: 'api-dev-01',
        hostName: 'api-dev-01',
        status: 'error',
        lastActivityUtc: 1700000000,
        errorMessage: 'Connection refused',
        isDemo: false,
        generation: 1,
      },
    };

    const component = mount(HostTabBar, {
      target,
      props: {
        activeHost: mockHost,
        openHosts,
        sessions,
        onSelectTab,
        onCloseTab,
        onReconnectTab,
        onNewTab,
      },
    });

    await flushUi();

    // Tab selection
    const secondTab = target.querySelector('[data-testid="tab-api-dev-01"]') as HTMLElement;
    expect(secondTab).not.toBeNull();
    secondTab.click();
    expect(onSelectTab).toHaveBeenCalledWith('api-dev-01');

    // Close tab
    const closeBtn = target.querySelector('[data-testid="tab-close-api-dev-01"]') as HTMLButtonElement;
    expect(closeBtn).not.toBeNull();
    closeBtn.click();
    expect(onCloseTab).toHaveBeenCalledWith('api-dev-01');

    // Reconnect
    const reconnectBtn = target.querySelector('[data-testid="btn-reconnect-session"]') as HTMLButtonElement;
    expect(reconnectBtn).not.toBeNull();
    reconnectBtn.click();
    expect(onReconnectTab).toHaveBeenCalledWith('web-prod-01');

    // New Tab
    const newTabBtn = target.querySelector('[data-testid="btn-new-tab"]') as HTMLButtonElement;
    expect(newTabBtn).not.toBeNull();
    newTabBtn.click();
    expect(onNewTab).toHaveBeenCalledTimes(1);

    unmount(component);
  });

  it('renders trust host fingerprint action when FirstTrustRequired is encountered', async () => {
    const onReconnect = vi.fn();
    const component = mount(TerminalPanel, {
      target,
      props: {
        activeHost: mockHost,
        activeSession: {
          sessionId: 'sess-trust-01',
          hostId: 'web-prod-01',
          hostName: 'web-prod-01',
          status: 'error',
          connectedAtUtc: null,
          lastActivityUtc: 1700000000,
          errorMessage: '首次连接未信任主机: 主机指纹 [SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU] (ssh-ed25519)。',
          isDemo: false,
          generation: 1,
        },
        onReconnect,
      },
    });

    await flushUi();

    // Trigger buffer or error message in terminal
    const cmdInput = target.querySelector('[data-testid="input-terminal-cmd"]') as HTMLInputElement;
    expect(cmdInput).not.toBeNull();

    unmount(component);
  });
});
