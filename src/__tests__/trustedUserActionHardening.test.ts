import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';
import TerminalPanel from '../components/TerminalPanel.svelte';
import SftpPanel from '../components/SftpPanel.svelte';
import AiAssistantPanel from '../components/AiAssistantPanel.svelte';
import * as tauriClient from '../services/tauriClient';
import type { HostItem, SessionInfo, TerminalOutputChunk } from '../types/workspace';

async function flushUi() {
  for (let i = 0; i < 6; i++) {
    await Promise.resolve();
    await tick();
  }
}

const testHost: HostItem = {
  id: 'prod-server-01',
  name: 'prod-server-01',
  host: '192.168.1.50',
  port: 22,
  protocol: 'SSH',
  os: 'Linux',
  latencyMs: 15,
  username: 'deploy',
  group: '生产环境',
  isFavorite: false,
  isDemo: false,
};

const connectedSession: SessionInfo = {
  sessionId: 'sess-prod-real-01',
  hostId: 'prod-server-01',
  hostName: 'prod-server-01',
  status: 'connected',
  connectedAtUtc: 1700000000,
  lastActivityUtc: 1700000000,
  isDemo: false,
};

describe('Trusted User-Action Hardening Frontend Invariants', () => {
  let target: HTMLElement;

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(() => {
    document.body.innerHTML = '';
    vi.restoreAllMocks();
  });

  it('proves old trustHostKey API is absent and confirmHostKeyTrust is present', () => {
    expect((tauriClient as any).trustHostKey).toBeUndefined();
    expect(typeof tauriClient.confirmHostKeyTrust).toBe('function');
  });

  it('snippet button only prefills and never invokes backend or submits; CR/LF/NUL are stripped', async () => {
    const onPrefillCommand = vi.fn();
    const sendTerminalSpy = vi.spyOn(tauriClient, 'sendTerminalInput');

    const sftpComponent = mount(SftpPanel, {
      target,
      props: {
        files: [],
        transfers: [],
        activeHostId: 'prod-server-01',
        activeSessionId: 'sess-prod-real-01',
        onPrefillCommand,
      },
    });

    await flushUi();

    // Switch to snippets tab
    const snipTab = target.querySelector('[data-testid="tool-tab-snippets"]') as HTMLButtonElement;
    expect(snipTab).not.toBeNull();
    snipTab.click();
    await flushUi();

    // Snippet button must say 填入终端
    const prefillBtn = target.querySelector('.btn-snip-action.execute') as HTMLButtonElement;
    expect(prefillBtn).not.toBeNull();
    expect(prefillBtn.textContent).toContain('填入终端');

    prefillBtn.click();
    await flushUi();

    // Must invoke prefill callback, NEVER backend submit
    expect(onPrefillCommand).toHaveBeenCalledTimes(1);
    expect(sendTerminalSpy).not.toHaveBeenCalled();

    unmount(sftpComponent);

    // Test TerminalPanel prefillCommand method directly
    const termTarget = document.createElement('div');
    document.body.appendChild(termTarget);
    const termComponent = mount(TerminalPanel, {
      target: termTarget,
      props: {
        activeHost: testHost,
        activeSession: connectedSession,
      },
    });

    await flushUi();

    // Prefill with dangerous CR, LF, NUL injection
    termComponent.prefillCommand("echo dangerous\r\nrm -rf /\0 injected");
    await flushUi();

    const inputEl = termTarget.querySelector('[data-testid="input-terminal-cmd"]') as HTMLInputElement;
    expect(inputEl).not.toBeNull();
    // CR, LF, and NUL must be stripped!
    expect(inputEl.value).not.toContain('\r');
    expect(inputEl.value).not.toContain('\n');
    expect(inputEl.value).not.toContain('\0');
    expect(inputEl.value).toBe("echo dangerousrm -rf / injected");

    // Backend must NOT have been called by prefill
    expect(sendTerminalSpy).not.toHaveBeenCalled();

    unmount(termComponent);
    termTarget.remove();
  });

  it('manual submit with real active session works as expected', async () => {
    const sendTerminalSpy = vi.spyOn(tauriClient, 'sendTerminalInput').mockResolvedValue({
      sessionId: 'sess-prod-real-01',
      lines: [],
      activePrompt: '',
    });

    const component = mount(TerminalPanel, {
      target,
      props: {
        activeHost: testHost,
        activeSession: connectedSession,
      },
    });

    await flushUi();

    const inputEl = target.querySelector('[data-testid="input-terminal-cmd"]') as HTMLInputElement;
    inputEl.value = 'uptime';
    inputEl.dispatchEvent(new Event('input'));

    const form = inputEl.closest('form') as HTMLFormElement;
    form.dispatchEvent(new Event('submit'));
    await flushUi();

    expect(sendTerminalSpy).toHaveBeenCalledWith('sess-prod-real-01', 'uptime\r');

    unmount(component);
  });

  it('no-session submit and clear are disabled/fail locally and never substitute sess-demo-01', async () => {
    const sendTerminalSpy = vi.spyOn(tauriClient, 'sendTerminalInput');
    const clearTerminalSpy = vi.spyOn(tauriClient, 'clearTerminal');

    const component = mount(TerminalPanel, {
      target,
      props: {
        activeHost: testHost,
        activeSession: null, // NO active session!
      },
    });

    await flushUi();

    const inputEl = target.querySelector('[data-testid="input-terminal-cmd"]') as HTMLInputElement;
    expect(inputEl.disabled).toBe(true);
    expect(inputEl.placeholder).toContain('无活动会话');

    // Attempting submit programmatically must do nothing and never call backend
    const form = inputEl.closest('form') as HTMLFormElement;
    form.dispatchEvent(new Event('submit'));
    await flushUi();

    expect(sendTerminalSpy).not.toHaveBeenCalled();

    // Clear button must be disabled
    const clearBtn = target.querySelector('button[title="清屏"]') as HTMLButtonElement;
    expect(clearBtn.disabled).toBe(true);

    clearBtn.click();
    await flushUi();

    expect(clearTerminalSpy).not.toHaveBeenCalled();

    unmount(component);
  });

  it('AI assistant in conversation-only mode when host/session missing, passes no IDs and disables terminal buffer', async () => {
    const sendAiSpy = vi.spyOn(tauriClient, 'sendAiChatMessage').mockResolvedValue({
      id: 'msg-conv-only-resp',
      role: 'assistant',
      content: 'General conversation response without server execution capability.',
      createdAtUtc: Date.now(),
    });

    const component = mount(AiAssistantPanel, {
      target,
      props: {
        messages: [],
        activeHost: null, // No host!
        activeSession: null, // No session!
      },
    });

    await flushUi();

    // Context tag must indicate conversation mode, never default to web-prod-01
    expect(target.textContent).toContain('纯对话模式');
    expect(target.textContent).not.toContain('web-prod-01');

    const input = target.querySelector('[data-testid="input-ai-chat"]') as HTMLInputElement;
    input.value = 'What is HTTP/2?';
    input.dispatchEvent(new Event('input'));

    const form = input.closest('form') as HTMLFormElement;
    form.dispatchEvent(new Event('submit'));
    await flushUi();

    expect(sendAiSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        prompt: 'What is HTTP/2?',
        hostId: undefined,
        sessionId: undefined,
        includeTerminalBuffer: false,
        isDemo: false,
      })
    );

    unmount(component);
  });

  it('SftpPanel disables actions when activeHostId is absent', async () => {
    const onPrefillCommand = vi.fn();
    const onReviewCommand = vi.fn();

    const component = mount(SftpPanel, {
      target,
      props: {
        files: [],
        transfers: [],
        activeHostId: undefined, // Missing host ID!
        activeSessionId: undefined,
        onPrefillCommand,
        onReviewCommand,
      },
    });

    await flushUi();

    // Switch to snippets tab
    const snipTab = target.querySelector('[data-testid="tool-tab-snippets"]') as HTMLButtonElement;
    snipTab.click();
    await flushUi();

    // Buttons must be disabled when activeHostId is absent
    const prefillBtn = target.querySelector('.btn-snip-action.execute') as HTMLButtonElement;
    expect(prefillBtn.disabled).toBe(true);

    const reviewBtn = target.querySelector('.btn-snip-action.review') as HTMLButtonElement;
    expect(reviewBtn.disabled).toBe(true);

    unmount(component);
  });
});
