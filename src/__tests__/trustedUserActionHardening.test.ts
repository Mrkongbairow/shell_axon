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
  generation: 1,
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

    // A real session has one input surface: the terminal. Prefill types the text
    // onto the prompt, so the assertion is on what was sent.
    expect(sendTerminalSpy).toHaveBeenCalledTimes(1);
    const [sentSessionId, sentPayload] = sendTerminalSpy.mock.calls[0] as [string, string];
    expect(sentSessionId).toBe('sess-prod-real-01');

    // CR, LF and NUL must be stripped: without that, a pasted newline would submit
    // the command on the user's behalf.
    expect(sentPayload).not.toContain('\r');
    expect(sentPayload).not.toContain('\n');
    expect(sentPayload).not.toContain('\0');
    expect(sentPayload).toBe("echo dangerousrm -rf / injected");

    // Crucially: no trailing newline, so nothing executes until the user presses
    // Enter in the terminal.
    expect(sentPayload.endsWith('\r')).toBe(false);
    expect(sentPayload.endsWith('\n')).toBe(false);

    unmount(termComponent);
    termTarget.remove();
  });

  it('offers exactly one input surface for a real session', async () => {
    const component = mount(TerminalPanel, {
      target,
      props: {
        activeHost: testHost,
        activeSession: connectedSession,
      },
    });

    await flushUi();

    // The terminal itself is the input. A second box that also executes would leave
    // the user unsure which one is "the" terminal, and would hide the shell's own
    // line editing and echo.
    expect(target.querySelector('[data-testid="input-terminal-cmd"]')).toBeNull();
    const hint = target.querySelector('[data-testid="terminal-input-hint"]');
    expect(hint).not.toBeNull();
    expect(hint?.textContent).toContain('按 Enter 执行');
    // The real terminal is present.
    expect(target.querySelector('[data-testid="xterm-screen-container"]')).not.toBeNull();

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

    // No session means no terminal surface either; the panel says so rather than
    // offering an input that could only fail.
    expect(target.querySelector('[data-testid="input-terminal-cmd"]')).toBeNull();
    expect(target.querySelector('[data-testid="terminal-input-hint"]')).not.toBeNull();

    // Nothing may be sent to any session, and in particular the panel must never
    // substitute a demo session id.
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
