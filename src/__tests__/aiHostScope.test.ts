import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, flushSync } from 'svelte';
import HostScopeTestHarness from './HostScopeTestHarness.svelte';
import type { HostItem, AiChatMessage, AiTokenEvent, AiStateEvent, SessionInfo } from '../types/workspace';
import type { sendAiChatMessage, AiContextPreview } from '../services/tauriClient';
import * as tauriClient from '../services/tauriClient';

let tokenListener: ((event: AiTokenEvent) => void) | null = null;
let stateListener: ((event: AiStateEvent) => void) | null = null;

const mockListAiConversations = vi.fn();
const mockGetAiConversation = vi.fn();
const mockCreateAiConversation = vi.fn();
const mockDeleteAiConversation = vi.fn();
const mockClearAiConversation = vi.fn();
const mockSendAiChatMessage = vi.fn();
const mockCancelAiRequest = vi.fn();
const mockPreviewAiContext = vi.fn();

function chatRequest(index = 0): Parameters<typeof sendAiChatMessage>[0] {
  const request = mockSendAiChatMessage.mock.calls[index]?.[0];
  if (!request) throw new Error(`Missing chat request ${index}`);
  return request;
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((done, fail) => { resolve = done; reject = fail; });
  return { promise, resolve, reject };
}

async function flushUi() {
  for (let i = 0; i < 8; i++) {
    await Promise.resolve();
    flushSync();
  }
}

function submitChat(prompt: string) {
  const input = document.querySelector('[data-testid="input-ai-chat"]') as HTMLInputElement;
  input.value = prompt;
  input.dispatchEvent(new Event('input', { bubbles: true }));
  flushSync();
  input.closest('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  flushSync();
}

vi.mock('../services/tauriClient', () => {
  return {
    listAiProviders: vi.fn().mockResolvedValue([]),
    getAppSettings: vi.fn().mockResolvedValue({
      executionMode: 'ConfirmPerOperation',
      defaultAiProviderId: null,
      terminalFontSize: 13,
      terminalScrollbackLines: 1000,
      autoRedactContext: true,
      maxContextBytes: 32768,
    }),
    getSecurityPolicySummary: vi.fn().mockResolvedValue({
      revision: 1,
      mode: 'ConfirmPerOperation',
      modeDescription: 'Confirm per operation',
      allowGenericShellAutoExec: false,
      allowedCapabilities: [],
      maxProposalValiditySecs: 300,
      requireHumanConfirmation: true,
      allowCrossHostOperations: false,
    }),
    listenAiToken: vi.fn().mockImplementation((cb: (event: AiTokenEvent) => void) => {
      tokenListener = cb;
      return Promise.resolve(() => {
        tokenListener = null;
      });
    }),
    listenAiState: vi.fn().mockImplementation((cb: (event: AiStateEvent) => void) => {
      stateListener = cb;
      return Promise.resolve(() => {
        stateListener = null;
      });
    }),
    listAiConversations: (...args: unknown[]) => mockListAiConversations(...args),
    getAiConversation: (...args: unknown[]) => mockGetAiConversation(...args),
    createAiConversation: (...args: unknown[]) => mockCreateAiConversation(...args),
    deleteAiConversation: (...args: unknown[]) => mockDeleteAiConversation(...args),
    clearAiConversation: (...args: unknown[]) => mockClearAiConversation(...args),
    sendAiChatMessage: (...args: unknown[]) => mockSendAiChatMessage(...args),
    cancelAiRequest: (...args: unknown[]) => mockCancelAiRequest(...args),
    previewAiContext: (...args: unknown[]) => mockPreviewAiContext(...args),
    evaluateDemoProposal: vi.fn().mockResolvedValue({}),
    evaluateOperationProposal: vi.fn().mockResolvedValue({}),
  };
});

function createMockHost(id: string, name: string, isDemo = false): HostItem {
  return {
    id,
    name,
    host: '192.168.1.100',
    port: 22,
    protocol: 'SSH',
    os: 'Linux',
    latencyMs: 10,
    group: 'Default',
    isFavorite: false,
    isDemo,
  };
}

function createSession(hostId = 'host-a', generation = 1): SessionInfo {
  return { hostId, sessionId: `session-${hostId}`, hostName: hostId, generation,
    status: 'connected', isDemo: false, lastActivityUtc: 1 };
}

function contextPreview(session: SessionInfo, text: string, includedTerminal = true): AiContextPreview {
  return { hostId: session.hostId, sessionId: session.sessionId, sessionGeneration: session.generation,
    redactedText: text, includedTerminal, terminalLineCount: includedTerminal ? 1 : 0,
    terminalTruncated: false, totalCleanBytes: text.length, redactedSecretCount: 0, excludedContext: ['logs'] };
}

describe('AI Assistant Host Scope & Rapid Switching', () => {
  let harness: any = null;

  beforeEach(() => {
    vi.clearAllMocks();
    for (const mock of [mockListAiConversations, mockGetAiConversation, mockCreateAiConversation,
      mockDeleteAiConversation, mockClearAiConversation, mockSendAiChatMessage,
      mockCancelAiRequest, mockPreviewAiContext]) mock.mockReset();
    tokenListener = null;
    stateListener = null;
    mockCancelAiRequest.mockResolvedValue(true);
    mockPreviewAiContext.mockResolvedValue(null);
    document.body.innerHTML = '';
  });

  afterEach(async () => {
    if (harness) {
      await unmount(harness);
      harness = null;
    }
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  async function mountReadyHost(host: HostItem) {
    mockListAiConversations.mockImplementation(async (hostId: string) => [{
      id: `conv-${hostId}`, hostId, title: `Conv ${hostId}`,
      createdAtUtc: 100, updatedAtUtc: 100, messageCount: 0,
    }]);
    mockGetAiConversation.mockImplementation(async (id: string) => ({
      id, hostId: id.slice('conv-'.length), title: id, messages: [],
    }));
    harness = mount(HostScopeTestHarness, { target: document.body });
    harness.setHost(host);
    flushSync();
    await flushUi();
  }

  it('two-host async list race: late list response from old host does not overwrite new host conversations', async () => {
    const hostA = createMockHost('host-a', 'Host A');
    const hostB = createMockHost('host-b', 'Host B');

    // Host A list request will be delayed
    let resolveListA: (val: any) => void;
    const delayedListA = new Promise((resolve) => {
      resolveListA = resolve;
    });

    mockListAiConversations.mockImplementation((hostId: string) => {
      if (hostId === 'host-a') {
        return delayedListA;
      }
      if (hostId === 'host-b') {
        return Promise.resolve([
          {
            id: 'conv-b-1',
            hostId: 'host-b',
            title: 'Host B Active Conversation',
            createdAtUtc: 200,
            updatedAtUtc: 200,
            messageCount: 1,
          },
        ]);
      }
      return Promise.resolve([]);
    });

    mockGetAiConversation.mockImplementation((convId: string) => {
      if (convId === 'conv-b-1') {
        return Promise.resolve({
          id: 'conv-b-1',
          hostId: 'host-b',
          title: 'Host B Active Conversation',
          created_at_utc: 200,
          updated_at_utc: 200,
          messages: [
            {
              id: 'msg-b-1',
              role: 'assistant',
              content: 'Message belonging to Host B',
              createdAtUtc: 200,
            },
          ],
        });
      }
      return Promise.resolve(null);
    });

    // 1. Mount on Host A
    harness = mount(HostScopeTestHarness, { target: document.body });
    harness.setHost(hostA);
    flushSync();

    // 2. While Host A list is in flight, rapidly switch to Host B
    harness.setHost(hostB);
    flushSync();

    // Allow Host B's list and messages to resolve
    await new Promise((r) => setTimeout(r, 10));
    flushSync();

    // Verify Host B messages are present
    expect(document.body.textContent).toContain('Message belonging to Host B');

    // 3. Now let Host A's late list response resolve
    resolveListA!([
      {
        id: 'conv-a-stale',
        hostId: 'host-a',
        title: 'Host A Stale Conversation',
        createdAtUtc: 100,
        updatedAtUtc: 100,
        messageCount: 1,
      },
    ]);

    await new Promise((r) => setTimeout(r, 10));
    flushSync();

    // Invariant: Host B conversation must NOT be overwritten by Host A's late list
    expect(document.body.textContent).toContain('Message belonging to Host B');
    expect(document.body.textContent).not.toContain('Host A Stale Conversation');
  });

  it('two-host async history race: late message load from old host does not overwrite new host view', async () => {
    const hostA = createMockHost('host-a', 'Host A');
    const hostB = createMockHost('host-b', 'Host B');

    let resolveMsgA: (val: any) => void;
    const delayedMsgA = new Promise((resolve) => {
      resolveMsgA = resolve;
    });

    mockListAiConversations.mockImplementation((hostId: string) => {
      if (hostId === 'host-a') {
        return Promise.resolve([
          {
            id: 'conv-a-1',
            hostId: 'host-a',
            title: 'Conv A',
            createdAtUtc: 100,
            updatedAtUtc: 100,
            messageCount: 1,
          },
        ]);
      }
      if (hostId === 'host-b') {
        return Promise.resolve([
          {
            id: 'conv-b-1',
            hostId: 'host-b',
            title: 'Conv B',
            createdAtUtc: 200,
            updatedAtUtc: 200,
            messageCount: 1,
          },
        ]);
      }
      return Promise.resolve([]);
    });

    mockGetAiConversation.mockImplementation((convId: string) => {
      if (convId === 'conv-a-1') {
        return delayedMsgA;
      }
      if (convId === 'conv-b-1') {
        return Promise.resolve({
          id: 'conv-b-1',
          hostId: 'host-b',
          title: 'Conv B',
          messages: [
            {
              id: 'msg-b-1',
              role: 'assistant',
              content: 'Authoritative Host B Response',
              createdAtUtc: 200,
            },
          ],
        });
      }
      return Promise.resolve(null);
    });

    harness = mount(HostScopeTestHarness, { target: document.body });
    harness.setHost(hostA);
    flushSync();
    await new Promise((r) => setTimeout(r, 10));
    flushSync();

    // While Host A messages are loading, switch to Host B
    harness.setHost(hostB);
    flushSync();
    await new Promise((r) => setTimeout(r, 10));
    flushSync();

    expect(document.body.textContent).toContain('Authoritative Host B Response');

    // Late Host A messages resolve
    resolveMsgA!({
      id: 'conv-a-1',
      hostId: 'host-a',
      title: 'Conv A',
      messages: [
        {
          id: 'msg-a-stale',
          role: 'assistant',
          content: 'STALE HOST A MESSAGES LEAK',
          createdAtUtc: 100,
        },
      ],
    });

    await new Promise((r) => setTimeout(r, 10));
    flushSync();

    // Late messages from Host A must NOT appear in Host B's chat
    expect(document.body.textContent).not.toContain('STALE HOST A MESSAGES LEAK');
    expect(document.body.textContent).toContain('Authoritative Host B Response');
  });

  it('late stream token and final response after switch are ignored and do not leak into new host', async () => {
    const hostA = createMockHost('host-a', 'Host A');
    const hostB = createMockHost('host-b', 'Host B');

    mockListAiConversations.mockImplementation((hostId: string) => {
      return Promise.resolve([
        {
          id: `conv-${hostId}`,
          hostId,
          title: `Conv ${hostId}`,
          createdAtUtc: 100,
          updatedAtUtc: 100,
          messageCount: 0,
        },
      ]);
    });

    mockGetAiConversation.mockImplementation((convId: string) => {
      const hostId = convId.replace('conv-', '');
      return Promise.resolve({
        id: convId,
        hostId,
        title: `Conv ${hostId}`,
        messages: [],
      });
    });

    let resolveSendA: (val: any) => void;
    const delayedSendA = new Promise((resolve) => {
      resolveSendA = resolve;
    });

    mockSendAiChatMessage.mockImplementation(() => delayedSendA);

    harness = mount(HostScopeTestHarness, { target: document.body });
    harness.setHost(hostA);
    flushSync();
    await new Promise((r) => setTimeout(r, 10));
    flushSync();

    const textarea = (document.querySelector('[data-testid="input-ai-chat"]') ?? document.querySelector('textarea')) as HTMLInputElement | HTMLTextAreaElement;
    expect(textarea).not.toBeNull();
    textarea.value = 'Diagnostic query for Host A';
    textarea.dispatchEvent(new Event('input', { bubbles: true }));
    flushSync();

    const form = document.querySelector('form') as HTMLFormElement;
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    flushSync();

    // Verify request was initiated with host-a
    expect(mockSendAiChatMessage).toHaveBeenCalledTimes(1);
    const sendArgs = chatRequest();
    expect(sendArgs.hostId).toBe('host-a');
    expect(sendArgs.conversationId).toBe('conv-host-a');
    const reqIdA = sendArgs.requestId!;

    // Switch to Host B while send is in flight
    harness.setHost(hostB);
    flushSync();
    await new Promise((r) => setTimeout(r, 10));
    flushSync();

    // Invariant: cancellation must be triggered on host switch
    expect(mockCancelAiRequest).toHaveBeenCalledWith(reqIdA);

    // Host B should have empty chat
    expect(document.body.textContent).not.toContain('Diagnostic query for Host A');

    // Late stream token arrives for reqIdA
    if (tokenListener) {
      tokenListener({
        requestId: reqIdA,
        conversationId: 'conv-host-a',
        sequence: 0,
        delta: 'Late streaming delta from Host A',
        timestamp: Date.now(),
      });
      flushSync();
    }

    // Late state completed event arrives for reqIdA
    if (stateListener) {
      stateListener({
        requestId: reqIdA,
        conversationId: 'conv-host-a',
        state: 'completed',
        providerId: 'deepseek',
        modelId: 'deepseek-chat',
        timestamp: Date.now(),
      });
      flushSync();
    }

    // Late send promise resolves for Host A
    resolveSendA!({
      id: 'msg-final-a',
      role: 'assistant',
      content: 'Final late response from Host A',
      createdAtUtc: 300,
    });
    await new Promise((r) => setTimeout(r, 10));
    flushSync();

    // Invariant: neither the late stream delta nor the final response appear on Host B
    expect(document.body.textContent).not.toContain('Late streaming delta from Host A');
    expect(document.body.textContent).not.toContain('Final late response from Host A');
  });

  it('disconnected real host sends selected real host ID for pure chat and disables terminal buffer', async () => {
    const realHost = createMockHost('real-prod-99', 'Real Prod 99', false);

    mockListAiConversations.mockResolvedValue([
      {
        id: 'conv-real-99',
        hostId: 'real-prod-99',
        title: 'Real Host Conversation',
        createdAtUtc: 100,
        updatedAtUtc: 100,
        messageCount: 0,
      },
    ]);

    mockGetAiConversation.mockResolvedValue({
      id: 'conv-real-99',
      hostId: 'real-prod-99',
      title: 'Real Host Conversation',
      messages: [],
    });

    mockSendAiChatMessage.mockResolvedValue({
      id: 'msg-ai-reply',
      role: 'assistant',
      content: 'Pure chat response for disconnected host',
      createdAtUtc: 101,
    });

    harness = mount(HostScopeTestHarness, { target: document.body });
    // Host is disconnected (no activeSession)
    harness.setHost(realHost);
    harness.setSession(null);
    flushSync();
    await new Promise((r) => setTimeout(r, 10));
    flushSync();

    const textarea = (document.querySelector('[data-testid="input-ai-chat"]') ?? document.querySelector('textarea')) as HTMLInputElement | HTMLTextAreaElement;
    expect(textarea).not.toBeNull();
    textarea.value = 'Pure chat inquiry';
    textarea.dispatchEvent(new Event('input', { bubbles: true }));
    flushSync();

    const form = document.querySelector('form') as HTMLFormElement;
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    flushSync();

    expect(mockSendAiChatMessage).toHaveBeenCalledTimes(1);
    const args = chatRequest();

    // Invariant: Sends selected real host ID for pure chat while disconnected
    expect(args.hostId).toBe('real-prod-99');
    expect(args.sessionId).toBeUndefined();
    // Invariant: Must not attach terminal context in disconnected pure chat
    expect(args.includeTerminalBuffer).toBe(false);
    expect(args.conversationId).toBe('conv-real-99');
    expect(args.isDemo).toBe(false);
  });

  it('A -> B -> A rapid switch: late final response from first session on Host A is dropped and does not append to Host A view', async () => {
    const hostA = createMockHost('host-a', 'Host A');
    const hostB = createMockHost('host-b', 'Host B');

    mockListAiConversations.mockImplementation((hostId: string) => {
      return Promise.resolve([
        {
          id: `conv-${hostId}`,
          hostId,
          title: `Conv ${hostId}`,
          createdAtUtc: 100,
          updatedAtUtc: 100,
          messageCount: 0,
        },
      ]);
    });

    mockGetAiConversation.mockImplementation((convId: string) => {
      const hostId = convId.replace('conv-', '');
      return Promise.resolve({
        id: convId,
        hostId,
        title: `Conv ${hostId}`,
        messages: [],
      });
    });

    let resolveSendA: (val: any) => void;
    const delayedSendA = new Promise((resolve) => {
      resolveSendA = resolve;
    });

    mockSendAiChatMessage.mockImplementation(() => delayedSendA);

    // 1. Mount and set Host A
    harness = mount(HostScopeTestHarness, { target: document.body });
    harness.setHost(hostA);
    flushSync();
    await new Promise((r) => setTimeout(r, 10));
    flushSync();

    // 2. Submit prompt on Host A
    const input = (document.querySelector('[data-testid="input-ai-chat"]') ?? document.querySelector('input')) as HTMLInputElement;
    expect(input).not.toBeNull();
    input.value = 'First prompt on Host A';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    flushSync();

    const form = document.querySelector('form') as HTMLFormElement;
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    flushSync();

    expect(mockSendAiChatMessage).toHaveBeenCalledTimes(1);
    const reqIdA = chatRequest().requestId!;

    // 3. Switch to Host B (triggers cancellation of reqIdA and increments invalidation epoch)
    harness.setHost(hostB);
    flushSync();
    await new Promise((r) => setTimeout(r, 10));
    flushSync();

    expect(mockCancelAiRequest).toHaveBeenCalledWith(reqIdA);

    // 4. Switch back to Host A (Host A reloads clean history without late message)
    harness.setHost(hostA);
    flushSync();
    await new Promise((r) => setTimeout(r, 10));
    flushSync();

    // Verify chat is currently empty on Host A (no prompt or response from previous aborted request)
    expect(document.body.textContent).not.toContain('Late cancelled response from old Host A dispatch');

    // 5. Late final send promise resolves now! (Matching host-a and conv-host-a, but different epoch)
    resolveSendA!({
      id: 'msg-final-a-cancelled',
      role: 'assistant',
      content: 'Late cancelled response from old Host A dispatch',
      createdAtUtc: 300,
    });
    await new Promise((r) => setTimeout(r, 10));
    flushSync();

    // Invariant: Because A -> B -> A incremented the invalidation epoch, the old cancelled response MUST NOT append
    expect(document.body.textContent).not.toContain('Late cancelled response from old Host A dispatch');
  });

  it('stop-late-final: manual stop invalidates epoch and late final promise does not overwrite or append', async () => {
    const hostA = createMockHost('host-a', 'Host A');

    mockListAiConversations.mockImplementation((hostId: string) => {
      return Promise.resolve([
        {
          id: `conv-${hostId}`,
          hostId,
          title: `Conv ${hostId}`,
          createdAtUtc: 100,
          updatedAtUtc: 100,
          messageCount: 0,
        },
      ]);
    });

    mockGetAiConversation.mockImplementation((convId: string) => {
      return Promise.resolve({
        id: convId,
        hostId: 'host-a',
        title: 'Conv host-a',
        messages: [],
      });
    });

    let resolveSendA: (val: any) => void;
    const delayedSendA = new Promise((resolve) => {
      resolveSendA = resolve;
    });

    mockSendAiChatMessage.mockImplementation(() => delayedSendA);

    harness = mount(HostScopeTestHarness, { target: document.body });
    harness.setHost(hostA);
    flushSync();
    await new Promise((r) => setTimeout(r, 10));
    flushSync();

    const input = (document.querySelector('[data-testid="input-ai-chat"]') ?? document.querySelector('input')) as HTMLInputElement;
    input.value = 'Prompt to be stopped';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    flushSync();

    const form = document.querySelector('form') as HTMLFormElement;
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    flushSync();

    expect(mockSendAiChatMessage).toHaveBeenCalledTimes(1);

    // Stop button is now visible while isSending is true
    const stopBtn = document.querySelector('[data-testid="btn-ai-stop"]') as HTMLButtonElement;
    expect(stopBtn).not.toBeNull();
    stopBtn.click();
    flushSync();
    await new Promise((r) => setTimeout(r, 10));
    flushSync();

    // Message stream must reflect stopped state
    expect(document.body.textContent).toContain('[已中断生成]');

    const request = chatRequest();
    expect(stateListener).not.toBeNull();
    const cancelled: AiStateEvent = {
      requestId: request.requestId!, conversationId: request.conversationId!,
      state: 'cancelled', providerId: 'test', modelId: 'test', timestamp: 1,
    };
    stateListener!(cancelled);
    stateListener!(cancelled);
    tokenListener!({ requestId: request.requestId!, conversationId: request.conversationId!,
      sequence: 0, delta: 'LATE_STOPPED_TOKEN', timestamp: 1 });
    flushSync();
    expect((document.body.textContent ?? '').match(/\[已中断生成\]/g)).toHaveLength(1);
    expect(document.body.textContent).not.toContain('LATE_STOPPED_TOKEN');

    // Now late send promise resolves
    resolveSendA!({
      id: 'msg-final-late-after-stop',
      role: 'assistant',
      content: 'SHOULD NOT APPEAR AFTER MANUAL STOP',
      createdAtUtc: 300,
    });
    await new Promise((r) => setTimeout(r, 10));
    flushSync();

    // Invariant: late final promise resolution must not overwrite or append after stop
    expect(document.body.textContent).not.toContain('SHOULD NOT APPEAR AFTER MANUAL STOP');
    expect(document.body.textContent).toContain('[已中断生成]');
  });

  it('sending without selection change does not refetch conversation list or history', async () => {
    const hostA = createMockHost('host-a', 'Host A');

    mockListAiConversations.mockResolvedValue([
      {
        id: 'conv-host-a',
        hostId: 'host-a',
        title: 'Conv host-a',
        createdAtUtc: 100,
        updatedAtUtc: 100,
        messageCount: 0,
      },
    ]);

    mockGetAiConversation.mockResolvedValue({
      id: 'conv-host-a',
      hostId: 'host-a',
      title: 'Conv host-a',
      messages: [],
    });

    mockSendAiChatMessage.mockResolvedValue({
      id: 'msg-assistant-1',
      role: 'assistant',
      content: 'Assistant answer for test',
      createdAtUtc: 101,
    });

    harness = mount(HostScopeTestHarness, { target: document.body });
    harness.setHost(hostA);
    flushSync();
    await new Promise((r) => setTimeout(r, 10));
    flushSync();

    const listCallsBefore = mockListAiConversations.mock.calls.length;
    const getCallsBefore = mockGetAiConversation.mock.calls.length;
    expect(listCallsBefore).toBeGreaterThan(0);
    expect(getCallsBefore).toBeGreaterThan(0);

    // Send a message without changing host or conversation
    const input = (document.querySelector('[data-testid="input-ai-chat"]') ?? document.querySelector('input')) as HTMLInputElement;
    input.value = 'Message without selection change';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    flushSync();

    const form = document.querySelector('form') as HTMLFormElement;
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    flushSync();
    await new Promise((r) => setTimeout(r, 10));
    flushSync();

    // Deliver token event and completed state event
    const reqId = chatRequest().requestId!;
    if (tokenListener) {
      tokenListener({
        requestId: reqId,
        conversationId: 'conv-host-a',
        sequence: 0,
        delta: 'Assistant answer for test',
        timestamp: Date.now(),
      });
      flushSync();
    }
    if (stateListener) {
      stateListener({
        requestId: reqId,
        conversationId: 'conv-host-a',
        state: 'completed',
        providerId: 'ollama',
        modelId: 'qwen',
        timestamp: Date.now(),
      });
      flushSync();
    }
    await new Promise((r) => setTimeout(r, 10));
    flushSync();

    expect(document.body.textContent).toContain('Assistant answer for test');

    // Invariant: Untracked effects ensure sending/streaming state changes did NOT trigger refetches
    expect(mockListAiConversations.mock.calls.length).toBe(listCallsBefore);
    expect(mockGetAiConversation.mock.calls.length).toBe(getCallsBefore);
  });

  it('direct form submit is disabled and handleSend does not dispatch while conversationReady is false', async () => {
    const hostA = createMockHost('host-a', 'Host A');

    let resolveList: (val: any) => void;
    const delayedList = new Promise((resolve) => {
      resolveList = resolve;
    });

    mockListAiConversations.mockReturnValue(delayedList);
    mockGetAiConversation.mockResolvedValue({
      id: 'conv-host-a',
      hostId: 'host-a',
      title: 'Conv host-a',
      messages: [],
    });

    harness = mount(HostScopeTestHarness, { target: document.body });
    harness.setHost(hostA);
    flushSync();

    // While list is loading, conversationReady is false
    const input = (document.querySelector('[data-testid="input-ai-chat"]') ?? document.querySelector('input')) as HTMLInputElement;
    input.value = 'User typed text before ready';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    flushSync();

    const submitBtn = document.querySelector('button[type="submit"]') as HTMLButtonElement;
    expect(submitBtn.disabled).toBe(true);

    // Try submitting form directly while not ready
    const form = document.querySelector('form') as HTMLFormElement;
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    flushSync();

    // Invariant: no dispatch occurred
    expect(mockSendAiChatMessage).not.toHaveBeenCalled();
    // Invariant: typed text is preserved
    expect(input.value).toBe('User typed text before ready');

    // Now resolve list
    resolveList!([
      {
        id: 'conv-host-a',
        hostId: 'host-a',
        title: 'Conv host-a',
        createdAtUtc: 100,
        updatedAtUtc: 100,
        messageCount: 0,
      },
    ]);
    await new Promise((r) => setTimeout(r, 10));
    flushSync();

    // Panel is now ready, submit button is enabled
    expect(submitBtn.disabled).toBe(false);
    expect(input.value).toBe('User typed text before ready');
  });

  it('a delayed stop acknowledgement cannot clear a newer host request', async () => {
    const replyA = deferred<AiChatMessage>();
    const replyB = deferred<AiChatMessage>();
    const cancelA = deferred<boolean>();
    mockSendAiChatMessage.mockReturnValueOnce(replyA.promise).mockReturnValueOnce(replyB.promise);
    mockCancelAiRequest.mockReturnValueOnce(cancelA.promise);
    await mountReadyHost(createMockHost('host-a', 'Host A'));

    submitChat('Stop host A');
    const requestA = chatRequest();
    (document.querySelector('[data-testid="btn-ai-stop"]') as HTMLButtonElement).click();
    flushSync();
    expect(document.body.textContent).toContain('[已中断生成]');
    expect(mockCancelAiRequest).toHaveBeenCalledWith(requestA.requestId);

    harness.setHost(createMockHost('host-b', 'Host B'));
    flushSync();
    await flushUi();
    submitChat('Keep host B running');
    const requestB = chatRequest(1);
    cancelA.resolve(true);
    await flushUi();
    expect(document.querySelector('[data-testid="btn-ai-stop"]')).not.toBeNull();
    expect(document.body.textContent).not.toContain('[已中断生成]');
    tokenListener!({ requestId: requestB.requestId!, conversationId: requestB.conversationId!,
      sequence: 0, delta: 'Host B streaming', timestamp: 1 });
    flushSync();
    expect(document.body.textContent).toContain('Host B streaming');

    replyA.resolve({ id: 'late-a', role: 'assistant', content: 'WRONG HOST A FINAL', createdAtUtc: 1 });
    replyB.resolve({ id: 'final-b', role: 'assistant', content: 'Host B completed', createdAtUtc: 1 });
    await flushUi();
    expect(document.body.textContent).not.toContain('WRONG HOST A FINAL');
    expect(document.body.textContent).toContain('Host B completed');
  });

  it('native cancellation before the first token gives one notice and ignores a late final', async () => {
    const reply = deferred<AiChatMessage>();
    mockSendAiChatMessage.mockReturnValueOnce(reply.promise);
    await mountReadyHost(createMockHost('host-a', 'Host A'));
    submitChat('Cancel before first token');
    const request = chatRequest();
    const cancelled: AiStateEvent = {
      requestId: request.requestId!, conversationId: request.conversationId!,
      state: 'cancelled', providerId: 'test', modelId: 'test', timestamp: 1,
    };
    stateListener!({ ...cancelled, conversationId: 'foreign-conversation' });
    flushSync();
    expect(document.querySelector('[data-testid="btn-ai-stop"]')).not.toBeNull();
    stateListener!(cancelled);
    stateListener!(cancelled);
    flushSync();
    expect((document.body.textContent ?? '').match(/\[已中断生成\]/g)).toHaveLength(1);
    expect(document.querySelector('[data-testid="btn-ai-stop"]')).toBeNull();
    reply.resolve({ id: 'late-cancel', role: 'assistant', content: 'NATIVE CANCELLED FINAL', createdAtUtc: 1 });
    await flushUi();
    expect(document.body.textContent).not.toContain('NATIVE CANCELLED FINAL');
  });

  it.each([
    ['new', mockCreateAiConversation],
    ['clear', mockClearAiConversation],
    ['delete', mockDeleteAiConversation],
  ] as const)('a delayed %s action cannot change the next host conversation', async (action, actionMock) => {
    const completion = deferred<unknown>();
    actionMock.mockReturnValueOnce(completion.promise);
    await mountReadyHost(createMockHost('host-a', 'Host A'));
    mockGetAiConversation.mockImplementation(async (id: string) => ({
      id, hostId: id.slice('conv-'.length), title: id,
      messages: [{ id: `history-${id}`, role: 'assistant', content: `History ${id}`, createdAtUtc: 1 }],
    }));
    (document.querySelector(`[data-testid="btn-${action}-conversation"]`) as HTMLButtonElement).click();
    flushSync();
    expect(actionMock).toHaveBeenCalledWith(action === 'new' ? 'host-a' : 'conv-host-a');

    harness.setHost(createMockHost('host-b', 'Host B'));
    flushSync();
    await flushUi();
    expect(document.body.textContent).toContain('History conv-host-b');
    const listCalls = mockListAiConversations.mock.calls.length;
    completion.resolve({ id: 'created-host-a', hostId: 'host-a' });
    await flushUi();

    expect(document.body.textContent).toContain('History conv-host-b');
    expect((document.querySelector('[data-testid="select-conversation"]') as HTMLSelectElement).value)
      .toBe('conv-host-b');
    expect(mockGetAiConversation).not.toHaveBeenCalledWith('created-host-a');
    expect(mockListAiConversations).toHaveBeenCalledTimes(listCalls);
    mockSendAiChatMessage.mockResolvedValueOnce({
      id: 'reply-b', role: 'assistant', content: 'Reply B', createdAtUtc: 1,
    });
    submitChat('Stay on host B');
    expect(chatRequest().conversationId).toBe('conv-host-b');
    await flushUi();
  });

  it('a delayed clear acknowledgement is stale even after switching back to the same host', async () => {
    const cleared = deferred<void>();
    mockClearAiConversation.mockReturnValueOnce(cleared.promise);
    await mountReadyHost(createMockHost('host-a', 'Host A'));
    (document.querySelector('[data-testid="btn-clear-conversation"]') as HTMLButtonElement).click();
    flushSync();
    harness.setHost(createMockHost('host-b', 'Host B'));
    flushSync();
    await flushUi();
    mockGetAiConversation.mockImplementation(async (id: string) => ({
      id, hostId: 'host-a', title: id,
      messages: [{ id: 'new-history', role: 'assistant', content: 'New host A history', createdAtUtc: 1 }],
    }));
    harness.setHost(createMockHost('host-a', 'Host A'));
    flushSync();
    await flushUi();
    cleared.resolve();
    await flushUi();
    expect(document.body.textContent).toContain('New host A history');
  });

  it.each([
    ['new', mockCreateAiConversation],
    ['clear', mockClearAiConversation],
    ['delete', mockDeleteAiConversation],
  ] as const)('%s still updates the current conversation when the view has not changed', async (action, actionMock) => {
    await mountReadyHost(createMockHost('host-a', 'Host A'));
    mockSendAiChatMessage.mockResolvedValueOnce({
      id: 'original-reply', role: 'assistant', content: 'Original reply', createdAtUtc: 1,
    });
    submitChat('Original prompt');
    await flushUi();
    expect(document.body.textContent).toContain('Original reply');
    const expectedId = action === 'clear' ? 'conv-host-a' : `conv-${action}-host-a`;
    const next = { id: expectedId, hostId: 'host-a', title: 'Next conversation',
      createdAtUtc: 1, updatedAtUtc: 1, messageCount: 0 };
    mockListAiConversations.mockResolvedValue(action === 'new'
      ? [{ ...next, id: 'conv-host-a', title: 'Original conversation' }, next] : [next]);
    actionMock.mockResolvedValueOnce(action === 'new' ? next : true);

    (document.querySelector(`[data-testid="btn-${action}-conversation"]`) as HTMLButtonElement).click();
    flushSync();
    await flushUi();
    expect(document.body.textContent).not.toContain('Original reply');
    expect((document.querySelector('[data-testid="select-conversation"]') as HTMLSelectElement).value)
      .toBe(expectedId);
    mockSendAiChatMessage.mockResolvedValueOnce({
      id: 'next-reply', role: 'assistant', content: 'Next reply', createdAtUtc: 2,
    });
    submitChat('Next prompt');
    expect(chatRequest(1).conversationId).toBe(expectedId);
    await flushUi();
  });

  it.each([
    ['new', mockCreateAiConversation],
    ['clear', mockClearAiConversation],
    ['delete', mockDeleteAiConversation],
  ] as const)('a delayed %s failure cannot replace the next host view with an error', async (action, actionMock) => {
    const completion = deferred<unknown>();
    actionMock.mockReturnValueOnce(completion.promise);
    await mountReadyHost(createMockHost('host-a', 'Host A'));
    (document.querySelector(`[data-testid="btn-${action}-conversation"]`) as HTMLButtonElement).click();
    flushSync();
    harness.setHost(createMockHost('host-b', 'Host B'));
    flushSync();
    await flushUi();
    completion.reject(new Error('OLD HOST ACTION FAILED'));
    await flushUi();
    expect(document.body.textContent).not.toContain('OLD HOST ACTION FAILED');
    expect(document.querySelector('[data-testid="conversation-error"]')).toBeNull();
    expect((document.querySelector('[data-testid="select-conversation"]') as HTMLSelectElement).value)
      .toBe('conv-host-b');
  });

  it.each(['disconnect', 'error', 'remove', 'generation', 'session-id'] as const)(
    '%s cancels a chat bound to the old SSH session and ignores its late reply', async (change) => {
      const reply = deferred<AiChatMessage>();
      mockSendAiChatMessage.mockReturnValueOnce(reply.promise);
      await mountReadyHost(createMockHost('host-a', 'Host A'));
      const session = createSession();
      harness.setSession(session);
      flushSync();
      submitChat('Old SSH question');
      const request = chatRequest();
      expect(request.sessionId).toBe(session.sessionId);
      const next = change === 'remove' ? null : {
        ...session, status: change === 'disconnect' ? 'disconnected' : change === 'error' ? 'error' : 'connected',
        generation: change === 'generation' ? 2 : 1,
        sessionId: change === 'session-id' ? 'new-session-host-a' : session.sessionId,
      };
      harness.setSession(next);
      flushSync();
      expect(mockCancelAiRequest).toHaveBeenCalledWith(request.requestId);
      expect(document.body.textContent).toContain('[已中断生成]');
      tokenListener!({ requestId: request.requestId!, conversationId: request.conversationId!,
        sequence: 0, delta: 'OLD SSH TOKEN', timestamp: 1 });
      reply.resolve({ id: 'old-ssh-final', role: 'assistant', content: 'OLD SSH FINAL', createdAtUtc: 1 });
      await flushUi();
      expect(document.body.textContent).not.toContain('OLD SSH TOKEN');
      expect(document.body.textContent).not.toContain('OLD SSH FINAL');
      expect(document.querySelector('[data-testid="btn-ai-stop"]')).toBeNull();
    }
  );

  it('session activity updates do not cancel a valid request', async () => {
    const reply = deferred<AiChatMessage>();
    mockSendAiChatMessage.mockReturnValueOnce(reply.promise);
    await mountReadyHost(createMockHost('host-a', 'Host A'));
    harness.setSession(createSession());
    flushSync();
    submitChat('Valid SSH question');
    harness.setSession({ ...createSession(), lastActivityUtc: 99 });
    flushSync();
    expect(mockCancelAiRequest).not.toHaveBeenCalled();
    reply.resolve({ id: 'valid-final', role: 'assistant', content: 'VALID SSH FINAL', createdAtUtc: 1 });
    await flushUi();
    expect(document.body.textContent).toContain('VALID SSH FINAL');
  });

  it('pure chat survives establishing an SSH connection without borrowing its terminal context', async () => {
    const reply = deferred<AiChatMessage>();
    mockSendAiChatMessage.mockReturnValueOnce(reply.promise);
    await mountReadyHost(createMockHost('host-a', 'Host A'));
    submitChat('Pure chat');
    expect(chatRequest().sessionId).toBeUndefined();
    harness.setSession(createSession());
    flushSync();
    expect(mockCancelAiRequest).not.toHaveBeenCalled();
    reply.resolve({ id: 'pure-final', role: 'assistant', content: 'PURE CHAT FINAL', createdAtUtc: 1 });
    await flushUi();
    expect(document.body.textContent).toContain('PURE CHAT FINAL');
  });

  it('a session belonging to another host is not used for chat or preview', async () => {
    await mountReadyHost(createMockHost('host-a', 'Host A'));
    harness.setSession(createSession('host-b'));
    flushSync();
    mockSendAiChatMessage.mockResolvedValueOnce({ id: 'pure', role: 'assistant', content: 'Pure reply', createdAtUtc: 1 });
    submitChat('Host A question');
    expect(chatRequest().sessionId).toBeUndefined();
    expect(chatRequest().includeTerminalBuffer).toBe(false);
    (document.querySelector('[data-testid="btn-manage-context"]') as HTMLButtonElement).click();
    await flushUi();
    expect(mockPreviewAiContext).not.toHaveBeenCalled();
    expect(document.querySelector('[data-testid="context-preview-error"]')).not.toBeNull();
  });

  it('unmounting the assistant cancels its pending native request and removes listeners', async () => {
    const reply = deferred<AiChatMessage>();
    mockSendAiChatMessage.mockReturnValueOnce(reply.promise);
    await mountReadyHost(createMockHost('host-a', 'Host A'));
    submitChat('Pending hidden chat');
    const request = chatRequest();
    await unmount(harness);
    harness = null;
    expect(mockCancelAiRequest).toHaveBeenCalledWith(request.requestId);
    expect(tokenListener).toBeNull();
    expect(stateListener).toBeNull();
    reply.resolve({ id: 'hidden-final', role: 'assistant', content: 'HIDDEN FINAL', createdAtUtc: 1 });
    await flushUi();
    expect(document.body.textContent).not.toContain('HIDDEN FINAL');
  });

  it('late listener registration is disposed if the panel has already been destroyed', async () => {
    const registered = deferred<() => void>();
    const dispose = vi.fn();
    vi.spyOn(tauriClient, 'listenAiToken').mockReturnValueOnce(registered.promise);
    const listenState = vi.spyOn(tauriClient, 'listenAiState');
    await mountReadyHost(createMockHost('host-a', 'Host A'));
    await unmount(harness);
    harness = null;
    registered.resolve(dispose);
    await flushUi();
    expect(dispose).toHaveBeenCalledTimes(1);
    expect(listenState).not.toHaveBeenCalled();
  });

  it('previews the current draft, not an earlier submitted prompt, and hides the unsupported real log toggle', async () => {
    await mountReadyHost(createMockHost('host-a', 'Host A'));
    const session = createSession();
    harness.setSession(session);
    flushSync();
    mockSendAiChatMessage.mockResolvedValueOnce({ id: 'earlier', role: 'assistant', content: 'Earlier reply', createdAtUtc: 1 });
    submitChat('EARLIER PROMPT');
    await flushUi();
    const input = document.querySelector('[data-testid="input-ai-chat"]') as HTMLInputElement;
    input.value = 'Current draft';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    flushSync();
    mockPreviewAiContext.mockResolvedValueOnce(contextPreview(session, 'Current draft preview'));
    (document.querySelector('[data-testid="btn-manage-context"]') as HTMLButtonElement).click();
    await flushUi();
    expect(mockPreviewAiContext).toHaveBeenCalledWith({
      hostId: session.hostId, sessionId: session.sessionId, prompt: 'Current draft', includeTerminalBuffer: true,
    });
    expect(document.querySelectorAll('.context-toggles input')).toHaveLength(1);
    expect(document.querySelector('[data-testid="context-preview"]')?.textContent).toContain('Current draft preview');
  });

  it('a late preview from an old SSH generation cannot replace the newer preview', async () => {
    const oldPreview = deferred<AiContextPreview>();
    await mountReadyHost(createMockHost('host-a', 'Host A'));
    const session = createSession();
    harness.setSession(session);
    flushSync();
    mockPreviewAiContext.mockReturnValueOnce(oldPreview.promise);
    (document.querySelector('[data-testid="btn-manage-context"]') as HTMLButtonElement).click();
    await flushUi();
    const next = createSession('host-a', 2);
    mockPreviewAiContext.mockResolvedValueOnce(contextPreview(next, 'CURRENT GENERATION PREVIEW'));
    harness.setSession(next);
    flushSync();
    await flushUi();
    expect(document.querySelector('[data-testid="context-preview"]')?.textContent).toContain('CURRENT GENERATION PREVIEW');
    oldPreview.resolve(contextPreview(session, 'OLD GENERATION PREVIEW'));
    await flushUi();
    expect(document.body.textContent).not.toContain('OLD GENERATION PREVIEW');
    expect(document.body.textContent).toContain('CURRENT GENERATION PREVIEW');
  });

  it('the latest terminal inclusion choice wins over an older pending preview', async () => {
    const oldPreview = deferred<AiContextPreview>();
    await mountReadyHost(createMockHost('host-a', 'Host A'));
    const session = createSession();
    harness.setSession(session);
    flushSync();
    mockPreviewAiContext.mockReturnValueOnce(oldPreview.promise);
    (document.querySelector('[data-testid="btn-manage-context"]') as HTMLButtonElement).click();
    await flushUi();
    mockPreviewAiContext.mockResolvedValueOnce(contextPreview(session, 'PROMPT ONLY PREVIEW', false));
    const toggle = document.querySelector('.context-toggles input') as HTMLInputElement;
    toggle.checked = false;
    toggle.dispatchEvent(new Event('change', { bubbles: true }));
    await flushUi();
    oldPreview.resolve(contextPreview(session, 'OUTDATED TERMINAL PREVIEW'));
    await flushUi();
    expect(document.body.textContent).toContain('PROMPT ONLY PREVIEW');
    expect(document.body.textContent).not.toContain('OUTDATED TERMINAL PREVIEW');
  });

  it('refuses preview metadata from another host and provides an explicit refresh action', async () => {
    await mountReadyHost(createMockHost('host-a', 'Host A'));
    const session = createSession();
    harness.setSession(session);
    flushSync();
    mockPreviewAiContext.mockResolvedValueOnce(contextPreview(createSession('host-b'), 'FOREIGN PREVIEW'));
    (document.querySelector('[data-testid="btn-manage-context"]') as HTMLButtonElement).click();
    await flushUi();
    expect(document.querySelector('[data-testid="context-preview-error"]')).not.toBeNull();
    expect(document.body.textContent).not.toContain('FOREIGN PREVIEW');
    mockPreviewAiContext.mockResolvedValueOnce(contextPreview(session, 'REFRESHED PREVIEW'));
    (document.querySelector('[data-testid="btn-refresh-context"]') as HTMLButtonElement).click();
    await flushUi();
    expect(document.body.textContent).toContain('REFRESHED PREVIEW');
  });

  it('streaming listeners are ready even while provider configuration is still loading', async () => {
    const providers = deferred<[]>();
    vi.spyOn(tauriClient, 'listAiProviders').mockReturnValueOnce(providers.promise);
    const reply = deferred<AiChatMessage>();
    mockSendAiChatMessage.mockReturnValueOnce(reply.promise);
    await mountReadyHost(createMockHost('host-a', 'Host A'));
    expect(tokenListener).not.toBeNull();
    expect(stateListener).not.toBeNull();
    submitChat('Stream without waiting for settings');
    const request = chatRequest();
    tokenListener!({ requestId: request.requestId!, conversationId: request.conversationId!,
      sequence: 0, delta: 'EARLY STREAM TOKEN', timestamp: 1 });
    flushSync();
    expect(document.body.textContent).toContain('EARLY STREAM TOKEN');
    providers.resolve([]);
    reply.resolve({ id: 'early-final', role: 'assistant', content: 'Early complete', createdAtUtc: 1 });
    await flushUi();
  });

  it('late state-listener registration is also disposed after unmount', async () => {
    const registered = deferred<() => void>();
    const dispose = vi.fn();
    vi.spyOn(tauriClient, 'listenAiState').mockReturnValueOnce(registered.promise);
    await mountReadyHost(createMockHost('host-a', 'Host A'));
    await unmount(harness);
    harness = null;
    expect(tokenListener).toBeNull();
    registered.resolve(dispose);
    await flushUi();
    expect(dispose).toHaveBeenCalledTimes(1);
  });

  it('a preview failure after closing and reopening the modal cannot hide the newer preview', async () => {
    const oldPreview = deferred<AiContextPreview>();
    await mountReadyHost(createMockHost('host-a', 'Host A'));
    const session = createSession();
    harness.setSession(session);
    flushSync();
    mockPreviewAiContext.mockReturnValueOnce(oldPreview.promise);
    (document.querySelector('[data-testid="btn-manage-context"]') as HTMLButtonElement).click();
    await flushUi();
    (document.querySelector('[data-testid="btn-close-context"]') as HTMLButtonElement).click();
    await flushUi();
    mockPreviewAiContext.mockResolvedValueOnce(contextPreview(session, 'REOPENED PREVIEW'));
    (document.querySelector('[data-testid="btn-manage-context"]') as HTMLButtonElement).click();
    await flushUi();
    oldPreview.reject(new Error('OLD PREVIEW ERROR'));
    await flushUi();
    expect(document.querySelector('[data-testid="context-preview-error"]')).toBeNull();
    expect(document.body.textContent).toContain('REOPENED PREVIEW');
    expect(document.body.textContent).not.toContain('OLD PREVIEW ERROR');
  });

  it('disconnecting immediately removes a pending terminal preview', async () => {
    const pending = deferred<AiContextPreview>();
    await mountReadyHost(createMockHost('host-a', 'Host A'));
    const session = createSession();
    harness.setSession(session);
    flushSync();
    mockPreviewAiContext.mockReturnValueOnce(pending.promise);
    (document.querySelector('[data-testid="btn-manage-context"]') as HTMLButtonElement).click();
    await flushUi();
    harness.setSession({ ...session, status: 'disconnected' });
    flushSync();
    await flushUi();
    pending.resolve(contextPreview(session, 'DISCONNECTED PREVIEW'));
    await flushUi();
    expect(document.querySelector('[data-testid="context-preview"]')).toBeNull();
    expect(document.querySelector('[data-testid="context-preview-error"]')?.textContent).toContain('会话未连接');
    const toggle = document.querySelector('.context-toggles input') as HTMLInputElement;
    expect(toggle.disabled).toBe(true);
    expect(toggle.checked).toBe(false);
    expect(document.body.textContent).not.toContain('DISCONNECTED PREVIEW');
  });

  it('A -> B -> A clears the old draft and rejects the first host A preview', async () => {
    const firstPreview = deferred<AiContextPreview>();
    await mountReadyHost(createMockHost('host-a', 'Host A'));
    const sessionA = createSession();
    harness.setSession(sessionA);
    flushSync();
    const input = document.querySelector('[data-testid="input-ai-chat"]') as HTMLInputElement;
    input.value = 'HOST A PRIVATE DRAFT';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    flushSync();
    mockPreviewAiContext.mockReturnValueOnce(firstPreview.promise);
    (document.querySelector('[data-testid="btn-manage-context"]') as HTMLButtonElement).click();
    await flushUi();
    mockPreviewAiContext.mockImplementation(async (params: Parameters<typeof tauriClient.previewAiContext>[0]) =>
      contextPreview(params.hostId === 'host-a' ? sessionA : createSession('host-b'), `CURRENT ${params.hostId}`));
    harness.setHost(createMockHost('host-b', 'Host B'));
    harness.setSession(createSession('host-b'));
    flushSync();
    await flushUi();
    expect(input.value).toBe('');
    const hostBCalls = mockPreviewAiContext.mock.calls.filter(([params]) => params.hostId === 'host-b');
    expect(hostBCalls.length).toBeGreaterThan(0);
    expect(hostBCalls.every(([params]) => params.prompt === '')).toBe(true);
    harness.setHost(createMockHost('host-a', 'Host A'));
    harness.setSession(sessionA);
    flushSync();
    await flushUi();
    firstPreview.resolve(contextPreview(sessionA, 'ORIGINAL HOST A PREVIEW'));
    await flushUi();
    expect(document.body.textContent).not.toContain('ORIGINAL HOST A PREVIEW');
    expect(document.body.textContent).toContain('CURRENT host-a');
  });
});
