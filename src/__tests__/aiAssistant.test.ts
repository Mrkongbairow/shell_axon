import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';
import AiAssistantPanel from '../components/AiAssistantPanel.svelte';
import { DEMO_AI_MESSAGES } from '../data/demoWorkspace';
import type { HostItem, AiChatMessage, SessionInfo } from '../types/workspace';
import {
  emitMockAiToken,
  emitMockAiState,
  clearMockAiEventListeners,
} from '../services/tauriClient';
import * as tauriClient from '../services/tauriClient';

async function flushUi() {
  for (let i = 0; i < 6; i++) {
    await Promise.resolve();
    await tick();
  }
}

async function beginPendingChat(target: HTMLElement, prompt = '检查服务器状态') {
  let resolveReply!: (message: AiChatMessage) => void;
  const reply = new Promise<AiChatMessage>((resolve) => { resolveReply = resolve; });
  const spy = vi.spyOn(tauriClient, 'sendAiChatMessage').mockReturnValue(reply);
  const input = target.querySelector('[data-testid="input-ai-chat"]') as HTMLInputElement;
  input.value = prompt;
  input.dispatchEvent(new Event('input', { bubbles: true }));
  input.closest('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  await flushUi();
  const request = spy.mock.calls[0]?.[0];
  if (!request?.requestId || !request.conversationId) throw new Error('Chat request not started');
  return { spy, requestId: request.requestId, conversationId: request.conversationId, resolveReply };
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
};

const mockSession: SessionInfo = {
  sessionId: 'sess-demo-01',
  hostId: 'web-prod-01',
  hostName: 'web-prod-01',
  status: 'connected',
  lastActivityUtc: 0,
  isDemo: true,
  generation: 1,
};

describe('AiAssistantPanel Chat Interactions & Security Guardrails', () => {
  let target: HTMLElement;

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    clearMockAiEventListeners();
    document.body.innerHTML = '';
  });

  it('renders initial diagnostic messages with checklist and proposed operation card, showing unverified policy in browser mode', async () => {
    const component = mount(AiAssistantPanel, {
      target,
      props: {
        messages: DEMO_AI_MESSAGES,
        activeHost: mockHost,
      },
    });

    await flushUi();

    // Check header
    expect(target.textContent).toContain('AI 助手');
    // In browser preview, policy indicator shows unverified state and never defaults to an active native policy
    expect(target.textContent).toContain('策略未验证 / 加载中');
    expect(target.textContent).not.toContain('ConfirmPerOperation');

    const indicatorDot = target.querySelector('[data-testid="ai-policy-indicator"] .indicator-dot');
    expect(indicatorDot?.classList.contains('unverified')).toBe(true);

    // Check checklist items
    const checklist = target.querySelectorAll('.check-item');
    expect(checklist.length).toBeGreaterThan(0);

    // Check proposed operation card
    const reviewBtn = target.querySelector('[data-testid="btn-ai-review"]');
    expect(reviewBtn).not.toBeNull();
    expect(reviewBtn?.textContent?.trim()).toBe('安全审查');

    unmount(component);
  });

  it('shows authoritative ConfirmPerOperation policy indicator when native policy summary is loaded', async () => {
    const spy = vi.spyOn(tauriClient, 'getSecurityPolicySummary').mockResolvedValueOnce({
      revision: 1,
      mode: 'ConfirmPerOperation',
      modeDescription: '单次确认模式',
      allowGenericShellAutoExec: false,
      allowedCapabilities: ['process:terminate', 'docker:restart'],
      maxProposalValiditySecs: 300,
      requireHumanConfirmation: true,
      allowCrossHostOperations: false,
    });

    const component = mount(AiAssistantPanel, {
      target,
      props: {
        messages: [],
        activeHost: mockHost,
      },
    });

    await flushUi();

    expect(target.textContent).toContain('单次确认模式 (ConfirmPerOperation)');
    const indicatorDot = target.querySelector('[data-testid="ai-policy-indicator"] .indicator-dot');
    expect(indicatorDot?.classList.contains('unverified')).toBe(false);

    spy.mockRestore();
    unmount(component);
  });

  it('displays provider name and model in header', async () => {
    const component = mount(AiAssistantPanel, {
      target,
      props: {
        messages: [],
        activeHost: mockHost,
      },
    });

    await flushUi();

    const providerStatus = target.querySelector('[data-testid="provider-status"]');
    expect(providerStatus).not.toBeNull();
    expect(providerStatus?.tagName).not.toBe('BUTTON');
    expect(providerStatus?.textContent).toContain('DeepSeek');
    expect(providerStatus?.textContent).toContain('deepseek-chat');

    unmount(component);
  });

  it('sends a chat prompt and receives diagnostic analysis response', async () => {
    const component = mount(AiAssistantPanel, {
      target,
      props: {
        messages: [],
        activeHost: mockHost,
      },
    });

    await flushUi();

    const input = target.querySelector('[data-testid="input-ai-chat"]') as HTMLInputElement;
    expect(input).not.toBeNull();

    input.value = '排查 502 错误原因';
    input.dispatchEvent(new Event('input'));

    const form = input.closest('form') as HTMLFormElement;
    form.dispatchEvent(new Event('submit'));
    await flushUi();

    // Should render user question and assistant diagnosis response
    const fullText = target.textContent ?? '';
    expect(fullText).toContain('排查 502 错误原因');
    expect(fullText).toContain('诊断分析');

    unmount(component);
  });

  it('triggers onReviewOperation callback when clicking 安全审查 on proposed operation card with active session and typed metadata', async () => {
    const onReviewOperation = vi.fn();
    const component = mount(AiAssistantPanel, {
      target,
      props: {
        messages: DEMO_AI_MESSAGES,
        activeHost: mockHost,
        activeSession: mockSession,
        onReviewOperation,
      },
    });

    await flushUi();

    const reviewBtn = target.querySelector('[data-testid="btn-ai-review"]') as HTMLButtonElement;
    expect(reviewBtn).not.toBeNull();
    reviewBtn.click();
    await flushUi();

    expect(onReviewOperation).toHaveBeenCalledTimes(1);
    expect(onReviewOperation).toHaveBeenCalledWith(
      expect.objectContaining({
        command: expect.stringContaining('systemctl'),
        risk: expect.any(String),
        proposalId: expect.any(String),
        digest: expect.any(String),
      })
    );

    unmount(component);
  });

  it('fails closed when active session is missing, setting error and not calling onReviewOperation', async () => {
    const onReviewOperation = vi.fn();
    const component = mount(AiAssistantPanel, {
      target,
      props: {
        messages: DEMO_AI_MESSAGES,
        activeHost: mockHost,
        activeSession: null,
        onReviewOperation,
      },
    });

    await flushUi();

    const reviewBtn = target.querySelector('[data-testid="btn-ai-review"]') as HTMLButtonElement;
    expect(reviewBtn).not.toBeNull();
    reviewBtn.click();
    await flushUi();

    expect(onReviewOperation).toHaveBeenCalledTimes(0);
    expect(target.textContent).toContain('未找到可用的活动会话');

    unmount(component);
  });

  it('fails closed when proposed operation lacks typed metadata', async () => {
    const untypedOpMessage: AiChatMessage = {
      id: 'msg-untyped-op',
      role: 'assistant',
      content: '无元数据操作',
      createdAtUtc: Date.now(),
      proposedOperation: {
        hostId: 'web-prod-01',
        command: 'rm -rf /',
        summary: 'Untyped dangerous op',
        risk: 'critical',
        requiresConfirmation: true,
      },
    };

    const onReviewOperation = vi.fn();
    const component = mount(AiAssistantPanel, {
      target,
      props: {
        messages: [untypedOpMessage],
        activeHost: mockHost,
        activeSession: mockSession,
        onReviewOperation,
      },
    });

    await flushUi();

    const reviewBtn = target.querySelector('[data-testid="btn-ai-review"]') as HTMLButtonElement;
    expect(reviewBtn).not.toBeNull();
    reviewBtn.click();
    await flushUi();

    expect(onReviewOperation).toHaveBeenCalledTimes(0);
    expect(target.textContent).toContain('缺少必要元数据');

    unmount(component);
  });

  it('fails closed when service_control operation lacks explicit valid action, making no API calls', async () => {
    const evalSpy = vi.spyOn(tauriClient, 'evaluateOperationProposal');
    const onReviewOperation = vi.fn();

    // 1. Missing action
    const missingActionMessage: AiChatMessage = {
      id: 'msg-missing-action',
      role: 'assistant',
      content: '服务控制操作缺少动作',
      createdAtUtc: Date.now(),
      proposedOperation: {
        hostId: 'web-prod-01',
        sessionId: 'sess-demo-01',
        capabilityType: 'service_control',
        target: 'app',
        command: 'sudo systemctl app',
        summary: 'Missing action',
        risk: 'high',
        requiresConfirmation: true,
      },
    };

    const component = mount(AiAssistantPanel, {
      target,
      props: {
        messages: [missingActionMessage],
        activeHost: mockHost,
        activeSession: mockSession,
        onReviewOperation,
      },
    });

    await flushUi();

    const reviewBtn = target.querySelector('[data-testid="btn-ai-review"]') as HTMLButtonElement;
    expect(reviewBtn).not.toBeNull();
    reviewBtn.click();
    await flushUi();

    expect(onReviewOperation).toHaveBeenCalledTimes(0);
    expect(evalSpy).toHaveBeenCalledTimes(0);
    expect(target.textContent).toContain('服务控制提议缺少有效动作');

    unmount(component);

    // 2. Invalid action
    const invalidActionMessage: AiChatMessage = {
      id: 'msg-invalid-action',
      role: 'assistant',
      content: '服务控制操作具有非法动作',
      createdAtUtc: Date.now(),
      proposedOperation: {
        hostId: 'web-prod-01',
        sessionId: 'sess-demo-01',
        capabilityType: 'service_control',
        target: 'app',
        action: 'purge' as any,
        command: 'sudo systemctl purge app',
        summary: 'Invalid action',
        risk: 'high',
        requiresConfirmation: true,
      },
    };

    const component2 = mount(AiAssistantPanel, {
      target,
      props: {
        messages: [invalidActionMessage],
        activeHost: mockHost,
        activeSession: mockSession,
        onReviewOperation,
      },
    });

    await flushUi();

    const reviewBtn2 = target.querySelector('[data-testid="btn-ai-review"]') as HTMLButtonElement;
    expect(reviewBtn2).not.toBeNull();
    reviewBtn2.click();
    await flushUi();

    expect(onReviewOperation).toHaveBeenCalledTimes(0);
    expect(evalSpy).toHaveBeenCalledTimes(0);
    expect(target.textContent).toContain('服务控制提议缺少有效动作');

    unmount(component2);
    evalSpy.mockRestore();
  });

  it('explains why no context preview is available without a connected session', async () => {
    const component = mount(AiAssistantPanel, {
      target,
      props: {
        messages: DEMO_AI_MESSAGES,
        activeHost: mockHost,
      },
    });

    await flushUi();

    const manageBtn = target.querySelector('[data-testid="btn-manage-context"]') as HTMLButtonElement;
    expect(manageBtn).not.toBeNull();
    manageBtn.click();
    await flushUi();

    const modalTitle = target.querySelector('h3');
    expect(modalTitle?.textContent).toContain('上下文管理与敏感数据脱敏预览');

    // With no live session there is nothing real to preview, and the panel must
    // say so rather than render an invented sample.
    const errorEl = target.querySelector('[data-testid="context-preview-error"]');
    expect(errorEl).not.toBeNull();
    expect(target.querySelector('[data-testid="context-preview"]')).toBeNull();

    unmount(component);
  });

  it('shows the exact redacted context that would be dispatched', async () => {
    const spy = vi.spyOn(tauriClient, 'previewAiContext').mockResolvedValue({
      hostId: 'prod-01',
      sessionId: 'sess-prod-01',
      sessionGeneration: 3,
      redactedText: 'Prompt: 查看状态\nTerminal:\nops@prod-01:~$ uptime\n 10:00 up 3 days',
      includedTerminal: true,
      terminalLineCount: 2,
      terminalTruncated: false,
      totalCleanBytes: 62,
      redactedSecretCount: 1,
      excludedContext: ['logs'],
    });

    const realHost: HostItem = { ...mockHost, id: 'prod-01', name: 'prod-01', isDemo: false };
    const realSession: SessionInfo = {
      sessionId: 'sess-prod-01',
      hostId: 'prod-01',
      hostName: 'prod-01',
      status: 'connected',
      lastActivityUtc: 1700000000,
      isDemo: false,
      generation: 3,
    };

    const component = mount(AiAssistantPanel, {
      target,
      props: { messages: [], activeHost: realHost, activeSession: realSession },
    });

    await flushUi();

    const manageBtn = target.querySelector('[data-testid="btn-manage-context"]') as HTMLButtonElement;
    manageBtn.click();
    await flushUi();

    const previewBox = target.querySelector('[data-testid="context-preview"]');
    expect(previewBox).not.toBeNull();
    // The preview is the real content returned by the native layer, verbatim.
    expect(previewBox?.textContent).toContain('ops@prod-01:~$ uptime');
    expect(previewBox?.textContent).toContain('已脱敏 1 处敏感内容');
    expect(previewBox?.textContent).toContain('未包含: logs');

    // It must be requested for the bound session, not a sample.
    expect(spy).toHaveBeenCalledWith(
      expect.objectContaining({ hostId: 'prod-01', sessionId: 'sess-prod-01' })
    );

    spy.mockRestore();
    unmount(component);
  });

  it('handles streaming deltas, sequence ordering, and stale rejection via emitMockAiToken', async () => {
    const component = mount(AiAssistantPanel, {
      target,
      props: {
        messages: [],
        activeHost: mockHost,
      },
    });

    await flushUi();

    emitMockAiToken({ requestId: 'unsolicited', sequence: 0, delta: 'UNSOLICITED', timestamp: Date.now() });
    await flushUi();
    expect(target.textContent).not.toContain('UNSOLICITED');
    const pending = await beginPendingChat(target);

    // Stream seq 0
    emitMockAiToken({
      requestId: pending.requestId,
      conversationId: pending.conversationId,
      sequence: 0,
      delta: '正在分析',
      timestamp: Date.now(),
    });
    await flushUi();
    expect(target.textContent).toContain('正在分析');

    // Stream seq 1
    emitMockAiToken({
      requestId: pending.requestId,
      conversationId: pending.conversationId,
      sequence: 1,
      delta: '系统服务...',
      timestamp: Date.now(),
    });
    await flushUi();
    expect(target.textContent).toContain('正在分析系统服务...');

    // Duplicate seq 1 rejected
    emitMockAiToken({
      requestId: pending.requestId,
      conversationId: pending.conversationId,
      sequence: 1,
      delta: 'DUPLICATE_SHOULD_IGNORE',
      timestamp: Date.now(),
    });
    await flushUi();
    expect(target.textContent).not.toContain('DUPLICATE_SHOULD_IGNORE');

    // Out-of-order seq 0 rejected
    emitMockAiToken({
      requestId: pending.requestId,
      conversationId: pending.conversationId,
      sequence: 0,
      delta: 'STALE_SHOULD_IGNORE',
      timestamp: Date.now(),
    });
    await flushUi();
    expect(target.textContent).not.toContain('STALE_SHOULD_IGNORE');

    emitMockAiState({ requestId: pending.requestId, conversationId: pending.conversationId,
      state: 'completed', providerId: 'deepseek', modelId: 'deepseek-chat', timestamp: Date.now() });
    pending.resolveReply({ id: 'stream-final', role: 'assistant', content: '正在分析系统服务...', createdAtUtc: 1 });
    await flushUi();
    expect(target.textContent).toContain('正在分析系统服务...');

    unmount(component);
  });

  it('handles stop / cancel lifecycle and displays interruption notice', async () => {
    const component = mount(AiAssistantPanel, {
      target,
      props: {
        messages: [],
        activeHost: mockHost,
      },
    });

    await flushUi();
    const pending = await beginPendingChat(target);

    // Start streaming to make isSending true and show stop button
    emitMockAiToken({
      requestId: pending.requestId,
      conversationId: pending.conversationId,
      sequence: 0,
      delta: '正在生成排障建议...',
      timestamp: Date.now(),
    });
    await flushUi();

    const stopBtn = target.querySelector('[data-testid="btn-ai-stop"]');
    expect(stopBtn).not.toBeNull();

    // Emit cancelled state
    emitMockAiState({
      requestId: pending.requestId,
      conversationId: pending.conversationId,
      state: 'cancelled',
      providerId: 'deepseek',
      modelId: 'deepseek-chat',
      finishReason: 'cancelled',
      timestamp: Date.now(),
    });
    await flushUi();

    expect(target.textContent).toContain('[已中断生成]');
    expect(target.querySelector('[data-testid="btn-ai-stop"]')).toBeNull();
    pending.resolveReply({ id: 'cancel-late', role: 'assistant', content: 'LATE_CANCELLED_REPLY', createdAtUtc: 1 });
    await flushUi();
    expect(target.textContent).not.toContain('LATE_CANCELLED_REPLY');

    unmount(component);
  });

  it('displays error banner without secrets on failure and supports retry', async () => {
    const component = mount(AiAssistantPanel, {
      target,
      props: {
        messages: [],
        activeHost: mockHost,
      },
    });

    await flushUi();
    const pending = await beginPendingChat(target);

    emitMockAiToken({
      requestId: pending.requestId,
      conversationId: pending.conversationId,
      sequence: 0,
      delta: '初始化请求...',
      timestamp: Date.now(),
    });
    await flushUi();

    emitMockAiState({
      requestId: pending.requestId,
      conversationId: pending.conversationId,
      state: 'error',
      providerId: 'deepseek',
      modelId: 'deepseek-chat',
      error: 'HTTP 429: Rate limit exceeded; retry after 5s',
      timestamp: Date.now(),
    });
    await flushUi();

    const errorBanner = target.querySelector('[data-testid="ai-error-banner"]');
    expect(errorBanner).not.toBeNull();
    expect(errorBanner?.textContent).toContain('Rate limit exceeded');
    // Ensure no secret patterns leaked
    expect(errorBanner?.textContent).not.toContain('sk-');
    expect(errorBanner?.textContent).not.toContain('Bearer');

    const retryBtn = target.querySelector('[data-testid="btn-ai-retry"]') as HTMLButtonElement;
    expect(retryBtn).not.toBeNull();
    pending.spy.mockResolvedValueOnce({ id: 'retry-answer', role: 'assistant', content: '重试成功', createdAtUtc: 2 });
    retryBtn.click();
    await flushUi();
    expect(pending.spy).toHaveBeenCalledTimes(2);
    expect(target.textContent).toContain('重试成功');
    pending.resolveReply({ id: 'error-late', role: 'assistant', content: 'LATE_FAILED_REPLY', createdAtUtc: 1 });
    await flushUi();
    expect(target.textContent).not.toContain('LATE_FAILED_REPLY');

    unmount(component);
  });

  it('renders proposal card strictly for validated operations and leaves plain text safe', async () => {
    const plainTextCommandMessage: AiChatMessage = {
      id: 'msg-plain-cmd',
      role: 'assistant',
      content: '建议检查服务：`sudo systemctl restart nginx`，请手动确认。',
      createdAtUtc: Date.now(),
    };

    const component = mount(AiAssistantPanel, {
      target,
      props: {
        messages: [plainTextCommandMessage],
        activeHost: mockHost,
      },
    });

    await flushUi();

    // The text content should be present
    expect(target.textContent).toContain('sudo systemctl restart nginx');
    // But NO proposal card should be rendered for plain text
    const proposalCard = target.querySelector('[data-testid="proposed-operation-card"]');
    expect(proposalCard).toBeNull();

    unmount(component);
  });

  it('cleans up streaming listeners on unmount', async () => {
    const component = mount(AiAssistantPanel, {
      target,
      props: {
        messages: [],
        activeHost: mockHost,
      },
    });

    await flushUi();

    unmount(component);
    await flushUi();

    // Emitting mock token after unmount should not cause errors
    expect(() => {
      emitMockAiToken({
        requestId: 'req-post-unmount',
        sequence: 0,
        delta: 'test',
        timestamp: Date.now(),
      });
      emitMockAiState({
        requestId: 'req-post-unmount',
        conversationId: 'conv-1',
        state: 'completed',
        providerId: 'deepseek',
        modelId: 'deepseek-chat',
        timestamp: Date.now(),
      });
    }).not.toThrow();
  });
});
