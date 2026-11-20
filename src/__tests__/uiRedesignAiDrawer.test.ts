import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';
import AiAssistantPanel from '../components/AiAssistantPanel.svelte';
import type { HostItem, SessionInfo, AiChatMessage, RemoteLogContextAttachment } from '../types/workspace';
import * as tauriClient from '../services/tauriClient';
import {
  clearMockAiEventListeners,
} from '../services/tauriClient';

async function flushUi(rounds = 6) {
  for (let i = 0; i < rounds; i++) {
    await new Promise((resolve) => setTimeout(resolve, 10));
    await tick();
  }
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
  isDemo: false,
};

const mockSession: SessionInfo = {
  sessionId: 'sess-prod-01',
  hostId: 'web-prod-01',
  hostName: 'web-prod-01',
  status: 'connected',
  lastActivityUtc: 0,
  isDemo: false,
  generation: 1,
};

const mockMessageWithProposal: AiChatMessage = {
  id: 'msg-assist-01',
  role: 'assistant',
  content: '上游应用服务当前处于停止状态，建议重启服务。',
  checklist: [
    { text: '确认 3000 端口连通性', completed: true },
    { text: '核对 app.service 运行状态', completed: false },
  ],
  evidence: [
    'curl: (7) Failed to connect to 127.0.0.1 port 3000: Connection refused',
    'app.service: inactive (dead) since Thu 2026-10-29 09:30:15 UTC',
  ],
  proposedOperation: {
    command: 'sudo systemctl start app',
    summary: '启动上游应用后端服务',
    hostId: 'web-prod-01',
    capability: 'service:control',
    capabilityType: 'service_control',
    action: 'start',
    target: 'app',
    risk: 'medium',
  },
  createdAtUtc: 1000,
};

describe('UI Redesign Phase 6: AI Assistant Drawer Compact Presentation & Guardrails', () => {
  let target: HTMLElement;
  const mountedInstances: any[] = [];
  const deferredSettleList: Array<() => Promise<unknown>> = [];

  function mountComponent<T extends Record<string, any>>(Component: any, props: T) {
    const inst = mount(Component, { target, props });
    mountedInstances.push(inst);
    return inst;
  }

  function defer<T = any>() {
    let resolve!: (value: T) => void;
    let reject!: (reason?: any) => void;
    let settled = false;
    const promise = new Promise<T>((res, rej) => {
      resolve = (val) => {
        if (!settled) {
          settled = true;
          res(val);
        }
      };
      reject = (err) => {
        if (!settled) {
          settled = true;
          rej(err);
        }
      };
    });
    promise.catch(() => {});
    deferredSettleList.push(() => {
      resolve(undefined as T);
      return promise;
    });
    return { promise, resolve, reject };
  }

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
    clearMockAiEventListeners();
  });

  afterEach(async () => {
    let unmountErr: unknown = null;
    try {
      while (mountedInstances.length > 0) {
        const inst = mountedInstances.pop();
        if (inst) await unmount(inst);
      }
    } catch (err) {
      unmountErr = err;
    } finally {
      const settleResults = await Promise.allSettled(deferredSettleList.splice(0).map((settle) => settle()));
      clearMockAiEventListeners();
      document.body.innerHTML = '';
      vi.restoreAllMocks();
      await tick();
      if (unmountErr) throw unmountErr;
      for (const res of settleResults) {
        if (res.status === 'rejected') throw res.reason;
      }
    }
  });

  describe('1. Header, Provider Status, and Drawer Controls', () => {
    it('renders compact AI title, accessible collapse button, and triggers collapse callback', async () => {
      const onCollapse = vi.fn();
      mountComponent(AiAssistantPanel, {
        activeHost: mockHost,
        activeSession: mockSession,
        onCollapse,
      });
      await flushUi();

      const headerTitle = target.querySelector('.header-title');
      expect(headerTitle?.textContent).toContain('AI 助手');

      const collapseBtn = target.querySelector('[data-testid="btn-collapse-ai"]') as HTMLButtonElement;
      expect(collapseBtn).not.toBeNull();
      expect(collapseBtn.getAttribute('aria-label')).toBe('隐藏 AI 助手');
      expect(collapseBtn.getAttribute('title')).toBe('隐藏 AI 助手');

      collapseBtn.click();
      await flushUi();
      expect(onCollapse).toHaveBeenCalledTimes(1);
    });

    it('triggers createAiConversation when clicking accessible new conversation button', async () => {
      const createSpy = vi.spyOn(tauriClient, 'createAiConversation').mockResolvedValueOnce({
        id: 'conv-new-1',
        hostId: 'web-prod-01',
        title: '新排障会话',
        createdAtUtc: 1000,
        updatedAtUtc: 1000,
        messageCount: 0,
      });

      mountComponent(AiAssistantPanel, {
        activeHost: mockHost,
        activeSession: mockSession,
      });
      await flushUi();

      const newBtn = target.querySelector('[data-testid="btn-new-conversation"]') as HTMLButtonElement;
      expect(newBtn).not.toBeNull();
      expect(newBtn.getAttribute('title')).toBe('新建会话');
      expect(newBtn.getAttribute('aria-label')).toBe('新建会话');

      newBtn.click();
      await flushUi();
      expect(createSpy).toHaveBeenCalledWith('web-prod-01');
    });

    it('displays legible provider name and model with full native title and non-stale status', async () => {
      vi.spyOn(tauriClient, 'listAiProviders').mockResolvedValueOnce([
        {
          id: 'provider-deepseek',
          name: 'DeepSeek 官方',
          protocol: 'deepseek',
          baseUrl: 'https://api.deepseek.com/v1',
          hasApiKey: true,
          keyMasked: 'sk-****',
          status: 'ready',
          model: 'deepseek-chat',
          isDefault: true,
        },
      ]);

      mountComponent(AiAssistantPanel, {
        activeHost: mockHost,
        activeSession: mockSession,
      });
      await flushUi();

      const providerStatus = target.querySelector('[data-testid="provider-status"]') as HTMLElement;
      expect(providerStatus).not.toBeNull();
      expect(providerStatus.textContent).toContain('DeepSeek 官方');
      expect(providerStatus.textContent).toContain('deepseek-chat');
      expect(providerStatus.classList.contains('stale')).toBe(false);
      expect(providerStatus.getAttribute('title')).toContain('DeepSeek 官方');
      expect(providerStatus.getAttribute('title')).toContain('deepseek-chat');
    });

    it('displays stale/unverified warning in provider status and footer banner on refresh failure', async () => {
      const inst = mountComponent(AiAssistantPanel, {
        activeHost: mockHost,
        activeSession: mockSession,
      });
      await flushUi();

      // Explicit reloadAiConfiguration with rejection triggers stale state and error banner
      vi.spyOn(tauriClient, 'listAiProviders').mockRejectedValueOnce(new Error('Sync connection failed'));
      try {
        await (inst as any).reloadAiConfiguration();
      } catch {
        // reloadAiConfiguration catches or throws
      }
      await flushUi();

      const providerStatus = target.querySelector('[data-testid="provider-status"]') as HTMLElement;
      expect(providerStatus).not.toBeNull();
      expect(providerStatus.classList.contains('stale')).toBe(true);
      expect(providerStatus.textContent).toContain('未验证 / 待同步');

      // Refresh failure renders the refresh error banner
      const errorBanner = target.querySelector('[data-testid="ai-config-refresh-error"]');
      expect(errorBanner).not.toBeNull();
      expect(errorBanner?.textContent).toContain('Sync connection failed');

      // Dismissing the error banner leaves the persistent stale banner visible
      const dismissBtn = errorBanner?.querySelector('.btn-dismiss-err') as HTMLButtonElement;
      expect(dismissBtn).not.toBeNull();
      dismissBtn.click();
      await flushUi();

      const staleBanner = target.querySelector('[data-testid="ai-config-stale-banner"]');
      expect(staleBanner).not.toBeNull();
      expect(staleBanner?.textContent).toContain('AI 配置未验证');
    });
  });

  describe('2. Semantic "会话操作" Disclosure & Conversation Management', () => {
    it('groups clear and delete into semantic details disclosure, toggling without mutation', async () => {
      const clearSpy = vi.spyOn(tauriClient, 'clearAiConversation');
      const deleteSpy = vi.spyOn(tauriClient, 'deleteAiConversation');

      mountComponent(AiAssistantPanel, {
        activeHost: mockHost,
        activeSession: mockSession,
      });
      await flushUi();

      const details = target.querySelector('.conversation-actions-details') as HTMLDetailsElement;
      expect(details).not.toBeNull();
      expect(details.open).toBe(false);

      const summary = details.querySelector('.conversation-actions-summary') as HTMLElement;
      expect(summary).not.toBeNull();
      expect(summary.textContent).toContain('会话操作');

      // Native toggle open
      summary.click();
      await flushUi();
      expect(details.open).toBe(true);

      // Native toggle close
      summary.click();
      await flushUi();
      expect(details.open).toBe(false);

      // Verify ZERO mutation or RPC calls occurred purely on disclosure toggling
      expect(clearSpy).not.toHaveBeenCalled();
      expect(deleteSpy).not.toHaveBeenCalled();
    });

    it('contains explicit text labels and danger distinction on menu buttons inside disclosure', async () => {
      mountComponent(AiAssistantPanel, {
        activeHost: mockHost,
        activeSession: mockSession,
      });
      await flushUi();

      const details = target.querySelector('.conversation-actions-details') as HTMLDetailsElement;
      const clearBtn = details.querySelector('[data-testid="btn-clear-conversation"]') as HTMLButtonElement;
      const deleteBtn = details.querySelector('[data-testid="btn-delete-conversation"]') as HTMLButtonElement;

      expect(clearBtn).not.toBeNull();
      expect(deleteBtn).not.toBeNull();

      expect(clearBtn.classList.contains('danger')).toBe(true);
      expect(deleteBtn.classList.contains('danger')).toBe(true);

      expect(clearBtn.textContent).toContain('清空当前会话');
      expect(deleteBtn.textContent).toContain('删除当前会话');

      expect(clearBtn.getAttribute('title')).toBe('清空当前会话（不可恢复）');
      expect(deleteBtn.getAttribute('title')).toBe('删除当前会话（不可恢复）');
    });

    it('calls clearAiConversation and deleteAiConversation handlers from menu items', async () => {
      const clearSpy = vi.spyOn(tauriClient, 'clearAiConversation').mockResolvedValue(true);
      const deleteSpy = vi.spyOn(tauriClient, 'deleteAiConversation').mockResolvedValue(true);
      vi.spyOn(tauriClient, 'listAiConversations').mockResolvedValue([
        {
          id: 'conv-active-1',
          hostId: 'web-prod-01',
          title: '排障会话 1',
          createdAtUtc: 1000,
          updatedAtUtc: 1000,
          messageCount: 2,
        },
      ]);
      vi.spyOn(tauriClient, 'getAiConversation').mockResolvedValue({
        id: 'conv-active-1',
        hostId: 'web-prod-01',
        title: '排障会话 1',
        createdAtUtc: 1000,
        updatedAtUtc: 1000,
        messageCount: 2,
        messages: [],
      });

      mountComponent(AiAssistantPanel, {
        activeHost: mockHost,
        activeSession: mockSession,
      });
      await flushUi();

      const details = target.querySelector('.conversation-actions-details') as HTMLDetailsElement;
      expect(details).not.toBeNull();
      expect(details.open).toBe(false);

      const summary = details.querySelector('.conversation-actions-summary') as HTMLElement;
      expect(summary).not.toBeNull();

      // ACTUALLY click summary to open before performing clear action
      summary.click();
      await flushUi();
      expect(details.open).toBe(true);
      // Zero RPC on disclosure toggle alone
      expect(clearSpy).not.toHaveBeenCalled();
      expect(deleteSpy).not.toHaveBeenCalled();

      const clearBtn = details.querySelector('[data-testid="btn-clear-conversation"]') as HTMLButtonElement;
      clearBtn.click();
      await flushUi();
      expect(clearSpy).toHaveBeenCalledWith('conv-active-1');

      const deleteBtn = details.querySelector('[data-testid="btn-delete-conversation"]') as HTMLButtonElement;
      deleteBtn.click();
      await flushUi();
      expect(deleteSpy).toHaveBeenCalledWith('conv-active-1');

      // Native toggle close
      summary.click();
      await flushUi();
      expect(details.open).toBe(false);
    });

    it('displays host-scoped conversation selector options and reflects active selection', async () => {
      vi.spyOn(tauriClient, 'listAiConversations').mockResolvedValue([
        { id: 'conv-1', hostId: 'web-prod-01', title: '会话 A', createdAtUtc: 1000, updatedAtUtc: 1000, messageCount: 3 },
        { id: 'conv-2', hostId: 'web-prod-01', title: '会话 B', createdAtUtc: 2000, updatedAtUtc: 2000, messageCount: 5 },
      ]);
      vi.spyOn(tauriClient, 'getAiConversation').mockImplementation(async (id: string) => ({
        id,
        hostId: 'web-prod-01',
        title: id === 'conv-1' ? '会话 A' : '会话 B',
        createdAtUtc: 1000,
        updatedAtUtc: 1000,
        messageCount: 3,
        messages: [],
      }));

      mountComponent(AiAssistantPanel, {
        activeHost: mockHost,
        activeSession: mockSession,
      });
      await flushUi();

      const select = target.querySelector('[data-testid="select-conversation"]') as HTMLSelectElement;
      expect(select).not.toBeNull();
      expect(select.options.length).toBe(2);
      expect(select.options[0]?.textContent).toContain('会话 A');
      expect(select.options[1]?.textContent).toContain('会话 B');
    });
  });

  describe('3. Context Summary Bar & Truthful Empty State', () => {
    it('renders host and terminal context tags and allows removing terminal context', async () => {
      mountComponent(AiAssistantPanel, {
        activeHost: mockHost,
        activeSession: mockSession,
      });
      await flushUi();

      const contextBar = target.querySelector('.context-bar');
      expect(contextBar?.textContent).toContain('web-prod-01');
      expect(contextBar?.textContent).toContain('终端输出');

      const removeTerminalBtn = contextBar?.querySelector('button[aria-label="移除终端上下文"]') as HTMLButtonElement;
      expect(removeTerminalBtn).not.toBeNull();
      removeTerminalBtn.click();
      await flushUi();

      expect(contextBar?.textContent).not.toContain('终端输出');
    });

    it('shows pure-chat tag when there is no connected session', async () => {
      mountComponent(AiAssistantPanel, {
        activeHost: { ...mockHost, isDemo: false },
        activeSession: null,
      });
      await flushUi();

      const contextBar = target.querySelector('.context-bar');
      expect(contextBar?.textContent).toContain('纯对话 · 不附带服务器内容');
    });

    it('opens context management modal when clicking btn-manage-context', async () => {
      mountComponent(AiAssistantPanel, {
        activeHost: mockHost,
        activeSession: mockSession,
      });
      await flushUi();

      const manageBtn = target.querySelector('[data-testid="btn-manage-context"]') as HTMLButtonElement;
      expect(manageBtn).not.toBeNull();

      expect(target.querySelector('.modal-overlay')).toBeNull();
      manageBtn.click();
      await flushUi();

      expect(target.querySelector('.modal-overlay')).not.toBeNull();
      expect(target.querySelector('.modal-header h3')?.textContent).toContain('上下文管理与敏感数据脱敏预览');

      const closeBtn = target.querySelector('[data-testid="btn-close-context"]') as HTMLButtonElement;
      closeBtn.click();
      await flushUi();
      expect(target.querySelector('.modal-overlay')).toBeNull();
    });

    it('renders truthful calm empty conversation prompt without fake server or AI output', async () => {
      mountComponent(AiAssistantPanel, {
        activeHost: mockHost,
        activeSession: mockSession,
        messages: [],
      });
      await flushUi();

      const emptyPrompt = target.querySelector('[data-testid="empty-chat-prompt"]');
      expect(emptyPrompt).not.toBeNull();
      expect(emptyPrompt?.textContent).toContain('开始排障对话');
      expect(emptyPrompt?.textContent).toContain('在下方描述运维问题');
      expect(emptyPrompt?.textContent).not.toContain('就绪');

      // Verify no fake server output or hallucinated execution cards exist
      expect(target.querySelector('[data-testid="proposed-operation-card"]')).toBeNull();
      expect(target.querySelector('.assistant-card:not(.loading)')).toBeNull();
    });

    it('renders truthful empty prompt during conversation failure without treating error as ready', async () => {
      vi.spyOn(tauriClient, 'listAiConversations').mockRejectedValueOnce(new Error('Conversation store failure'));
      mountComponent(AiAssistantPanel, {
        activeHost: mockHost,
        activeSession: mockSession,
        messages: [],
      });
      await flushUi();

      // Conversation error is surfaced
      const convErr = target.querySelector('[data-testid="conversation-error"]');
      expect(convErr).not.toBeNull();
      expect(convErr?.textContent).toContain('Conversation store failure');

      // Empty prompt remains visible with calm start-chat guidance, claiming no readiness
      const emptyPrompt = target.querySelector('[data-testid="empty-chat-prompt"]');
      expect(emptyPrompt).not.toBeNull();
      expect(emptyPrompt?.textContent).toContain('开始排障对话');
      expect(emptyPrompt?.textContent).not.toContain('就绪');
    });
  });

  describe('4. Message Stream, Evidence Disclosure, and Proposed Operation Guardrails', () => {
    it('renders user bubble with selectable literal text and assistant card with checklist', async () => {
      mountComponent(AiAssistantPanel, {
        activeHost: mockHost,
        activeSession: mockSession,
        messages: [
          { id: 'u1', role: 'user', content: '请帮我排查当前 502 错误', createdAtUtc: 500 },
          mockMessageWithProposal,
        ],
      });
      await flushUi();

      const userBubble = target.querySelector('.user-bubble');
      expect(userBubble?.textContent).toContain('请帮我排查当前 502 错误');

      const checkItems = target.querySelectorAll('.check-item');
      expect(checkItems.length).toBe(2);
      expect(checkItems[0]?.textContent).toContain('确认 3000 端口连通性');
      expect(checkItems[0]?.classList.contains('done')).toBe(true);
      expect(checkItems[1]?.classList.contains('done')).toBe(false);
    });

    it('renders secondary evidence in native details disclosure, collapsible without RPC', async () => {
      mountComponent(AiAssistantPanel, {
        activeHost: mockHost,
        activeSession: mockSession,
        messages: [mockMessageWithProposal],
      });
      await flushUi();

      const evidenceDetails = target.querySelector('.evidence-details') as HTMLDetailsElement;
      expect(evidenceDetails).not.toBeNull();
      expect(evidenceDetails.open).toBe(true);

      const evidenceSummary = evidenceDetails.querySelector('.evidence-summary') as HTMLElement;
      expect(evidenceSummary.textContent).toContain('判断依据与证据');

      // Native toggle close
      evidenceSummary.click();
      await flushUi();
      expect(evidenceDetails.open).toBe(false);

      // Native toggle open
      evidenceSummary.click();
      await flushUi();
      expect(evidenceDetails.open).toBe(true);
    });

    it('renders proposed operation card with full literal command, target, and copy action', async () => {
      mountComponent(AiAssistantPanel, {
        activeHost: mockHost,
        activeSession: mockSession,
        messages: [mockMessageWithProposal],
      });
      await flushUi();

      const opCard = target.querySelector('[data-testid="proposed-operation-card"]');
      expect(opCard).not.toBeNull();

      expect(opCard?.textContent).toContain('web-prod-01');
      expect(opCard?.textContent).toContain('service:control');
      expect(opCard?.textContent).toContain('需人工审查');

      const cmdText = opCard?.querySelector('.cmd-text');
      expect(cmdText?.textContent).toBe('sudo systemctl start app');

      // Test copy action with guaranteed descriptor restoration in finally
      const origDesc = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
      const writeTextMock = vi.fn().mockResolvedValue(undefined);
      try {
        Object.defineProperty(navigator, 'clipboard', {
          value: { writeText: writeTextMock },
          configurable: true,
          writable: true,
        });

        const copyBtn = opCard?.querySelector('.copy-btn') as HTMLButtonElement;
        expect(copyBtn).not.toBeNull();
        copyBtn.click();
        await flushUi();

        expect(writeTextMock).toHaveBeenCalledWith('sudo systemctl start app');
        expect(opCard?.textContent).toContain('已复制');
      } finally {
        if (origDesc) {
          Object.defineProperty(navigator, 'clipboard', origDesc);
        } else {
          delete (navigator as any).clipboard;
        }
      }
    });

    it('guards 安全审查 button: triggers onReviewOperation when session and typed metadata valid', async () => {
      const onReviewOperation = vi.fn();
      mountComponent(AiAssistantPanel, {
        activeHost: mockHost,
        activeSession: mockSession,
        messages: [mockMessageWithProposal],
        onReviewOperation,
      });
      await flushUi();

      const reviewBtn = target.querySelector('[data-testid="btn-ai-review"]') as HTMLButtonElement;
      expect(reviewBtn).not.toBeNull();
      expect(reviewBtn.textContent?.trim()).toBe('安全审查');

      reviewBtn.click();
      await flushUi();

      expect(onReviewOperation).toHaveBeenCalledTimes(1);
      expect(onReviewOperation).toHaveBeenCalledWith(
        expect.objectContaining({
          hostId: 'web-prod-01',
          sessionId: 'sess-prod-01',
          command: 'sudo systemctl start app',
          capability: 'service:control',
          proposalId: expect.any(String),
          digest: expect.any(String),
        })
      );
    });

    it('fails closed when active session is missing: sets error banner and does not call review', async () => {
      const onReviewOperation = vi.fn();
      mountComponent(AiAssistantPanel, {
        activeHost: mockHost,
        activeSession: null,
        messages: [mockMessageWithProposal],
        onReviewOperation,
      });
      await flushUi();

      const reviewBtn = target.querySelector('[data-testid="btn-ai-review"]') as HTMLButtonElement;
      reviewBtn.click();
      await flushUi();

      expect(onReviewOperation).not.toHaveBeenCalled();
      const errBanner = target.querySelector('[data-testid="ai-error-banner"]');
      expect(errBanner?.textContent).toContain('未找到可用的活动会话，无法生成操作提议进行审查');
    });
  });

  describe('5. Footer Controls, Staged Log Context, and Send/Stop Workflow', () => {
    it('displays policy indicator in unverified state initially and updates on policy summary', async () => {
      vi.spyOn(tauriClient, 'getSecurityPolicySummary').mockResolvedValueOnce({
        revision: 1,
        mode: 'ConfirmPerOperation',
        modeDescription: '单次确认模式',
        allowGenericShellAutoExec: false,
        allowedCapabilities: ['service:control'],
        maxProposalValiditySecs: 300,
        requireHumanConfirmation: true,
        allowCrossHostOperations: false,
      });

      mountComponent(AiAssistantPanel, {
        activeHost: mockHost,
        activeSession: mockSession,
      });
      await flushUi();

      const policyIndicator = target.querySelector('[data-testid="ai-policy-indicator"]');
      expect(policyIndicator?.textContent).toContain('ConfirmPerOperation');
      const dot = policyIndicator?.querySelector('.indicator-dot');
      expect(dot?.classList.contains('unverified')).toBe(false);
    });

    it('renders staged log context bar with pending, confirmed, and expired statuses', async () => {
      const baseStaged: RemoteLogContextAttachment = {
        snapshotId: 'snap-nginx-1',
        hostId: 'web-prod-01',
        sessionId: 'sess-prod-01',
        generation: 1,
        path: '/var/log/nginx/error.log',
        totalBytes: 10240,
        readBytes: 4096,
        lineCount: 120,
        sourceTimestampUtc: 1700000000,
        stagedAt: 1700000000,
        expiresAtUtc: Math.floor(Date.now() / 1000) + 300,
        sanitizedExcerptBytes: 1500,
        sanitizedExcerptLines: 25,
        redactionCount: 2,
        excerptTruncated: true,
        truncated: false,
      };

      const inst = mountComponent(AiAssistantPanel, {
        activeHost: mockHost,
        activeSession: mockSession,
      });
      await flushUi();

      // 1. Stage log context via exported method: initially pending
      (inst as any).stageLogContext(baseStaged);
      await flushUi();

      const bar = target.querySelector('[data-testid="staged-log-context-bar"]');
      expect(bar).not.toBeNull();
      expect(bar?.textContent).toContain('/var/log/nginx/error.log');
      expect(bar?.textContent).toContain('1500B/25行');
      expect(bar?.textContent).toContain('2处脱敏');
      expect(bar?.textContent).toContain('已截断');

      // Initially pending
      expect(target.querySelector('[data-testid="status-log-context-pending"]')).not.toBeNull();

      // 2. Confirmed status via real preview and consent confirmation path
      vi.spyOn(tauriClient, 'previewAiContext').mockResolvedValueOnce({
        hostId: 'web-prod-01',
        sessionId: 'sess-prod-01',
        sessionGeneration: 1,
        redactedText: '502 error nginx sample',
        includedTerminal: true,
        terminalLineCount: 0,
        terminalTruncated: false,
        totalCleanBytes: 1500,
        redactedSecretCount: 2,
        excludedContext: [],
        logSnapshotId: 'snap-nginx-1',
        logApprovalToken: 'token-approval-999',
        logPath: '/var/log/nginx/error.log',
        providerConfigFingerprint: 'mock-fp-01',
        expiresAtUtc: Math.floor(Date.now() / 1000) + 300,
      });

      const openPreviewBtn = target.querySelector('[data-testid="btn-open-log-context-preview"]') as HTMLButtonElement;
      expect(openPreviewBtn).not.toBeNull();
      openPreviewBtn.click();
      await flushUi();

      const confirmBtn = target.querySelector('[data-testid="btn-confirm-log-context"]') as HTMLButtonElement;
      expect(confirmBtn).not.toBeNull();
      confirmBtn.click();
      await flushUi();

      expect(target.querySelector('[data-testid="status-log-context-confirmed"]')).not.toBeNull();

      // 3. Expired status: staging an expired log snapshot renders expired badge
      const expiredStaged: RemoteLogContextAttachment = {
        ...baseStaged,
        snapshotId: 'snap-nginx-expired',
        expiresAtUtc: Math.floor(Date.now() / 1000) - 10,
      };
      (inst as any).stageLogContext(expiredStaged);
      await flushUi();

      expect(target.querySelector('[data-testid="status-log-context-expired"]')).not.toBeNull();

      // 4. Remove log context
      const removeBtn = target.querySelector('[data-testid="btn-remove-log-context"]') as HTMLButtonElement;
      removeBtn.click();
      await flushUi();

      expect(target.querySelector('[data-testid="staged-log-context-bar"]')).toBeNull();
    });

    it('enforces send button disabled condition when unconfirmed staged log exists', async () => {
      const baseStaged: RemoteLogContextAttachment = {
        snapshotId: 'snap-nginx-2',
        hostId: 'web-prod-01',
        sessionId: 'sess-prod-01',
        generation: 1,
        path: '/var/log/nginx/error.log',
        totalBytes: 5000,
        readBytes: 4096,
        lineCount: 50,
        sourceTimestampUtc: 1700000000,
        stagedAt: 1700000000,
        expiresAtUtc: Math.floor(Date.now() / 1000) + 300,
        sanitizedExcerptBytes: 1200,
        sanitizedExcerptLines: 20,
        redactionCount: 0,
        excerptTruncated: false,
        truncated: false,
      };

      const inst = mountComponent(AiAssistantPanel, {
        activeHost: mockHost,
        activeSession: mockSession,
      });
      await flushUi();

      // Send button is ready and enabled before staging unconfirmed log
      const sendBtn = target.querySelector('[data-testid="btn-ai-send"]') as HTMLButtonElement;
      expect(sendBtn.disabled).toBe(false);

      (inst as any).stageLogContext(baseStaged);
      await flushUi();

      expect(sendBtn.disabled).toBe(true);
    });

    it('handles send prompt, transitions to stop button, and stop button calls cancelAiRequest', async () => {
      const chatDef = defer();
      vi.spyOn(tauriClient, 'sendAiChatMessage').mockReturnValue(chatDef.promise);
      const stopSpy = vi.spyOn(tauriClient, 'cancelAiRequest').mockResolvedValue(true);

      mountComponent(AiAssistantPanel, {
        activeHost: mockHost,
        activeSession: mockSession,
      });
      await flushUi();

      const input = target.querySelector('[data-testid="input-ai-chat"]') as HTMLInputElement;
      input.value = '排查应用为何 502';
      input.dispatchEvent(new Event('input', { bubbles: true }));
      await flushUi();

      const form = input.closest('form')!;
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await flushUi();

      // While sending, stop button is displayed
      const stopBtn = target.querySelector('[data-testid="btn-ai-stop"]') as HTMLButtonElement;
      expect(stopBtn).not.toBeNull();
      expect(stopBtn.textContent).toContain('停止');

      stopBtn.click();
      await flushUi();

      expect(stopSpy).toHaveBeenCalled();

      // Resolve pending chat
      chatDef.resolve({
        id: 'reply-stopped',
        role: 'assistant',
        content: '已中断生成',
        createdAtUtc: 2000,
      });
      await flushUi();

      expect(target.querySelector('[data-testid="btn-ai-stop"]')).toBeNull();
    });

    it('displays error banner on chat failure and enables retry', async () => {
      const sendSpy = vi.spyOn(tauriClient, 'sendAiChatMessage')
        .mockRejectedValueOnce(new Error('Network gateway timeout'))
        .mockResolvedValueOnce({
          id: 'reply-retry',
          role: 'assistant',
          content: '重试成功已连接',
          createdAtUtc: 3000,
        });

      mountComponent(AiAssistantPanel, {
        activeHost: mockHost,
        activeSession: mockSession,
      });
      await flushUi();

      const input = target.querySelector('[data-testid="input-ai-chat"]') as HTMLInputElement;
      input.value = '检查配置';
      input.dispatchEvent(new Event('input', { bubbles: true }));
      await flushUi();

      const form = input.closest('form')!;
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await flushUi();

      const errBanner = target.querySelector('[data-testid="ai-error-banner"]');
      expect(errBanner).not.toBeNull();
      expect(errBanner?.textContent).toContain('Network gateway timeout');

      const retryBtn = target.querySelector('[data-testid="btn-ai-retry"]') as HTMLButtonElement;
      expect(retryBtn).not.toBeNull();
      retryBtn.click();
      await flushUi();

      expect(sendSpy).toHaveBeenCalledTimes(2);
    });
  });
});
