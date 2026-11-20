import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick, flushSync } from 'svelte';
import SettingsModal from '../components/SettingsModal.svelte';
import AiAssistantPanel from '../components/AiAssistantPanel.svelte';
import * as tauriClient from '../services/tauriClient';
import type { HostItem, SessionInfo, AiProviderConfig, AppSettings, AiChatMessage } from '../types/workspace';
import type { SecurityPolicySummary } from '../types/security';
import type { AiConfigMutationEvent } from '../services/aiConfigSync';
import {
  resolveEffectiveAiProvider,
  captureEffectiveConfigSnapshot,
  hasEffectiveConfigChanged,
} from '../services/aiConfigSync';

async function flushUi(rounds = 6) {
  for (let i = 0; i < rounds; i++) {
    await Promise.resolve();
    await tick();
  }
}

const mockHost: HostItem = {
  id: 'host-prod-01',
  name: 'prod-server',
  host: '192.168.1.100',
  port: 22,
  protocol: 'SSH',
  os: 'Linux',
  latencyMs: 15,
  group: '生产',
  status: 'online',
  isFavorite: true,
};

const mockSession: SessionInfo = {
  sessionId: 'sess-test-01',
  hostId: 'host-prod-01',
  hostName: 'prod-server',
  status: 'connected',
  lastActivityUtc: Date.now(),
  isDemo: false,
  generation: 1,
};

const initialProviders: AiProviderConfig[] = [
  {
    id: 'deepseek',
    name: 'DeepSeek',
    protocol: 'DeepSeek 官方',
    baseUrl: 'https://api.deepseek.com',
    model: 'deepseek-chat',
    hasApiKey: true,
    keyMasked: 'sk-****',
    status: 'connected',
    timeoutSecs: 30,
    isDefault: true,
    generation: {
      temperature: 0.3,
      maxTokens: 2048,
      stream: true,
      maxRetries: 0,
    },
  },
  {
    id: 'openai',
    name: 'OpenAI',
    protocol: 'OpenAI 官方',
    baseUrl: 'https://api.openai.com/v1',
    model: 'gpt-4o',
    hasApiKey: true,
    keyMasked: 'sk-****',
    status: 'connected',
    timeoutSecs: 30,
    isDefault: false,
    generation: {
      temperature: 0.3,
      maxTokens: 2048,
      stream: true,
      maxRetries: 0,
    },
  },
  {
    id: 'ollama',
    name: 'Ollama',
    protocol: 'Ollama 本地',
    baseUrl: 'http://localhost:11434',
    model: 'llama3',
    hasApiKey: false,
    keyMasked: '',
    status: 'connected',
    timeoutSecs: 30,
    isDefault: false,
    generation: {
      temperature: 0.3,
      maxTokens: 2048,
      stream: true,
      maxRetries: 0,
    },
  },
];

const initialAppSettings: AppSettings = {
  executionMode: 'ConfirmPerOperation',
  defaultAiProviderId: 'deepseek',
  terminalFontSize: 13,
  terminalScrollbackLines: 1000,
  autoRedactContext: true,
  maxContextBytes: 32768,
};

describe('AI Configuration Live Synchronization', () => {
  let target: HTMLElement;

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
    vi.clearAllMocks();
    tauriClient.clearMockAiEventListeners();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    tauriClient.clearMockAiEventListeners();
    document.body.innerHTML = '';
  });

  describe('1. SettingsModal Mutation Notifications', () => {
    it('notifies on successful provider save with revision, providerId and credentialUpdated flag', async () => {
      const onMutated = vi.fn();
      vi.spyOn(tauriClient, 'listAiProviders').mockResolvedValue(initialProviders);
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);
      const saveSpy = vi.spyOn(tauriClient, 'saveAiProvider').mockResolvedValue(initialProviders[0]!);

      const component = mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
          onAiConfigMutated: onMutated,
        },
      });
      await flushUi();

      // Switch to AI providers tab
      const tabProviders = target.querySelector('[data-testid="tab-providers"]') as HTMLButtonElement;
      tabProviders.click();
      await flushUi();

      // Input a new API key and save
      const keyInput = target.querySelector('#p-key') as HTMLInputElement;
      keyInput.value = 'sk-new-secret-key-12345';
      keyInput.dispatchEvent(new Event('input', { bubbles: true }));
      await flushUi();

      const form = target.querySelector('.provider-config-form') as HTMLFormElement;
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await flushUi();

      expect(saveSpy).toHaveBeenCalled();
      expect(onMutated).toHaveBeenCalledTimes(1);
      const event: AiConfigMutationEvent = onMutated.mock.calls[0]![0];
      expect(event.type).toBe('provider_saved');
      expect(event.providerId).toBe('deepseek');
      expect(event.credentialUpdated).toBe(true);
      expect(event.revision).toBeGreaterThan(0);
      // Ensure no raw secret key in notification
      expect(JSON.stringify(event)).not.toContain('sk-new-secret-key-12345');

      unmount(component);
    });

    it('does not notify if provider save fails validation or rejects', async () => {
      const onMutated = vi.fn();
      vi.spyOn(tauriClient, 'listAiProviders').mockResolvedValue(initialProviders);
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);
      vi.spyOn(tauriClient, 'saveAiProvider').mockRejectedValue(new Error('Backend write failed'));

      const component = mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
          onAiConfigMutated: onMutated,
        },
      });
      await flushUi();

      const tabProviders = target.querySelector('[data-testid="tab-providers"]') as HTMLButtonElement;
      tabProviders.click();
      await flushUi();

      // Submit form
      const form = target.querySelector('.provider-config-form') as HTMLFormElement;
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await flushUi();

      expect(onMutated).not.toHaveBeenCalled();

      unmount(component);
    });

    it('notifies on successful provider delete, but not when cancelled', async () => {
      const onMutated = vi.fn();
      vi.spyOn(tauriClient, 'listAiProviders').mockResolvedValue(initialProviders);
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);
      const deleteSpy = vi.spyOn(tauriClient, 'deleteAiProvider').mockResolvedValue(true);

      const confirmSpy = vi.spyOn(window, 'confirm');

      const component = mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
          onAiConfigMutated: onMutated,
        },
      });
      await flushUi();

      const tabProviders = target.querySelector('[data-testid="tab-providers"]') as HTMLButtonElement;
      tabProviders.click();
      await flushUi();

      // 1. User cancels confirm
      confirmSpy.mockReturnValueOnce(false);
      const deleteBtn = target.querySelector('.provider-form-actions .danger') as HTMLButtonElement;
      deleteBtn.click();
      await flushUi();

      expect(deleteSpy).not.toHaveBeenCalled();
      expect(onMutated).not.toHaveBeenCalled();

      // 2. User confirms delete
      confirmSpy.mockReturnValueOnce(true);
      deleteBtn.click();
      await flushUi();

      expect(deleteSpy).toHaveBeenCalledWith('deepseek');
      expect(onMutated).toHaveBeenCalledTimes(1);
      expect(onMutated.mock.calls[0]![0]).toMatchObject({
        type: 'provider_deleted',
        providerId: 'deepseek',
      });

      unmount(component);
    });

    it('notifies on successful app settings save', async () => {
      const onMutated = vi.fn();
      vi.spyOn(tauriClient, 'listAiProviders').mockResolvedValue(initialProviders);
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);
      const saveSpy = vi.spyOn(tauriClient, 'saveAppSettings').mockResolvedValue(initialAppSettings);
      vi.spyOn(window, 'alert').mockImplementation(() => {});

      const component = mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
          onAiConfigMutated: onMutated,
        },
      });
      await flushUi();

      const tabPreferences = target.querySelector('[data-testid="tab-preferences"]') as HTMLButtonElement;
      tabPreferences.click();
      await flushUi();

      const savePrefBtn = target.querySelector('.btn-save-pref') as HTMLButtonElement;
      savePrefBtn.click();
      await flushUi();

      expect(saveSpy).toHaveBeenCalled();
      expect(onMutated).toHaveBeenCalledTimes(1);
      expect(onMutated.mock.calls[0]![0]).toMatchObject({
        type: 'settings_saved',
      });

      unmount(component);
    });

    it('notifies on successful configuration import without exposing import text', async () => {
      const onMutated = vi.fn();
      vi.spyOn(tauriClient, 'listAiProviders').mockResolvedValue(initialProviders);
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);
      const importSpy = vi.spyOn(tauriClient, 'importConfiguration').mockResolvedValue({
        mode: 'merge',
        hostsAdded: 1,
        hostsUpdated: 0,
        hostsRemoved: 0,
        groupsAdded: 0,
        groupsUpdated: 0,
        groupsRemoved: 0,
        providersAdded: 1,
        providersUpdated: 0,
        providersRemoved: 0,
        settingsApplied: true,
        layoutApplied: false,
        credentialsRequired: [],
      });

      const component = mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
          onAiConfigMutated: onMutated,
        },
      });
      await flushUi();

      // Switch to audit / config tab
      const tabAudit = target.querySelector('[data-testid="tab-audit-log"]') as HTMLButtonElement;
      tabAudit.click();
      await flushUi();

      const rawJson = '{"version":1,"providers":[{"id":"deepseek","apiKey":"sk-secret"}]}';
      const importInput = target.querySelector('[data-testid="input-import-text"]') as HTMLTextAreaElement;
      importInput.value = rawJson;
      importInput.dispatchEvent(new Event('input', { bubbles: true }));
      await flushUi();

      const importBtn = target.querySelector('[data-testid="btn-import-config"]') as HTMLButtonElement;
      importBtn.click();
      await flushUi();

      expect(importSpy).toHaveBeenCalled();
      expect(onMutated).toHaveBeenCalledTimes(1);
      const ev = onMutated.mock.calls[0]![0];
      expect(ev.type).toBe('config_imported');
      expect(JSON.stringify(ev)).not.toContain('sk-secret');

      unmount(component);
    });

    it('does not notify when closing modal without saving', async () => {
      const onMutated = vi.fn();
      const onClose = vi.fn();
      vi.spyOn(tauriClient, 'listAiProviders').mockResolvedValue(initialProviders);
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);

      const component = mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose,
          onAiConfigMutated: onMutated,
        },
      });
      await flushUi();

      const closeBtn = target.querySelector('.close-btn') as HTMLButtonElement;
      closeBtn.click();
      await flushUi();

      expect(onClose).toHaveBeenCalled();
      expect(onMutated).not.toHaveBeenCalled();

      unmount(component);
    });
  });

  describe('2. Open-Panel Header Updates & Effective Provider Rules', () => {
    it('immediately updates effective provider/model header upon notification without remounting', async () => {
      let currentProviders = [...initialProviders];
      vi.spyOn(tauriClient, 'listAiProviders').mockImplementation(async () => currentProviders);
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);

      const component = mount(AiAssistantPanel, {
        target,
        props: {
          activeHost: mockHost,
          activeSession: mockSession,
        },
      });
      await flushUi();

      // Header initially shows DeepSeek
      const headerStatus = target.querySelector('[data-testid="provider-status"]');
      expect(headerStatus?.textContent).toContain('DeepSeek');
      expect(headerStatus?.textContent).toContain('deepseek-chat');

      // Update backend state to make OpenAI the default provider
      currentProviders = [
        { ...initialProviders[0]!, isDefault: false },
        { ...initialProviders[1]!, isDefault: true, model: 'gpt-4o-2024-11-20' },
        initialProviders[2]!,
      ];

      // Send mutation notification
      await component.notifyConfigMutation({
        type: 'provider_saved',
        revision: 2,
        providerId: 'openai',
      });
      await flushUi();

      // Header reflects new provider and model immediately
      expect(headerStatus?.textContent).toContain('OpenAI');
      expect(headerStatus?.textContent).toContain('gpt-4o-2024-11-20');

      unmount(component);
    });

    it('respects authoritative default rules: unique isDefault flag wins over appSettings', () => {
      const providers: AiProviderConfig[] = [
        { ...initialProviders[0]!, isDefault: false },
        { ...initialProviders[1]!, isDefault: true },
      ];
      const settings: AppSettings = {
        ...initialAppSettings,
        defaultAiProviderId: 'deepseek', // conflicts with isDefault flag on openai
      };

      const resolved = resolveEffectiveAiProvider(providers, settings);
      expect(resolved?.id).toBe('openai');
    });

    it('respects authoritative default rules: settings id used when flags are absent or ambiguous', () => {
      // 0 default flags
      const providersNoDefault: AiProviderConfig[] = [
        { ...initialProviders[0]!, isDefault: false },
        { ...initialProviders[1]!, isDefault: false },
      ];
      const settings: AppSettings = {
        ...initialAppSettings,
        defaultAiProviderId: 'openai',
      };
      expect(resolveEffectiveAiProvider(providersNoDefault, settings)?.id).toBe('openai');

      // Ambiguous multiple default flags
      const providersMultiDefault: AiProviderConfig[] = [
        { ...initialProviders[0]!, isDefault: true },
        { ...initialProviders[1]!, isDefault: true },
      ];
      expect(resolveEffectiveAiProvider(providersMultiDefault, settings)?.id).toBe('openai');

      // Fallback to first provider when settings ID is absent or invalid
      expect(resolveEffectiveAiProvider(providersNoDefault, null)?.id).toBe('deepseek');
      expect(resolveEffectiveAiProvider(providersNoDefault, { ...settings, defaultAiProviderId: 'unknown' })?.id).toBe('deepseek');
    });
  });

  describe('3. Overlapping Refreshes, Teardown & Visible Retry Path', () => {
    it('discards stale responses from overlapping refreshes using epoch guard', async () => {
      let resolveFirst!: (p: AiProviderConfig[]) => void;
      const firstPromise = new Promise<AiProviderConfig[]>((r) => { resolveFirst = r; });

      const listSpy = vi.spyOn(tauriClient, 'listAiProviders')
        .mockResolvedValueOnce(initialProviders) // initial mount
        .mockReturnValueOnce(firstPromise) // first mutation (slow)
        .mockResolvedValueOnce([ // second mutation (fast)
          { ...initialProviders[0]!, isDefault: false },
          { ...initialProviders[1]!, isDefault: true, name: 'OpenAI Fast' },
        ]);
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);

      const component = mount(AiAssistantPanel, {
        target,
        props: {
          activeHost: mockHost,
          activeSession: mockSession,
        },
      });
      await flushUi();

      // Trigger first refresh (slow)
      const p1 = component.notifyConfigMutation({ type: 'provider_saved', revision: 2 });
      await flushUi();

      // Trigger second refresh (fast, resolves immediately)
      const p2 = component.notifyConfigMutation({ type: 'provider_saved', revision: 3 });
      await flushUi();
      await p2;

      const headerStatus = target.querySelector('[data-testid="provider-status"]');
      expect(headerStatus?.textContent).toContain('OpenAI Fast');

      // Now slow first refresh completes with older data
      resolveFirst([
        { ...initialProviders[0]!, isDefault: true, name: 'DeepSeek Stale' },
        { ...initialProviders[1]!, isDefault: false },
      ]);
      await p1;
      await flushUi();

      // Fast second refresh must NOT be overwritten by stale slow response
      expect(headerStatus?.textContent).toContain('OpenAI Fast');

      unmount(component);
    });

    it('renders a visible error banner with retry path on refresh failure', async () => {
      vi.spyOn(tauriClient, 'listAiProviders')
        .mockResolvedValueOnce(initialProviders) // initial load succeeds
        .mockRejectedValueOnce(new Error('网络连接超时，无法读取配置')); // reload fails
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);

      const component = mount(AiAssistantPanel, {
        target,
        props: {
          activeHost: mockHost,
          activeSession: mockSession,
        },
      });
      await flushUi();

      // Refresh fails
      await component.notifyConfigMutation({ type: 'provider_saved', revision: 2 });
      await flushUi();

      const errorBanner = target.querySelector('[data-testid="ai-config-refresh-error"]');
      expect(errorBanner).not.toBeNull();
      expect(errorBanner?.textContent).toContain('网络连接超时，无法读取配置');

      // Clicking retry triggers a successful reload
      vi.spyOn(tauriClient, 'listAiProviders').mockResolvedValueOnce([
        { ...initialProviders[0]!, isDefault: false },
        { ...initialProviders[1]!, isDefault: true },
      ]);

      const retryBtn = target.querySelector('[data-testid="btn-retry-config-refresh"]') as HTMLButtonElement;
      retryBtn.click();
      await flushUi();

      // Error banner dismissed, new configuration applied
      expect(target.querySelector('[data-testid="ai-config-refresh-error"]')).toBeNull();
      const headerStatus = target.querySelector('[data-testid="provider-status"]');
      expect(headerStatus?.textContent).toContain('OpenAI');

      unmount(component);
    });

    it('does not perform state updates if unmounted while refresh is in flight', async () => {
      let resolveProviders!: (p: AiProviderConfig[]) => void;
      const providersPromise = new Promise<AiProviderConfig[]>((r) => { resolveProviders = r; });

      vi.spyOn(tauriClient, 'listAiProviders')
        .mockResolvedValueOnce(initialProviders)
        .mockReturnValueOnce(providersPromise);
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);

      const component = mount(AiAssistantPanel, {
        target,
        props: {
          activeHost: mockHost,
          activeSession: mockSession,
        },
      });
      await flushUi();

      const refreshPromise = component.notifyConfigMutation({ type: 'provider_saved', revision: 2 });
      unmount(component);

      // Resolving after unmount must not throw
      resolveProviders(initialProviders);
      await expect(refreshPromise).resolves.not.toThrow();
    });
  });

  describe('4. In-Flight Generation Cancellation on Effective Changes & Late Event Suppression', () => {
    it('cancels in-flight generation when active provider model changes and suppresses late tokens', async () => {
      let currentProviders = [...initialProviders];
      vi.spyOn(tauriClient, 'listAiProviders').mockImplementation(async () => currentProviders);
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);

      let resolveChat!: (msg: AiChatMessage) => void;
      const chatPromise = new Promise<AiChatMessage>((r) => { resolveChat = r; });
      const sendSpy = vi.spyOn(tauriClient, 'sendAiChatMessage').mockReturnValue(chatPromise);
      const cancelSpy = vi.spyOn(tauriClient, 'cancelAiRequest').mockResolvedValue(true);

      const component = mount(AiAssistantPanel, {
        target,
        props: {
          activeHost: mockHost,
          activeSession: mockSession,
        },
      });
      await flushUi();

      // Send prompt
      const input = target.querySelector('[data-testid="input-ai-chat"]') as HTMLInputElement;
      input.value = '排查 CPU 负载异常';
      input.dispatchEvent(new Event('input', { bubbles: true }));
      input.closest('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await flushUi();

      expect(sendSpy).toHaveBeenCalled();
      const requestId = sendSpy.mock.calls[0]![0].requestId!;
      expect(requestId).toBeTruthy();

      // Emit an initial streaming token
      tauriClient.emitMockAiToken({
        requestId,
        sequence: 1,
        delta: '正在分析系统进程...',
        timestamp: Date.now(),
      });
      await flushUi();
      expect(target.textContent).toContain('正在分析系统进程...');

      // Active provider model changes (e.g. deepseek-chat -> deepseek-reasoner)
      currentProviders = [
        { ...initialProviders[0]!, model: 'deepseek-reasoner' },
        initialProviders[1]!,
        initialProviders[2]!,
      ];

      await component.notifyConfigMutation({
        type: 'provider_saved',
        revision: 2,
        providerId: 'deepseek',
      });
      await flushUi();

      // Request cancelled with visible reason
      expect(cancelSpy).toHaveBeenCalledWith(requestId);
      expect(target.textContent).toContain('[已中断生成]');
      expect(target.textContent).toContain('AI 服务配置已更新，已中止当前生成。');

      // Late token arrives: MUST be suppressed and ignored
      tauriClient.emitMockAiToken({
        requestId,
        sequence: 2,
        delta: '晚到的标记',
        timestamp: Date.now(),
      });
      await flushUi();
      expect(target.textContent).not.toContain('晚到的标记');

      // Late resolution of sendAiChatMessage promise: MUST be ignored
      resolveChat({
        id: 'msg-late',
        role: 'assistant',
        content: '晚到的完整回答',
        createdAtUtc: Date.now(),
      });
      await flushUi();
      expect(target.textContent).not.toContain('晚到的完整回答');

      unmount(component);
    });

    it('cancels in-flight generation when active provider credentials update', async () => {
      vi.spyOn(tauriClient, 'listAiProviders').mockResolvedValue(initialProviders);
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);

      const chatPromise = new Promise<AiChatMessage>(() => {});
      const sendSpy = vi.spyOn(tauriClient, 'sendAiChatMessage').mockReturnValue(chatPromise);
      const cancelSpy = vi.spyOn(tauriClient, 'cancelAiRequest').mockResolvedValue(true);

      const component = mount(AiAssistantPanel, {
        target,
        props: {
          activeHost: mockHost,
          activeSession: mockSession,
        },
      });
      await flushUi();

      component.sendPrompt('检查磁盘剩余空间');
      await flushUi();

      expect(sendSpy).toHaveBeenCalled();
      const requestId = sendSpy.mock.calls[0]![0].requestId!;

      // Active provider credential updated
      await component.notifyConfigMutation({
        type: 'provider_saved',
        revision: 2,
        providerId: 'deepseek',
        credentialUpdated: true,
      });
      await flushUi();

      expect(cancelSpy).toHaveBeenCalledWith(requestId);
      expect(target.textContent).toContain('[已中断生成]');

      unmount(component);
    });

    it('does NOT cancel in-flight generation when an unrelated provider is updated', async () => {
      vi.spyOn(tauriClient, 'listAiProviders').mockResolvedValue(initialProviders);
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);

      const chatPromise = new Promise<AiChatMessage>(() => {});
      const sendSpy = vi.spyOn(tauriClient, 'sendAiChatMessage').mockReturnValue(chatPromise);
      const cancelSpy = vi.spyOn(tauriClient, 'cancelAiRequest').mockResolvedValue(true);

      const component = mount(AiAssistantPanel, {
        target,
        props: {
          activeHost: mockHost,
          activeSession: mockSession,
        },
      });
      await flushUi();

      component.sendPrompt('检查内存使用情况');
      await flushUi();

      expect(sendSpy).toHaveBeenCalled();
      const requestId = sendSpy.mock.calls[0]![0].requestId!;

      // Unrelated provider (ollama) saved
      await component.notifyConfigMutation({
        type: 'provider_saved',
        revision: 2,
        providerId: 'ollama',
      });
      await flushUi();

      // Generation NOT cancelled!
      expect(cancelSpy).not.toHaveBeenCalled();
      expect(target.textContent).not.toContain('[已中断生成]');

      // Streaming tokens continue normally
      tauriClient.emitMockAiToken({
        requestId,
        sequence: 1,
        delta: '内存使用率 42%',
        timestamp: Date.now(),
      });
      await flushUi();
      expect(target.textContent).toContain('内存使用率 42%');

      unmount(component);
    });

    it('does NOT cancel in-flight generation when preferences are saved without effective changes', async () => {
      vi.spyOn(tauriClient, 'listAiProviders').mockResolvedValue(initialProviders);
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);

      const chatPromise = new Promise<AiChatMessage>(() => {});
      const sendSpy = vi.spyOn(tauriClient, 'sendAiChatMessage').mockReturnValue(chatPromise);
      const cancelSpy = vi.spyOn(tauriClient, 'cancelAiRequest').mockResolvedValue(true);

      const component = mount(AiAssistantPanel, {
        target,
        props: {
          activeHost: mockHost,
          activeSession: mockSession,
        },
      });
      await flushUi();

      component.sendPrompt('检查网络连接');
      await flushUi();

      // Settings saved with same default provider
      await component.notifyConfigMutation({
        type: 'settings_saved',
        revision: 2,
      });
      await flushUi();

      expect(cancelSpy).not.toHaveBeenCalled();
      expect(target.textContent).not.toContain('[已中断生成]');

      unmount(component);
    });
  });

  describe('5. Submission Guarding During Refresh & Preserving Chat History/Draft', () => {
    it('guards new submissions during explicit refresh and automatically dispatches with new config', async () => {
      let resolveProviders!: (p: AiProviderConfig[]) => void;
      const providersPromise = new Promise<AiProviderConfig[]>((r) => { resolveProviders = r; });

      vi.spyOn(tauriClient, 'listAiProviders')
        .mockResolvedValueOnce(initialProviders) // initial load
        .mockReturnValueOnce(providersPromise); // explicit reload
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);

      let resolveChat!: (msg: AiChatMessage) => void;
      const chatPromise = new Promise<AiChatMessage>((r) => { resolveChat = r; });
      const sendSpy = vi.spyOn(tauriClient, 'sendAiChatMessage').mockReturnValue(chatPromise);

      const component = mount(AiAssistantPanel, {
        target,
        props: {
          activeHost: mockHost,
          activeSession: mockSession,
        },
      });
      await flushUi();

      // Trigger explicit reload
      const mutationPromise = component.notifyConfigMutation({ type: 'provider_saved', revision: 2 });
      await flushUi();

      // Send button is disabled during refresh
      const sendBtn = target.querySelector('.send-btn') as HTMLButtonElement;
      expect(sendBtn.disabled).toBe(true);

      // Attempt submission via sendPrompt while refresh is pending
      component.sendPrompt('刷新期间提交的问题');
      await flushUi();

      // Not sent yet while refresh in flight
      expect(sendSpy).not.toHaveBeenCalled();

      // Resolve refresh with updated provider
      resolveProviders([
        { ...initialProviders[0]!, isDefault: false },
        { ...initialProviders[1]!, isDefault: true, name: 'OpenAI 4o' },
      ]);
      await mutationPromise;
      await flushUi();

      // Now deferred prompt is dispatched automatically!
      expect(sendSpy).toHaveBeenCalled();
      expect(sendSpy.mock.calls[0]![0].prompt).toBe('刷新期间提交的问题');

      unmount(component);
    });

    it('preserves chat history, conversation id and draft text across configuration refresh', async () => {
      vi.spyOn(tauriClient, 'listAiProviders').mockResolvedValue(initialProviders);
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);

      const existingMessages: AiChatMessage[] = [
        {
          id: 'msg-01',
          role: 'user',
          content: '历史提问：查看端口占用',
          createdAtUtc: 1000,
        },
        {
          id: 'msg-02',
          role: 'assistant',
          content: '历史诊断：端口 80 正常监听',
          createdAtUtc: 1001,
        },
      ];

      const component = mount(AiAssistantPanel, {
        target,
        props: {
          activeHost: mockHost,
          activeSession: mockSession,
          messages: existingMessages,
        },
      });
      await flushUi();

      // Input draft in progress
      const input = target.querySelector('[data-testid="input-ai-chat"]') as HTMLInputElement;
      input.value = '未发送的草稿问题...';
      input.dispatchEvent(new Event('input', { bubbles: true }));
      await flushUi();

      expect(target.textContent).toContain('历史提问：查看端口占用');
      expect(target.textContent).toContain('历史诊断：端口 80 正常监听');
      expect(input.value).toBe('未发送的草稿问题...');

      // Notify configuration reload
      await component.notifyConfigMutation({
        type: 'provider_saved',
        revision: 2,
        providerId: 'openai',
      });
      await flushUi();

      // Chat history and draft text remain intact!
      expect(target.textContent).toContain('历史提问：查看端口占用');
      expect(target.textContent).toContain('历史诊断：端口 80 正常监听');
      expect(input.value).toBe('未发送的草稿问题...');

      unmount(component);
    });
  });

  describe('6. Parent / App Integration Wiring', () => {
    it('App passes lastConfigMutation prop to AiAssistantPanel and forwards mutations', async () => {
      const App = (await import('../App.svelte')).default;
      let currentProviders = [...initialProviders];
      vi.spyOn(tauriClient, 'listHosts').mockResolvedValue([mockHost]);
      vi.spyOn(tauriClient, 'listActiveSessions').mockResolvedValue([mockSession]);
      vi.spyOn(tauriClient, 'getWorkspaceLayout').mockResolvedValue({
        hostPanelVisible: true,
        sftpPanelVisible: false,
        aiPanelVisible: true, // open panel
        demoLogVisible: false,
        openHostIds: [mockHost.id],
        activeHostId: mockHost.id,
        hostPanelWidth: 260,
        aiPanelWidth: 380,
        sftpPanelHeight: 240,
        sftpLastPaths: {},
        hostToolTab: 'sftp',
      });
      vi.spyOn(tauriClient, 'listAiProviders').mockImplementation(async () => currentProviders);
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);
      vi.spyOn(tauriClient, 'saveAiProvider').mockImplementation(async (cfg) => {
        currentProviders = [
          { ...initialProviders[0]!, isDefault: false },
          { ...initialProviders[1]!, isDefault: true, model: cfg.model ?? 'gpt-4o' },
          initialProviders[2]!,
        ];
        return currentProviders[1]!;
      });

      const app = mount(App, { target });
      await flushUi(8);

      const providerStatus = target.querySelector('[data-testid="provider-status"]');
      expect(providerStatus?.textContent).toContain('DeepSeek');

      // Open SettingsModal through Sidebar button
      const settingsBtn = target.querySelector('.settings-item') as HTMLButtonElement;
      expect(settingsBtn).not.toBeNull();
      settingsBtn.click();
      await flushUi(4);

      // Verify SettingsModal is open
      const settingsModal = target.querySelector('.modal-container');
      expect(settingsModal).not.toBeNull();

      // Switch to providers tab
      const tabProviders = target.querySelector('[data-testid="tab-providers"]') as HTMLButtonElement;
      tabProviders.click();
      await flushUi(4);

      // Select OpenAI card to edit OpenAI
      const openaiCard = target.querySelector('[data-testid="provider-card-openai"]') as HTMLButtonElement;
      expect(openaiCard).not.toBeNull();
      openaiCard.click();
      await flushUi(4);

      // Mark as default
      const defaultCheck = target.querySelector('[data-testid="checkbox-is-default"]') as HTMLInputElement;
      expect(defaultCheck).not.toBeNull();
      defaultCheck.checked = true;
      defaultCheck.dispatchEvent(new Event('change', { bubbles: true }));
      await flushUi(2);

      // Submit provider form to trigger save
      const providerForm = target.querySelector('.provider-config-form') as HTMLFormElement;
      expect(providerForm).not.toBeNull();
      providerForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await flushUi(6);

      // Verify that open AiAssistantPanel's header was live-synchronized through App wiring!
      expect(providerStatus?.textContent).toContain('OpenAI');
      expect(providerStatus?.textContent).toContain('gpt-4o');

      unmount(app);
    });
  });

  describe('7. Bounded Repair Regressions', () => {
    it('blocks submissions and deferred prompts when explicit refresh fails, keeps guard active after dismissing error, and dispatches once on retry', async () => {
      vi.spyOn(tauriClient, 'listAiProviders')
        .mockResolvedValueOnce(initialProviders) // initial mount
        .mockRejectedValueOnce(new Error('网络刷新失败')) // mutation reload fails
        .mockResolvedValueOnce([ // retry succeeds
          { ...initialProviders[0]!, isDefault: false },
          { ...initialProviders[1]!, isDefault: true, name: 'OpenAI 4o' },
        ]);
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);

      const sendSpy = vi.spyOn(tauriClient, 'sendAiChatMessage').mockResolvedValue({
        id: 'msg-reply',
        role: 'assistant',
        content: '分析结果',
        createdAtUtc: Date.now(),
      });

      const component = mount(AiAssistantPanel, {
        target,
        props: {
          activeHost: mockHost,
          activeSession: mockSession,
        },
      });
      await flushUi();

      // Trigger mutation that fails to reload
      await component.notifyConfigMutation({ type: 'provider_saved', revision: 2 });
      await flushUi();

      // 1. Error banner is shown
      const errorBanner = target.querySelector('[data-testid="ai-config-refresh-error"]');
      expect(errorBanner).not.toBeNull();
      expect(errorBanner?.textContent).toContain('网络刷新失败');

      // 2. Queue a prompt while in failed refresh state
      component.sendPrompt('失败状态下排队的提示词');
      await flushUi();

      // Submission MUST remain blocked - sendAiChatMessage must NOT have been called!
      expect(sendSpy).not.toHaveBeenCalled();

      // Send button must be disabled
      const sendBtn = target.querySelector('.send-btn') as HTMLButtonElement;
      expect(sendBtn.disabled).toBe(true);

      // Attempt manual form submit
      const input = target.querySelector('[data-testid="input-ai-chat"]') as HTMLInputElement;
      input.value = '尝试直接发送';
      input.dispatchEvent(new Event('input', { bubbles: true }));
      input.closest('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await flushUi();
      expect(sendSpy).not.toHaveBeenCalled();

      // 3. User dismisses error banner by clicking ✕
      const dismissBtn = target.querySelector('.btn-dismiss-err') as HTMLButtonElement;
      expect(dismissBtn).not.toBeNull();
      dismissBtn.click();
      await flushUi();

      // Error banner is dismissed, BUT stale warning banner is now shown!
      expect(target.querySelector('[data-testid="ai-config-refresh-error"]')).toBeNull();
      const staleBanner = target.querySelector('[data-testid="ai-config-stale-banner"]');
      expect(staleBanner).not.toBeNull();
      expect(staleBanner?.textContent).toContain('AI 配置未验证');

      // Header indicates stale / unverified status
      const headerStatus = target.querySelector('[data-testid="provider-status"]');
      expect(headerStatus?.textContent).toContain('未验证 / 待同步');

      // Submissions MUST STILL BE BLOCKED!
      expect(sendBtn.disabled).toBe(true);
      expect(sendSpy).not.toHaveBeenCalled();

      // 4. Click retry on the stale banner
      const retryBtn = target.querySelector('[data-testid="btn-retry-config-refresh"]') as HTMLButtonElement;
      expect(retryBtn).not.toBeNull();
      retryBtn.click();
      await flushUi();

      // 5. Retry succeeds: stale banner gone, header updated, and queued prompt dispatched at most once!
      expect(target.querySelector('[data-testid="ai-config-stale-banner"]')).toBeNull();
      expect(headerStatus?.textContent).toContain('OpenAI 4o');
      expect(headerStatus?.textContent).not.toContain('未验证');

      expect(sendSpy).toHaveBeenCalledTimes(1);
      expect(sendSpy.mock.calls[0]![0].prompt).toBe('尝试直接发送');

      unmount(component);
    });

    it('SettingsModal emits provider_saved immediately when write succeeds but read fails, and distinguishes error', async () => {
      const onMutated = vi.fn();
      vi.spyOn(tauriClient, 'listAiProviders')
        .mockResolvedValueOnce(initialProviders) // initial modal load
        .mockRejectedValueOnce(new Error('刷新提供商列表超时')); // post-save read fails
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);
      const saveSpy = vi.spyOn(tauriClient, 'saveAiProvider').mockResolvedValue(initialProviders[0]!);

      const component = mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
          onAiConfigMutated: onMutated,
        },
      });
      await flushUi();

      const tabProviders = target.querySelector('[data-testid="tab-providers"]') as HTMLButtonElement;
      tabProviders.click();
      await flushUi();

      const keyInput = target.querySelector('#p-key') as HTMLInputElement;
      keyInput.value = 'sk-new-valid-key';
      keyInput.dispatchEvent(new Event('input', { bubbles: true }));
      await flushUi();

      const form = target.querySelector('.provider-config-form') as HTMLFormElement;
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await flushUi();

      expect(saveSpy).toHaveBeenCalled();
      expect(onMutated).toHaveBeenCalledTimes(1);
      expect(onMutated.mock.calls[0]![0]).toMatchObject({
        type: 'provider_saved',
        providerId: 'deepseek',
        credentialUpdated: true,
      });

      const errorDiv = target.querySelector('.form-error');
      expect(errorDiv?.textContent).toContain('配置已成功保存，但刷新设置列表失败');
      expect(errorDiv?.textContent).toContain('刷新提供商列表超时');

      unmount(component);
    });

    it('SettingsModal emits provider_deleted immediately when write succeeds but read fails', async () => {
      const onMutated = vi.fn();
      vi.spyOn(tauriClient, 'listAiProviders')
        .mockResolvedValueOnce(initialProviders)
        .mockRejectedValueOnce(new Error('刷新列表失败'));
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);
      vi.spyOn(tauriClient, 'deleteAiProvider').mockResolvedValue(true);
      vi.spyOn(window, 'confirm').mockReturnValue(true);

      const component = mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
          onAiConfigMutated: onMutated,
        },
      });
      await flushUi();

      const tabProviders = target.querySelector('[data-testid="tab-providers"]') as HTMLButtonElement;
      tabProviders.click();
      await flushUi();

      const deleteBtn = target.querySelector('.provider-form-actions .danger') as HTMLButtonElement;
      deleteBtn.click();
      await flushUi();

      expect(onMutated).toHaveBeenCalledTimes(1);
      expect(onMutated.mock.calls[0]![0]).toMatchObject({
        type: 'provider_deleted',
        providerId: 'deepseek',
      });

      const errorDiv = target.querySelector('.form-error');
      expect(errorDiv?.textContent).toContain('提供商已成功删除，但刷新列表失败');

      unmount(component);
    });

    it('SettingsModal emits config_imported immediately when import succeeds but read fails', async () => {
      const onMutated = vi.fn();
      vi.spyOn(tauriClient, 'listAiProviders')
        .mockResolvedValueOnce(initialProviders)
        .mockRejectedValueOnce(new Error('刷新列表超时'));
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);
      vi.spyOn(tauriClient, 'importConfiguration').mockResolvedValue({
        mode: 'merge',
        hostsAdded: 0,
        hostsUpdated: 0,
        hostsRemoved: 0,
        groupsAdded: 0,
        groupsUpdated: 0,
        groupsRemoved: 0,
        providersAdded: 1,
        providersUpdated: 0,
        providersRemoved: 0,
        settingsApplied: true,
        layoutApplied: false,
        credentialsRequired: [],
      });

      const component = mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
          onAiConfigMutated: onMutated,
        },
      });
      await flushUi();

      const tabAudit = target.querySelector('[data-testid="tab-audit-log"]') as HTMLButtonElement;
      tabAudit.click();
      await flushUi();

      const importInput = target.querySelector('[data-testid="input-import-text"]') as HTMLTextAreaElement;
      importInput.value = '{"version":1}';
      importInput.dispatchEvent(new Event('input', { bubbles: true }));
      await flushUi();

      const importBtn = target.querySelector('[data-testid="btn-import-config"]') as HTMLButtonElement;
      importBtn.click();
      await flushUi();

      expect(onMutated).toHaveBeenCalledTimes(1);
      expect(onMutated.mock.calls[0]![0]).toMatchObject({
        type: 'config_imported',
      });

      const errorDiv = target.querySelector('[data-testid="import-error"]');
      expect(errorDiv?.textContent).toContain('配置已成功导入，但刷新界面列表失败');

      unmount(component);
    });

    it('SettingsModal surfaces actionable error on failed preferences save and emits nothing', async () => {
      const onMutated = vi.fn();
      vi.spyOn(tauriClient, 'listAiProviders').mockResolvedValue(initialProviders);
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);
      vi.spyOn(tauriClient, 'saveAppSettings').mockRejectedValue(new Error('偏好设置持久化失败：磁盘已满'));

      const component = mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
          onAiConfigMutated: onMutated,
        },
      });
      await flushUi();

      const tabPref = target.querySelector('[data-testid="tab-preferences"]') as HTMLButtonElement;
      tabPref.click();
      await flushUi();

      const savePrefBtn = target.querySelector('.btn-save-pref') as HTMLButtonElement;
      savePrefBtn.click();
      await flushUi();

      expect(onMutated).not.toHaveBeenCalled();
      const prefError = target.querySelector('[data-testid="preferences-save-error"]');
      expect(prefError).not.toBeNull();
      expect(prefError?.textContent).toContain('偏好设置持久化失败：磁盘已满');

      unmount(component);
    });

    it('SettingsModal surfaces actionable error on failed delete and emits nothing', async () => {
      const onMutated = vi.fn();
      vi.spyOn(tauriClient, 'listAiProviders').mockResolvedValue(initialProviders);
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);
      vi.spyOn(tauriClient, 'deleteAiProvider').mockRejectedValue(new Error('删除失败：受保护的系统提供商'));
      vi.spyOn(window, 'confirm').mockReturnValue(true);

      const component = mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
          onAiConfigMutated: onMutated,
        },
      });
      await flushUi();

      const tabProviders = target.querySelector('[data-testid="tab-providers"]') as HTMLButtonElement;
      tabProviders.click();
      await flushUi();

      const deleteBtn = target.querySelector('.provider-form-actions .danger') as HTMLButtonElement;
      deleteBtn.click();
      await flushUi();

      expect(onMutated).not.toHaveBeenCalled();
      const formError = target.querySelector('.form-error');
      expect(formError?.textContent).toContain('删除失败：受保护的系统提供商');

      unmount(component);
    });

    it('SettingsModal surfaces honest error, does not mutate, and preserves form when deleteAiProvider returns false', async () => {
      const onMutated = vi.fn();
      vi.spyOn(tauriClient, 'listAiProviders').mockResolvedValue(initialProviders);
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);
      const deleteSpy = vi.spyOn(tauriClient, 'deleteAiProvider').mockResolvedValue(false);
      vi.spyOn(window, 'confirm').mockReturnValue(true);

      const component = mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
          onAiConfigMutated: onMutated,
        },
      });
      await flushUi();

      const tabProviders = target.querySelector('[data-testid="tab-providers"]') as HTMLButtonElement;
      tabProviders.click();
      await flushUi();

      const deleteBtn = target.querySelector('.provider-form-actions .danger') as HTMLButtonElement;
      deleteBtn.click();
      await flushUi();

      expect(deleteSpy).toHaveBeenCalledWith('deepseek');
      expect(onMutated).not.toHaveBeenCalled();
      const formError = target.querySelector('.form-error');
      expect(formError).not.toBeNull();
      expect(formError?.textContent).toContain('未找到该 AI 提供商配置或未执行删除，请刷新列表重试');
      expect(target.querySelector('.provider-config-form')).not.toBeNull();

      unmount(component);
    });

    it('mounts cleanly with a non-null lastConfigMutation prop without submission deadlock', async () => {
      const providersWithOpenAi = [
        { ...initialProviders[0]!, isDefault: false },
        { ...initialProviders[1]!, isDefault: true, name: 'OpenAI 4o' },
      ];
      const listSpy = vi.spyOn(tauriClient, 'listAiProviders').mockResolvedValue(providersWithOpenAi);
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);
      const sendSpy = vi.spyOn(tauriClient, 'sendAiChatMessage').mockResolvedValue({
        id: 'msg-rep',
        role: 'assistant',
        content: 'OK',
        createdAtUtc: Date.now(),
      });

      const component = mount(AiAssistantPanel, {
        target,
        props: {
          activeHost: mockHost,
          activeSession: mockSession,
          lastConfigMutation: {
            type: 'provider_saved',
            revision: 3,
            providerId: 'openai',
          },
        },
      });
      await flushUi();

      expect(listSpy).toHaveBeenCalledTimes(1);

      const headerStatus = target.querySelector('[data-testid="provider-status"]');
      expect(headerStatus?.textContent).toContain('OpenAI 4o');

      const sendBtn = target.querySelector('.send-btn') as HTMLButtonElement;
      expect(sendBtn.disabled).toBe(false);

      component.sendPrompt('提问测试');
      await flushUi();
      expect(sendSpy).toHaveBeenCalledTimes(1);

      unmount(component);
    });

    it('handles hidden-panel settings mutation followed by reopening via App without duplicate loads or deadlock', async () => {
      const App = (await import('../App.svelte')).default;
      let currentProviders = [...initialProviders];
      vi.spyOn(tauriClient, 'listHosts').mockResolvedValue([mockHost]);
      vi.spyOn(tauriClient, 'listActiveSessions').mockResolvedValue([mockSession]);
      vi.spyOn(tauriClient, 'getWorkspaceLayout').mockResolvedValue({
        hostPanelVisible: true,
        sftpPanelVisible: false,
        aiPanelVisible: false, // hidden at start
        demoLogVisible: false,
        openHostIds: [mockHost.id],
        activeHostId: mockHost.id,
        hostPanelWidth: 260,
        aiPanelWidth: 380,
        sftpPanelHeight: 240,
        sftpLastPaths: {},
        hostToolTab: 'sftp',
      });
      vi.spyOn(tauriClient, 'listAiProviders').mockImplementation(async () => currentProviders);
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);
      vi.spyOn(tauriClient, 'saveAiProvider').mockImplementation(async (cfg) => {
        currentProviders = [
          { ...initialProviders[0]!, isDefault: false },
          { ...initialProviders[1]!, isDefault: true, model: cfg.model ?? 'gpt-4o' },
          initialProviders[2]!,
        ];
        return currentProviders[1]!;
      });
      const sendSpy = vi.spyOn(tauriClient, 'sendAiChatMessage').mockResolvedValue({
        id: 'msg-rep-app',
        role: 'assistant',
        content: 'OK',
        createdAtUtc: Date.now(),
      });

      const app = mount(App, { target });
      await flushUi(8);

      expect(target.querySelector('[data-testid="provider-status"]')).toBeNull();

      const settingsBtn = target.querySelector('.settings-item') as HTMLButtonElement;
      settingsBtn.click();
      await flushUi(4);

      const tabProviders = target.querySelector('[data-testid="tab-providers"]') as HTMLButtonElement;
      tabProviders.click();
      await flushUi(4);

      const openaiCard = target.querySelector('[data-testid="provider-card-openai"]') as HTMLButtonElement;
      openaiCard.click();
      await flushUi(4);

      const defaultCheck = target.querySelector('[data-testid="checkbox-is-default"]') as HTMLInputElement;
      defaultCheck.checked = true;
      defaultCheck.dispatchEvent(new Event('change', { bubbles: true }));
      await flushUi(2);

      const providerForm = target.querySelector('.provider-config-form') as HTMLFormElement;
      providerForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await flushUi(6);

      const closeSettingsBtn = target.querySelector('.close-btn') as HTMLButtonElement;
      closeSettingsBtn.click();
      await flushUi(4);

      // Open AI assistant panel via TopBar search
      const topBarInput = target.querySelector('.search-box input') as HTMLInputElement;
      expect(topBarInput).not.toBeNull();
      topBarInput.value = '排障查询';
      topBarInput.dispatchEvent(new Event('input', { bubbles: true }));
      topBarInput.closest('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await flushUi(8);

      const providerStatus = target.querySelector('[data-testid="provider-status"]');
      expect(providerStatus).not.toBeNull();
      expect(providerStatus?.textContent).toContain('OpenAI');

      expect(sendSpy).toHaveBeenCalled();
      expect(sendSpy.mock.calls[0]![0].prompt).toBe('排障查询');

      const sendBtn = target.querySelector('.send-btn') as HTMLButtonElement;
      expect(sendBtn.disabled).toBe(false);

      unmount(app);
    });

    it('cancels pre-initial-load generation immediately when mutation occurs and ignores late events', async () => {
      let resolveInitialProviders!: (p: AiProviderConfig[]) => void;
      const initialProvidersPromise = new Promise<AiProviderConfig[]>((r) => {
        resolveInitialProviders = r;
      });

      vi.spyOn(tauriClient, 'listAiProviders').mockReturnValueOnce(initialProvidersPromise);
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);

      let resolveChat!: (msg: AiChatMessage) => void;
      const chatPromise = new Promise<AiChatMessage>((r) => { resolveChat = r; });
      const sendSpy = vi.spyOn(tauriClient, 'sendAiChatMessage').mockReturnValue(chatPromise);
      const cancelSpy = vi.spyOn(tauriClient, 'cancelAiRequest').mockResolvedValue(true);

      const component = mount(AiAssistantPanel, {
        target,
        props: {
          activeHost: mockHost,
          activeSession: mockSession,
        },
      });
      await flushUi();

      component.sendPrompt('初期加载前发送的问题');
      await flushUi();

      expect(sendSpy).toHaveBeenCalled();
      const requestId = sendSpy.mock.calls[0]![0].requestId!;

      tauriClient.emitMockAiToken({
        requestId,
        sequence: 1,
        delta: '正在早期分析...',
        timestamp: Date.now(),
      });
      await flushUi();
      expect(target.textContent).toContain('正在早期分析...');

      // Mutation arrives while request has configSnapshot=null
      await component.notifyConfigMutation({
        type: 'provider_saved',
        revision: 1,
        providerId: 'deepseek',
      });
      await flushUi();

      expect(cancelSpy).toHaveBeenCalledWith(requestId);
      expect(target.textContent).toContain('[已中断生成]');
      expect(target.textContent).toContain('AI 服务配置已更新，已中止当前生成。');

      // Late token arriving after cancellation MUST be ignored
      tauriClient.emitMockAiToken({
        requestId,
        sequence: 2,
        delta: 'LATE_TOKEN_IGNORED',
        timestamp: Date.now(),
      });
      await flushUi();
      expect(target.textContent).not.toContain('LATE_TOKEN_IGNORED');

      // Late chat resolution arriving after cancellation MUST be ignored
      resolveChat({
        id: 'late-res',
        role: 'assistant',
        content: 'LATE_CONTENT_IGNORED',
        createdAtUtc: Date.now(),
      });
      await flushUi();
      expect(target.textContent).not.toContain('LATE_CONTENT_IGNORED');

      resolveInitialProviders(initialProviders);
      unmount(component);
    });

    it('cancels active provider credential update immediately even if subsequent reload read fails', async () => {
      vi.spyOn(tauriClient, 'listAiProviders')
        .mockResolvedValueOnce(initialProviders) // initial mount
        .mockRejectedValueOnce(new Error('后端读取失败')); // subsequent reload fails
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);

      const chatPromise = new Promise<AiChatMessage>(() => {});
      const sendSpy = vi.spyOn(tauriClient, 'sendAiChatMessage').mockReturnValue(chatPromise);
      const cancelSpy = vi.spyOn(tauriClient, 'cancelAiRequest').mockResolvedValue(true);

      const component = mount(AiAssistantPanel, {
        target,
        props: {
          activeHost: mockHost,
          activeSession: mockSession,
        },
      });
      await flushUi();

      component.sendPrompt('活跃凭据变更测试');
      await flushUi();

      expect(sendSpy).toHaveBeenCalled();
      const requestId = sendSpy.mock.calls[0]![0].requestId!;

      // Active provider credentials updated
      await component.notifyConfigMutation({
        type: 'provider_saved',
        revision: 2,
        providerId: 'deepseek',
        credentialUpdated: true,
      });
      await flushUi();

      expect(cancelSpy).toHaveBeenCalledWith(requestId);
      expect(target.textContent).toContain('[已中断生成]');
      expect(target.textContent).toContain('AI 服务配置已更新，已中止当前生成。');

      unmount(component);
    });

    it('cancels in-flight generation when provider transport baseUrl changes', async () => {
      let currentProviders = [...initialProviders];
      vi.spyOn(tauriClient, 'listAiProviders').mockImplementation(async () => currentProviders);
      vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialAppSettings);

      const chatPromise = new Promise<AiChatMessage>(() => {});
      const sendSpy = vi.spyOn(tauriClient, 'sendAiChatMessage').mockReturnValue(chatPromise);
      const cancelSpy = vi.spyOn(tauriClient, 'cancelAiRequest').mockResolvedValue(true);

      const component = mount(AiAssistantPanel, {
        target,
        props: {
          activeHost: mockHost,
          activeSession: mockSession,
        },
      });
      await flushUi();

      component.sendPrompt('端点地址变更测试');
      await flushUi();

      expect(sendSpy).toHaveBeenCalled();
      const requestId = sendSpy.mock.calls[0]![0].requestId!;

      currentProviders = [
        { ...initialProviders[0]!, baseUrl: 'https://api.deepseek.com/v1' },
        initialProviders[1]!,
        initialProviders[2]!,
      ];

      await component.notifyConfigMutation({
        type: 'provider_saved',
        revision: 2,
        providerId: 'deepseek',
      });
      await flushUi();

      expect(cancelSpy).toHaveBeenCalledWith(requestId);
      expect(target.textContent).toContain('[已中断生成]');

      unmount(component);
    });
  });
});
