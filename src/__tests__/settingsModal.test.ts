import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';
import SettingsModal from '../components/SettingsModal.svelte';
import {
  getSecurityPolicySummary,
  validateSecurityPolicySummary,
  verifyAuditLog,
  testAiProvider,
} from '../services/tauriClient';
import * as tauriClient from '../services/tauriClient';
import type { SecurityPolicySummary } from '../types/security';
import type { AppSettings, AiProviderConfig } from '../types/workspace';

async function flushUi() {
  await Promise.resolve();
  await tick();
  await Promise.resolve();
  await tick();
}

describe('SettingsModal Security Policies, Provider Management & Audit Chain', () => {
  let target: HTMLElement;

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(() => {
    document.body.innerHTML = '';
  });

  it('rejects getSecurityPolicySummary in browser mode and never fabricates an active policy', async () => {
    await expect(getSecurityPolicySummary()).rejects.toThrow(
      'native policy unavailable in browser preview'
    );
  });

  it('renders unverified/unavailable state in browser mode selecting no active mode', async () => {
    const handleClose = vi.fn();
    const component = mount(SettingsModal, {
      target,
      props: {
        isOpen: true,
        onClose: handleClose,
      },
    });

    await flushUi();

    const secTab = target.querySelector('[data-testid="tab-security-policy"]') as HTMLButtonElement;
    secTab.click();
    await flushUi();

    // Security policy tab content in unverified browser mode
    const fullText = target.textContent ?? '';
    expect(fullText).toContain('未验证 / 不可用');
    expect(fullText).toContain('安全策略状态：未验证 / 安全策略不可用 (unverified/unavailable)');
    expect(fullText).toContain('native policy unavailable in browser preview');
    expect(fullText).toContain('安全策略加载失败，能力白名单不可用');
    expect(fullText).not.toContain('强制生效');
    expect(fullText).not.toContain('当前模式');

    // All mode cards must be unverified and none selected
    const modeCards = target.querySelectorAll('.mode-card');
    expect(modeCards.length).toBe(3);
    for (const card of modeCards) {
      expect(card.classList.contains('selected')).toBe(false);
      expect(card.classList.contains('unverified')).toBe(true);
      expect(card.textContent).toContain('未激活 (策略不可用)');
      expect(card.textContent).toContain('○');
      expect(card.textContent).not.toContain('●');
    }

    unmount(component);
  });

  it('renders ConfirmPerOperation active mode and dynamic allowlist when authoritative summary exists', async () => {
    const authoritativeSummary: SecurityPolicySummary = {
      revision: 7,
      mode: 'ConfirmPerOperation',
      modeDescription: '单次确认模式：AI 提议需经由人工审查并单次显式确认，方可执行受控操作',
      allowGenericShellAutoExec: false,
      allowedCapabilities: [
        'docker:restart',
        'file:read',
        'process:terminate',
        'service:control',
        'service:inspect',
      ],
      maxProposalValiditySecs: 300,
      requireHumanConfirmation: true,
      allowCrossHostOperations: false,
    };

    const spy = vi.spyOn(tauriClient, 'getSecurityPolicySummary').mockResolvedValueOnce(authoritativeSummary);

    const handleClose = vi.fn();
    const component = mount(SettingsModal, {
      target,
      props: {
        isOpen: true,
        onClose: handleClose,
      },
    });

    await flushUi();

    const secTab = target.querySelector('[data-testid="tab-security-policy"]') as HTMLButtonElement;
    secTab.click();
    await flushUi();

    const fullText = target.textContent ?? '';
    expect(fullText).toContain('强制生效');
    expect(fullText).toContain('单次人工确认 (ConfirmPerOperation)');
    expect(fullText).toContain('修订版 #7');

    // ConfirmPerOperation card must be selected
    const cards = target.querySelectorAll('.mode-card');
    const confirmCard = cards[0];
    expect(confirmCard?.classList.contains('selected')).toBe(true);
    expect(confirmCard?.textContent).toContain('●');
    expect(confirmCard?.textContent).toContain('当前模式 (强制锁定)');

    // SuggestOnly must not be active
    const suggestCard = cards[1];
    expect(suggestCard?.classList.contains('selected')).toBe(false);
    expect(suggestCard?.textContent).toContain('○');
    expect(suggestCard?.textContent).toContain('非执行备选模式');

    // Dynamic capabilities rendered
    const capList = target.querySelector('[data-testid="capabilities-list"]');
    expect(capList).not.toBeNull();
    const capText = capList?.textContent ?? '';
    expect(capText).toContain('process:terminate');
    expect(capText).toContain('docker:restart');
    expect(capText).toContain('service:control');
    expect(capText).toContain('service:inspect');
    expect(capText).toContain('file:read');
    const statuses = [...capList!.querySelectorAll('.cap-status')];
    expect(statuses).toHaveLength(authoritativeSummary.allowedCapabilities.length);
    for (const status of statuses) expect(status.textContent).toContain('可提交审查，执行前需单次人工确认');
    expect(confirmCard?.textContent).not.toContain('终止指定进程、重启容器');
    // Absent capabilities must never be presented as allowed
    expect(capText).not.toContain('shell:execute');

    spy.mockRestore();
    unmount(component);
  });

  it('renders SuggestOnly active mode when authoritative summary specifies SuggestOnly', async () => {
    const authoritativeSummary: SecurityPolicySummary = {
      revision: 3,
      mode: 'SuggestOnly',
      modeDescription: '仅建议模式：所有 AI 建议仅供审查，禁止远程执行',
      allowGenericShellAutoExec: false,
      allowedCapabilities: ['service:inspect', 'file:read'],
      maxProposalValiditySecs: 300,
      requireHumanConfirmation: true,
      allowCrossHostOperations: false,
    };

    const spy = vi.spyOn(tauriClient, 'getSecurityPolicySummary').mockResolvedValueOnce(authoritativeSummary);

    const handleClose = vi.fn();
    const component = mount(SettingsModal, {
      target,
      props: {
        isOpen: true,
        onClose: handleClose,
      },
    });

    await flushUi();

    const secTab = target.querySelector('[data-testid="tab-security-policy"]') as HTMLButtonElement;
    secTab.click();
    await flushUi();

    const cards = target.querySelectorAll('.mode-card');
    const suggestCard = cards[1];
    expect(suggestCard?.classList.contains('selected')).toBe(true);
    expect(target.querySelector('.cap-status')?.textContent).toContain('仅建议，禁止执行');
    expect(suggestCard?.textContent).toContain('●');
    expect(suggestCard?.textContent).toContain('当前模式 (强制锁定)');

    const confirmCard = cards[0];
    expect(confirmCard?.classList.contains('selected')).toBe(false);
    expect(confirmCard?.textContent).toContain('○');
    expect(confirmCard?.textContent).toContain('非当前模式');

    spy.mockRestore();
    unmount(component);
  });

  it('renders AutoExecuteReadOnly active mode when authoritative summary specifies AutoExecuteReadOnly', async () => {
    const authoritativeSummary: SecurityPolicySummary = {
      revision: 4,
      mode: 'AutoExecuteReadOnly',
      modeDescription: '自动只读执行模式',
      allowGenericShellAutoExec: false,
      allowedCapabilities: ['service:inspect'],
      maxProposalValiditySecs: 300,
      requireHumanConfirmation: false,
      allowCrossHostOperations: false,
    };

    const spy = vi.spyOn(tauriClient, 'getSecurityPolicySummary').mockResolvedValueOnce(authoritativeSummary);

    const handleClose = vi.fn();
    const component = mount(SettingsModal, {
      target,
      props: {
        isOpen: true,
        onClose: handleClose,
      },
    });

    await flushUi();

    const secTab = target.querySelector('[data-testid="tab-security-policy"]') as HTMLButtonElement;
    secTab.click();
    await flushUi();

    const cards = target.querySelectorAll('.mode-card');
    const autoCard = cards[2];
    expect(autoCard?.classList.contains('selected')).toBe(true);
    expect(autoCard?.textContent).toContain('●');
    expect(autoCard?.textContent).toContain('当前模式');

    spy.mockRestore();
    unmount(component);
  });

  it('strictly validates security policy summary schema and rejects malformed fields', () => {
    const valid = {
      revision: 1,
      mode: 'ConfirmPerOperation',
      mode_description: '单次确认模式',
      allow_generic_shell_auto_exec: false,
      allowed_capabilities: ['docker:restart', 'process:terminate'],
      max_proposal_validity_secs: 300,
      require_human_confirmation: true,
      allow_cross_host_operations: false,
    };

    const parsed = validateSecurityPolicySummary(valid);
    expect(parsed.revision).toBe(1);
    expect(parsed.mode).toBe('ConfirmPerOperation');
    expect(parsed.allowedCapabilities).toEqual(['docker:restart', 'process:terminate']);

    // Non-object
    expect(() => validateSecurityPolicySummary(null)).toThrow(/expected an object/);
    expect(() => validateSecurityPolicySummary('string')).toThrow(/expected an object/);

    // Invalid revision
    expect(() => validateSecurityPolicySummary({ ...valid, revision: 0 })).toThrow(/revision must be a positive integer/);
    expect(() => validateSecurityPolicySummary({ ...valid, revision: -1 })).toThrow(/revision must be a positive integer/);
    expect(() => validateSecurityPolicySummary({ ...valid, revision: 1.5 })).toThrow(/revision must be a positive integer/);

    // Invalid mode
    expect(() => validateSecurityPolicySummary({ ...valid, mode: 'InvalidMode' })).toThrow(/invalid policy mode/);

    // Empty mode description
    expect(() => validateSecurityPolicySummary({ ...valid, mode_description: '   ' })).toThrow(/modeDescription is missing or empty/);

    // Non-boolean flags
    expect(() => validateSecurityPolicySummary({ ...valid, allow_generic_shell_auto_exec: 'false' as any })).toThrow(/allowGenericShellAutoExec must be a boolean/);
    expect(() => validateSecurityPolicySummary({ ...valid, require_human_confirmation: 1 as any })).toThrow(/requireHumanConfirmation must be a boolean/);
    expect(() => validateSecurityPolicySummary({ ...valid, allow_cross_host_operations: null as any })).toThrow(/allowCrossHostOperations must be a boolean/);

    // Invalid capabilities
    expect(() => validateSecurityPolicySummary({ ...valid, allowed_capabilities: 'docker:restart' as any })).toThrow(/allowedCapabilities must be an array/);
    expect(() => validateSecurityPolicySummary({ ...valid, allowed_capabilities: [''] })).toThrow(/allowedCapabilities must be an array of non-empty strings/);

    // Invalid maxProposalValiditySecs
    expect(() => validateSecurityPolicySummary({ ...valid, max_proposal_validity_secs: 0 })).toThrow(/maxProposalValiditySecs must be an integer between 1 and 86400/);
    expect(() => validateSecurityPolicySummary({ ...valid, max_proposal_validity_secs: 90000 })).toThrow(/maxProposalValiditySecs must be an integer between 1 and 86400/);
  });

  it('navigates through all four settings tabs and displays corresponding panes', async () => {
    const handleClose = vi.fn();
    const component = mount(SettingsModal, {
      target,
      props: {
        isOpen: true,
        onClose: handleClose,
      },
    });

    await flushUi();

    // Tab 2: Providers
    const providersTab = target.querySelector('[data-testid="tab-providers"]') as HTMLButtonElement;
    expect(providersTab).not.toBeNull();
    providersTab.click();
    await flushUi();

    expect(target.querySelector('[data-testid="provider-card-deepseek"]')).not.toBeNull();
    expect(target.textContent).toContain('DeepSeek 官方');

    // Tab 3: Preferences & Redaction Sandbox
    const prefTab = target.querySelector('[data-testid="tab-preferences"]') as HTMLButtonElement;
    expect(prefTab).not.toBeNull();
    prefTab.click();
    await flushUi();

    expect(target.textContent).toContain('终端字体大小');
    expect(target.textContent).toContain('上下文敏感脱敏沙盒验证');
    expect(target.querySelector('.btn-run-redact')).not.toBeNull();

    // Tab 4: Audit Log
    const auditTab = target.querySelector('[data-testid="tab-audit-log"]') as HTMLButtonElement;
    expect(auditTab).not.toBeNull();
    auditTab.click();
    await flushUi();

    expect(target.querySelector('[data-testid="btn-verify-audit"]')).not.toBeNull();
    expect(target.textContent).toContain('防篡改追加式审计哈希链');

    unmount(component);
  });

  it('tests AI provider honestly reporting missing external credentials without fabricating success', async () => {
    const handleClose = vi.fn();
    const component = mount(SettingsModal, {
      target,
      props: {
        isOpen: true,
        onClose: handleClose,
      },
    });

    await flushUi();

    // Go to providers tab
    const providersTab = target.querySelector('[data-testid="tab-providers"]') as HTMLButtonElement;
    providersTab.click();
    await flushUi();

    // Find test connection button for provider
    const testBtns = target.querySelectorAll('.action-link');
    const testBtn = Array.from(testBtns).find((b) => b.textContent?.includes('测试连接')) as HTMLButtonElement;
    expect(testBtn).not.toBeNull();

    testBtn.click();
    await flushUi();

    // Must display honest diagnostic failure rather than false positive success
    const banner = target.querySelector('.test-banner');
    expect(banner).not.toBeNull();
    expect(banner?.textContent).toMatch(/需要配置真实 API 密钥|未连接至外部网络|未配置/);

    // Direct service verification
    const res = await testAiProvider('provider-default-01');
    expect(res.success).toBe(false);
    expect(res.message).toContain('需要配置真实 API 密钥与外部网络');

    unmount(component);
  });

  it('restricts provider form strictly to authoritative providers and rejects arbitrary remote endpoints', async () => {
    const handleClose = vi.fn();
    const component = mount(SettingsModal, {
      target,
      props: {
        isOpen: true,
        onClose: handleClose,
      },
    });

    await flushUi();

    // Navigate to providers tab
    const providersTab = target.querySelector('[data-testid="tab-providers"]') as HTMLButtonElement;
    providersTab.click();
    await flushUi();

    // The provider selector is the detail form's real control: it lists only the
    // authoritative providers and switches which one is edited.
    const typeSelect = target.querySelector('[data-testid="select-provider-type"]') as HTMLSelectElement;
    expect(typeSelect).not.toBeNull();
    const optionValues = Array.from(typeSelect.options).map((o) => o.value);
    expect(optionValues).toEqual([
      'deepseek',
      'openai',
      'anthropic',
      'gemini',
      'qwen',
      'zhipu',
      'kimi',
      'ollama',
    ]);
    expect(optionValues).not.toContain('custom-gw');
    expect(optionValues).not.toContain('openai_compatible');

    // Test rejection of non-authoritative domain
    const urlInput = target.querySelector('#p-url') as HTMLInputElement;
    expect(urlInput).not.toBeNull();
    urlInput.value = 'https://evil-gateway.attacker.com/v1';
    urlInput.dispatchEvent(new Event('input'));

    const form = target.querySelector('.modal-form') as HTMLFormElement;
    form.dispatchEvent(new Event('submit'));
    await flushUi();

    const formError = target.querySelector('.form-error');
    expect(formError).not.toBeNull();
    expect(formError?.textContent).toContain('端点主机名必须为官方权威域名');

    // Test rejection of OpenAI root path ""
    typeSelect.value = 'openai';
    typeSelect.dispatchEvent(new Event('change', { bubbles: true }));
    await flushUi();
    urlInput.value = 'https://api.openai.com';
    urlInput.dispatchEvent(new Event('input'));
    form.dispatchEvent(new Event('submit'));
    await flushUi();
    expect(target.querySelector('.form-error')?.textContent).toContain('端点基础路径');

    // Test Ollama rejects non-root path /v1
    typeSelect.value = 'ollama';
    typeSelect.dispatchEvent(new Event('change', { bubbles: true }));
    await flushUi();
    urlInput.value = 'http://localhost:11434/v1';
    urlInput.dispatchEvent(new Event('input'));
    form.dispatchEvent(new Event('submit'));
    await flushUi();
    expect(target.querySelector('.form-error')?.textContent).toContain('端点基础路径');

    // Test Ollama supports IPv6 loopback [::1]
    const saveSpy = vi.spyOn(tauriClient, 'saveAiProvider').mockResolvedValueOnce({
      id: 'ollama',
      name: 'Ollama',
      protocol: 'Ollama 本地',
      baseUrl: 'http://[::1]:11434',
      model: 'llama3',
      hasApiKey: false,
      keyMasked: '本地无需密钥',
      status: 'ready',
      timeoutSecs: 30,
      isDefault: false,
    });
    urlInput.value = 'http://[::1]:11434';
    urlInput.dispatchEvent(new Event('input'));
    form.dispatchEvent(new Event('submit'));
    await flushUi();
    expect(saveSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        id: 'ollama',
        baseUrl: 'http://[::1]:11434',
      }),
      undefined
    );

    unmount(component);
  });

  it('pulls the provider model list natively and fills the default model from it', async () => {
    const spy = vi
      .spyOn(tauriClient, 'fetchAiProviderModels')
      .mockResolvedValue(['gpt-4o', 'gpt-4o-mini']);

    const component = mount(SettingsModal, {
      target,
      props: { isOpen: true, onClose: vi.fn() },
    });
    await flushUi();

    const providersTab = target.querySelector('[data-testid="tab-providers"]') as HTMLButtonElement;
    providersTab.click();
    await flushUi();

    const typeSelect = target.querySelector('[data-testid="select-provider-type"]') as HTMLSelectElement;
    typeSelect.value = 'openai';
    typeSelect.dispatchEvent(new Event('change', { bubbles: true }));
    await flushUi();

    const fetchBtn = target.querySelector('[data-testid="btn-fetch-models"]') as HTMLButtonElement;
    expect(fetchBtn).not.toBeNull();
    expect(fetchBtn.disabled).toBe(false);
    fetchBtn.click();
    await flushUi();

    // The list is requested for the provider currently being edited.
    expect(spy).toHaveBeenCalledWith('openai');

    const list = target.querySelector('[data-testid="model-list"]');
    expect(list).not.toBeNull();
    expect(list?.textContent).toContain('gpt-4o-mini');

    // Selecting a model fills the default-model field.
    const chip = Array.from(target.querySelectorAll('.model-chip')).find(
      (c) => c.textContent?.trim() === 'gpt-4o-mini'
    ) as HTMLButtonElement;
    chip.click();
    await flushUi();

    const modelInput = target.querySelector('#p-model') as HTMLInputElement;
    expect(modelInput.value).toBe('gpt-4o-mini');

    spy.mockRestore();
    unmount(component);
  });

  it('reports why the model list could not be pulled instead of showing a stale list', async () => {
    const spy = vi
      .spyOn(tauriClient, 'fetchAiProviderModels')
      .mockRejectedValue(new Error('拉取模型列表失败 (HTTP 401/403): API 密钥无效或未获授权。'));

    const component = mount(SettingsModal, {
      target,
      props: { isOpen: true, onClose: vi.fn() },
    });
    await flushUi();

    const providersTab = target.querySelector('[data-testid="tab-providers"]') as HTMLButtonElement;
    providersTab.click();
    await flushUi();

    const typeSelect = target.querySelector('[data-testid="select-provider-type"]') as HTMLSelectElement;
    typeSelect.value = 'openai';
    typeSelect.dispatchEvent(new Event('change', { bubbles: true }));
    await flushUi();

    const fetchBtn = target.querySelector('[data-testid="btn-fetch-models"]') as HTMLButtonElement;
    fetchBtn.click();
    await flushUi();

    const errorBanner = target.querySelector('[data-testid="model-fetch-error"]');
    expect(errorBanner).not.toBeNull();
    expect(errorBanner?.textContent).toContain('401/403');
    // No fabricated list is shown on failure.
    expect(target.querySelector('[data-testid="model-list"]')).toBeNull();

    spy.mockRestore();
    unmount(component);
  });

  it('sends the generation parameters on save instead of silently dropping them', async () => {
    const saveSpy = vi
      .spyOn(tauriClient, 'saveAiProvider')
      .mockResolvedValue({} as unknown as Awaited<ReturnType<typeof tauriClient.saveAiProvider>>);

    const component = mount(SettingsModal, {
      target,
      props: { isOpen: true, onClose: vi.fn() },
    });
    await flushUi();

    const providersTab = target.querySelector('[data-testid="tab-providers"]') as HTMLButtonElement;
    providersTab.click();
    await flushUi();

    const typeSelect = target.querySelector('[data-testid="select-provider-type"]') as HTMLSelectElement;
    typeSelect.value = 'openai';
    typeSelect.dispatchEvent(new Event('change', { bubbles: true }));
    await flushUi();

    // The details disclosure starts collapsed; require real summary interaction and details.open before editing
    const details = target.querySelector('[data-testid="advanced-model-settings"]') as HTMLDetailsElement;
    const summary = target.querySelector('[data-testid="advanced-settings-summary"]') as HTMLElement;
    expect(details).not.toBeNull();
    expect(summary).not.toBeNull();
    expect(details.open).toBe(false);

    summary.click();
    await flushUi();
    expect(details.open).toBe(true);

    // The form must actually offer the parameters; without them the backend values
    // can never be changed by a user.
    const tempInput = target.querySelector('[data-testid="input-temperature"]') as HTMLInputElement;
    const tokensInput = target.querySelector('[data-testid="input-max-tokens"]') as HTMLInputElement;
    const retriesInput = target.querySelector('[data-testid="input-max-retries"]') as HTMLInputElement;
    const streamBox = target.querySelector('[data-testid="checkbox-stream"]') as HTMLInputElement;
    expect(tempInput).not.toBeNull();
    expect(tokensInput).not.toBeNull();
    expect(retriesInput).not.toBeNull();
    expect(streamBox).not.toBeNull();

    tempInput.value = '1.2';
    tempInput.dispatchEvent(new Event('input'));
    tokensInput.value = '4096';
    tokensInput.dispatchEvent(new Event('input'));
    retriesInput.value = '2';
    retriesInput.dispatchEvent(new Event('input'));

    const urlInput = target.querySelector('#p-url') as HTMLInputElement;
    urlInput.value = 'https://api.openai.com/v1';
    urlInput.dispatchEvent(new Event('input'));

    const form = target.querySelector('.modal-form') as HTMLFormElement;
    form.dispatchEvent(new Event('submit'));
    await flushUi();

    expect(saveSpy).toHaveBeenCalled();
    const payload = saveSpy.mock.calls[0]?.[0] as { generation?: Record<string, unknown> };
    // The parameters travel with the config; omitting them would let the native
    // default win and silently discard the user's choice.
    expect(payload?.generation?.temperature).toBeCloseTo(1.2);
    expect(payload?.generation?.maxTokens).toBe(4096);
    expect(payload?.generation?.maxRetries).toBe(2);
    expect(payload?.generation?.stream).toBe(true);

    saveSpy.mockRestore();
    await unmount(component);
  });

  it('exports a configuration bundle and shows it without any credential', async () => {
    const exportSpy = vi.spyOn(tauriClient, 'exportConfiguration').mockResolvedValue({
      filenameSuggestion: 'shellaxon-config-1.json',
      json: '{"formatVersion":1,"omittedSecretFields":["ai_provider_api_keys"]}',
      sizeBytes: 58,
    });

    const component = mount(SettingsModal, {
      target,
      props: { isOpen: true, onClose: vi.fn() },
    });
    await flushUi();

    (target.querySelector('[data-testid="tab-audit-log"]') as HTMLButtonElement).click();
    await flushUi();

    (target.querySelector('[data-testid="btn-export-config"]') as HTMLButtonElement).click();
    await flushUi();

    const result = target.querySelector('[data-testid="export-result"]');
    expect(result).not.toBeNull();
    expect(result?.textContent).toContain('shellaxon-config-1.json');
    // The panel states that credentials are omitted, so the user is not left
    // assuming a backup is complete.
    expect(target.textContent).toContain('不包含任何 API Key');
    // A textarea carries its content in `value`, not as a text node.
    const exportedText = result?.querySelector('textarea') as HTMLTextAreaElement;
    expect(exportedText.value).toContain('omittedSecretFields');

    exportSpy.mockRestore();
    unmount(component);
  });

  it('imports with the selected mode and reports what was applied', async () => {
    const importSpy = vi.spyOn(tauriClient, 'importConfiguration').mockResolvedValue({
      mode: 'replace',
      hostsAdded: 2,
      hostsUpdated: 1,
      hostsRemoved: 3,
      groupsAdded: 0,
      groupsUpdated: 0,
      groupsRemoved: 1,
      providersAdded: 0,
      providersUpdated: 1,
      providersRemoved: 0,
      settingsApplied: true,
      layoutApplied: true,
      credentialsRequired: ['deepseek'],
    });

    const component = mount(SettingsModal, {
      target,
      props: { isOpen: true, onClose: vi.fn() },
    });
    await flushUi();

    (target.querySelector('[data-testid="tab-audit-log"]') as HTMLButtonElement).click();
    await flushUi();

    const textarea = target.querySelector('[data-testid="input-import-text"]') as HTMLTextAreaElement;
    textarea.value = '{"formatVersion":1}';
    textarea.dispatchEvent(new Event('input'));

    // Choose replace explicitly: the two modes differ destructively.
    const replaceRadio = target.querySelector('[data-testid="radio-import-replace"]') as HTMLInputElement;
    replaceRadio.checked = true;
    replaceRadio.dispatchEvent(new Event('change'));
    await flushUi();

    (target.querySelector('[data-testid="btn-import-config"]') as HTMLButtonElement).click();
    await flushUi();

    expect(importSpy).toHaveBeenCalledWith('{"formatVersion":1}', 'replace');

    const outcome = target.querySelector('[data-testid="import-result"]');
    expect(outcome).not.toBeNull();
    expect(outcome?.textContent).toContain('替换');
    // The removal counts are shown, not hidden: replace deletes data.
    expect(outcome?.textContent).toContain('-3');

    // Credentials that the file could not carry are called out.
    const required = target.querySelector('[data-testid="import-credentials-required"]');
    expect(required).not.toBeNull();
    expect(required?.textContent).toContain('deepseek');

    importSpy.mockRestore();
    unmount(component);
  });

  it('reports an import failure instead of leaving the user unsure', async () => {
    const importSpy = vi
      .spyOn(tauriClient, 'importConfiguration')
      .mockRejectedValue(new Error('配置文件解析失败: expected value at line 1 column 1'));

    const component = mount(SettingsModal, {
      target,
      props: { isOpen: true, onClose: vi.fn() },
    });
    await flushUi();

    (target.querySelector('[data-testid="tab-audit-log"]') as HTMLButtonElement).click();
    await flushUi();

    const textarea = target.querySelector('[data-testid="input-import-text"]') as HTMLTextAreaElement;
    textarea.value = 'not json';
    textarea.dispatchEvent(new Event('input'));
    await flushUi();

    (target.querySelector('[data-testid="btn-import-config"]') as HTMLButtonElement).click();
    await flushUi();

    const error = target.querySelector('[data-testid="import-error"]');
    expect(error).not.toBeNull();
    expect(error?.textContent).toContain('解析失败');
    expect(target.querySelector('[data-testid="import-result"]')).toBeNull();

    importSpy.mockRestore();
    unmount(component);
  });

  it('runs audit chain integrity verification and displays valid hash chain status', async () => {
    const handleClose = vi.fn();
    const component = mount(SettingsModal, {
      target,
      props: {
        isOpen: true,
        onClose: handleClose,
      },
    });

    await flushUi();

    // Go to audit tab
    const auditTab = target.querySelector('[data-testid="tab-audit-log"]') as HTMLButtonElement;
    auditTab.click();
    await flushUi();

    const verifyBtn = target.querySelector('[data-testid="btn-verify-audit"]') as HTMLButtonElement;
    verifyBtn.click();
    await flushUi();

    const statusBadge = target.querySelector('.audit-status-badge');
    expect(statusBadge).not.toBeNull();
    expect(statusBadge?.classList.contains('valid')).toBe(true);
    // Deliberately worded as *internal* consistency: a chain with its tail cut off
    // still verifies against itself, so this must not read as "the log is complete".
    expect(statusBadge?.textContent).toContain('审计链内部校验通过');

    // The completeness check is reported separately, because it is a different claim.
    const integrityBadge = target.querySelector('[data-testid="audit-integrity"]');
    expect(integrityBadge).not.toBeNull();
    expect(integrityBadge?.textContent).toContain('完整性');

    // Direct backend client check
    const verifyRes = await verifyAuditLog();
    expect(verifyRes.isValid).toBe(true);
    expect(verifyRes.totalEvents).toBeGreaterThan(0);

    unmount(component);
  });

  it('closes modal when clicking close button or backdrop', async () => {
    const handleClose = vi.fn();
    const component = mount(SettingsModal, {
      target,
      props: {
        isOpen: true,
        onClose: handleClose,
      },
    });

    await flushUi();

    const closeBtn = target.querySelector('[data-testid="btn-close-settings"]') as HTMLButtonElement;
    closeBtn.click();
    expect(handleClose).toHaveBeenCalledTimes(1);

    const backdrop = target.querySelector('.modal-backdrop') as HTMLButtonElement;
    backdrop.click();
    expect(handleClose).toHaveBeenCalledTimes(2);

    unmount(component);
  });

  it('refreshes appSettings after saving a provider so preferences cannot overwrite new default', async () => {
    let mockSettings: AppSettings = {
      executionMode: 'SuggestOnly',
      defaultAiProviderId: 'deepseek',
      terminalFontSize: 13,
      terminalScrollbackLines: 1000,
      autoRedactContext: true,
      maxContextBytes: 32768,
    };

    const alertSpy = vi.spyOn(window, 'alert').mockImplementation(() => {});
    const getSettingsSpy = vi.spyOn(tauriClient, 'getAppSettings').mockImplementation(async () => ({ ...mockSettings }));
    const saveSettingsSpy = vi.spyOn(tauriClient, 'saveAppSettings').mockImplementation(async (s) => {
      mockSettings = { ...s };
      return { ...mockSettings };
    });

    const saveProviderSpy = vi.spyOn(tauriClient, 'saveAiProvider').mockImplementation(async (cfg) => {
      const providerId = cfg.id && cfg.id.trim() !== '' ? cfg.id : 'openai';
      const isDefault = Boolean(cfg.isDefault);
      if (isDefault) {
        mockSettings.defaultAiProviderId = providerId;
      }
      const savedConfig: AiProviderConfig = {
        id: providerId,
        name: cfg.name,
        protocol: cfg.protocol ?? 'OpenAI 官方',
        baseUrl: cfg.baseUrl,
        model: cfg.model ?? 'gpt-4o',
        hasApiKey: false,
        keyMasked: '',
        status: 'ready',
        timeoutSecs: cfg.timeoutSecs ?? 30,
        isDefault,
        generation: cfg.generation,
      };
      return savedConfig;
    });

    const component = mount(SettingsModal, {
      target,
      props: { isOpen: true, onClose: vi.fn() },
    });
    await flushUi();

    // Initial getAppSettings call
    expect(getSettingsSpy).toHaveBeenCalledTimes(1);

    // Switch to providers tab
    const providersTab = target.querySelector('[data-testid="tab-providers"]') as HTMLButtonElement;
    providersTab.click();
    await flushUi();

    // Select OpenAI and check "设为当前工作区默认服务商"
    const typeSelect = target.querySelector('[data-testid="select-provider-type"]') as HTMLSelectElement;
    typeSelect.value = 'openai';
    typeSelect.dispatchEvent(new Event('change', { bubbles: true }));
    await flushUi();

    const defaultCheck = target.querySelector('[data-testid="checkbox-is-default"]') as HTMLInputElement;
    if (defaultCheck && !defaultCheck.checked) {
      defaultCheck.checked = true;
      defaultCheck.dispatchEvent(new Event('change'));
    }

    const form = target.querySelector('.modal-form') as HTMLFormElement;
    form.dispatchEvent(new Event('submit'));
    await flushUi();

    // getAppSettings must be refreshed after saveAiProvider
    expect(saveProviderSpy).toHaveBeenCalled();
    expect(getSettingsSpy).toHaveBeenCalledTimes(2);

    // Switch to preferences tab and save preferences
    const prefTab = target.querySelector('[data-testid="tab-preferences"]') as HTMLButtonElement;
    prefTab.click();
    await flushUi();

    const savePrefBtn = target.querySelector('.btn-save-pref') as HTMLButtonElement;
    savePrefBtn.click();
    await flushUi();

    // Ensure saveAppSettings was called with the refreshed defaultAiProviderId ('openai'), not the stale 'deepseek'
    expect(saveSettingsSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        defaultAiProviderId: 'openai',
      })
    );

    alertSpy.mockRestore();
    getSettingsSpy.mockRestore();
    saveSettingsSpy.mockRestore();
    saveProviderSpy.mockRestore();
    unmount(component);
  });

  it('renders actionable error and does not notify when deleteAiProvider rejects', async () => {
    const sampleProvider: AiProviderConfig = {
      id: 'deepseek',
      name: 'DeepSeek',
      protocol: 'DeepSeek 官方',
      baseUrl: 'https://api.deepseek.com',
      status: 'ready',
      keyMasked: '',
      isDefault: true,
    };
    const sampleSettings: AppSettings = {
      executionMode: 'ConfirmPerOperation',
      defaultAiProviderId: 'deepseek',
      terminalFontSize: 13,
      terminalScrollbackLines: 1000,
      autoRedactContext: true,
      maxContextBytes: 32768,
    };

    const onMutated = vi.fn();
    vi.spyOn(tauriClient, 'listAiProviders').mockResolvedValue([sampleProvider]);
    vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(sampleSettings);
    vi.spyOn(tauriClient, 'deleteAiProvider').mockRejectedValue(new Error('系统级存储错误：无法删除'));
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

    const tab = target.querySelector('[data-testid="tab-providers"]') as HTMLButtonElement;
    tab.click();
    await flushUi();

    const deleteBtn = target.querySelector('.provider-form-actions .danger') as HTMLButtonElement;
    deleteBtn.click();
    await flushUi();

    expect(onMutated).not.toHaveBeenCalled();
    const errEl = target.querySelector('.form-error');
    expect(errEl).not.toBeNull();
    expect(errEl?.textContent).toContain('系统级存储错误：无法删除');

    unmount(component);
  });

  it('renders actionable feedback, does not notify, and preserves form when deleteAiProvider returns false', async () => {
    const sampleProvider: AiProviderConfig = {
      id: 'deepseek',
      name: 'DeepSeek',
      protocol: 'DeepSeek 官方',
      baseUrl: 'https://api.deepseek.com',
      status: 'ready',
      keyMasked: '',
      isDefault: true,
    };
    const sampleSettings: AppSettings = {
      executionMode: 'ConfirmPerOperation',
      defaultAiProviderId: 'deepseek',
      terminalFontSize: 13,
      terminalScrollbackLines: 1000,
      autoRedactContext: true,
      maxContextBytes: 32768,
    };

    const onMutated = vi.fn();
    vi.spyOn(tauriClient, 'listAiProviders').mockResolvedValue([sampleProvider]);
    vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(sampleSettings);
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

    const tab = target.querySelector('[data-testid="tab-providers"]') as HTMLButtonElement;
    tab.click();
    await flushUi();

    const deleteBtn = target.querySelector('.provider-form-actions .danger') as HTMLButtonElement;
    expect(deleteBtn).not.toBeNull();
    deleteBtn.click();
    await flushUi();

    expect(deleteSpy).toHaveBeenCalledWith('deepseek');
    expect(onMutated).not.toHaveBeenCalled();
    const errEl = target.querySelector('.form-error');
    expect(errEl).not.toBeNull();
    expect(errEl?.textContent).toContain('未找到该 AI 提供商配置或未执行删除，请刷新列表重试');
    // Ensure form is preserved
    expect(target.querySelector('.provider-config-form')).not.toBeNull();
    const nameInput = target.querySelector('#p-name') as HTMLInputElement;
    expect(nameInput?.value).toBe('DeepSeek');

    unmount(component);
  });

  it('renders actionable error and does not notify when saveAppSettings rejects', async () => {
    const sampleSettings: AppSettings = {
      executionMode: 'ConfirmPerOperation',
      defaultAiProviderId: 'deepseek',
      terminalFontSize: 13,
      terminalScrollbackLines: 1000,
      autoRedactContext: true,
      maxContextBytes: 32768,
    };

    const onMutated = vi.fn();
    vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(sampleSettings);
    vi.spyOn(tauriClient, 'saveAppSettings').mockRejectedValue(new Error('配置写入受限：权限拒绝'));

    const component = mount(SettingsModal, {
      target,
      props: {
        isOpen: true,
        onClose: vi.fn(),
        onAiConfigMutated: onMutated,
      },
    });
    await flushUi();

    const tab = target.querySelector('[data-testid="tab-preferences"]') as HTMLButtonElement;
    tab.click();
    await flushUi();

    const savePrefBtn = target.querySelector('.btn-save-pref') as HTMLButtonElement;
    savePrefBtn.click();
    await flushUi();

    expect(onMutated).not.toHaveBeenCalled();
    const errEl = target.querySelector('[data-testid="preferences-save-error"]');
    expect(errEl).not.toBeNull();
    expect(errEl?.textContent).toContain('配置写入受限：权限拒绝');

    unmount(component);
  });
});
