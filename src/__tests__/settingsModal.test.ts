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
    expect(capText).toContain('生产可执行 (需单次人工确认');
    expect(capText).toContain('docker:restart');
    expect(capText).toContain('生产可执行 (需单次人工确认');
    expect(capText).toContain('service:control');
    expect(capText).toContain('仅供审查 (生产通道暂不支持自动执行)');
    expect(capText).toContain('service:inspect');
    expect(capText).toContain('file:read');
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

    const cards = target.querySelectorAll('.mode-card');
    const suggestCard = cards[1];
    expect(suggestCard?.classList.contains('selected')).toBe(true);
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

    expect(target.querySelector('[data-testid="btn-add-provider"]')).not.toBeNull();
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

    // Click add provider button
    const addBtn = target.querySelector('[data-testid="btn-add-provider"]') as HTMLButtonElement;
    expect(addBtn).not.toBeNull();
    addBtn.click();
    await flushUi();

    // Verify provider type selector exists and contains only authoritative providers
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
    expect(statusBadge?.textContent).toContain('审计链校验通过');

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
});
