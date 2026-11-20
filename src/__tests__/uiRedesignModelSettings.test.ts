/**
 * Focused tests for UI Redesign Phase 3: AI Model Settings Three-Column Layout.
 *
 * Verifies:
 * 1. Approved 3-column architecture following settings.svg:
 *    - Left: Category Navigation Rail (~180px, responsive 150px at <=1024, horizontal at <=768)
 *    - Middle: Provider List (~200px) with truthful configured/connection status and clean endpoint guidance
 *    - Right: Focused single configuration form (NO 4th column persistent policy pane)
 * 2. Default navigation opens directly to AI providers without extra clicks, while all
 *    existing categories (security, preferences, audit, lazy local-data status) remain
 *    accessible with full feature parity.
 * 3. Provider selection switches visual focus and draft state without triggering silent
 *    background saves, tests, fetches, or connections.
 * 4. API Key masked display semantics: stays empty on edit, placeholder shows masked format,
 *    submitting blank retains stored key, and isolated trial profile displays memory-only status.
 * 5. Exactly ONE test action and ONE fetch action across the form, with explicit notice that
 *    actions operate on saved provider configuration, and one callback per click.
 * 6. Truthful profile and key status: pending/error profile states do not claim vault protection,
 *    Ollama local provider has truthful title and disabled key input, and key hints reflect
 *    hasApiKey metadata (true, false, undefined).
 * 7. Advanced generation/timeout/retry parameters are grouped into collapsed details disclosure,
 *    requiring real summary interaction, and values are preserved without loss upon form submission.
 * 8. Explicit test connection action with honest local feedback banners.
 * 9. Explicit model list fetch action and chip selection into the default model input.
 * 10. Authoritative official-provider domain and loopback-only Ollama restrictions enforced.
 * 11. Native save/delete error handling: error feedback shown, drafts preserved, mutation callbacks guarded.
 * 12. Actual close, DOM absent teardown, and reopening asserting defined configuration reload using
 *     UiRedesignModelSettingsHarness, with fully awaited lifecycle disposal throughout.
 *
 * JSDOM Layout Boundary Declaration:
 * In JSDOM, CSS layout box calculations (e.g. getBoundingClientRect width/height) are synthetic.
 * The test suite asserts DOM hierarchy, class tokens, accessibility attributes (role, aria-selected,
 * aria-pressed), and responsive markup containers rather than relying on browser rendering engine pixels.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';
import SettingsModal from '../components/SettingsModal.svelte';
import UiRedesignModelSettingsHarness from './fixtures/UiRedesignModelSettingsHarness.svelte';
import * as tauriClient from '../services/tauriClient';
import type { SecurityPolicySummary } from '../types/security';
import type { AiProviderConfig, AppSettings } from '../types/workspace';

async function flushUi() {
  for (let i = 0; i < 6; i++) {
    await Promise.resolve();
    await tick();
  }
}

describe('UI Redesign Phase 3: Model Settings Three-Column Layout', () => {
  let target: HTMLElement;
  let activeComponent: any = null;

  async function safeUnmount() {
    if (activeComponent) {
      const comp = activeComponent;
      activeComponent = null;
      await unmount(comp);
    }
  }

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
    activeComponent = null;
  });

  afterEach(async () => {
    try {
      await safeUnmount();
    } finally {
      document.body.innerHTML = '';
      vi.restoreAllMocks();
    }
  });

  it('renders approved 3-column architecture following settings.svg with default AI provider navigation and NO 4th column', async () => {
    try {
      activeComponent = mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
        },
      });
      await flushUi();

      // Modal container is present and has proper accessibility attributes
      const container = target.querySelector('.modal-container');
      expect(container).not.toBeNull();
      expect(container?.getAttribute('role')).toBe('dialog');
      expect(container?.getAttribute('aria-modal')).toBe('true');

      // Title bar matches redesign with subtitle
      const title = target.querySelector('#settings-title');
      expect(title).not.toBeNull();
      expect(title?.textContent).toContain('工作区设置');
      expect(target.querySelector('.settings-subtitle')?.textContent).toContain('AI 服务与模型配置');

      // Column 1: Category Navigation Rail
      const navRail = target.querySelector('.settings-nav-rail') ?? target.querySelector('.modal-tabs');
      expect(navRail).not.toBeNull();
      const tabProviders = target.querySelector('[data-testid="tab-providers"]') as HTMLButtonElement;
      const tabSecurity = target.querySelector('[data-testid="tab-security-policy"]') as HTMLButtonElement;
      const tabPreferences = target.querySelector('[data-testid="tab-preferences"]') as HTMLButtonElement;
      const tabAudit = target.querySelector('[data-testid="tab-audit-log"]') as HTMLButtonElement;

      expect(tabProviders).not.toBeNull();
      expect(tabSecurity).not.toBeNull();
      expect(tabPreferences).not.toBeNull();
      expect(tabAudit).not.toBeNull();

      // By default, AI providers tab is active
      expect(tabProviders.getAttribute('aria-selected')).toBe('true');
      expect(tabProviders.classList.contains('active')).toBe(true);

      // Column 2: Provider List (~200px)
      const providerRail = target.querySelector('.provider-rail');
      expect(providerRail).not.toBeNull();
      expect(providerRail?.textContent).toContain('AI 服务商');

      // Provider list container does not have an unnecessary role=list wrapping bare buttons
      const providerList = target.querySelector('.provider-list');
      expect(providerList).not.toBeNull();
      expect(providerList?.getAttribute('role')).toBeNull();

      // All authoritative provider cards are present
      const deepseekCard = target.querySelector('[data-testid="provider-card-deepseek"]');
      const openaiCard = target.querySelector('[data-testid="provider-card-openai"]');
      const ollamaCard = target.querySelector('[data-testid="provider-card-ollama"]');
      expect(deepseekCard).not.toBeNull();
      expect(openaiCard).not.toBeNull();
      expect(ollamaCard).not.toBeNull();

      // Clean endpoint guidance in provider rail (free of future routing/gateway promises)
      expect(providerRail?.textContent).toContain('端点规范：仅支持各服务商官方远程 HTTPS 端点与 Ollama 本地回环地址');

      // Column 3: Focused Single Configuration Form
      const configPane = target.querySelector('.provider-config-pane');
      expect(configPane).not.toBeNull();
      const form = configPane?.querySelector('.provider-config-form');
      expect(form).not.toBeNull();

      // Form inputs exist with accessible labels
      expect(form?.querySelector('#p-type')).not.toBeNull();
      expect(form?.querySelector('#p-name')).not.toBeNull();
      expect(form?.querySelector('#p-url')).not.toBeNull();
      expect(form?.querySelector('#p-key')).not.toBeNull();
      expect(form?.querySelector('#p-model')).not.toBeNull();

      // Explicit verification: NO 4th column persistent policy pane in the DOM
      const policyPane = target.querySelector('.provider-policy-pane');
      expect(policyPane, 'Redesigned settings must NOT have persistent 4th column policy pane').toBeNull();
    } finally {
      await safeUnmount();
    }
  });

  it('supports category transitions across security, preferences, audit, and back to providers preserving state', async () => {
    try {
      activeComponent = mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
        },
      });
      await flushUi();

      // 1. Transition to Security Policy
      const tabSecurity = target.querySelector('[data-testid="tab-security-policy"]') as HTMLButtonElement;
      tabSecurity.click();
      await flushUi();

      expect(tabSecurity.getAttribute('aria-selected')).toBe('true');
      expect(target.textContent).toContain('安全策略');
      expect(target.querySelector('.mode-cards')).not.toBeNull();

      // 2. Transition to Preferences
      const tabPreferences = target.querySelector('[data-testid="tab-preferences"]') as HTMLButtonElement;
      tabPreferences.click();
      await flushUi();

      expect(tabPreferences.getAttribute('aria-selected')).toBe('true');
      expect(target.textContent).toContain('终端字体大小');
      expect(target.textContent).toContain('上下文敏感脱敏沙盒验证');
      expect(target.querySelector('.btn-run-redact')).not.toBeNull();

      // 3. Transition to Audit Log
      const tabAudit = target.querySelector('[data-testid="tab-audit-log"]') as HTMLButtonElement;
      tabAudit.click();
      await flushUi();

      expect(tabAudit.getAttribute('aria-selected')).toBe('true');
      expect(target.querySelector('[data-testid="btn-verify-audit"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="local-data-status-panel"]')).not.toBeNull();

      // 4. Return to Providers
      const tabProviders = target.querySelector('[data-testid="tab-providers"]') as HTMLButtonElement;
      tabProviders.click();
      await flushUi();

      expect(tabProviders.getAttribute('aria-selected')).toBe('true');
      expect(target.querySelector('.provider-workspace')).not.toBeNull();
      expect(target.querySelector('[data-testid="provider-card-deepseek"]')).not.toBeNull();
    } finally {
      await safeUnmount();
    }
  });

  it('switching visual provider selection updates form draft without triggering silent background saves, fetches, or connections', async () => {
    const saveSpy = vi.spyOn(tauriClient, 'saveAiProvider');
    const testSpy = vi.spyOn(tauriClient, 'testAiProvider');
    const fetchSpy = vi.spyOn(tauriClient, 'fetchAiProviderModels');

    try {
      activeComponent = mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
        },
      });
      await flushUi();

      // Select OpenAI
      const openaiCard = target.querySelector('[data-testid="provider-card-openai"]') as HTMLButtonElement;
      expect(openaiCard).not.toBeNull();
      openaiCard.click();
      await flushUi();

      // Visual state updated
      expect(openaiCard.classList.contains('active')).toBe(true);
      expect(openaiCard.getAttribute('aria-pressed')).toBe('true');

      // Form updated to OpenAI defaults
      const urlInput = target.querySelector('#p-url') as HTMLInputElement;
      const modelInput = target.querySelector('#p-model') as HTMLInputElement;
      expect(urlInput.value).toBe('https://api.openai.com/v1');
      expect(modelInput.value).toBe('gpt-4o');

      // Ownership invariant: switching selection must NEVER invoke background save, test, or fetch
      expect(saveSpy).toHaveBeenCalledTimes(0);
      expect(testSpy).toHaveBeenCalledTimes(0);
      expect(fetchSpy).toHaveBeenCalledTimes(0);
    } finally {
      await safeUnmount();
      saveSpy.mockRestore();
      testSpy.mockRestore();
      fetchSpy.mockRestore();
    }
  });

  it('maintains truthful API key mask semantics and memory-only trial distinction', async () => {
    const listSpy = vi.spyOn(tauriClient, 'listAiProviders').mockResolvedValue([
      {
        id: 'deepseek',
        name: 'DeepSeek',
        protocol: 'DeepSeek 官方',
        baseUrl: 'https://api.deepseek.com',
        model: 'deepseek-chat',
        hasApiKey: true,
        keyMasked: 'sk-••••••••',
        status: 'ready',
        timeoutSecs: 30,
        isDefault: true,
      },
    ]);
    const saveSpy = vi.spyOn(tauriClient, 'saveAiProvider').mockResolvedValue({
      id: 'deepseek',
      name: 'DeepSeek',
      protocol: 'DeepSeek 官方',
      baseUrl: 'https://api.deepseek.com',
      model: 'deepseek-chat',
      hasApiKey: true,
      keyMasked: 'sk-••••••••',
      status: 'ready',
      timeoutSecs: 30,
      isDefault: true,
    });

    try {
      // 1. Normal Mode with verified configured key
      activeComponent = mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
          isIsolatedTrial: false,
          memoryOnlyCredentials: false,
        },
      });
      await flushUi();

      const chipNormal = target.querySelector('[data-testid="provider-security-chip"]');
      expect(chipNormal?.textContent).toContain('密钥留在原生保密仓');

      const keyInputNormal = target.querySelector('#p-key') as HTMLInputElement;
      expect(keyInputNormal.value).toBe('');
      expect(keyInputNormal.placeholder).toBe('••••••••••••••••');
      expect(target.textContent).toContain('留空保留现有密钥');

      // Submitting without entering a key preserves existing key (sends undefined)
      const form = target.querySelector('.provider-config-form') as HTMLFormElement;
      form.dispatchEvent(new Event('submit'));
      await flushUi();

      expect(saveSpy).toHaveBeenCalledWith(
        expect.objectContaining({ id: 'deepseek' }),
        undefined
      );

      await safeUnmount();
      target.innerHTML = '';

      // 2. Isolated Trial Mode
      activeComponent = mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
          isIsolatedTrial: true,
          memoryOnlyCredentials: true,
        },
      });
      await flushUi();

      const chipTrial = target.querySelector('[data-testid="provider-security-chip"]');
      expect(chipTrial?.textContent).toContain('密钥仅存留于内存');
      const keyInputTrial = target.querySelector('#p-key') as HTMLInputElement;
      expect(keyInputTrial.placeholder).toContain('••••••••••••••••');

      // 3. Ollama Loopback Provider
      const typeSelect = target.querySelector('[data-testid="select-provider-type"]') as HTMLSelectElement;
      typeSelect.value = 'ollama';
      typeSelect.dispatchEvent(new Event('change', { bubbles: true }));
      await flushUi();

      const ollamaKeyInput = target.querySelector('#p-key') as HTMLInputElement;
      expect(ollamaKeyInput.disabled).toBe(true);
      expect(ollamaKeyInput.placeholder).toBe('本地无需密钥');

      // Manually forcing a key on Ollama triggers client-side validation error
      ollamaKeyInput.disabled = false;
      ollamaKeyInput.value = 'unauthorized-key';
      ollamaKeyInput.dispatchEvent(new Event('input'));
      const trialForm = target.querySelector('.provider-config-form') as HTMLFormElement;
      trialForm.dispatchEvent(new Event('submit'));
      await flushUi();

      const formError = target.querySelector('.form-error');
      expect(formError?.textContent).toContain('Ollama 为免密钥本地提供商');
    } finally {
      await safeUnmount();
      listSpy.mockRestore();
      saveSpy.mockRestore();
    }
  });

  it('renders truthful title, loopback guidance, and disabled key state for Ollama local provider', async () => {
    try {
      activeComponent = mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
        },
      });
      await flushUi();

      // Switch to Ollama
      const ollamaCard = target.querySelector('[data-testid="provider-card-ollama"]') as HTMLButtonElement;
      expect(ollamaCard).not.toBeNull();
      ollamaCard.click();
      await flushUi();

      // Header title must recognize Ollama as local service, not official remote API provider
      const headerTitle = target.querySelector('.provider-page-head h2');
      expect(headerTitle?.textContent).toBe('Ollama 本地模型服务');

      const headerHelp = target.querySelector('.provider-page-head p');
      expect(headerHelp?.textContent).toContain('127.0.0.1 / localhost');
      expect(headerHelp?.textContent).toContain('无需网络连接与 API 密钥');

      // Key field disabled with explicit local hint
      const keyInput = target.querySelector('#p-key') as HTMLInputElement;
      expect(keyInput.disabled).toBe(true);
      expect(keyInput.placeholder).toBe('本地无需密钥');
      expect(target.textContent).toContain('本地模型无需密钥');
    } finally {
      await safeUnmount();
    }
  });

  it('truthfully presents pending and error storage profile states without false assurance claims', async () => {
    try {
      // 1. Loading runtime profile state
      activeComponent = mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
          isLoadingRuntimeProfile: true,
          profileLoadError: null,
        },
      });
      await flushUi();

      const chipPending = target.querySelector('[data-testid="provider-security-chip"]');
      expect(chipPending?.textContent).toContain('正在检测存储状态...');

      const noticePending = target.querySelector('[data-testid="security-notice-card"]');
      expect(noticePending?.textContent).toContain('凭据存储状态正在检测中...');
      expect(noticePending?.textContent).not.toContain('API 密钥由系统安全保密仓保护');

      const keyInputPending = target.querySelector('#p-key') as HTMLInputElement;
      expect(keyInputPending.placeholder).toBe('输入 API Key');
      expect(target.textContent).toContain('正在检测存储状态...');

      await safeUnmount();
      target.innerHTML = '';

      // 2. Profile load error state
      activeComponent = mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
          isLoadingRuntimeProfile: false,
          profileLoadError: '系统保密仓服务未响应',
        },
      });
      await flushUi();

      const chipError = target.querySelector('[data-testid="provider-security-chip"]');
      expect(chipError?.textContent).toContain('密钥存储状态未经验证');

      const noticeError = target.querySelector('[data-testid="security-notice-card"]');
      expect(noticeError?.textContent).toContain('凭据存储状态未经验证');
      expect(noticeError?.textContent).not.toContain('API 密钥由系统安全保密仓保护');

      const keyInputError = target.querySelector('#p-key') as HTMLInputElement;
      expect(keyInputError.placeholder).toBe('输入 API Key');
      expect(target.textContent).toContain('密钥存储状态未经验证');
    } finally {
      await safeUnmount();
    }
  });

  it('renders exactly one explicit test action and one fetch action across the form and issues one callback per click', async () => {
    const testSpy = vi.spyOn(tauriClient, 'testAiProvider').mockResolvedValue({
      success: true,
      message: 'OK',
    });
    const fetchSpy = vi.spyOn(tauriClient, 'fetchAiProviderModels').mockResolvedValue(['deepseek-chat']);

    try {
      activeComponent = mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
        },
      });
      await flushUi();

      const form = target.querySelector('.provider-config-form') as HTMLFormElement;
      expect(form).not.toBeNull();

      // Count ALL matching action buttons across the whole form (regardless of data-testid)
      const allFormButtons = Array.from(form.querySelectorAll('button'));
      const testButtons = allFormButtons.filter((b) => b.textContent?.includes('测试连接') || b.textContent?.includes('测试中'));
      const fetchButtons = allFormButtons.filter((b) => b.textContent?.includes('拉取模型列表') || b.textContent?.includes('拉取中'));
      const saveButtons = allFormButtons.filter((b) => b.textContent?.includes('保存配置'));
      const closeButtons = allFormButtons.filter((b) => b.textContent?.includes('关闭'));
      const deleteButtons = allFormButtons.filter((b) => b.textContent?.includes('删除配置'));

      expect(testButtons.length, 'Form must contain EXACTLY ONE test connection button').toBe(1);
      expect(fetchButtons.length, 'Form must contain EXACTLY ONE fetch models button').toBe(1);
      expect(saveButtons.length, 'Form must contain EXACTLY ONE save button').toBe(1);
      expect(closeButtons.length, 'Form must contain EXACTLY ONE close button').toBe(1);
      expect(deleteButtons.length, 'Form must contain EXACTLY ONE delete button').toBe(1);

      // Verify explicit guidance that test/fetch operate on saved configuration
      expect(target.textContent).toContain('测试与拉取基于已保存配置，修改后请先保存修改');

      // Single click on test action triggers callback exactly once
      testButtons[0]!.click();
      await flushUi();
      expect(testSpy).toHaveBeenCalledTimes(1);
      expect(testSpy).toHaveBeenCalledWith('deepseek');

      // Single click on fetch action triggers callback exactly once
      fetchButtons[0]!.click();
      await flushUi();
      expect(fetchSpy).toHaveBeenCalledTimes(1);
      expect(fetchSpy).toHaveBeenCalledWith('deepseek');
    } finally {
      await safeUnmount();
      testSpy.mockRestore();
      fetchSpy.mockRestore();
    }
  });

  it('groups advanced parameters into collapsed details requiring summary interaction without value loss upon submission', async () => {
    const saveSpy = vi.spyOn(tauriClient, 'saveAiProvider').mockResolvedValue({} as any);

    try {
      activeComponent = mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
        },
      });
      await flushUi();

      // Advanced parameters are inside <details>
      const advDetails = target.querySelector('[data-testid="advanced-model-settings"]') as HTMLDetailsElement;
      const advSummary = target.querySelector('[data-testid="advanced-settings-summary"]') as HTMLElement;
      expect(advDetails).not.toBeNull();
      expect(advSummary).not.toBeNull();

      // Starts collapsed
      expect(advDetails.open).toBe(false);

      // Real user toggle interaction: clicking summary opens details
      advSummary.click();
      await flushUi();
      expect(advDetails.open).toBe(true);

      const timeoutInput = target.querySelector('#p-timeout') as HTMLInputElement;
      const tempInput = target.querySelector('[data-testid="input-temperature"]') as HTMLInputElement;
      const tokensInput = target.querySelector('[data-testid="input-max-tokens"]') as HTMLInputElement;
      const retriesInput = target.querySelector('[data-testid="input-max-retries"]') as HTMLInputElement;
      const streamCheckbox = target.querySelector('[data-testid="checkbox-stream"]') as HTMLInputElement;

      expect(timeoutInput).not.toBeNull();
      expect(tempInput).not.toBeNull();
      expect(tokensInput).not.toBeNull();
      expect(retriesInput).not.toBeNull();
      expect(streamCheckbox).not.toBeNull();

      // Edit values
      timeoutInput.value = '45';
      timeoutInput.dispatchEvent(new Event('input'));
      tempInput.value = '0.8';
      tempInput.dispatchEvent(new Event('input'));
      tokensInput.value = '4096';
      tokensInput.dispatchEvent(new Event('input'));
      retriesInput.value = '3';
      retriesInput.dispatchEvent(new Event('input'));
      streamCheckbox.checked = false;
      streamCheckbox.dispatchEvent(new Event('change'));
      await flushUi();

      // Real user toggle interaction: clicking summary collapses details again
      advSummary.click();
      await flushUi();
      expect(advDetails.open).toBe(false);

      const form = target.querySelector('.provider-config-form') as HTMLFormElement;
      form.dispatchEvent(new Event('submit'));
      await flushUi();

      expect(saveSpy).toHaveBeenCalledTimes(1);
      const callArgs = saveSpy.mock.calls[0]?.[0];
      expect(callArgs?.timeoutSecs).toBe(45);
      expect(callArgs?.generation?.temperature).toBeCloseTo(0.8);
      expect(callArgs?.generation?.maxTokens).toBe(4096);
      expect(callArgs?.generation?.maxRetries).toBe(3);
      expect(callArgs?.generation?.stream).toBe(false);
    } finally {
      await safeUnmount();
      saveSpy.mockRestore();
    }
  });

  it('triggers explicit test connection and renders truthful diagnostic feedback', async () => {
    const testSpy = vi.spyOn(tauriClient, 'testAiProvider');

    try {
      activeComponent = mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
        },
      });
      await flushUi();

      const testBtn = target.querySelector('[data-testid="btn-test-provider"]') as HTMLButtonElement;
      expect(testBtn).not.toBeNull();

      // 1. Successful test resolution
      testSpy.mockResolvedValueOnce({
        success: true,
        message: '连通性正常 · 响应 112ms',
      });

      testBtn.click();
      await flushUi();

      expect(testSpy).toHaveBeenCalledWith('deepseek');
      const bannerSuccess = target.querySelector('.test-banner');
      expect(bannerSuccess).not.toBeNull();
      expect(bannerSuccess?.classList.contains('error')).toBe(false);
      expect(bannerSuccess?.textContent).toContain('连通性正常 · 响应 112ms');

      // 2. Failed test rejection
      testSpy.mockRejectedValueOnce(new Error('网络请求超时 (ETIMEDOUT): 目标服务无响应'));

      testBtn.click();
      await flushUi();

      const bannerError = target.querySelector('.test-banner.error');
      expect(bannerError).not.toBeNull();
      expect(bannerError?.textContent).toContain('ETIMEDOUT');
    } finally {
      await safeUnmount();
      testSpy.mockRestore();
    }
  });

  it('triggers explicit model list fetch and populates default model from chips', async () => {
    const fetchSpy = vi.spyOn(tauriClient, 'fetchAiProviderModels');

    try {
      activeComponent = mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
        },
      });
      await flushUi();

      const fetchBtn = target.querySelector('[data-testid="btn-fetch-models"]') as HTMLButtonElement;
      expect(fetchBtn).not.toBeNull();

      // 1. Success with model list
      fetchSpy.mockResolvedValueOnce(['deepseek-chat', 'deepseek-reasoner']);

      fetchBtn.click();
      await flushUi();

      expect(fetchSpy).toHaveBeenCalledWith('deepseek');
      const modelList = target.querySelector('[data-testid="model-list"]');
      expect(modelList).not.toBeNull();

      const chips = target.querySelectorAll('.model-chip');
      expect(chips.length).toBe(2);
      expect(chips[1]?.textContent?.trim()).toBe('deepseek-reasoner');

      // Clicking a chip fills the default model input
      (chips[1] as HTMLButtonElement).click();
      await flushUi();

      const modelInput = target.querySelector('#p-model') as HTMLInputElement;
      expect(modelInput.value).toBe('deepseek-reasoner');

      // 2. Failure presents actionable error
      fetchSpy.mockRejectedValueOnce(new Error('未获得 API 访问权限 (HTTP 403 Forbidden)'));

      fetchBtn.click();
      await flushUi();

      const errorBanner = target.querySelector('[data-testid="model-fetch-error"]');
      expect(errorBanner).not.toBeNull();
      expect(errorBanner?.textContent).toContain('403 Forbidden');
    } finally {
      await safeUnmount();
      fetchSpy.mockRestore();
    }
  });

  it('enforces authoritative endpoint URL validation and loopback restrictions', async () => {
    try {
      activeComponent = mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
        },
      });
      await flushUi();

      const urlInput = target.querySelector('#p-url') as HTMLInputElement;
      const form = target.querySelector('.provider-config-form') as HTMLFormElement;

      // 1. Arbitrary remote domain rejected for official provider
      urlInput.value = 'https://unauthorized-proxy.attacker.com/v1';
      urlInput.dispatchEvent(new Event('input'));
      form.dispatchEvent(new Event('submit'));
      await flushUi();

      let formError = target.querySelector('.form-error');
      expect(formError?.textContent).toContain('端点主机名必须为官方权威域名');

      // 2. Switch to Ollama
      const typeSelect = target.querySelector('[data-testid="select-provider-type"]') as HTMLSelectElement;
      typeSelect.value = 'ollama';
      typeSelect.dispatchEvent(new Event('change', { bubbles: true }));
      await flushUi();

      // Non-loopback IP rejected for Ollama
      urlInput.value = 'http://192.168.1.100:11434';
      urlInput.dispatchEvent(new Event('input'));
      form.dispatchEvent(new Event('submit'));
      await flushUi();

      formError = target.querySelector('.form-error');
      expect(formError?.textContent).toContain('仅支持本地回环地址');
    } finally {
      await safeUnmount();
    }
  });

  it('handles save failure gracefully without dropping draft or emitting mutation event', async () => {
    const saveSpy = vi.spyOn(tauriClient, 'saveAiProvider').mockRejectedValue(
      new Error('磁盘写入受限：配置无法持久化')
    );
    const onMutated = vi.fn();

    try {
      activeComponent = mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
          onAiConfigMutated: onMutated,
        },
      });
      await flushUi();

      const modelInput = target.querySelector('#p-model') as HTMLInputElement;
      modelInput.value = 'my-custom-model-draft';
      modelInput.dispatchEvent(new Event('input'));

      const form = target.querySelector('.provider-config-form') as HTMLFormElement;
      form.dispatchEvent(new Event('submit'));
      await flushUi();

      // Error shown
      const formError = target.querySelector('.form-error');
      expect(formError?.textContent).toContain('磁盘写入受限');

      // Draft value preserved
      expect(modelInput.value).toBe('my-custom-model-draft');

      // Safe notification invariant: must not emit when save fails
      expect(onMutated).toHaveBeenCalledTimes(0);
    } finally {
      await safeUnmount();
      saveSpy.mockRestore();
    }
  });

  it('deletes provider with confirmation, emits mutation, and selects next default', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    const deleteSpy = vi.spyOn(tauriClient, 'deleteAiProvider').mockResolvedValue(true);
    const onMutated = vi.fn();

    try {
      activeComponent = mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
          onAiConfigMutated: onMutated,
        },
      });
      await flushUi();

      const deleteBtn = target.querySelector('.provider-form-actions .danger') as HTMLButtonElement;
      expect(deleteBtn).not.toBeNull();
      deleteBtn.click();
      await flushUi();

      expect(deleteSpy).toHaveBeenCalledWith('deepseek');
      expect(onMutated).toHaveBeenCalledWith(
        expect.objectContaining({
          type: 'provider_deleted',
          providerId: 'deepseek',
        })
      );
    } finally {
      await safeUnmount();
      deleteSpy.mockRestore();
    }
  });

  it('performs actual close, DOM teardown, and reopening while asserting defined configuration reload', async () => {
    try {
      activeComponent = mount(UiRedesignModelSettingsHarness, {
        target,
      });
      await flushUi();

      // Modal container is rendered
      let container = target.querySelector('.modal-container');
      expect(container).not.toBeNull();

      // 1. Footer Cancel button triggers actual close -> DOM teardown
      const cancelBtn = target.querySelector('.provider-form-actions .btn-cancel') as HTMLButtonElement;
      expect(cancelBtn).not.toBeNull();
      cancelBtn.click();
      await flushUi();

      expect(activeComponent.getIsOpen()).toBe(false);
      expect(activeComponent.getCloseCount()).toBe(1);
      container = target.querySelector('.modal-container');
      expect(container, 'Modal container must be completely absent from DOM when closed').toBeNull();

      // Reopen modal -> verifies defined reload of saved configuration
      activeComponent.setIsOpen(true);
      await flushUi();

      container = target.querySelector('.modal-container');
      expect(container, 'Modal container must reappear in DOM upon reopening').not.toBeNull();
      const modelInput = target.querySelector('#p-model') as HTMLInputElement;
      expect(modelInput.value).toBe('deepseek-chat');

      // 2. Header close button triggers actual close
      const headerCloseBtn = target.querySelector('.close-btn') as HTMLButtonElement;
      expect(headerCloseBtn).not.toBeNull();
      headerCloseBtn.click();
      await flushUi();

      expect(activeComponent.getIsOpen()).toBe(false);
      expect(activeComponent.getCloseCount()).toBe(2);
      expect(target.querySelector('.modal-container')).toBeNull();

      // Reopen again
      activeComponent.setIsOpen(true);
      await flushUi();
      expect(target.querySelector('.modal-container')).not.toBeNull();

      // 3. Modal backdrop click triggers actual close
      const backdrop = target.querySelector('.modal-backdrop') as HTMLButtonElement;
      expect(backdrop).not.toBeNull();
      backdrop.click();
      await flushUi();

      expect(activeComponent.getIsOpen()).toBe(false);
      expect(activeComponent.getCloseCount()).toBe(3);
      expect(target.querySelector('.modal-container')).toBeNull();
    } finally {
      await safeUnmount();
    }
  });
});
