<script lang="ts">
  import { onMount } from 'svelte';
  import {
    getSecurityPolicySummary,
    listAiProviders,
    saveAiProvider,
    deleteAiProvider,
    testAiProvider,
    getAppSettings,
    saveAppSettings,
    getAuditEvents,
    verifyAuditLog,
    previewContextRedaction,
  } from '../services/tauriClient';
  import type { SecurityPolicySummary, RedactionResult } from '../types/security';
  import type { AiProviderConfig, AppSettings, AuditEventItem } from '../types/workspace';

  interface Props {
    isOpen: boolean;
    onClose: () => void;
  }

  let { isOpen, onClose }: Props = $props();

  let activeTab = $state<'security' | 'providers' | 'preferences' | 'audit'>('security');
  let policySummary = $state<SecurityPolicySummary | null>(null);
  let isPolicyLoading = $state(true);
  let policyLoadError = $state<string | null>(null);
  let providers = $state<AiProviderConfig[]>([]);
  let appSettings = $state<AppSettings | null>(null);
  let auditEvents = $state<AuditEventItem[]>([]);
  let auditVerifyResult = $state<{ isValid: boolean; totalEvents: number; errorMessage?: string | null } | null>(null);

  // Provider Form State
  interface AuthoritativeProviderDef {
    id: string;
    name: string;
    protocol: string;
    baseUrl: string;
    defaultModel: string;
    allowedBasePaths: readonly string[];
    requiresKey: boolean;
  }

  const AUTHORITATIVE_PROVIDERS: readonly AuthoritativeProviderDef[] = [
    {
      id: 'deepseek',
      name: 'DeepSeek',
      protocol: 'DeepSeek 官方',
      baseUrl: 'https://api.deepseek.com',
      defaultModel: 'deepseek-chat',
      allowedBasePaths: ['', '/v1'],
      requiresKey: true,
    },
    {
      id: 'openai',
      name: 'OpenAI',
      protocol: 'OpenAI 官方',
      baseUrl: 'https://api.openai.com/v1',
      defaultModel: 'gpt-4o',
      allowedBasePaths: ['/v1'],
      requiresKey: true,
    },
    {
      id: 'anthropic',
      name: 'Anthropic',
      protocol: 'Anthropic',
      baseUrl: 'https://api.anthropic.com',
      defaultModel: 'claude-3-5-sonnet-20241022',
      allowedBasePaths: ['', '/v1'],
      requiresKey: true,
    },
    {
      id: 'gemini',
      name: 'Google Gemini',
      protocol: 'Gemini',
      baseUrl: 'https://generativelanguage.googleapis.com',
      defaultModel: 'gemini-1.5-pro',
      allowedBasePaths: ['', '/v1beta', '/v1'],
      requiresKey: true,
    },
    {
      id: 'qwen',
      name: '通义千问',
      protocol: 'DashScope',
      baseUrl: 'https://dashscope.aliyuncs.com/compatible-mode/v1',
      defaultModel: 'qwen-plus',
      allowedBasePaths: ['/compatible-mode/v1'],
      requiresKey: true,
    },
    {
      id: 'zhipu',
      name: '智谱 GLM',
      protocol: 'ZhipuAI',
      baseUrl: 'https://open.bigmodel.cn/api/paas/v4',
      defaultModel: 'glm-4',
      allowedBasePaths: ['/api/paas/v4'],
      requiresKey: true,
    },
    {
      id: 'kimi',
      name: '月之暗面 Kimi',
      protocol: 'Moonshot',
      baseUrl: 'https://api.moonshot.cn/v1',
      defaultModel: 'moonshot-v1-8k',
      allowedBasePaths: ['/v1'],
      requiresKey: true,
    },
    {
      id: 'ollama',
      name: 'Ollama',
      protocol: 'Ollama 本地',
      baseUrl: 'http://localhost:11434',
      defaultModel: 'llama3',
      allowedBasePaths: [''],
      requiresKey: false,
    },
  ];

  let isEditingProvider = $state(false);
  let isEditingExisting = $state(false);
  let providerFormId = $state<string | null>(null);
  let providerFormName = $state('');
  let providerFormProtocol = $state('DeepSeek 官方');
  let providerFormUrl = $state('https://api.deepseek.com');
  let providerFormModel = $state('deepseek-chat');
  let providerFormKey = $state('');
  let providerFormTimeout = $state(30);
  let providerFormDefault = $state(false);
  let providerFormError = $state<string | null>(null);

  // Test Provider State
  let testingProviderId = $state<string | null>(null);
  let testResultMessage = $state<{ id: string; success: boolean; text: string } | null>(null);

  // Redaction Tester State
  let testRedactionInput = $state('api_key: sk-proj-123456789012345678901234567890\ndb_password = "SuperSecretPassword123!"\nAuthorization: Bearer mySecretBearerToken12345');
  let testRedactionResult = $state<RedactionResult | null>(null);

  $effect(() => {
    if (isOpen) {
      loadAllData();
    }
  });

  async function loadAllData() {
    isPolicyLoading = true;
    policyLoadError = null;
    try {
      policySummary = await getSecurityPolicySummary();
    } catch (err) {
      policySummary = null;
      policyLoadError = err instanceof Error ? err.message : String(err);
    } finally {
      isPolicyLoading = false;
    }

    try {
      providers = await listAiProviders();
      appSettings = await getAppSettings();
      auditEvents = await getAuditEvents();
      const selected = providers.find((provider) => provider.isDefault) ?? providers[0];
      if (selected && !isEditingProvider) openEditProvider(selected);
    } catch {
      // Fallbacks
    }
  }

  function openAddProvider() {
    isEditingExisting = false;
    const firstDef = AUTHORITATIVE_PROVIDERS[0];
    if (firstDef) {
      providerFormId = firstDef.id;
      providerFormName = firstDef.name;
      providerFormProtocol = firstDef.protocol;
      providerFormUrl = firstDef.baseUrl;
      providerFormModel = firstDef.defaultModel;
    }
    providerFormKey = '';
    providerFormTimeout = 30;
    providerFormDefault = false;
    providerFormError = null;
    isEditingProvider = true;
  }

  function handleProviderSelectChange(newId: string) {
    const def = AUTHORITATIVE_PROVIDERS.find((p) => p.id === newId);
    if (!def) return;
    providerFormId = def.id;
    providerFormName = def.name;
    providerFormProtocol = def.protocol;
    providerFormUrl = def.baseUrl;
    providerFormModel = def.defaultModel;
    providerFormKey = '';
    providerFormError = null;
  }

  function openEditProvider(p: AiProviderConfig) {
    isEditingExisting = true;
    providerFormId = p.id;
    providerFormName = p.name;
    providerFormProtocol = p.protocol;
    providerFormUrl = p.baseUrl;
    providerFormModel = p.model ?? 'deepseek-chat';
    providerFormKey = ''; // Keep secret field empty unless updating
    providerFormTimeout = p.timeoutSecs ?? 30;
    providerFormDefault = p.isDefault;
    providerFormError = null;
    isEditingProvider = true;
  }

  async function handleSaveProvider(e: Event) {
    e.preventDefault();
    providerFormError = null;

    const id = providerFormId || 'deepseek';
    const authDef = AUTHORITATIVE_PROVIDERS.find((p) => p.id === id);
    if (!authDef) {
      providerFormError = '仅支持官方权威 AI 提供商，不支持未受信任的自定义远程网关';
      return;
    }

    const name = providerFormName.trim();
    if (!name) {
      providerFormError = '提供商名称不能为空';
      return;
    }

    const url = providerFormUrl.trim();
    if (!url.startsWith('http://') && !url.startsWith('https://')) {
      providerFormError = '端点地址必须以 http:// 或 https:// 开头';
      return;
    }

    try {
      const parsed = new URL(url);
      if (authDef.id === 'ollama') {
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
          providerFormError = 'Ollama 端点协议必须为 http 或 https';
          return;
        }
        const h = parsed.hostname.toLowerCase();
        if (h !== 'localhost' && h !== '127.0.0.1' && h !== '[::1]' && h !== '::1') {
          providerFormError = 'Ollama 仅支持本地回环地址 (localhost、127.0.0.1 或 [::1])';
          return;
        }
        const trimmedPath = parsed.pathname.replace(/\/+$/, '');
        if (!authDef.allowedBasePaths.includes(trimmedPath)) {
          providerFormError = `端点基础路径「${trimmedPath}」不合法，允许的基础路径: ${authDef.allowedBasePaths.map((p) => p || '/').join(', ')}`;
          return;
        }
        if (providerFormKey.trim()) {
          providerFormError = 'Ollama 为免密钥本地提供商，禁止为其提供或存储 API 密钥';
          return;
        }
      } else {
        if (parsed.protocol !== 'https:') {
          providerFormError = `${authDef.name} 仅支持官方权威 HTTPS 端点`;
          return;
        }
        const canonicalUrl = new URL(authDef.baseUrl);
        if (parsed.hostname.toLowerCase() !== canonicalUrl.hostname.toLowerCase()) {
          providerFormError = `端点主机名必须为官方权威域名「${canonicalUrl.hostname}」，禁止使用未授权的第三方网关`;
          return;
        }
        const trimmedPath = parsed.pathname.replace(/\/+$/, '');
        if (!authDef.allowedBasePaths.includes(trimmedPath)) {
          providerFormError = `端点基础路径「${trimmedPath}」不合法，允许的基础路径: ${authDef.allowedBasePaths.map((p) => p || '/').join(', ')}`;
          return;
        }
      }
    } catch {
      providerFormError = '无效的端点 URL 格式';
      return;
    }

    const model = providerFormModel.trim();
    if (!model) {
      providerFormError = '模型标识不能为空';
      return;
    }

    try {
      await saveAiProvider(
        {
          id,
          name,
          protocol: authDef.protocol,
          baseUrl: url,
          model,
          timeoutSecs: Number(providerFormTimeout),
          isDefault: providerFormDefault,
        },
        authDef.requiresKey ? (providerFormKey.trim() || undefined) : undefined
      );

      providers = await listAiProviders();
      isEditingProvider = true;
    } catch (err) {
      providerFormError = err instanceof Error ? err.message : String(err);
    }
  }

  async function handleDeleteProvider(id: string) {
    if (confirm('确定要删除该 AI 提供商配置吗？')) {
      await deleteAiProvider(id);
      providers = await listAiProviders();
    }
  }

  async function handleTestProvider(id: string) {
    testingProviderId = id;
    testResultMessage = null;
    try {
      const res = await testAiProvider(id);
      testResultMessage = { id, success: res.success, text: res.message };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      testResultMessage = { id, success: false, text: msg };
    } finally {
      testingProviderId = null;
    }
  }

  async function handleVerifyAudit() {
    auditVerifyResult = await verifyAuditLog();
    auditEvents = await getAuditEvents();
  }

  async function handleRunRedactionTest() {
    testRedactionResult = await previewContextRedaction({
      text: testRedactionInput,
    });
  }

  async function handleSaveAppSettings() {
    if (appSettings) {
      await saveAppSettings(appSettings);
      alert('偏好设置已保存');
    }
  }

  function handleKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      onClose();
    }
  }
</script>

<svelte:window onkeydown={handleKeydown} />

{#if isOpen}
  <div class="modal-overlay" role="presentation">
    <button
      type="button"
      class="modal-backdrop"
      onclick={onClose}
      aria-label="关闭设置遮罩"
      tabindex="-1"
    ></button>
    <div
      class="modal-container"
      role="dialog"
      aria-modal="true"
      aria-labelledby="settings-title"
      tabindex="-1"
    >
      <header class="modal-header">
        <div class="header-left">
          <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2">
            <circle cx="12" cy="12" r="3" />
            <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" />
          </svg>
          <h2 id="settings-title">AI SSH · 设置</h2>
        </div>
        <button class="close-btn" onclick={onClose} aria-label="关闭设置">
          <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2">
            <line x1="18" y1="6" x2="6" y2="18" />
            <line x1="6" y1="6" x2="18" y2="18" />
          </svg>
        </button>
      </header>

      <div class="modal-tabs" role="tablist">
        <span class="nav-section-title">安全边界</span>
        <button
          class="tab-btn"
          class:active={activeTab === 'security'}
          onclick={() => (activeTab = 'security')}
          role="tab"
          aria-selected={activeTab === 'security'}
          data-testid="tab-security-policy"
        >安全策略</button>
        <span class="nav-section-title">智能功能</span>
        <button
          class="tab-btn"
          class:active={activeTab === 'providers'}
          onclick={() => (activeTab = 'providers')}
          role="tab"
          aria-selected={activeTab === 'providers'}
          data-testid="tab-providers"
        >✦ AI 服务 ({providers.length})</button>
        <button
          class="tab-btn"
          class:active={activeTab === 'preferences'}
          onclick={() => (activeTab = 'preferences')}
          role="tab"
          aria-selected={activeTab === 'preferences'}
          data-testid="tab-preferences"
        >上下文与偏好</button>
        <span class="nav-section-title">安全与管理</span>
        <button
          class="tab-btn"
          class:active={activeTab === 'audit'}
          onclick={() => (activeTab = 'audit')}
          role="tab"
          aria-selected={activeTab === 'audit'}
          data-testid="tab-audit-log"
        >操作审计 ({auditEvents.length})</button>
      </div>

      <div class="modal-body">
        {#if activeTab === 'security'}
          <div class="section-block">
            {#if isPolicyLoading}
              <div class="alert-box alert-unverified">
                <span class="badge badge-unverified">未验证</span>
                <p>
                  <strong>安全策略状态：未验证 / 正在加载策略 (unverified/loading)...</strong>
                  正在向本地安全 Broker 查询策略配置。
                </p>
              </div>

              <div class="mode-cards">
                <div class="mode-card unverified">
                  <div class="mode-header">
                    <span class="mode-radio">○</span>
                    <span class="mode-title">按需人工确认 (ConfirmPerOperation)</span>
                    <span class="mode-status unverified-badge">未验证 / 待加载</span>
                  </div>
                  <p class="mode-desc">
                    每步操作经由本地安全 Broker 逐条审查并在人工单次显式确认后调度执行。
                  </p>
                </div>

                <div class="mode-card unverified">
                  <div class="mode-header">
                    <span class="mode-radio">○</span>
                    <span class="mode-title">仅建议 (SuggestOnly)</span>
                    <span class="mode-status unverified-badge">未验证 / 待加载</span>
                  </div>
                  <p class="mode-desc">
                    所有 AI 生成的操作建议仅以字面量形式呈现在安全审查对话框中供人工核对。
                  </p>
                </div>

                <div class="mode-card unverified">
                  <div class="mode-header">
                    <span class="mode-radio">○</span>
                    <span class="mode-title">自动只读执行 (AutoExecuteReadOnly)</span>
                    <span class="mode-status unverified-badge">未验证 / 待加载</span>
                  </div>
                  <p class="mode-desc">
                    自动执行只读探测操作。
                  </p>
                </div>
              </div>

              <h3 class="subsection-title">当前策略能力白名单与执行边界 (未验证 / 不可用)</h3>
              <div class="capabilities-list">
                <div class="cap-item unverified">
                  <span class="cap-name">安全策略未验证 / 正在加载能力白名单...</span>
                </div>
              </div>
            {:else if policyLoadError || !policySummary}
              <div class="alert-box alert-error">
                <span class="badge badge-unverified">未验证 / 不可用</span>
                <p>
                  <strong>安全策略状态：未验证 / 安全策略不可用 (unverified/unavailable)。</strong>
                  {policyLoadError || '无法获取权威安全策略摘要，安全代理处于未连接或隔离状态。'}
                </p>
              </div>

              <div class="mode-cards">
                <div class="mode-card unverified">
                  <div class="mode-header">
                    <span class="mode-radio">○</span>
                    <span class="mode-title">按需人工确认 (ConfirmPerOperation)</span>
                    <span class="mode-status unverified-badge">未激活 (策略不可用)</span>
                  </div>
                  <p class="mode-desc">
                    每步操作经由本地安全 Broker 逐条审查并在人工单次显式确认后调度执行。
                  </p>
                </div>

                <div class="mode-card unverified">
                  <div class="mode-header">
                    <span class="mode-radio">○</span>
                    <span class="mode-title">仅建议 (SuggestOnly)</span>
                    <span class="mode-status unverified-badge">未激活 (策略不可用)</span>
                  </div>
                  <p class="mode-desc">
                    所有 AI 生成的操作建议仅以字面量形式呈现在安全审查对话框中供人工核对。
                  </p>
                </div>

                <div class="mode-card unverified">
                  <div class="mode-header">
                    <span class="mode-radio">○</span>
                    <span class="mode-title">自动只读执行 (AutoExecuteReadOnly)</span>
                    <span class="mode-status unverified-badge">未激活 (策略不可用)</span>
                  </div>
                  <p class="mode-desc">
                    自动执行只读探测操作。
                  </p>
                </div>
              </div>

              <h3 class="subsection-title">当前策略能力白名单与执行边界 (未验证 / 不可用)</h3>
              <div class="capabilities-list">
                <div class="cap-item unverified">
                  <span class="cap-name">安全策略加载失败，能力白名单不可用</span>
                </div>
              </div>
            {:else}
              <div class="alert-box">
                <span class="badge badge-enforced">强制生效</span>
                <p>
                  <strong>安全策略运行时：当前生效「{policySummary.mode === 'ConfirmPerOperation' ? '单次人工确认 (ConfirmPerOperation)' : policySummary.mode === 'SuggestOnly' ? '仅建议 (SuggestOnly)' : policySummary.mode === 'AutoExecuteReadOnly' ? '只读自动执行 (AutoExecuteReadOnly)' : policySummary.mode}」模式。</strong>
                  {policySummary.modeDescription}
                  {policySummary.requireHumanConfirmation ? '每次提议执行均强制要求人工显式确认。' : '无需人工确认。'}
                  提议有效期：{policySummary.maxProposalValiditySecs} 秒。
                  跨主机操作：{policySummary.allowCrossHostOperations ? '允许' : '禁止'}。
                  所有提议均须经过原生强类型能力校验、规范 SHA-256 摘要比对及会话代次锁定。
                </p>
              </div>

              <div class="mode-cards">
                <div class="mode-card" class:selected={policySummary.mode === 'ConfirmPerOperation'}>
                  <div class="mode-header">
                    <span class="mode-radio">{policySummary.mode === 'ConfirmPerOperation' ? '●' : '○'}</span>
                    <span class="mode-title">按需人工确认 (ConfirmPerOperation)</span>
                    {#if policySummary.mode === 'ConfirmPerOperation'}
                      <span class="mode-status active-badge">当前模式 (强制锁定)</span>
                    {:else}
                      <span class="mode-status locked-badge">非当前模式</span>
                    {/if}
                  </div>
                  <p class="mode-desc">
                    每步操作经由本地安全 Broker 逐条审查并在人工单次显式确认后调度执行。生产环境仅支持受限安全白名单操作（终止指定进程、重启容器）。
                  </p>
                </div>

                <div class="mode-card" class:selected={policySummary.mode === 'SuggestOnly'}>
                  <div class="mode-header">
                    <span class="mode-radio">{policySummary.mode === 'SuggestOnly' ? '●' : '○'}</span>
                    <span class="mode-title">仅建议 (SuggestOnly)</span>
                    {#if policySummary.mode === 'SuggestOnly'}
                      <span class="mode-status active-badge">当前模式 (强制锁定)</span>
                    {:else}
                      <span class="mode-status locked-badge">非执行备选模式</span>
                    {/if}
                  </div>
                  <p class="mode-desc">
                    所有 AI 生成的操作建议仅以字面量形式呈现在安全审查对话框中供人工核对；完全禁止向任何远程受控通道调度执行。
                  </p>
                </div>

                <div class="mode-card" class:selected={policySummary.mode === 'AutoExecuteReadOnly'}>
                  <div class="mode-header">
                    <span class="mode-radio">{policySummary.mode === 'AutoExecuteReadOnly' ? '●' : '○'}</span>
                    <span class="mode-title">自动只读执行 (AutoExecuteReadOnly)</span>
                    {#if policySummary.mode === 'AutoExecuteReadOnly'}
                      <span class="mode-status active-badge">当前模式</span>
                    {:else}
                      <span class="mode-status locked-badge">非执行备选模式</span>
                    {/if}
                  </div>
                  <p class="mode-desc">
                    自动执行只读探测操作（当前边界下禁止任何自动化远程触发）。
                  </p>
                </div>
              </div>

              <h3 class="subsection-title">当前策略能力白名单与执行边界 (修订版 #{policySummary.revision})</h3>
              <div class="capabilities-list" data-testid="capabilities-list">
                {#if policySummary.allowedCapabilities.length === 0}
                  <div class="cap-item">
                    <span class="cap-name">（当前策略无允许的能力）</span>
                  </div>
                {:else}
                  {#each policySummary.allowedCapabilities as cap}
                    {@const isProdExec = cap === 'process:terminate' || cap === 'docker:restart'}
                    <div class="cap-item allowed">
                      <span class="cap-name">{cap}</span>
                      <span class="cap-status">
                        {#if isProdExec}
                          生产可执行 (需单次人工确认，终止指定 PID 进程或重启容器，受控远程执行)
                        {:else}
                          仅供审查 (生产通道暂不支持自动执行)
                        {/if}
                      </span>
                    </div>
                  {/each}
                {/if}
              </div>
            {/if}
          </div>
        {:else if activeTab === 'providers'}
          <div class="provider-workspace">
            <aside class="provider-rail" aria-label="AI 服务商列表">
              <div class="provider-rail-head">
                <div>
                  <h3>服务商</h3>
                  <span>{providers.length} 个内置适配器</span>
                </div>
                <button class="btn-add-provider" onclick={openAddProvider} data-testid="btn-add-provider">＋</button>
              </div>
              <div class="provider-search">⌕ 搜索服务商</div>
              <div class="provider-list">
                {#each providers as provider (provider.id)}
                  <button
                    class="provider-card"
                    class:active={providerFormId === provider.id}
                    onclick={() => openEditProvider(provider)}
                  >
                    <span class="provider-avatar">{provider.name.slice(0, 1).toUpperCase()}</span>
                    <span class="provider-card-copy">
                      <strong>{provider.name}</strong>
                      <small>{provider.isDefault ? '默认 · ' : ''}{provider.status === 'ready' || provider.status === 'connected' ? '已连接' : '待配置'}</small>
                    </span>
                    <span class="provider-dot" class:ready={provider.status === 'ready' || provider.status === 'connected'}></span>
                  </button>
                {/each}
              </div>
              <p class="provider-boundary">为防止密钥外传，远程提供商仅允许官方权威域名；Ollama 仅允许本机回环地址。</p>
            </aside>

            <section class="provider-config-pane">
              <div class="provider-page-head">
                <div>
                  <h2>AI 服务</h2>
                  <p>连接你选择的模型，让 AI 参与当前远程工作流。</p>
                </div>
                <span class="security-chip">密钥留在原生保密仓</span>
              </div>

              <form onsubmit={handleSaveProvider} class="modal-form provider-config-form">
                <div class="provider-title-row">
                  <span class="provider-avatar large">{providerFormName.slice(0, 1).toUpperCase() || 'A'}</span>
                  <div>
                    <h3>{providerFormName || '选择服务商'}</h3>
                    <span>{providerFormProtocol}</span>
                  </div>
                  <span class="enabled-pill">已启用</span>
                </div>

                <div class="config-tabs"><span class="active">连接配置</span><span>模型参数</span><span>高级参数</span></div>

                {#if providerFormError}<div class="form-error">{providerFormError}</div>{/if}

                <div class="form-row">
                  <label for="p-type">服务商类型</label>
                  {#if isEditingExisting}
                    <input id="p-type" type="text" value={providerFormName} disabled class="input-disabled" />
                    <select class="visually-hidden" data-testid="select-provider-type" value={providerFormId || 'deepseek'} aria-hidden="true" tabindex="-1">
                      {#each AUTHORITATIVE_PROVIDERS as auth}<option value={auth.id}>{auth.name}</option>{/each}
                    </select>
                  {:else}
                    <select id="p-type" data-testid="select-provider-type" value={providerFormId || 'deepseek'} onchange={(e) => handleProviderSelectChange((e.target as HTMLSelectElement).value)}>
                      {#each AUTHORITATIVE_PROVIDERS as auth}<option value={auth.id}>{auth.name} ({auth.protocol})</option>{/each}
                    </select>
                  {/if}
                </div>

                <div class="form-row"><label for="p-name">配置名称</label><input id="p-name" type="text" bind:value={providerFormName} required /></div>
                <div class="form-row"><label for="p-proto">接口协议</label><input id="p-proto" type="text" value={providerFormProtocol} disabled class="input-disabled" /></div>
                <div class="form-row"><label for="p-url">API Base URL</label><input id="p-url" type="text" bind:value={providerFormUrl} required /></div>
                <div class="form-row">
                  <label for="p-key">API Key <small>{providerFormId === 'ollama' ? '本地模型无需密钥' : '留空保留现有密钥'}</small></label>
                  <input id="p-key" type="password" bind:value={providerFormKey} placeholder={providerFormId === 'ollama' ? '本地无需密钥' : '••••••••••••••••'} disabled={providerFormId === 'ollama'} />
                </div>

                <div class="model-params-grid">
                  <div class="form-row"><label for="p-model">默认模型</label><input id="p-model" type="text" bind:value={providerFormModel} required /></div>
                  <div class="form-row"><label for="p-timeout">请求超时（秒）</label><input id="p-timeout" type="number" min="5" max="300" bind:value={providerFormTimeout} /></div>
                </div>

                <label class="default-check"><input type="checkbox" bind:checked={providerFormDefault} /> 设为当前工作区默认服务商</label>

                {#if testResultMessage && testResultMessage.id === providerFormId}
                  <div class="test-banner" class:error={!testResultMessage.success}>{testResultMessage.text}</div>
                {/if}

                <div class="provider-form-actions">
                  {#if isEditingExisting && providerFormId}
                    <button type="button" class="action-link danger" onclick={() => handleDeleteProvider(providerFormId!)}>删除配置</button>
                  {/if}
                  <span></span>
                  <button type="button" class="action-link test-action" onclick={() => providerFormId && handleTestProvider(providerFormId)} disabled={!providerFormId || testingProviderId === providerFormId}>{testingProviderId === providerFormId ? '测试中…' : '测试连接'}</button>
                  <button type="submit" class="btn-save">保存配置</button>
                </div>
              </form>
            </section>

            <aside class="provider-policy-pane">
              <section class="policy-card">
                <h3>模型路由</h3>
                <span class="field-label">默认服务</span>
                <div class="readonly-control">{providers.find((provider) => provider.isDefault)?.name ?? '未配置'}</div>
                <p>故障备用与隐私任务路由将在确认真实可用的服务商后开放。</p>
              </section>
              <section class="policy-card">
                <h3>AI 执行权限</h3>
                <div class="permission-mode">{policySummary?.mode === 'ConfirmPerOperation' ? '确认后执行' : '仅建议'}</div>
                <div class="permission-row"><span>读取终端与日志</span><b class:enabled={policySummary?.allowedCapabilities.includes('service:inspect')}>{policySummary?.allowedCapabilities.includes('service:inspect') ? '允许' : '关闭'}</b></div>
                <div class="permission-row"><span>读取远程文件</span><b class:enabled={policySummary?.allowedCapabilities.includes('file:read')}>{policySummary?.allowedCapabilities.includes('file:read') ? '允许' : '关闭'}</b></div>
                <div class="permission-row"><span>执行命令前确认</span><b class="enabled">强制</b></div>
                <div class="permission-row"><span>自动执行</span><b>禁止</b></div>
              </section>
              <section class="policy-card">
                <h3>上下文与隐私</h3>
                <div class="permission-row"><span>发送前自动脱敏</span><b class:enabled={appSettings?.autoRedactContext}>{appSettings?.autoRedactContext ? '开启' : '关闭'}</b></div>
                <div class="permission-row"><span>上下文上限</span><b>{appSettings ? `${Math.round(appSettings.maxContextBytes / 1024)} KB` : '—'}</b></div>
                <p>密码、令牌、私钥与认证头在 Rust 边界内处理，不进入模型请求。</p>
              </section>
            </aside>
          </div>
        {:else if activeTab === 'preferences'}
          <div class="section-block">
            <h3 class="subsection-title">工作区偏好</h3>
            {#if appSettings}
              <div class="settings-grid">
                <div class="setting-item">
                  <label for="s-font">终端字体大小 (px)</label>
                  <input
                    id="s-font"
                    type="number"
                    min="10"
                    max="32"
                    bind:value={appSettings.terminalFontSize}
                  />
                </div>

                <div class="setting-item">
                  <label for="s-scroll">终端历史行数</label>
                  <input
                    id="s-scroll"
                    type="number"
                    min="100"
                    max="50000"
                    bind:value={appSettings.terminalScrollbackLines}
                  />
                </div>

                <div class="setting-item">
                  <label for="s-context-limit">最大上下文预算 (字节)</label>
                  <input
                    id="s-context-limit"
                    type="number"
                    min="1024"
                    max="131072"
                    bind:value={appSettings.maxContextBytes}
                  />
                </div>
              </div>

              <div class="actions-bar">
                <button class="btn-save-pref" onclick={handleSaveAppSettings}>保存偏好设置</button>
              </div>
            {/if}

            <h3 class="subsection-title" style="margin-top: 20px;">上下文敏感脱敏沙盒验证</h3>
            <p class="section-intro">
              验证输入文本中的密码、API 密钥、私钥和认证标头是否能被 Rust 原生脱敏引擎自动擦除。
            </p>

            <div class="redaction-sandbox">
              <textarea
                class="redaction-input"
                bind:value={testRedactionInput}
                rows="4"
                aria-label="脱敏测试输入框"
              ></textarea>
              <button class="btn-run-redact" onclick={handleRunRedactionTest}>运行脱敏校验</button>

              {#if testRedactionResult}
                <div class="redaction-output">
                  <span class="output-label">脱敏结果 (已处理 {testRedactionResult.redactionCount} 处敏感匹配):</span>
                  <pre><code>{testRedactionResult.cleanText}</code></pre>
                  <div class="pattern-badges">
                    {#each testRedactionResult.redactedPatternTypes as pat}
                      <span class="pattern-badge">{pat}</span>
                    {/each}
                  </div>
                </div>
              {/if}
            </div>
          </div>
        {:else}
          <div class="section-block">
            <div class="section-header-row">
              <div>
                <h3 class="subsection-title">防篡改追加式审计哈希链</h3>
                <p class="section-intro">
                  每个审计记录通过 SHA-256 紧密链接至前置事件哈希，检测任何本地日志篡改或重排序。
                </p>
              </div>
              <button class="btn-verify-audit" onclick={handleVerifyAudit} data-testid="btn-verify-audit">
                验证审计链完整性
              </button>
            </div>

            {#if auditVerifyResult}
              <div class="audit-status-badge" class:valid={auditVerifyResult.isValid} class:invalid={!auditVerifyResult.isValid}>
                {#if auditVerifyResult.isValid}
                  <span>✔ 审计链校验通过：共 {auditVerifyResult.totalEvents} 条事件链接完整，无中间篡改</span>
                {:else}
                  <span>✖ 审计链损坏：{auditVerifyResult.errorMessage}</span>
                {/if}
              </div>
            {/if}

            <div class="audit-table-wrap">
              <table class="audit-table">
                <thead>
                  <tr>
                    <th>序号</th>
                    <th>时间戳</th>
                    <th>事件类型</th>
                    <th>目标主机</th>
                    <th>判定结果</th>
                    <th>前置哈希</th>
                    <th>当前哈希</th>
                  </tr>
                </thead>
                <tbody>
                  {#each auditEvents as ev (ev.sequence)}
                    <tr>
                      <td class="col-mono">#{ev.sequence}</td>
                      <td class="col-mono">{new Date(ev.timestampUtc * 1000).toLocaleTimeString()}</td>
                      <td><span class="event-pill">{ev.eventType}</span></td>
                      <td class="col-mono">{ev.hostId}</td>
                      <td>
                        <span class="decision-pill" class:allowed={ev.decision === 'ALLOWED' || ev.decision === 'SIMULATED_DEMO_ONLY'}>
                          {ev.decision}
                        </span>
                      </td>
                      <td class="col-mono col-hash" title={ev.previousEventHash}>
                        {ev.previousEventHash.slice(0, 10)}...
                      </td>
                      <td class="col-mono col-hash" title={ev.eventHash}>
                        {ev.eventHash.slice(0, 10)}...
                      </td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          </div>
        {/if}
      </div>

      <footer class="modal-footer">
        <button class="btn-close" onclick={onClose} data-testid="btn-close-settings">关闭</button>
      </footer>
    </div>
  </div>
{/if}

<style>
  .modal-overlay {
    position: fixed;
    top: 0;
    left: 0;
    width: 100vw;
    height: 100vh;
    background: rgba(0, 0, 0, 0.75);
    backdrop-filter: blur(2px);
    display: flex;
    align-items: center;
    justify-content: center;
    z-index: 1100;
  }

  .modal-backdrop {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    background: transparent;
    border: none;
  }

  .modal-container {
    position: relative;
    z-index: 1;
    width: 740px;
    max-width: 95vw;
    max-height: 85vh;
    background: var(--bg-surface);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-xl);
    box-shadow: 0 25px 50px rgba(0, 0, 0, 0.6);
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .modal-header {
    height: 48px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 16px;
    border-bottom: 1px solid var(--border-subtle);
    background: var(--bg-panel);
  }

  .header-left {
    display: flex;
    align-items: center;
    gap: 8px;
    color: var(--text-primary);
  }

  h2 {
    font-size: 14px;
    font-weight: 600;
  }

  .close-btn {
    width: 28px;
    height: 28px;
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--text-muted);
    border-radius: var(--radius-sm);
  }

  .close-btn:hover {
    background: var(--bg-surface-hover);
    color: var(--text-primary);
  }

  .modal-tabs {
    display: flex;
    gap: 4px;
    padding: 8px 16px 0;
    background: var(--bg-sidebar);
    border-bottom: 1px solid var(--border-subtle);
  }

  .tab-btn {
    padding: 6px 14px;
    font-size: 12px;
    color: var(--text-secondary);
    border-bottom: 2px solid transparent;
  }

  .tab-btn:hover {
    color: var(--text-primary);
  }

  .tab-btn.active {
    color: var(--accent-teal);
    border-bottom-color: var(--accent-teal);
    font-weight: 600;
  }

  .modal-body {
    padding: 16px;
    overflow-y: auto;
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 16px;
  }

  .section-intro {
    font-size: 12px;
    color: var(--text-muted);
    margin-bottom: 8px;
    line-height: 1.4;
  }

  .section-header-row {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 16px;
    margin-bottom: 10px;
  }

  .btn-add-provider {
    padding: 4px 12px;
    background: var(--accent-teal);
    color: #000;
    font-weight: 600;
    font-size: 11px;
    border-radius: var(--radius-sm);
    white-space: nowrap;
  }

  .alert-box {
    background: rgba(239, 68, 68, 0.08);
    border: 1px solid rgba(239, 68, 68, 0.25);
    border-radius: var(--radius-md);
    padding: 10px 12px;
    display: flex;
    align-items: flex-start;
    gap: 10px;
    font-size: 12px;
    color: #e2e8f0;
    line-height: 1.5;
    margin-bottom: 12px;
  }

  .badge {
    padding: 1px 6px;
    border-radius: var(--radius-sm);
    font-size: 10px;
    font-weight: 700;
    white-space: nowrap;
    margin-top: 1px;
  }

  .badge-enforced {
    background: var(--status-red);
    color: #fff;
  }

  .badge-unverified {
    background: rgba(234, 179, 8, 0.2);
    color: #facc15;
    border: 1px solid rgba(234, 179, 8, 0.4);
  }

  .mode-cards {
    display: flex;
    flex-direction: column;
    gap: 8px;
    margin-bottom: 16px;
  }

  .mode-card {
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    padding: 10px 12px;
    background: var(--bg-panel);
  }

  .mode-card.selected {
    border-color: var(--accent-teal);
    background: rgba(16, 185, 129, 0.06);
  }


  .mode-header {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-bottom: 4px;
  }

  .mode-radio {
    color: var(--accent-teal);
    font-size: 12px;
  }

  .mode-title {
    font-size: 13px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .mode-status {
    font-size: 10px;
    padding: 1px 6px;
    border-radius: var(--radius-sm);
    margin-left: auto;
  }

  .active-badge {
    background: rgba(16, 185, 129, 0.2);
    color: var(--accent-teal);
    border: 1px solid rgba(16, 185, 129, 0.4);
  }

  .locked-badge {
    background: rgba(239, 68, 68, 0.15);
    color: var(--status-red);
    border: 1px solid rgba(239, 68, 68, 0.3);
  }

  .mode-desc {
    font-size: 11px;
    color: var(--text-muted);
    line-height: 1.4;
    padding-left: 18px;
  }

  .subsection-title {
    font-size: 12px;
    font-weight: 600;
    color: var(--text-secondary);
    margin-bottom: 8px;
  }

  .capabilities-list {
    display: flex;
    flex-direction: column;
    gap: 4px;
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    padding: 8px;
  }

  .cap-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 11px;
    padding: 4px 6px;
    border-radius: var(--radius-sm);
  }

  .cap-name {
    font-family: var(--font-mono);
    font-weight: 500;
  }

  .cap-item.allowed .cap-name {
    color: var(--accent-teal);
  }


  .cap-status {
    color: var(--text-muted);
  }

  .audit-table-wrap {
    overflow-x: auto;
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
  }

  .audit-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 11px;
  }

  .audit-table th {
    text-align: left;
    padding: 6px 10px;
    background: var(--bg-panel);
    border-bottom: 1px solid var(--border-subtle);
    color: var(--text-muted);
  }

  .audit-table td {
    padding: 6px 10px;
    border-bottom: 1px solid rgba(255, 255, 255, 0.02);
  }

  .action-link {
    font-size: 10px;
    color: var(--accent-teal);
    background: none;
    border: none;
    cursor: pointer;
    padding: 0;
  }

  .action-link.danger {
    color: var(--status-red);
  }

  .test-banner {
    padding: 6px 10px;
    font-size: 11px;
    border-radius: var(--radius-sm);
    background: rgba(16, 185, 129, 0.1);
    color: var(--accent-teal);
  }

  .test-banner.error {
    background: rgba(245, 158, 11, 0.1);
    color: var(--status-amber);
  }

  .settings-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 12px;
  }

  .setting-item {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .setting-item label {
    font-size: 11px;
    color: var(--text-secondary);
  }

  .setting-item input {
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    padding: 4px 8px;
    color: var(--text-primary);
    border-radius: var(--radius-sm);
    font-size: 12px;
  }

  .btn-save-pref {
    margin-top: 10px;
    padding: 4px 12px;
    background: var(--accent-teal);
    color: #000;
    font-size: 11px;
    font-weight: 600;
    border-radius: var(--radius-sm);
  }

  .redaction-sandbox {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .redaction-input {
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    padding: 8px;
    color: var(--text-primary);
    font-family: var(--font-mono);
    font-size: 11px;
    resize: vertical;
  }

  .btn-run-redact {
    align-self: flex-start;
    padding: 4px 12px;
    background: var(--accent-purple);
    color: #fff;
    font-size: 11px;
    border-radius: var(--radius-sm);
  }

  .redaction-output {
    background: #090d13;
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    padding: 8px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .output-label {
    font-size: 10px;
    color: var(--text-muted);
  }

  .redaction-output pre {
    font-family: var(--font-mono);
    font-size: 11px;
    color: var(--accent-teal);
    margin: 0;
    white-space: pre-wrap;
  }

  .pattern-badges {
    display: flex;
    gap: 4px;
    flex-wrap: wrap;
  }

  .pattern-badge {
    font-size: 9px;
    padding: 1px 5px;
    background: rgba(239, 68, 68, 0.2);
    color: var(--status-red);
    border-radius: 2px;
  }

  .btn-verify-audit {
    padding: 4px 12px;
    background: var(--accent-teal);
    color: #000;
    font-weight: 600;
    font-size: 11px;
    border-radius: var(--radius-sm);
  }

  .audit-status-badge {
    padding: 8px 12px;
    border-radius: var(--radius-sm);
    font-size: 12px;
    margin-bottom: 10px;
  }

  .audit-status-badge.valid {
    background: rgba(16, 185, 129, 0.15);
    border: 1px solid rgba(16, 185, 129, 0.3);
    color: var(--accent-teal);
  }

  .audit-status-badge.invalid {
    background: rgba(239, 68, 68, 0.15);
    border: 1px solid rgba(239, 68, 68, 0.3);
    color: var(--status-red);
  }

  .col-mono {
    font-family: var(--font-mono);
    color: var(--text-secondary);
  }

  .col-hash {
    color: var(--text-muted);
  }

  .event-pill {
    font-size: 9px;
    padding: 1px 4px;
    background: var(--bg-surface-elevated);
    border-radius: 2px;
    color: var(--text-primary);
  }

  .decision-pill {
    font-size: 9px;
    padding: 1px 4px;
    border-radius: 2px;
    color: var(--status-red);
  }

  .decision-pill.allowed {
    color: var(--accent-teal);
  }

  .modal-form {
    padding: 16px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .form-row {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .modal-footer {
    height: 48px;
    display: flex;
    align-items: center;
    justify-content: flex-end;
    padding: 0 16px;
    border-top: 1px solid var(--border-subtle);
    background: var(--bg-panel);
  }

  .btn-close {
    padding: 6px 14px;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    color: var(--text-primary);
    font-size: 12px;
  }

  .input-disabled {
    opacity: 0.6;
    cursor: not-allowed;
    background: var(--bg-surface-elevated);
  }

  /* Settings workspace aligned with the approved settings prototype. */
  .modal-container {
    width: min(1500px, 96vw);
    height: min(900px, 92vh);
    max-width: 96vw;
    max-height: 92vh;
    display: grid;
    grid-template-columns: 190px minmax(0, 1fr);
    grid-template-rows: 48px minmax(0, 1fr);
    border-radius: var(--radius-lg);
  }

  .modal-header {
    grid-column: 1 / -1;
    grid-row: 1;
    height: 48px;
  }

  .modal-tabs {
    grid-column: 1;
    grid-row: 2;
    min-height: 0;
    padding: 14px 10px;
    flex-direction: column;
    align-items: stretch;
    gap: 3px;
    border-right: 1px solid var(--border-subtle);
    border-bottom: 0;
    overflow-y: auto;
  }

  .nav-section-title {
    padding: 14px 9px 5px;
    color: var(--text-muted);
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.08em;
  }

  .nav-section-title:first-child {
    padding-top: 2px;
  }

  .tab-btn {
    width: 100%;
    padding: 8px 10px;
    border: 0;
    border-radius: var(--radius-md);
    text-align: left;
    font-size: 12px;
  }

  .tab-btn.active {
    color: #06120f;
    background: var(--accent-teal);
    border-bottom-color: transparent;
  }

  .modal-body {
    grid-column: 2;
    grid-row: 2;
    min-width: 0;
    min-height: 0;
    padding: 18px;
    overflow: auto;
  }

  .modal-body:has(.provider-workspace) {
    padding: 0;
    overflow: hidden;
  }

  .modal-footer {
    display: none;
  }

  .provider-workspace {
    height: 100%;
    display: grid;
    grid-template-columns: 210px minmax(420px, 1fr) 285px;
    min-width: 0;
    background: var(--bg-app);
  }

  .provider-rail,
  .provider-policy-pane {
    min-width: 0;
    padding: 16px 12px;
    background: var(--bg-sidebar);
    overflow-y: auto;
  }

  .provider-rail {
    border-right: 1px solid var(--border-subtle);
  }

  .provider-policy-pane {
    border-left: 1px solid var(--border-subtle);
  }

  .provider-rail-head,
  .provider-page-head,
  .provider-title-row,
  .provider-form-actions {
    display: flex;
    align-items: center;
  }

  .provider-rail-head,
  .provider-page-head,
  .provider-form-actions {
    justify-content: space-between;
  }

  .provider-rail-head h3,
  .provider-page-head h2,
  .provider-title-row h3,
  .policy-card h3 {
    margin: 0;
    color: var(--text-primary);
  }

  .provider-rail-head h3,
  .provider-title-row h3,
  .policy-card h3 {
    font-size: 13px;
  }

  .provider-rail-head span,
  .provider-title-row span,
  .provider-page-head p,
  .policy-card p {
    color: var(--text-muted);
    font-size: 10px;
  }

  .provider-search {
    margin: 12px 0 10px;
    padding: 7px 9px;
    color: var(--text-muted);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    font-size: 11px;
  }

  .provider-list {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }

  .provider-card {
    width: 100%;
    display: grid;
    grid-template-columns: 34px 1fr 8px;
    align-items: center;
    gap: 8px;
    padding: 8px;
    border: 1px solid transparent;
    border-radius: var(--radius-md);
    text-align: left;
    color: var(--text-secondary);
  }

  .provider-card:hover {
    background: var(--bg-surface-hover);
  }

  .provider-card.active {
    color: var(--text-primary);
    background: rgba(139, 92, 246, 0.12);
    border-color: rgba(139, 92, 246, 0.6);
  }

  .provider-avatar {
    width: 32px;
    height: 32px;
    border-radius: 50%;
    display: grid;
    place-items: center;
    color: #fff;
    background: linear-gradient(145deg, #475569, #1e293b);
    font-weight: 700;
  }

  .provider-avatar.large {
    width: 40px;
    height: 40px;
    border-radius: 11px;
    background: linear-gradient(145deg, #8b5cf6, #6d28d9);
  }

  .provider-card-copy {
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .provider-card-copy strong,
  .provider-card-copy small {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .provider-card-copy strong {
    font-size: 11px;
  }

  .provider-card-copy small {
    color: var(--text-muted);
    font-size: 9px;
  }

  .provider-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: #64748b;
  }

  .provider-dot.ready {
    background: var(--accent-teal);
    box-shadow: 0 0 6px rgba(45, 212, 191, 0.55);
  }

  .provider-boundary {
    margin: 14px 2px 0;
    padding-top: 12px;
    border-top: 1px solid var(--border-subtle);
    color: var(--text-muted);
    font-size: 9px;
    line-height: 1.5;
  }

  .provider-config-pane {
    min-width: 0;
    padding: 16px 24px;
    overflow-y: auto;
  }

  .provider-page-head {
    padding-bottom: 14px;
    border-bottom: 1px solid var(--border-subtle);
  }

  .provider-page-head h2 {
    font-size: 19px;
  }

  .provider-page-head p {
    margin: 4px 0 0;
  }

  .security-chip,
  .enabled-pill {
    padding: 3px 8px;
    border: 1px solid rgba(45, 212, 191, 0.35);
    border-radius: 999px;
    color: var(--accent-teal);
    background: rgba(45, 212, 191, 0.07);
    font-size: 9px;
  }

  .provider-config-form {
    padding: 16px 0 0;
    gap: 11px;
  }

  .provider-title-row {
    gap: 11px;
  }

  .provider-title-row .enabled-pill {
    margin-left: auto;
  }

  .config-tabs {
    display: flex;
    gap: 26px;
    border-bottom: 1px solid var(--border-subtle);
  }

  .config-tabs span {
    padding: 8px 0;
    color: var(--text-muted);
    font-size: 11px;
  }

  .config-tabs span.active {
    color: var(--accent-teal);
    border-bottom: 2px solid var(--accent-teal);
  }

  .provider-config-form .form-row input,
  .provider-config-form .form-row select,
  .readonly-control {
    width: 100%;
    min-height: 33px;
    padding: 6px 9px;
    color: var(--text-primary);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    font-size: 11px;
  }

  .provider-config-form .form-row label,
  .policy-card .field-label {
    color: var(--text-secondary);
    font-size: 10px;
  }

  .provider-config-form .form-row label small {
    margin-left: 4px;
    color: var(--text-muted);
  }

  .model-params-grid {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 150px;
    gap: 12px;
  }

  .default-check {
    color: var(--text-secondary);
    font-size: 10px;
  }

  .provider-form-actions {
    display: grid;
    grid-template-columns: auto 1fr auto auto;
    gap: 10px;
    padding-top: 12px;
    border-top: 1px solid var(--border-subtle);
  }

  .test-action {
    padding: 6px 10px;
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-md);
  }

  .provider-form-actions .btn-save {
    padding: 7px 13px;
  }

  .policy-card {
    margin-bottom: 10px;
    padding: 12px;
    background: var(--bg-panel);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-lg);
  }

  .policy-card h3 {
    margin-bottom: 10px;
  }

  .policy-card p {
    margin: 8px 0 0;
    line-height: 1.5;
  }

  .readonly-control,
  .permission-mode {
    margin-top: 5px;
  }

  .permission-mode {
    padding: 7px;
    color: var(--accent-teal);
    border: 1px solid rgba(45, 212, 191, 0.35);
    border-radius: var(--radius-md);
    text-align: center;
    font-size: 10px;
  }

  .permission-row {
    display: flex;
    justify-content: space-between;
    gap: 10px;
    padding: 8px 0;
    border-bottom: 1px solid rgba(255, 255, 255, 0.04);
    color: var(--text-secondary);
    font-size: 10px;
  }

  .permission-row b {
    color: var(--text-muted);
    font-weight: 500;
  }

  .permission-row b.enabled {
    color: var(--accent-teal);
  }

  .visually-hidden {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip: rect(0 0 0 0);
  }

  @media (max-width: 1120px) {
    .provider-workspace {
      grid-template-columns: 180px minmax(380px, 1fr);
    }

    .provider-policy-pane {
      display: none;
    }
  }
</style>
