<script lang="ts">
  import { onMount, onDestroy, untrack } from 'svelte';
  import {
    getSecurityPolicySummary,
    listAiProviders,
    saveAiProvider,
    deleteAiProvider,
    testAiProvider,
    fetchAiProviderModels,
    listKnownHosts,
    removeKnownHost,
    listRdpCertificates,
    removeRdpCertificate,
    exportConfiguration,
    importConfiguration,
    type KnownHostEntry,
    type ImportMode,
    type ImportOutcome,
    getAppSettings,
    saveAppSettings,
    getAuditEvents,
    verifyAuditLog,
    type AuditVerification,
    previewContextRedaction,
  } from '../services/tauriClient';
  import type { SecurityPolicySummary, RedactionResult } from '../types/security';
  import type { AiProviderConfig, AppSettings, AuditEventItem, ProviderStatus, RdpCertificateEntry } from '../types/workspace';
  import type { AiConfigMutationEvent } from '../services/aiConfigSync';
  import LocalDataStatusPanel from './LocalDataStatusPanel.svelte';

  interface Props {
    isOpen: boolean;
    onClose: () => void;
    onAiConfigMutated?: (mutation: AiConfigMutationEvent) => void;
    onSettingsSaved?: (settings: AppSettings) => void;
    isIsolatedTrial?: boolean;
    memoryOnlyCredentials?: boolean;
    profileLoadError?: string | null;
    isLoadingRuntimeProfile?: boolean;
  }

  let {
    isOpen,
    onClose,
    onAiConfigMutated,
    onSettingsSaved,
    isIsolatedTrial = false,
    memoryOnlyCredentials = false,
    profileLoadError = null,
    isLoadingRuntimeProfile = false,
  }: Props = $props();

  let isDestroyed = false;
  onDestroy(() => {
    isDestroyed = true;
  });

  let mutationRevision = 0;
  let settingsReadRevision = 0;
  let activeSaveTransactionId = 0;
  let committedSettingsVersion = 0;
  let isSavingPreferences = $state(false);

  const PREFERENCE_FIELDS = ['terminalFontSize', 'terminalScrollbackLines', 'maxContextBytes'] as const;
  type PreferenceField = (typeof PREFERENCE_FIELDS)[number];

  const preferenceIntentRevs: Record<PreferenceField, number> = {
    terminalFontSize: 0,
    terminalScrollbackLines: 0,
    maxContextBytes: 0,
  };

  function recordPreferenceFieldIntent(field: PreferenceField) {
    preferenceIntentRevs[field] = (preferenceIntentRevs[field] ?? 0) + 1;
  }

  function trackPreferenceInput(node: HTMLInputElement, field: PreferenceField) {
    const handler = () => recordPreferenceFieldIntent(field);
    node.addEventListener('input', handler);
    node.addEventListener('change', handler);
    return {
      destroy() {
        node.removeEventListener('input', handler);
        node.removeEventListener('change', handler);
      },
    };
  }

  function arbitratePreferenceRead(
    fetched: AppSettings,
    baseline: AppSettings | null,
    startIntentRevs: Record<PreferenceField, number> | null
  ) {
    if (!appSettings) {
      appSettings = fetched;
      return;
    }

    const merged: AppSettings = { ...fetched };

    for (const field of PREFERENCE_FIELDS) {
      const hasIntent = startIntentRevs
        ? (preferenceIntentRevs[field] ?? 0) > (startIntentRevs[field] ?? 0)
        : false;
      const hasValueChanged = baseline ? appSettings[field] !== baseline[field] : false;
      const isDirty = hasIntent || hasValueChanged;

      if (isDirty) {
        merged[field] = appSettings[field];
      } else {
        merged[field] = fetched[field];
      }
    }

    appSettings = merged;
  }
  let activeTab = $state<'security' | 'providers' | 'preferences' | 'audit'>('providers');
  let policySummary = $state<SecurityPolicySummary | null>(null);
  let isPolicyLoading = $state(true);
  let policyLoadError = $state<string | null>(null);
  let providers = $state<AiProviderConfig[]>([]);
  let appSettings = $state<AppSettings | null>(null);
  let preferencesSaveError = $state<string | null>(null);
  let auditEvents = $state<AuditEventItem[]>([]);
  let auditVerifyResult = $state<AuditVerification | null>(null);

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
  let providerFormId = $state<string | null>(null);
  let providerFormName = $state('');
  let providerFormProtocol = $state('DeepSeek 官方');
  let providerFormUrl = $state('https://api.deepseek.com');
  let providerFormModel = $state('deepseek-chat');
  let providerFormKey = $state('');
  let providerFormTimeout = $state(30);
  // Generation parameters. The bounds below mirror the Rust validation; the native
  // side is still the authority, so a value edited past the bounds is rejected on
  // save rather than silently clamped.
  let providerFormTemperature = $state(0.3);
  let providerFormMaxTokens = $state(2048);
  let providerFormStream = $state(true);
  let providerFormMaxRetries = $state(0);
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
      untrack(() => {
        void loadAllData();
      });
    }
  });

  async function loadAllData() {
    isPolicyLoading = true;
    policyLoadError = null;
    const fetchRevision = ++settingsReadRevision;
    const versionAtReadStart = committedSettingsVersion;
    const baselineAtReadStart = appSettings ? { ...appSettings } : null;
    const intentRevsAtReadStart = { ...preferenceIntentRevs };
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
      const fetchedSettings = await getAppSettings();
      auditEvents = await getAuditEvents();
      if (isDestroyed || !isOpen || fetchRevision !== settingsReadRevision) return;

      // Stale read check: older read completion cannot overwrite newer accepted settings or in-flight save drafts
      if (!isSavingPreferences && committedSettingsVersion <= versionAtReadStart) {
        arbitratePreferenceRead(fetchedSettings, baselineAtReadStart, intentRevsAtReadStart);
      }

      const selected = providers.find((provider) => provider.isDefault) ?? providers[0];
      if (selected && !isEditingProvider) openEditProvider(selected);
    } catch {
      // Fallbacks
    }
  }

  /**
   * Switches which provider the detail form edits.
   *
   * The workspace ships a fixed set of eight authoritative providers, so there is no
   * "add" flow: selecting a provider means loading the configuration that already
   * exists for it. The provider list is the source of truth; the authoritative
   * defaults are only a fallback for a provider the backend has not returned.
   */
  function handleProviderSelectChange(newId: string) {
    const existing = providers.find((p) => p.id === newId);
    if (existing) {
      openEditProvider(existing);
      return;
    }
    const def = AUTHORITATIVE_PROVIDERS.find((p) => p.id === newId);
    if (!def) return;
    providerFormId = def.id;
    providerFormName = def.name;
    providerFormProtocol = def.protocol;
    providerFormUrl = def.baseUrl;
    providerFormModel = def.defaultModel;
    providerFormKey = '';
    providerFormError = null;
    isEditingProvider = true;
  }

  function openEditProvider(p: AiProviderConfig) {
    providerFormId = p.id;
    providerFormName = p.name;
    providerFormProtocol = p.protocol;
    providerFormUrl = p.baseUrl;
    providerFormModel = p.model ?? 'deepseek-chat';
    providerFormKey = ''; // Keep secret field empty unless updating
    providerFormTimeout = p.timeoutSecs ?? 30;
    providerFormTemperature = p.generation?.temperature ?? 0.3;
    providerFormMaxTokens = p.generation?.maxTokens ?? 2048;
    providerFormStream = p.generation?.stream ?? true;
    providerFormMaxRetries = p.generation?.maxRetries ?? 0;
    providerFormDefault = p.isDefault;
    providerFormError = null;
    isEditingProvider = true;
  }

  /**
   * The provider the detail form currently describes.
   *
   * Used to show its real status in the header instead of a fixed "已启用" label.
   */
  const activeProviderConfig = $derived(
    providers.find((p) => p.id === providerFormId) ?? null
  );

  function getKeyFieldHint(): string {
    if (providerFormId === 'ollama') {
      return '本地模型无需密钥';
    }
    if (isIsolatedTrial || memoryOnlyCredentials) {
      if (activeProviderConfig?.hasApiKey === true) {
        return '试验模式：仅内存保存，留空保留现有密钥';
      }
      return '试验模式：仅内存保存，退出即失效';
    }
    if (isLoadingRuntimeProfile) {
      return '正在检测存储状态...';
    }
    if (profileLoadError) {
      return '密钥存储状态未经验证';
    }
    if (activeProviderConfig?.hasApiKey === true) {
      return '留空保留现有密钥';
    }
    if (activeProviderConfig?.hasApiKey === false) {
      return '未配置密钥';
    }
    return '密钥状态未知';
  }

  function getKeyFieldPlaceholder(): string {
    if (providerFormId === 'ollama') {
      return '本地无需密钥';
    }
    if (isIsolatedTrial || memoryOnlyCredentials) {
      if (activeProviderConfig?.hasApiKey === true) {
        return '••••••••••••••••';
      }
      return '输入 API Key (退出即销毁)';
    }
    if (isLoadingRuntimeProfile || profileLoadError) {
      return '输入 API Key';
    }
    if (activeProviderConfig?.hasApiKey === true) {
      return '••••••••••••••••';
    }
    return '输入 API Key';
  }

  /**
   * Human-readable label for each provider status.
   *
   * Every status gets its own wording. In particular `ready` ("configured, not yet
   * tested") and `connected` ("a test passed") must never render as the same text:
   * collapsing them is what let an untested provider look connected.
   */
  function providerStatusLabel(status: ProviderStatus | undefined): string {
    switch (status) {
      case 'connected':
        return '连接测试通过';
      case 'ready':
        return '已配置 · 未测试';
      case 'testing':
        return '正在测试…';
      case 'error':
        return '测试失败';
      case 'unconfigured':
        return '未配置';
      case 'pending':
        return '待确认';
      default:
        return '未配置';
    }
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

    const savedProviderId = id;
    const isCredentialUpdated = authDef.requiresKey ? Boolean(providerFormKey.trim()) : false;

    try {
      await saveAiProvider(
        {
          id: savedProviderId,
          name,
          protocol: authDef.protocol,
          baseUrl: url,
          model,
          timeoutSecs: Number(providerFormTimeout),
          isDefault: providerFormDefault,
          generation: {
            temperature: Number(providerFormTemperature),
            maxTokens: Number(providerFormMaxTokens),
            stream: providerFormStream,
            maxRetries: Number(providerFormMaxRetries),
          },
        },
        authDef.requiresKey ? (providerFormKey.trim() || undefined) : undefined
      );
    } catch (err) {
      providerFormError = err instanceof Error ? err.message : String(err);
      return;
    }

    // Safe notification: emitted strictly after successful persistence; never contains credentials
    onAiConfigMutated?.({
      type: 'provider_saved',
      revision: ++mutationRevision,
      providerId: savedProviderId,
      credentialUpdated: isCredentialUpdated,
    });

    const baselineBeforeRefresh = appSettings ? { ...appSettings } : null;
    const intentRevsBeforeRefresh = { ...preferenceIntentRevs };
    try {
      providers = await listAiProviders();
      const refreshedSettings = await getAppSettings();
      if (!isDestroyed) {
        if (isSavingPreferences) {
          appSettings = {
            ...refreshedSettings,
            terminalFontSize: appSettings?.terminalFontSize ?? refreshedSettings.terminalFontSize,
            terminalScrollbackLines: appSettings?.terminalScrollbackLines ?? refreshedSettings.terminalScrollbackLines,
            maxContextBytes: appSettings?.maxContextBytes ?? refreshedSettings.maxContextBytes,
          };
        } else {
          arbitratePreferenceRead(refreshedSettings, baselineBeforeRefresh, intentRevsBeforeRefresh);
        }
      }
      const updated = providers.find((p) => p.id === savedProviderId);
      if (updated) {
        providerFormDefault = updated.isDefault;
      }
      isEditingProvider = true;
    } catch (err) {
      const readMsg = err instanceof Error ? err.message : String(err);
      providerFormError = `配置已成功保存，但刷新设置列表失败：${readMsg}`;
    }
  }

  async function handleDeleteProvider(id: string) {
    if (confirm('确定要删除该 AI 提供商配置吗？')) {
      providerFormError = null;
      const targetId = id;
      let deleted = false;
      try {
        deleted = await deleteAiProvider(targetId);
      } catch (err) {
        providerFormError = err instanceof Error ? err.message : String(err);
        return;
      }

      if (!deleted) {
        providerFormError = '未找到该 AI 提供商配置或未执行删除，请刷新列表重试';
        return;
      }

      onAiConfigMutated?.({
        type: 'provider_deleted',
        revision: ++mutationRevision,
        providerId: targetId,
      });

      const baselineBeforeRefresh = appSettings ? { ...appSettings } : null;
      const intentRevsBeforeRefresh = { ...preferenceIntentRevs };
      try {
        providers = await listAiProviders();
        const refreshedSettings = await getAppSettings();
        if (!isDestroyed) {
          if (isSavingPreferences) {
            appSettings = {
              ...refreshedSettings,
              terminalFontSize: appSettings?.terminalFontSize ?? refreshedSettings.terminalFontSize,
              terminalScrollbackLines: appSettings?.terminalScrollbackLines ?? refreshedSettings.terminalScrollbackLines,
              maxContextBytes: appSettings?.maxContextBytes ?? refreshedSettings.maxContextBytes,
            };
          } else {
            arbitratePreferenceRead(refreshedSettings, baselineBeforeRefresh, intentRevsBeforeRefresh);
          }
        }
        if (providerFormId === targetId) {
          const next = providers.find((p) => p.isDefault) ?? providers[0];
          if (next) {
            openEditProvider(next);
          } else {
            isEditingProvider = false;
            providerFormId = null;
          }
        }
      } catch (err) {
        const readMsg = err instanceof Error ? err.message : String(err);
        providerFormError = `提供商已成功删除，但刷新列表失败：${readMsg}`;
      }
    }
  }

  /** Model ids pulled from the provider, if the user asked for them. */
  let availableModels = $state<string[]>([]);
  let fetchingModelsForId = $state<string | null>(null);
  let modelFetchError = $state<string | null>(null);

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
      // The native side persists the verdict (Connected / Error). Re-read it so the
      // list shows the same status as the detail, and so a failed test is still
      // visible the next time settings is opened.
      try {
        providers = await listAiProviders();
      } catch {
        // A failed refresh must not hide the banner that was just shown.
      }
    }
  }

  /**
   * Pulls the provider's model list from the native side.
   *
   * The list comes from the provider itself, so it reflects what that account can
   * actually use. On failure the panel shows why rather than leaving the previous
   * list in place as if it were still current.
   */
  async function handleFetchModels(id: string) {
    fetchingModelsForId = id;
    modelFetchError = null;
    try {
      const models = await fetchAiProviderModels(id);
      availableModels = models;
      if (models.length === 0) {
        modelFetchError = '提供商返回了空的模型列表。';
      }
    } catch (err) {
      availableModels = [];
      modelFetchError = err instanceof Error ? err.message : String(err);
    } finally {
      fetchingModelsForId = null;
    }
  }

  // Configuration export / import
  let exportPayload = $state<{ filename: string; json: string; sizeBytes: number } | null>(null);
  let exportError = $state<string | null>(null);
  let exportCopied = $state(false);
  let importText = $state('');
  let importMode = $state<ImportMode>('merge');
  let importOutcome = $state<ImportOutcome | null>(null);
  let importError = $state<string | null>(null);
  let importBusy = $state(false);

  async function handleExportConfiguration() {
    exportError = null;
    exportCopied = false;
    try {
      const result = await exportConfiguration();
      exportPayload = {
        filename: result.filenameSuggestion,
        json: result.json,
        sizeBytes: result.sizeBytes,
      };
    } catch (err) {
      exportPayload = null;
      exportError = err instanceof Error ? err.message : String(err);
    }
  }

  async function handleCopyExport() {
    if (!exportPayload) return;
    try {
      await navigator.clipboard.writeText(exportPayload.json);
      exportCopied = true;
    } catch {
      // Clipboard access can be denied; the textarea is selectable either way.
      exportCopied = false;
    }
  }

  function handleDownloadExport() {
    if (!exportPayload) return;
    const blob = new Blob([exportPayload.json], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = exportPayload.filename;
    anchor.click();
    URL.revokeObjectURL(url);
  }

  /**
   * Reads a user-selected file.
   *
   * The file is chosen explicitly through the file input, so this grants no general
   * filesystem access to the renderer — only the one file the user picked.
   */
  async function handleImportFile(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    if (!file) return;
    importError = null;
    try {
      importText = await file.text();
    } catch (err) {
      importError = err instanceof Error ? err.message : String(err);
    } finally {
      // Allow re-selecting the same file.
      input.value = '';
    }
  }

  async function handleImportConfiguration() {
    importError = null;
    importOutcome = null;
    if (!importText.trim()) {
      importError = '请先选择配置文件或粘贴配置内容';
      return;
    }
    importBusy = true;
    let outcome: ImportOutcome;
    try {
      outcome = await importConfiguration(importText, importMode);
      importOutcome = outcome;
    } catch (err) {
      importError = err instanceof Error ? err.message : String(err);
      return;
    } finally {
      importBusy = false;
    }

    // Safe notification: emitted strictly after successful import; never contains raw imported data
    onAiConfigMutated?.({
      type: 'config_imported',
      revision: ++mutationRevision,
    });

    try {
      // The import changed hosts, groups and providers, so refresh what is on screen.
      providers = await listAiProviders();
      appSettings = await getAppSettings();
      await reloadKnownHosts();
    } catch (err) {
      const readMsg = err instanceof Error ? err.message : String(err);
      importError = `配置已成功导入，但刷新界面列表失败：${readMsg}`;
    }
  }

  /** Pinned SSH host keys, loaded on demand. */
  let knownHosts = $state<KnownHostEntry[]>([]);
  let knownHostsError = $state<string | null>(null);
  let knownHostsLoading = $state(false);

  async function reloadKnownHosts() {
    knownHostsLoading = true;
    knownHostsError = null;
    try {
      knownHosts = await listKnownHosts();
    } catch (err) {
      knownHosts = [];
      knownHostsError = err instanceof Error ? err.message : String(err);
    } finally {
      knownHostsLoading = false;
    }
  }

  /**
   * Un-pins a host key.
   *
   * The native side shows a dialog naming the endpoint and fingerprint. A
   * cancellation surfaces here as an error, so the list is only refreshed when the
   * removal actually happened.
   */
  async function handleRemoveKnownHost(entry: KnownHostEntry) {
    knownHostsError = null;
    try {
      await removeKnownHost(entry.host, entry.port);
      await reloadKnownHosts();
    } catch (err) {
      knownHostsError = err instanceof Error ? err.message : String(err);
    }
  }

  function formatUtc(seconds: number): string {
    if (!seconds) return '—';
    return new Date(seconds * 1000).toISOString().replace('T', ' ').slice(0, 19);
  }

  /** Pinned RDP server certificates, loaded on demand. */
  let rdpCertificates = $state<RdpCertificateEntry[]>([]);
  let rdpCertificatesError = $state<string | null>(null);
  let rdpCertificatesLoading = $state(false);

  async function reloadRdpCertificates() {
    rdpCertificatesLoading = true;
    rdpCertificatesError = null;
    try {
      rdpCertificates = await listRdpCertificates();
    } catch (err) {
      rdpCertificates = [];
      rdpCertificatesError = err instanceof Error ? err.message : String(err);
    } finally {
      rdpCertificatesLoading = false;
    }
  }

  async function handleRemoveRdpCertificate(entry: RdpCertificateEntry) {
    rdpCertificatesError = null;
    try {
      await removeRdpCertificate(entry.host, entry.port);
      await reloadRdpCertificates();
    } catch (err) {
      rdpCertificatesError = err instanceof Error ? err.message : String(err);
    }
  }

  async function handleVerifyAudit() {
    void reloadKnownHosts();
    auditVerifyResult = await verifyAuditLog();
    auditEvents = await getAuditEvents();
  }

  async function handleRunRedactionTest() {
    testRedactionResult = await previewContextRedaction({
      text: testRedactionInput,
    });
  }

  async function handleSaveAppSettings() {
    if (!appSettings || isSavingPreferences || isDestroyed) return;
    isSavingPreferences = true;
    preferencesSaveError = null;
    const saveTx = ++activeSaveTransactionId;
    const dispatchedSnapshot: AppSettings = { ...appSettings };

    try {
      const saved = await saveAppSettings(dispatchedSnapshot);
      if (isDestroyed) return;

      committedSettingsVersion++;

      if (appSettings) {
        // Acknowledge persisted values while preserving any newer unsaved modal draft edits
        const merged: AppSettings = { ...saved };
        if (appSettings.terminalFontSize !== dispatchedSnapshot.terminalFontSize) {
          merged.terminalFontSize = appSettings.terminalFontSize;
        }
        if (appSettings.terminalScrollbackLines !== dispatchedSnapshot.terminalScrollbackLines) {
          merged.terminalScrollbackLines = appSettings.terminalScrollbackLines;
        }
        if (appSettings.maxContextBytes !== dispatchedSnapshot.maxContextBytes) {
          merged.maxContextBytes = appSettings.maxContextBytes;
        }
        if (appSettings.autoRedactContext !== dispatchedSnapshot.autoRedactContext) {
          merged.autoRedactContext = appSettings.autoRedactContext;
        }
        if (appSettings.executionMode !== dispatchedSnapshot.executionMode) {
          merged.executionMode = appSettings.executionMode;
        }
        if (appSettings.defaultAiProviderId !== dispatchedSnapshot.defaultAiProviderId) {
          merged.defaultAiProviderId = appSettings.defaultAiProviderId;
        }
        appSettings = merged;
      } else {
        appSettings = saved;
      }

      onAiConfigMutated?.({
        type: 'settings_saved',
        revision: ++mutationRevision,
      });
      onSettingsSaved?.(saved);

      if (isOpen) {
        alert('偏好设置已保存');
      }
    } catch (err) {
      if (isDestroyed) return;
      preferencesSaveError = err instanceof Error ? err.message : String(err);
    } finally {
      if (activeSaveTransactionId === saveTx) {
        isSavingPreferences = false;
      }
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
          <h2 id="settings-title">工作区设置</h2>
          <span class="settings-subtitle">
            {#if activeTab === 'providers'}
              / AI 服务与模型配置
            {:else if activeTab === 'security'}
              / 安全策略与凭据
            {:else if activeTab === 'preferences'}
              / 通用与偏好设置
            {:else if activeTab === 'audit'}
              / 操作审计与存储
            {/if}
          </span>
        </div>
        <button class="close-btn" onclick={onClose} aria-label="关闭设置">
          <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2">
            <line x1="18" y1="6" x2="6" y2="18" />
            <line x1="6" y1="6" x2="18" y2="18" />
          </svg>
        </button>
      </header>

      <div class="modal-tabs" role="tablist" aria-label="设置分类">
        <span class="nav-section-title">智能功能</span>
        <button
          type="button"
          class="tab-btn"
          class:active={activeTab === 'providers'}
          onclick={() => (activeTab = 'providers')}
          role="tab"
          aria-selected={activeTab === 'providers'}
          data-testid="tab-providers"
        >✦ AI 服务 ({providers.length})</button>

        <span class="nav-section-title">安全边界</span>
        <button
          type="button"
          class="tab-btn"
          class:active={activeTab === 'security'}
          onclick={() => (activeTab = 'security')}
          role="tab"
          aria-selected={activeTab === 'security'}
          data-testid="tab-security-policy"
        >安全策略</button>

        <span class="nav-section-title">偏好与沙盒</span>
        <button
          type="button"
          class="tab-btn"
          class:active={activeTab === 'preferences'}
          onclick={() => (activeTab = 'preferences')}
          role="tab"
          aria-selected={activeTab === 'preferences'}
          data-testid="tab-preferences"
        >上下文与偏好</button>

        <span class="nav-section-title">安全与管理</span>
        <button
          type="button"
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
                    每项操作都要经过本地策略审查和你的单次确认。允许的操作类型见下方列表，实际执行还需满足当前会话和目标的限制。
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
                    <div class="cap-item allowed">
                      <span class="cap-name">{cap}</span>
                      <span class="cap-status">
                        {#if policySummary.mode === 'SuggestOnly'}
                          仅建议，禁止执行
                        {:else if policySummary.mode === 'ConfirmPerOperation'}
                          可提交审查，执行前需单次人工确认
                        {:else}
                          已列入当前策略，执行条件以实际审查结果为准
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
                  <h3>AI 服务商</h3>
                  <span>{providers.length} 个内置适配器</span>
                </div>
              </div>
              <div class="provider-list">
                {#each providers as provider (provider.id)}
                  <button
                    type="button"
                    class="provider-card"
                    class:active={providerFormId === provider.id}
                    onclick={() => openEditProvider(provider)}
                    data-testid={`provider-card-${provider.id}`}
                    aria-pressed={providerFormId === provider.id}
                  >
                    <span class="provider-avatar">{provider.name.slice(0, 1).toUpperCase()}</span>
                    <span class="provider-card-copy">
                      <strong>{provider.name}</strong>
                      <small>{provider.isDefault ? '默认 · ' : ''}{providerStatusLabel(provider.status)}</small>
                    </span>
                    <span
                      class="provider-dot"
                      class:connected={provider.status === 'connected'}
                      class:ready={provider.status === 'ready'}
                      class:testing={provider.status === 'testing'}
                      class:error={provider.status === 'error'}
                    ></span>
                  </button>
                {/each}
              </div>
              <p class="provider-boundary">
                端点规范：仅支持各服务商官方远程 HTTPS 端点与 Ollama 本地回环地址 (127.0.0.1 / localhost)。
              </p>
            </aside>

            <section class="provider-config-pane">
              <div class="provider-page-head">
                <div>
                  <h2>{providerFormId === 'ollama' ? 'Ollama 本地模型服务' : `${providerFormName || 'AI'} 官方服务商`}</h2>
                  <p>{providerFormId === 'ollama' ? '连接本地 Ollama 回环服务 (127.0.0.1 / localhost)，提供本地模型命令建议与排障分析。无需网络连接与 API 密钥。' : '连接官方标准 API，提供命令建议与排障分析提议。所有输出仅具有建议权。'}</p>
                </div>
                {#if isIsolatedTrial || memoryOnlyCredentials}
                  <span class="security-chip trial" data-testid="provider-security-chip">密钥仅存留于内存（退出即销毁）</span>
                {:else if isLoadingRuntimeProfile}
                  <span class="security-chip pending" data-testid="provider-security-chip">正在检测存储状态...</span>
                {:else if profileLoadError}
                  <span class="security-chip error" data-testid="provider-security-chip">密钥存储状态未经验证</span>
                {:else}
                  <span class="security-chip" data-testid="provider-security-chip">密钥留在原生保密仓</span>
                {/if}
              </div>

              <form onsubmit={handleSaveProvider} class="modal-form provider-config-form">
                <div class="provider-title-row">
                  <span class="provider-avatar large">{providerFormName.slice(0, 1).toUpperCase() || 'A'}</span>
                  <div>
                    <h3>{providerFormName || '选择服务商'}</h3>
                    <span>{providerFormProtocol}</span>
                  </div>
                  {#if providerFormId}
                    {@const detailStatus = activeProviderConfig?.status ?? 'unconfigured'}
                    <span
                      class="status-pill"
                      class:connected={detailStatus === 'connected'}
                      class:error={detailStatus === 'error'}
                      class:testing={detailStatus === 'testing'}
                      data-testid="provider-detail-status"
                    >{providerStatusLabel(detailStatus)}</span>
                  {/if}
                </div>

                <h4 class="form-section-title">连接配置</h4>

                {#if providerFormError}<div class="form-error" role="alert">{providerFormError}</div>{/if}

                <div class="form-row">
                  <label for="p-type">服务商类型</label>
                  <select
                    id="p-type"
                    data-testid="select-provider-type"
                    value={providerFormId || 'deepseek'}
                    onchange={(e) => handleProviderSelectChange((e.target as HTMLSelectElement).value)}
                  >
                    {#each AUTHORITATIVE_PROVIDERS as auth}<option value={auth.id}>{auth.name} ({auth.protocol})</option>{/each}
                  </select>
                </div>

                <div class="form-row"><label for="p-name">配置名称</label><input id="p-name" type="text" bind:value={providerFormName} required /></div>
                <div class="form-row"><label for="p-proto">接口协议</label><input id="p-proto" type="text" value={providerFormProtocol} disabled class="input-disabled" /></div>
                <div class="form-row"><label for="p-url">API Base URL</label><input id="p-url" type="text" bind:value={providerFormUrl} required /></div>
                <div class="form-row">
                  <label for="p-key">API Key <small>{getKeyFieldHint()}</small></label>
                  <input
                    id="p-key"
                    type="password"
                    bind:value={providerFormKey}
                    placeholder={getKeyFieldPlaceholder()}
                    disabled={providerFormId === 'ollama'}
                    autocomplete="new-password"
                  />
                </div>

                <div class="test-and-fetch-actions">
                  <button
                    type="button"
                    class="action-link test-action"
                    onclick={() => providerFormId && handleTestProvider(providerFormId)}
                    disabled={!providerFormId || testingProviderId === providerFormId}
                    data-testid="btn-test-provider"
                  >{testingProviderId === providerFormId ? '测试中…' : '测试连接'}</button>
                  <button
                    type="button"
                    class="action-link"
                    onclick={() => providerFormId && handleFetchModels(providerFormId)}
                    disabled={!providerFormId || fetchingModelsForId === providerFormId}
                    data-testid="btn-fetch-models"
                  >{fetchingModelsForId === providerFormId ? '拉取中…' : '拉取模型列表'}</button>
                  <span class="action-hint">（测试与拉取基于已保存配置，修改后请先保存修改）</span>
                </div>

                {#if testResultMessage && testResultMessage.id === providerFormId}
                  <div class="test-banner" class:error={!testResultMessage.success} role="status">{testResultMessage.text}</div>
                {/if}

                {#if modelFetchError}
                  <div class="test-banner error" role="alert" data-testid="model-fetch-error">{modelFetchError}</div>
                {/if}

                {#if availableModels.length > 0}
                  <div class="model-picker" data-testid="model-list">
                    <span class="field-label">从提供商拉取的可用模型（点击填入默认模型）</span>
                    <div class="model-chips">
                      {#each availableModels as model (model)}
                        <button
                          type="button"
                          class="model-chip"
                          onclick={() => (providerFormModel = model)}
                        >{model}</button>
                      {/each}
                    </div>
                  </div>
                {/if}

                <div class="form-row">
                  <label for="p-model">默认模型</label>
                  <input id="p-model" type="text" bind:value={providerFormModel} required />
                </div>

                <label class="default-check">
                  <input type="checkbox" bind:checked={providerFormDefault} data-testid="checkbox-is-default" /> 设为当前工作区默认服务商
                </label>

                <details class="advanced-model-settings" data-testid="advanced-model-settings">
                  <summary class="advanced-settings-summary" data-testid="advanced-settings-summary">
                    高级模型参数 (超时、温度、Token、重试、流式)
                  </summary>
                  <div class="model-params-grid">
                    <div class="form-row">
                      <label for="p-timeout">请求超时（秒）</label>
                      <input id="p-timeout" type="number" min="5" max="300" bind:value={providerFormTimeout} />
                    </div>
                    <div class="form-row">
                      <label for="p-temperature">温度 (0 ~ 2)</label>
                      <input id="p-temperature" type="number" step="0.1" min="0" max="2" bind:value={providerFormTemperature} data-testid="input-temperature" />
                    </div>
                    <div class="form-row">
                      <label for="p-max-tokens">最大输出 Token (1 ~ 128000)</label>
                      <input id="p-max-tokens" type="number" min="1" max="128000" bind:value={providerFormMaxTokens} data-testid="input-max-tokens" />
                    </div>
                    <div class="form-row">
                      <label for="p-retries">传输失败重试次数 (0 ~ 5)</label>
                      <input id="p-retries" type="number" min="0" max="5" bind:value={providerFormMaxRetries} data-testid="input-max-retries" />
                    </div>
                    <div class="form-row">
                      <label for="p-stream">流式响应</label>
                      <label class="inline-check">
                        <input id="p-stream" type="checkbox" bind:checked={providerFormStream} data-testid="checkbox-stream" />
                        <span>逐字返回；关闭后长回答会一次性到达</span>
                      </label>
                    </div>
                  </div>
                </details>

                <div class="security-notice-card" data-testid="security-notice-card">
                  <span class="security-notice-text">
                    AI 输出仅具有提议权，命令执行需人工核准。
                    {#if isIsolatedTrial || memoryOnlyCredentials}
                      试验模式下凭据仅存留于内存，退出即销毁。
                    {:else if isLoadingRuntimeProfile}
                      凭据存储状态正在检测中...
                    {:else if profileLoadError}
                      凭据存储状态未经验证。
                    {:else}
                      API 密钥由系统安全保密仓保护。
                    {/if}
                  </span>
                </div>

                <div class="provider-form-actions">
                  {#if providerFormId}
                    <button type="button" class="action-link danger" onclick={() => handleDeleteProvider(providerFormId!)}>删除配置</button>
                  {/if}
                  <span class="flex-spacer"></span>
                  <button type="button" class="action-link btn-cancel" onclick={onClose} data-testid="btn-close-settings">关闭</button>
                  <button type="submit" class="btn-save" data-testid="btn-save-provider">保存配置</button>
                </div>
              </form>
            </section>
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
                    use:trackPreferenceInput={'terminalFontSize'}
                    oninput={() => recordPreferenceFieldIntent('terminalFontSize')}
                    onchange={() => recordPreferenceFieldIntent('terminalFontSize')}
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
                    use:trackPreferenceInput={'terminalScrollbackLines'}
                    oninput={() => recordPreferenceFieldIntent('terminalScrollbackLines')}
                    onchange={() => recordPreferenceFieldIntent('terminalScrollbackLines')}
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
                    use:trackPreferenceInput={'maxContextBytes'}
                    oninput={() => recordPreferenceFieldIntent('maxContextBytes')}
                    onchange={() => recordPreferenceFieldIntent('maxContextBytes')}
                  />
                </div>
              </div>

              {#if preferencesSaveError}
                <div class="form-error" role="alert" data-testid="preferences-save-error">{preferencesSaveError}</div>
              {/if}

              <div class="actions-bar">
                <button
                  class="btn-save-pref"
                  onclick={handleSaveAppSettings}
                  disabled={isSavingPreferences}
                  data-testid="btn-save-preferences"
                >
                  {isSavingPreferences ? '保存中...' : '保存偏好设置'}
                </button>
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
            <!-- Pinned host keys. Read-only audit plus a confirmed un-pin; there is
                 no way to silently re-trust a changed key. -->
            <div class="section-header-row">
              <div>
                <h3 class="subsection-title">已固定的 SSH 主机密钥</h3>
                <p class="section-intro">
                  首次连接时固定的主机公钥指纹。删除后该端点将被视为首次连接，
                  需重新确认指纹；删除操作会经过原生对话框并显示端点与指纹。
                </p>
              </div>
              <button class="btn-verify-audit" onclick={reloadKnownHosts} data-testid="btn-reload-known-hosts">
                {knownHostsLoading ? '读取中…' : '读取主机密钥'}
              </button>
            </div>

            {#if knownHostsError}
              <div class="form-error" role="alert" data-testid="known-hosts-error">{knownHostsError}</div>
            {/if}

            {#if knownHosts.length > 0}
              <div class="audit-table-wrap" data-testid="known-hosts-table">
                <table class="audit-table">
                  <thead>
                    <tr>
                      <th>端点</th>
                      <th>算法</th>
                      <th>指纹 (SHA-256)</th>
                      <th>首次固定</th>
                      <th>最近验证</th>
                      <th>操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {#each knownHosts as entry (`${entry.host}:${entry.port}:${entry.keyType}`)}
                      <tr>
                        <td class="mono">{entry.host}:{entry.port}</td>
                        <td class="mono">{entry.keyType}</td>
                        <td class="mono fingerprint-cell">{entry.fingerprintSha256}</td>
                        <td class="mono">{formatUtc(entry.firstSeenUtc)}</td>
                        <td class="mono">{formatUtc(entry.lastVerifiedUtc)}</td>
                        <td>
                          <button
                            class="action-link danger"
                            onclick={() => handleRemoveKnownHost(entry)}
                            data-testid={`btn-remove-known-host-${entry.host}-${entry.port}`}
                          >删除固定</button>
                        </td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              </div>
            {:else if !knownHostsLoading && !knownHostsError}
              <div class="form-hint">尚未固定任何主机密钥，或尚未读取。</div>
            {/if}

            <!-- Pinned RDP certificates. The fingerprint is the server identity;
                 a changed certificate fails closed until the old pin is removed. -->
            <div class="section-header-row">
              <div>
                <h3 class="subsection-title">已固定的 RDP 服务器证书</h3>
                <p class="section-intro">
                  RDP 服务器证书的 SHA-256 指纹。证书变更会拒绝连接；删除固定项后，
                  下一次连接需重新确认指纹，删除操作会经过原生对话框。
                </p>
              </div>
              <button
                class="btn-verify-audit"
                onclick={reloadRdpCertificates}
                data-testid="btn-reload-rdp-certificates"
              >
                {rdpCertificatesLoading ? '读取中…' : '读取 RDP 证书'}
              </button>
            </div>

            {#if rdpCertificatesError}
              <div class="form-error" role="alert" data-testid="rdp-certificates-error">{rdpCertificatesError}</div>
            {/if}

            {#if rdpCertificates.length > 0}
              <div class="audit-table-wrap" data-testid="rdp-certificates-table">
                <table class="audit-table">
                  <thead>
                    <tr>
                      <th>端点</th>
                      <th>主题</th>
                      <th>指纹 (SHA-256)</th>
                      <th>首次固定</th>
                      <th>最近验证</th>
                      <th>操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {#each rdpCertificates as entry (`${entry.host}:${entry.port}`)}
                      <tr>
                        <td class="mono">{entry.host}:{entry.port}</td>
                        <td class="mono">{entry.subject ?? '—'}</td>
                        <td class="mono fingerprint-cell">{entry.fingerprintSha256}</td>
                        <td class="mono">{formatUtc(entry.firstSeenUtc)}</td>
                        <td class="mono">{formatUtc(entry.lastVerifiedUtc)}</td>
                        <td>
                          <button
                            class="action-link danger"
                            onclick={() => handleRemoveRdpCertificate(entry)}
                            data-testid={`btn-remove-rdp-certificate-${entry.host}-${entry.port}`}
                          >删除固定</button>
                        </td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              </div>
            {:else if !rdpCertificatesLoading && !rdpCertificatesError}
              <div class="form-hint">尚未固定任何 RDP 证书，或尚未读取。</div>
            {/if}

            <!-- Configuration export / import. The export never contains a
                 credential, and an import can never supply one. -->
            <div class="section-header-row">
              <div>
                <h3 class="subsection-title">配置导出与导入</h3>
                <p class="section-intro">
                  导出内容包含主机、分组、AI 提供商配置、偏好设置与布局，
                  <strong>不包含任何 API Key、密码、私钥或 passphrase</strong>。
                  导入后需要重新输入凭据。
                </p>
              </div>
              <button
                class="btn-verify-audit"
                onclick={handleExportConfiguration}
                data-testid="btn-export-config"
              >导出配置</button>
            </div>

            {#if exportError}
              <div class="form-error" role="alert" data-testid="export-error">{exportError}</div>
            {/if}

            {#if exportPayload}
              <div class="portable-box" data-testid="export-result">
                <div class="portable-head">
                  <span class="mono">{exportPayload.filename}</span>
                  <span class="portable-size">{exportPayload.sizeBytes} 字节</span>
                  <button class="action-link" onclick={handleCopyExport} data-testid="btn-copy-export">
                    {exportCopied ? '已复制' : '复制'}
                  </button>
                  <button class="action-link" onclick={handleDownloadExport} data-testid="btn-download-export">
                    下载
                  </button>
                </div>
                <textarea class="portable-textarea" readonly rows="6">{exportPayload.json}</textarea>
              </div>
            {/if}

            <div class="portable-box">
              <div class="portable-head">
                <span>导入配置</span>
                <input
                  type="file"
                  accept="application/json,.json"
                  onchange={handleImportFile}
                  data-testid="input-import-file"
                />
              </div>

              <div class="import-modes">
                <label class="inline-check">
                  <input type="radio" name="import-mode" value="merge"
                    bind:group={importMode} data-testid="radio-import-merge" />
                  <span>合并：只新增与更新，<strong>不删除</strong>文件中未提及的数据</span>
                </label>
                <label class="inline-check">
                  <input type="radio" name="import-mode" value="replace"
                    bind:group={importMode} data-testid="radio-import-replace" />
                  <span>替换：删除文件中未提及的主机、分组与提供商（<strong>含其凭据</strong>）</span>
                </label>
              </div>

              <textarea
                class="portable-textarea"
                rows="6"
                placeholder="选择文件，或在此粘贴配置内容"
                bind:value={importText}
                data-testid="input-import-text"
              ></textarea>

              <div class="portable-actions">
                <button
                  class="action-link"
                  onclick={handleImportConfiguration}
                  disabled={importBusy}
                  data-testid="btn-import-config"
                >{importBusy ? '导入中…' : '导入配置'}</button>
              </div>

              {#if importError}
                <div class="form-error" role="alert" data-testid="import-error">{importError}</div>
              {/if}

              {#if importOutcome}
                <div class="form-hint" data-testid="import-result">
                  导入完成（{importOutcome.mode === 'replace' ? '替换' : '合并'}）：
                  主机 +{importOutcome.hostsAdded}/~{importOutcome.hostsUpdated}/-{importOutcome.hostsRemoved}，
                  分组 +{importOutcome.groupsAdded}/~{importOutcome.groupsUpdated}/-{importOutcome.groupsRemoved}，
                  提供商 +{importOutcome.providersAdded}/~{importOutcome.providersUpdated}/-{importOutcome.providersRemoved}
                </div>
                {#if importOutcome.credentialsRequired.length > 0}
                  <div class="form-error" data-testid="import-credentials-required">
                    以下提供商需要重新输入凭据（导出文件不包含密钥）：{importOutcome.credentialsRequired.join('、')}
                  </div>
                {/if}
              {/if}
            </div>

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
                  <span>✔ 审计链内部校验通过：共 {auditVerifyResult.totalEvents} 条事件链接完整</span>
                {:else}
                  <span>✖ 审计链损坏：{auditVerifyResult.errorMessage}</span>
                {/if}
              </div>

              <!--
                Internal consistency and completeness are different claims. A chain
                with its tail cut off still verifies against itself, so "链完整"
                above must not be read as "日志完整". The checkpoint comparison is
                the part that can see truncation or replacement.
              -->
              <div
                class="audit-status-badge"
                class:valid={auditVerifyResult.integrityTrustworthy}
                class:invalid={!auditVerifyResult.integrityTrustworthy}
                data-testid="audit-integrity"
              >
                {#if auditVerifyResult.integrityTrustworthy}
                  <span>✔ 完整性：{auditVerifyResult.integritySummary ?? '未评估'}</span>
                {:else}
                  <span>⚠ 完整性：{auditVerifyResult.integritySummary ?? '尚未评估审计链完整性'}</span>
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

            <LocalDataStatusPanel
              {isIsolatedTrial}
              {memoryOnlyCredentials}
              {profileLoadError}
              {isLoadingRuntimeProfile}
            />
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

  .portable-box {
    display: flex;
    flex-direction: column;
    gap: 6px;
    margin: 8px 0 14px;
  }

  .portable-head {
    display: flex;
    align-items: center;
    gap: 10px;
    font-size: 11px;
    color: var(--text-secondary);
  }

  .portable-size {
    color: var(--text-muted);
  }

  .portable-textarea {
    width: 100%;
    font-family: var(--font-mono);
    font-size: 11px;
    color: var(--text-secondary);
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    padding: 6px;
    resize: vertical;
  }

  .import-modes {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .portable-actions {
    display: flex;
    justify-content: flex-end;
  }

  .fingerprint-cell {
    font-size: 10px;
    max-width: 260px;
    overflow-wrap: anywhere;
  }

  .form-hint {
    font-size: 11px;
    color: var(--text-muted);
    margin: 6px 0 12px;
  }

  .inline-check {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 11px;
    color: var(--text-secondary);
  }

  .form-error {
    font-size: 11px;
    color: var(--status-red);
    margin: 6px 0 12px;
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
    width: min(960px, 95vw);
    height: min(640px, 90vh);
    max-width: 95vw;
    max-height: 90vh;
    display: grid;
    grid-template-columns: 180px minmax(0, 1fr);
    grid-template-rows: 48px minmax(0, 1fr);
    border-radius: var(--radius-lg);
  }

  .modal-header {
    grid-column: 1 / -1;
    grid-row: 1;
    height: 48px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 16px;
    border-bottom: 1px solid var(--border-subtle);
    background: var(--bg-panel);
  }

  .settings-subtitle {
    font-size: 11px;
    color: var(--text-muted);
    font-weight: 400;
  }

  .modal-tabs {
    grid-column: 1;
    grid-row: 2;
    min-height: 0;
    min-width: 0;
    width: 100%;
    box-sizing: border-box;
    padding: 12px 8px;
    flex-direction: column;
    align-items: stretch;
    gap: 3px;
    border-right: 1px solid var(--border-subtle);
    border-bottom: 0;
    background: var(--bg-sidebar);
    overflow-y: auto;
  }

  .nav-section-title {
    padding: 12px 8px 4px;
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
    color: var(--text-secondary);
    background: transparent;
    cursor: pointer;
  }

  .tab-btn:hover {
    color: var(--text-primary);
    background: var(--bg-surface-hover);
  }

  .tab-btn.active {
    color: #06120f;
    background: var(--accent-teal);
    font-weight: 600;
  }

  .modal-body {
    grid-column: 2;
    grid-row: 2;
    min-width: 0;
    min-height: 0;
    padding: 18px;
    overflow-y: auto;
  }

  .modal-body:has(.provider-workspace) {
    padding: 0;
    overflow: hidden;
  }

  .modal-footer {
    display: none;
  }

  /* Focused three-column architecture: category rail (180px) + provider rail (200px) + config form */
  .provider-workspace {
    height: 100%;
    display: grid;
    grid-template-columns: 200px minmax(0, 1fr);
    min-width: 0;
    background: var(--bg-app);
  }

  .provider-rail {
    min-width: 0;
    padding: 14px 10px;
    background: var(--bg-sidebar);
    border-right: 1px solid var(--border-subtle);
    overflow-y: auto;
    display: flex;
    flex-direction: column;
  }

  .provider-rail-head {
    display: flex;
    flex-direction: column;
    gap: 4px;
    margin-bottom: 10px;
    padding: 0 4px;
  }

  .provider-rail-head h3 {
    margin: 0;
    color: var(--text-primary);
    font-size: 12px;
    font-weight: 600;
  }

  .provider-rail-head span {
    color: var(--text-muted);
    font-size: 10px;
  }

  .provider-list {
    display: flex;
    flex-direction: column;
    gap: 4px;
    flex: 1;
  }

  .provider-card {
    width: 100%;
    display: grid;
    grid-template-columns: 28px 1fr 8px;
    align-items: center;
    gap: 8px;
    padding: 7px 8px;
    border: 1px solid transparent;
    border-radius: var(--radius-md);
    text-align: left;
    color: var(--text-secondary);
    background: transparent;
    cursor: pointer;
  }

  .provider-card:hover {
    background: var(--bg-surface-hover);
    color: var(--text-primary);
  }

  .provider-card.active {
    color: var(--text-primary);
    background: rgba(16, 185, 129, 0.12);
    border-color: rgba(16, 185, 129, 0.4);
  }

  .provider-avatar {
    width: 28px;
    height: 28px;
    border-radius: 50%;
    display: grid;
    place-items: center;
    color: #fff;
    background: linear-gradient(145deg, #475569, #1e293b);
    font-weight: 700;
    font-size: 11px;
  }

  .provider-avatar.large {
    width: 36px;
    height: 36px;
    border-radius: 9px;
    background: linear-gradient(145deg, #10b981, #047857);
    font-size: 13px;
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
    background: #2dd4bf;
    opacity: 0.7;
  }

  .provider-dot.connected {
    background: var(--accent-teal);
    box-shadow: 0 0 6px rgba(45, 212, 191, 0.55);
  }

  .provider-dot.testing {
    background: var(--status-amber);
  }

  .provider-dot.error {
    background: var(--status-red);
  }

  .provider-boundary {
    margin: 12px 2px 0;
    padding-top: 10px;
    border-top: 1px solid var(--border-subtle);
    color: var(--text-muted);
    font-size: 9.5px;
    line-height: 1.4;
  }

  .provider-config-pane {
    min-width: 0;
    padding: 16px 22px;
    overflow-y: auto;
    background: var(--bg-surface);
  }

  .provider-page-head {
    padding-bottom: 12px;
    border-bottom: 1px solid var(--border-subtle);
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 12px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .provider-page-head > div {
    min-width: 0;
    flex: 1 1 200px;
  }

  .provider-page-head h2 {
    font-size: 15px;
    font-weight: 600;
    color: var(--text-primary);
    margin: 0;
  }

  .provider-page-head p {
    margin: 3px 0 0;
    color: var(--text-secondary);
    font-size: 11px;
  }

  .security-chip {
    padding: 3px 8px;
    border: 1px solid rgba(45, 212, 191, 0.35);
    border-radius: 999px;
    color: var(--accent-teal);
    background: rgba(45, 212, 191, 0.07);
    font-size: 9.5px;
    white-space: nowrap;
  }

  .security-chip.trial {
    border-color: rgba(234, 179, 8, 0.4);
    color: #eab308;
    background: rgba(234, 179, 8, 0.1);
  }

  .security-chip.error {
    border-color: rgba(239, 68, 68, 0.4);
    color: #ef4444;
    background: rgba(239, 68, 68, 0.1);
  }

  .security-chip.pending {
    border-color: rgba(148, 163, 184, 0.4);
    color: #94a3b8;
    background: rgba(148, 163, 184, 0.1);
  }

  .status-pill {
    padding: 2px 7px;
    border: 1px solid var(--border-strong);
    border-radius: 999px;
    color: var(--text-secondary);
    background: var(--bg-surface);
    font-size: 9.5px;
  }

  .status-pill.connected {
    border-color: rgba(45, 212, 191, 0.35);
    color: var(--accent-teal);
    background: rgba(45, 212, 191, 0.07);
  }

  .status-pill.testing {
    border-color: rgba(245, 158, 11, 0.35);
    color: var(--status-amber);
    background: rgba(245, 158, 11, 0.07);
  }

  .status-pill.error {
    border-color: rgba(239, 68, 68, 0.35);
    color: var(--status-red);
    background: rgba(239, 68, 68, 0.07);
  }

  .provider-config-form {
    padding: 14px 0 0;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .provider-title-row {
    display: flex;
    align-items: center;
    gap: 10px;
  }

  .provider-title-row h3 {
    margin: 0;
    font-size: 13px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .provider-title-row span {
    color: var(--text-muted);
    font-size: 10px;
  }

  .provider-title-row .status-pill {
    margin-left: auto;
  }

  .form-section-title {
    margin: 2px 0 0;
    color: var(--text-secondary);
    font-size: 11px;
    font-weight: 600;
  }

  .provider-config-form .form-row input,
  .provider-config-form .form-row select {
    width: 100%;
    min-height: 32px;
    padding: 6px 9px;
    color: var(--text-primary);
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    font-size: 11px;
  }

  .provider-config-form .form-row label {
    color: var(--text-secondary);
    font-size: 10.5px;
    font-weight: 500;
  }

  .provider-config-form .form-row label small {
    margin-left: 4px;
    color: var(--text-muted);
    font-weight: 400;
  }

  .test-and-fetch-actions {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    margin: 2px 0;
  }

  .action-hint {
    font-size: 10.5px;
    color: var(--text-muted);
  }

  .model-picker {
    display: flex;
    flex-direction: column;
    gap: 6px;
    margin: 6px 0;
  }

  .model-chips {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    max-height: 120px;
    overflow-y: auto;
  }

  .model-chip {
    font-size: 11px;
    font-family: var(--font-mono);
    padding: 2px 8px;
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    color: var(--text-secondary);
    cursor: pointer;
  }

  .model-chip:hover {
    color: var(--text-primary);
    border-color: var(--accent-teal);
  }

  .default-check {
    color: var(--text-secondary);
    font-size: 11px;
    display: flex;
    align-items: center;
    gap: 6px;
    cursor: pointer;
    margin: 2px 0;
  }

  .advanced-model-settings {
    margin: 6px 0;
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    background: var(--bg-input);
    padding: 6px 10px;
  }

  .advanced-settings-summary {
    font-size: 11px;
    font-weight: 600;
    color: var(--text-secondary);
    cursor: pointer;
    user-select: none;
    padding: 2px 0;
  }

  .advanced-settings-summary:hover {
    color: var(--text-primary);
  }

  .advanced-model-settings[open] .model-params-grid {
    margin-top: 8px;
    padding-top: 8px;
    border-top: 1px solid rgba(255, 255, 255, 0.05);
  }

  .model-params-grid {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 150px;
    gap: 10px;
  }

  .security-notice-card {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 8px 12px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface-elevated);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    margin: 6px 0;
  }

  .security-notice-text {
    font-size: 11px;
    line-height: 1.4;
    margin: 0;
    color: var(--text-secondary);
  }

  .provider-form-actions {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    padding-top: 10px;
    border-top: 1px solid var(--border-subtle);
    margin-top: 4px;
  }

  .flex-spacer {
    flex: 1;
  }

  .btn-cancel {
    padding: 6px 12px;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    color: var(--text-secondary);
    font-size: 11.5px;
    cursor: pointer;
  }

  .btn-cancel:hover {
    background: var(--bg-surface-hover);
    color: var(--text-primary);
  }

  .test-action {
    padding: 6px 10px;
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-md);
  }

  .provider-form-actions .btn-save {
    padding: 6px 14px;
    background: var(--accent-teal);
    color: #020617;
    font-weight: 600;
    border-radius: var(--radius-md);
    border: none;
    cursor: pointer;
  }

  .provider-form-actions .btn-save:hover {
    opacity: 0.92;
  }

  @media (max-width: 1024px) {
    .modal-container {
      width: 96vw;
      max-height: 94vh;
      grid-template-columns: 150px minmax(0, 1fr);
    }

    .modal-tabs {
      width: 100%;
      min-width: 0;
    }

    .provider-workspace {
      grid-template-columns: 170px minmax(0, 1fr);
    }

    .provider-config-pane {
      padding: 12px 14px;
    }
  }

  @media (max-width: 768px) {
    .modal-container {
      display: flex;
      flex-direction: column;
      width: 98vw;
      height: 96vh;
      max-height: 96vh;
    }

    .modal-tabs {
      width: 100%;
      min-width: 0;
      flex-direction: row;
      overflow-x: auto;
      border-right: none;
      border-bottom: 1px solid var(--border-subtle);
      flex-shrink: 0;
    }

    .modal-tabs .tab-btn {
      width: auto;
      white-space: nowrap;
      flex-shrink: 0;
    }

    .nav-section-title {
      display: none;
    }

    .provider-workspace {
      display: flex;
      flex-direction: column;
      flex: 1;
      min-height: 0;
    }

    .provider-rail {
      max-height: 160px;
      flex-shrink: 0;
      border-right: none;
      border-bottom: 1px solid var(--border-subtle);
    }
  }
</style>
