import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount } from 'svelte';

const { invokeMock } = vi.hoisted(() => ({ invokeMock: vi.fn() }));
vi.mock('@tauri-apps/api/core', () => ({ invoke: invokeMock }));

import TopBar from '../components/TopBar.svelte';
import ConnectionManager from '../components/ConnectionManager.svelte';
import SettingsModal from '../components/SettingsModal.svelte';
import App from '../App.svelte';
import { getRuntimeProfileStatus } from '../services/tauriClient';
import * as tauriClient from '../services/tauriClient';
import type { HostItem, RuntimeProfileStatus, SessionInfo, AiChatMessage } from '../types/workspace';
import {
  TestCleanupTracker,
  executeLifecycleTeardown,
  flushUi,
  safeMountHelper,
  safeUnmountHelper,
} from './fixtures/trialCleanupHelper';

describe('Isolated Trial Profile and Credential Lifetime Presentation', () => {
  let target: HTMLElement;
  let tracker: TestCleanupTracker;
  let preexistingTauriInternalsDesc: PropertyDescriptor | undefined;

  function safeMount<T extends Record<string, any>>(
    component: any,
    options: { target: HTMLElement; props?: T }
  ): ReturnType<typeof mount> {
    return safeMountHelper(tracker, component, options);
  }

  async function safeUnmount(
    instance: ReturnType<typeof mount>,
    unmountFn?: (inst: any) => Promise<void> | void
  ): Promise<void> {
    await safeUnmountHelper(tracker, instance, unmountFn);
  }

  beforeEach(() => {
    preexistingTauriInternalsDesc = Object.getOwnPropertyDescriptor(window, '__TAURI_INTERNALS__');
    tracker = new TestCleanupTracker();
    target = document.createElement('div');
    document.body.appendChild(target);
    invokeMock.mockReset();
  });

  afterEach(async () => {
    await executeLifecycleTeardown({
      tracker,
      target,
      preexistingDescriptor: preexistingTauriInternalsDesc,
      restoreMocks: () => vi.restoreAllMocks(),
      flush: flushUi,
    });
  });

  it('getRuntimeProfileStatus returns normal production default in browser mock mode', async () => {
    const status = await getRuntimeProfileStatus();
    expect(status.isIsolatedTrial).toBe(false);
    expect(status.memoryOnlyCredentials).toBe(false);
    expect(status.profileDir).toBeNull();
    expect(status.dataDir).toBeNull();
    expect(status.stagingDir).toBeNull();
    expect(status.webview2Dir).toBeNull();
    expect(status.sshAgentSupported).toBe(false);
  });

  it('TopBar shows isolated trial badge only when in trial mode', async () => {
    // 1. Normal mode
    const topBarNormal = safeMount(TopBar, {
      target,
      props: {
        isIsolatedTrial: false,
        isLoadingRuntimeProfile: false,
        profileLoadError: null,
      },
    });
    await flushUi();
    expect(target.querySelector('[data-testid="isolated-trial-badge"]')).toBeNull();
    expect(target.querySelector('[data-testid="profile-load-error-badge"]')).toBeNull();
    expect(target.querySelector('[data-testid="profile-load-pending-badge"]')).toBeNull();
    await safeUnmount(topBarNormal);
    target.innerHTML = '';

    // 2. Isolated trial mode
    const topBarTrial = safeMount(TopBar, {
      target,
      props: {
        isIsolatedTrial: true,
        isLoadingRuntimeProfile: false,
        profileLoadError: null,
      },
    });
    await flushUi();
    const trialBadge = target.querySelector('[data-testid="isolated-trial-badge"]');
    expect(trialBadge).not.toBeNull();
    expect(trialBadge?.textContent).toContain('独立试验 (Isolated Trial)');
    await safeUnmount(topBarTrial);
    target.innerHTML = '';

    // 3. Error mode: profile status load failed
    const topBarError = safeMount(TopBar, {
      target,
      props: {
        isIsolatedTrial: false,
        profileLoadError: 'Native IPC failure',
        isLoadingRuntimeProfile: false,
      },
    });
    await flushUi();
    const errorBadge = target.querySelector('[data-testid="profile-load-error-badge"]');
    expect(errorBadge).not.toBeNull();
    expect(errorBadge?.textContent).toContain('配置状态异常 (未经验证)');
    await safeUnmount(topBarError);
    target.innerHTML = '';

    // 4. Pending mode: profile status check in-flight
    const topBarPending = safeMount(TopBar, {
      target,
      props: {
        isIsolatedTrial: false,
        profileLoadError: null,
        isLoadingRuntimeProfile: true,
      },
    });
    await flushUi();
    const pendingBadge = target.querySelector('[data-testid="profile-load-pending-badge"]');
    expect(pendingBadge).not.toBeNull();
    expect(pendingBadge?.textContent).toContain('配置状态检测中...');
    await safeUnmount(topBarPending);
  });

  it('ConnectionManager truthfully presents memory-only credentials in trial mode', async () => {
    const sampleHostPassword: HostItem = {
      id: 'srv-trial-pw',
      name: 'Trial Password Host',
      host: '10.0.0.1',
      port: 22,
      protocol: 'SSH',
      authMethod: 'password',
      username: 'root',
      os: 'linux',
      latencyMs: 15,
      group: '开发环境',
      isFavorite: false,
      isDemo: false,
    };

    const sampleHostKey: HostItem = {
      id: 'srv-trial-key',
      name: 'Trial Key Host',
      host: '10.0.0.2',
      port: 22,
      protocol: 'SSH',
      authMethod: 'key_file',
      username: 'admin',
      os: 'linux',
      latencyMs: 20,
      group: '开发环境',
      isFavorite: false,
      isDemo: false,
    };

    // --- 1. Normal confirmed mode ---
    const connNormal = safeMount(ConnectionManager, {
      target,
      props: {
        hosts: [sampleHostPassword],
        isIsolatedTrial: false,
        memoryOnlyCredentials: false,
        isLoadingRuntimeProfile: false,
        profileLoadError: null,
      },
    });
    await flushUi();

    // Trigger edit modal via required real selector
    const editBtnNormal = target.querySelector<HTMLButtonElement>('button[aria-label="编辑主机"]');
    expect(editBtnNormal).not.toBeNull();
    editBtnNormal!.click();
    await flushUi();

    expect(target.textContent).toContain('系统钥匙串凭据 (OS Keyring)');
    expect(target.textContent).toContain('已受保护');
    expect(target.textContent).not.toContain('独立试验会话凭据 (内存隔离)');
    const pwdInputNormal = target.querySelector<HTMLInputElement>('[data-testid="input-host-password"]');
    expect(pwdInputNormal).not.toBeNull();
    expect(pwdInputNormal?.placeholder).toBe('输入主机密码');

    await safeUnmount(connNormal);
    target.innerHTML = '';

    // --- 2. Isolated trial mode with password host ---
    const connTrialPw = safeMount(ConnectionManager, {
      target,
      props: {
        hosts: [sampleHostPassword],
        isIsolatedTrial: true,
        memoryOnlyCredentials: true,
        isLoadingRuntimeProfile: false,
        profileLoadError: null,
      },
    });
    await flushUi();

    const editBtnTrialPw = target.querySelector<HTMLButtonElement>('button[aria-label="编辑主机"]');
    expect(editBtnTrialPw).not.toBeNull();
    editBtnTrialPw!.click();
    await flushUi();

    expect(target.textContent).toContain('独立试验会话凭据 (内存隔离)');
    const trialPill = target.querySelector('[data-testid="trial-credential-pill"]');
    expect(trialPill).not.toBeNull();
    expect(trialPill?.textContent).toContain('仅当前运行内存有效 (退出即销毁)');
    expect(target.textContent).not.toContain('系统钥匙串凭据 (OS Keyring)');

    const pwdLabelTrial = target.querySelector('label[for="f-password"]');
    expect(pwdLabelTrial?.textContent).toContain('(仅内存驻留)');
    const pwdInputTrial = target.querySelector<HTMLInputElement>('[data-testid="input-host-password"]');
    expect(pwdInputTrial?.placeholder).toContain('仅内存暂存，退出即销毁');

    await safeUnmount(connTrialPw);
    target.innerHTML = '';

    // --- 3. Isolated trial mode with key_file host ---
    const connTrialKey = safeMount(ConnectionManager, {
      target,
      props: {
        hosts: [sampleHostKey],
        isIsolatedTrial: true,
        memoryOnlyCredentials: true,
        isLoadingRuntimeProfile: false,
        profileLoadError: null,
      },
    });
    await flushUi();

    const editBtnTrialKey = target.querySelector<HTMLButtonElement>('button[aria-label="编辑主机"]');
    expect(editBtnTrialKey).not.toBeNull();
    editBtnTrialKey!.click();
    await flushUi();
    const keySummaryTrialKey = target.querySelector<HTMLElement>('[data-testid="key-details-summary"]');
    const keyDisclosureTrialKey = target.querySelector<HTMLDetailsElement>('[data-testid="key-details-disclosure"]');
    expect(keySummaryTrialKey).not.toBeNull();
    expect(keyDisclosureTrialKey).not.toBeNull();
    keySummaryTrialKey!.click();
    await flushUi();
    expect(keyDisclosureTrialKey!.open).toBe(true);

    const privKeyLabelTrial = target.querySelector('label[for="f-privkey"]');
    expect(privKeyLabelTrial?.textContent).toContain('私钥内容 (可选，仅当前会话内存有效，退出即失效)');
    expect(privKeyLabelTrial?.textContent).not.toContain('安全存入系统钥匙串');

    const passphraseLabelTrial = target.querySelector('label[for="f-passphrase"]');
    expect(passphraseLabelTrial?.textContent).toContain('私钥解密密码短语 (仅内存驻留)');
    const passphraseInputTrial = target.querySelector<HTMLInputElement>('[data-testid="input-host-passphrase"]');
    expect(passphraseInputTrial?.placeholder).toContain('仅内存暂存，退出即销毁');

    await safeUnmount(connTrialKey);
    target.innerHTML = '';

    // --- 4. Pending / unknown status mode ---
    const connPending = safeMount(ConnectionManager, {
      target,
      props: {
        hosts: [sampleHostKey],
        isIsolatedTrial: false,
        memoryOnlyCredentials: false,
        isLoadingRuntimeProfile: true,
        profileLoadError: null,
      },
    });
    await flushUi();

    const editBtnPending = target.querySelector<HTMLButtonElement>('button[aria-label="编辑主机"]');
    expect(editBtnPending).not.toBeNull();
    editBtnPending!.click();
    await flushUi();
    const keySummaryPending = target.querySelector<HTMLElement>('[data-testid="key-details-summary"]');
    const keyDisclosurePending = target.querySelector<HTMLDetailsElement>('[data-testid="key-details-disclosure"]');
    expect(keySummaryPending).not.toBeNull();
    expect(keyDisclosurePending).not.toBeNull();
    keySummaryPending!.click();
    await flushUi();
    expect(keyDisclosurePending!.open).toBe(true);

    expect(target.textContent).toContain('凭据存储状态 (检测中)');
    const pendingPill = target.querySelector('[data-testid="pending-credential-pill"]');
    expect(pendingPill).not.toBeNull();
    expect(pendingPill?.textContent).toContain('检测中...');
    expect(target.textContent).not.toContain('系统钥匙串凭据 (OS Keyring)');
    expect(target.textContent).not.toContain('已受保护');
    // Private key label must be neutral, NO affirmative keyring claims
    const privKeyLabelPending = target.querySelector('label[for="f-privkey"]');
    expect(privKeyLabelPending?.textContent).toBe('私钥内容 (可选)');

    await safeUnmount(connPending);
    target.innerHTML = '';

    // --- 5. Profile load error mode ---
    const connError = safeMount(ConnectionManager, {
      target,
      props: {
        hosts: [sampleHostKey],
        isIsolatedTrial: false,
        memoryOnlyCredentials: false,
        isLoadingRuntimeProfile: false,
        profileLoadError: 'Verification error',
      },
    });
    await flushUi();

    const editBtnError = target.querySelector<HTMLButtonElement>('button[aria-label="编辑主机"]');
    expect(editBtnError).not.toBeNull();
    editBtnError!.click();
    await flushUi();
    const keySummaryError = target.querySelector<HTMLElement>('[data-testid="key-details-summary"]');
    const keyDisclosureError = target.querySelector<HTMLDetailsElement>('[data-testid="key-details-disclosure"]');
    expect(keySummaryError).not.toBeNull();
    expect(keyDisclosureError).not.toBeNull();
    keySummaryError!.click();
    await flushUi();
    expect(keyDisclosureError!.open).toBe(true);

    expect(target.textContent).toContain('凭据存储状态 (未验证)');
    const errorPill = target.querySelector('[data-testid="error-credential-pill"]');
    expect(errorPill).not.toBeNull();
    expect(errorPill?.textContent).toContain('状态未经验证');
    expect(target.textContent).not.toContain('系统钥匙串凭据 (OS Keyring)');
    expect(target.textContent).not.toContain('已受保护');
    const privKeyLabelError = target.querySelector('label[for="f-privkey"]');
    expect(privKeyLabelError?.textContent).toBe('私钥内容 (可选)');

    await safeUnmount(connError);
  });

  it('SettingsModal truthfully presents memory-only AI provider API key in trial mode', async () => {
    // 1. Normal mode (provider with hasApiKey: true truthfully shows retain-existing placeholder)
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
        isDefault: true,
      },
    ]);

    const modalNormal = safeMount(SettingsModal, {
      target,
      props: {
        isOpen: true,
        onClose: vi.fn(),
        isIsolatedTrial: false,
        memoryOnlyCredentials: false,
        isLoadingRuntimeProfile: false,
        profileLoadError: null,
      },
    });
    await flushUi();

    const providerTabNormal = target.querySelector<HTMLButtonElement>('[data-testid="tab-providers"]');
    expect(providerTabNormal).not.toBeNull();
    providerTabNormal!.click();
    await flushUi();

    const chipNormal = target.querySelector('[data-testid="provider-security-chip"]');
    expect(chipNormal?.textContent).toContain('密钥留在原生保密仓');
    expect(target.textContent).toContain('留空保留现有密钥');
    const keyInputNormal = target.querySelector<HTMLInputElement>('#p-key');
    expect(keyInputNormal?.placeholder).toBe('••••••••••••••••');

    await safeUnmount(modalNormal);
    listSpy.mockRestore();
    target.innerHTML = '';

    // 2. Isolated trial mode
    const modalTrial = safeMount(SettingsModal, {
      target,
      props: {
        isOpen: true,
        onClose: vi.fn(),
        isIsolatedTrial: true,
        memoryOnlyCredentials: true,
        isLoadingRuntimeProfile: false,
        profileLoadError: null,
      },
    });
    await flushUi();

    const providerTabTrial = target.querySelector<HTMLButtonElement>('[data-testid="tab-providers"]');
    expect(providerTabTrial).not.toBeNull();
    providerTabTrial!.click();
    await flushUi();

    const chipTrial = target.querySelector('[data-testid="provider-security-chip"]');
    expect(chipTrial?.textContent).toContain('密钥仅存留于内存（退出即销毁）');
    expect(target.textContent).toContain('试验模式：仅内存保存，退出即失效');
    const keyInputTrial = target.querySelector<HTMLInputElement>('#p-key');
    expect(keyInputTrial?.placeholder).toContain('退出即销毁');

    await safeUnmount(modalTrial);
    target.innerHTML = '';

    // 3. Pending mode
    const modalPending = safeMount(SettingsModal, {
      target,
      props: {
        isOpen: true,
        onClose: vi.fn(),
        isIsolatedTrial: false,
        memoryOnlyCredentials: false,
        isLoadingRuntimeProfile: true,
        profileLoadError: null,
      },
    });
    await flushUi();

    const providerTabPending = target.querySelector<HTMLButtonElement>('[data-testid="tab-providers"]');
    expect(providerTabPending).not.toBeNull();
    providerTabPending!.click();
    await flushUi();

    const chipPending = target.querySelector('[data-testid="provider-security-chip"]');
    expect(chipPending?.textContent).toContain('正在检测存储状态...');
    expect(target.textContent).not.toContain('密钥留在原生保密仓');

    await safeUnmount(modalPending);
    target.innerHTML = '';

    // 4. Error mode
    const modalError = safeMount(SettingsModal, {
      target,
      props: {
        isOpen: true,
        onClose: vi.fn(),
        isIsolatedTrial: false,
        memoryOnlyCredentials: false,
        isLoadingRuntimeProfile: false,
        profileLoadError: 'Storage query failed',
      },
    });
    await flushUi();

    const providerTabError = target.querySelector<HTMLButtonElement>('[data-testid="tab-providers"]');
    expect(providerTabError).not.toBeNull();
    providerTabError!.click();
    await flushUi();

    const chipError = target.querySelector('[data-testid="provider-security-chip"]');
    expect(chipError?.textContent).toContain('密钥存储状态未经验证');
    expect(target.textContent).not.toContain('密钥留在原生保密仓');

    await safeUnmount(modalError);
  });

  it('App workspace initializes cleanly in trial profile without auto-connect or placeholder seeding', async () => {
    const fakeSession: SessionInfo = {
      sessionId: 'sess-1',
      hostId: 'host-1',
      hostName: 'Test Host',
      status: 'connected',
      lastActivityUtc: Date.now(),
      isDemo: false,
      generation: 1,
    };
    const fakeChatMessage: AiChatMessage = {
      id: 'msg-1',
      role: 'assistant',
      content: 'hello',
    };

    const connectSpy = vi.spyOn(tauriClient, 'connectSession').mockResolvedValue(fakeSession);
    const testAiSpy = vi.spyOn(tauriClient, 'testAiProvider').mockResolvedValue({ success: true, message: 'Connected' });
    const sendAiSpy = vi.spyOn(tauriClient, 'sendAiChatMessage').mockResolvedValue(fakeChatMessage);
    const fetchModelsSpy = vi.spyOn(tauriClient, 'fetchAiProviderModels').mockResolvedValue(['model-a']);

    vi.spyOn(tauriClient, 'getRuntimeProfileStatus').mockResolvedValue({
      isIsolatedTrial: true,
      profileDir: 'D:\\test_profile',
      dataDir: 'D:\\test_profile\\data',
      stagingDir: 'D:\\test_profile\\staging',
      webview2Dir: 'D:\\test_profile\\webview2',
      memoryOnlyCredentials: true,
      sshAgentSupported: false,
    });
    vi.spyOn(tauriClient, 'listHosts').mockResolvedValue([]);
    vi.spyOn(tauriClient, 'listActiveSessions').mockResolvedValue([]);

    const app = safeMount(App, {
      target,
    });
    await flushUi();

    // Verify top bar shows trial badge
    const badge = target.querySelector('[data-testid="isolated-trial-badge"]');
    expect(badge).not.toBeNull();
    expect(badge?.textContent).toContain('独立试验 (Isolated Trial)');

    // Verify session badge indicates 0 connected sessions
    const sessionBadge = target.querySelector('.session-badge');
    expect(sessionBadge?.textContent).toContain('0');

    // Assert NO unexpected network connect or AI provider calls were dispatched during startup
    expect(connectSpy).not.toHaveBeenCalled();
    expect(testAiSpy).not.toHaveBeenCalled();
    expect(sendAiSpy).not.toHaveBeenCalled();
    expect(fetchModelsSpy).not.toHaveBeenCalled();

    await safeUnmount(app);
  });

  it('App workspace truthful presentation under pending and rejected profile load', async () => {
    const profileDeferred = tracker.createDeferred<RuntimeProfileStatus>({
      isIsolatedTrial: true,
      profileDir: 'D:\\test_profile',
      dataDir: 'D:\\test_profile\\data',
      stagingDir: 'D:\\test_profile\\staging',
      webview2Dir: 'D:\\test_profile\\webview2',
      memoryOnlyCredentials: true,
      sshAgentSupported: false,
    });

    const fakeSession: SessionInfo = {
      sessionId: 'sess-1',
      hostId: 'host-1',
      hostName: 'Test Host',
      status: 'connected',
      lastActivityUtc: Date.now(),
      isDemo: false,
      generation: 1,
    };

    const connectSpy = vi.spyOn(tauriClient, 'connectSession').mockResolvedValue(fakeSession);
    const testAiSpy = vi.spyOn(tauriClient, 'testAiProvider').mockResolvedValue({ success: true, message: 'Connected' });

    vi.spyOn(tauriClient, 'getRuntimeProfileStatus').mockReturnValue(profileDeferred.promise);
    vi.spyOn(tauriClient, 'listHosts').mockResolvedValue([]);
    vi.spyOn(tauriClient, 'listActiveSessions').mockResolvedValue([]);

    // 1. Mount while profile read is pending
    const app = safeMount(App, { target });
    await flushUi();

    // Pending badge must be displayed
    const pendingBadge = target.querySelector('[data-testid="profile-load-pending-badge"]');
    expect(pendingBadge).not.toBeNull();
    expect(pendingBadge?.textContent).toContain('配置状态检测中...');

    // No connect or provider calls
    expect(connectSpy).not.toHaveBeenCalled();
    expect(testAiSpy).not.toHaveBeenCalled();

    // Now resolve deferred with trial profile
    profileDeferred.resolve({
      isIsolatedTrial: true,
      profileDir: 'D:\\test_profile',
      dataDir: 'D:\\test_profile\\data',
      stagingDir: 'D:\\test_profile\\staging',
      webview2Dir: 'D:\\test_profile\\webview2',
      memoryOnlyCredentials: true,
      sshAgentSupported: false,
    });
    await flushUi();

    // Pending badge replaced with trial badge
    expect(target.querySelector('[data-testid="profile-load-pending-badge"]')).toBeNull();
    const trialBadge = target.querySelector('[data-testid="isolated-trial-badge"]');
    expect(trialBadge).not.toBeNull();
    expect(trialBadge?.textContent).toContain('独立试验 (Isolated Trial)');

    await safeUnmount(app);
    target.innerHTML = '';

    // 2. Profile rejection error case
    vi.spyOn(tauriClient, 'getRuntimeProfileStatus').mockRejectedValue(new Error('Native IPC crashed'));

    const appError = safeMount(App, { target });
    await flushUi();

    const errorBadge = target.querySelector('[data-testid="profile-load-error-badge"]');
    expect(errorBadge).not.toBeNull();
    expect(errorBadge?.textContent).toContain('配置状态异常 (未经验证)');

    expect(connectSpy).not.toHaveBeenCalled();
    expect(testAiSpy).not.toHaveBeenCalled();

    await safeUnmount(appError);
  });

  it('Late profile settlement after unmount does not trigger further actions on dead instance', async () => {
    const profileDeferred = tracker.createDeferred<RuntimeProfileStatus>({
      isIsolatedTrial: true,
      profileDir: 'D:\\late_profile',
      dataDir: 'D:\\late_profile\\data',
      stagingDir: 'D:\\late_profile\\staging',
      webview2Dir: 'D:\\late_profile\\webview2',
      memoryOnlyCredentials: true,
      sshAgentSupported: false,
    });

    const fakeSession: SessionInfo = {
      sessionId: 'sess-1',
      hostId: 'host-1',
      hostName: 'Test Host',
      status: 'connected',
      lastActivityUtc: Date.now(),
      isDemo: false,
      generation: 1,
    };

    vi.spyOn(tauriClient, 'getRuntimeProfileStatus').mockReturnValue(profileDeferred.promise);
    const listHostsSpy = vi.spyOn(tauriClient, 'listHosts').mockResolvedValue([]);
    const connectSpy = vi.spyOn(tauriClient, 'connectSession').mockResolvedValue(fakeSession);

    const app = safeMount(App, { target });
    await flushUi();

    // Unmount BEFORE profile deferred settles
    await safeUnmount(app);

    const callsBeforeSettlement = listHostsSpy.mock.calls.length;

    // Settle deferred late
    profileDeferred.resolve({
      isIsolatedTrial: true,
      profileDir: 'D:\\late_profile',
      dataDir: 'D:\\late_profile\\data',
      stagingDir: 'D:\\late_profile\\staging',
      webview2Dir: 'D:\\late_profile\\webview2',
      memoryOnlyCredentials: true,
      sshAgentSupported: false,
    });
    await flushUi();

    // listHosts must NOT have been called after unmount
    expect(listHostsSpy.mock.calls.length).toBe(callsBeforeSettlement);
    expect(connectSpy).not.toHaveBeenCalled();
  });

  it('TestCleanupTracker stays pending until completion, reports disposer failure while continuing cleanup, and settles deferreds', async () => {
    const testTracker = new TestCleanupTracker();
    let disposer2Called = false;
    let deferredResolvedValue: string | null = null;

    // 1. Register an async disposer that simulates a pending task; owned by suite tracker as fail-safe
    let resolveAsyncDisposer!: () => void;
    const asyncDisposerDeferred = tracker.createDeferred<void>();
    resolveAsyncDisposer = () => asyncDisposerDeferred.settleIfPending();

    testTracker.registerDisposer(async () => {
      await asyncDisposerDeferred.promise;
    });

    // 2. Register an owned deferred
    const deferred = testTracker.createDeferred<string>('auto-settled');
    deferred.promise.then((val) => {
      deferredResolvedValue = val;
    });

    // 3. Register a failing disposer and a second disposer
    testTracker.registerDisposer(async () => {
      disposer2Called = true;
    });
    testTracker.registerDisposer(async () => {
      throw new Error('disposer failure demonstration');
    });

    // Start cleanup
    const cleanupPromise = testTracker.runCleanup();
    try {
      expect(testTracker.isCleanupRunning).toBe(true);
      expect(testTracker.isCleanupCompleted).toBe(false);
    } finally {
      // Guaranteed settlement even if earlier assertions fail
      resolveAsyncDisposer();
    }

    // Expect cleanupPromise to reject because of the failing disposer
    await expect(cleanupPromise).rejects.toThrow('disposer failure demonstration');

    // Required remaining cleanup must still have completed
    expect(disposer2Called).toBe(true);
    expect(testTracker.isCleanupCompleted).toBe(true);
    expect(deferred.isSettled()).toBe(true);
    expect(deferredResolvedValue).toBe('auto-settled');
  });

  it('safeMount registers instance and safeUnmount retains ownership until unmount completes or reconciles on failure', async () => {
    const localTracker = new TestCleanupTracker();
    const localTarget = document.createElement('div');
    target.appendChild(localTarget);

    // 1. Controllable pending completion: verify ownership is retained while disposal is in-flight, then released
    const pendingDeferred = tracker.createDeferred<void>();
    let pendingUnmountInvoked = false;
    let instance1Unmounted = false;
    const controllableUnmount = async (inst: any) => {
      pendingUnmountInvoked = true;
      await pendingDeferred.promise;
      instance1Unmounted = true;
      await unmount(inst);
    };

    const instance1 = safeMountHelper(localTracker, TopBar, {
      target: localTarget,
      props: { isIsolatedTrial: false },
    });
    const finalDisposeInstance1 = async () => {
      if (!instance1Unmounted) {
        instance1Unmounted = true;
        await unmount(instance1);
      }
    };
    tracker.registerDisposer(finalDisposeInstance1);
    expect(localTracker.hasInstance(instance1)).toBe(true);

    let pendingFinished = false;
    const pendingPromise = safeUnmountHelper(localTracker, instance1, controllableUnmount).then(() => {
      pendingFinished = true;
    });

    try {
      await Promise.resolve();
      expect(pendingUnmountInvoked).toBe(true);
      expect(pendingFinished).toBe(false);
      expect(localTracker.hasInstance(instance1)).toBe(true); // Ownership retained during in-flight disposal
    } finally {
      pendingDeferred.settleIfPending();
      await pendingPromise;
    }
    expect(pendingFinished).toBe(true);
    expect(localTracker.hasInstance(instance1)).toBe(false); // Relinquished on completion
    expect(instance1Unmounted).toBe(true);

    // 2. Controllable rejection / failure: verify ownership is retained during execution and reconciled on failure
    const rejectDeferred = tracker.createDeferred<void>();
    let rejectUnmountInvoked = false;
    const rejectingUnmount = async (_inst: any) => {
      rejectUnmountInvoked = true;
      await rejectDeferred.promise;
      throw new Error('Controllable unmount failure');
    };

    const instance2 = safeMountHelper(localTracker, TopBar, {
      target: localTarget,
      props: { isIsolatedTrial: false },
    });
    let instance2Unmounted = false;
    const finalDisposeInstance2 = async () => {
      if (!instance2Unmounted) {
        instance2Unmounted = true;
        await unmount(instance2);
      }
    };
    tracker.registerDisposer(finalDisposeInstance2);
    expect(localTracker.hasInstance(instance2)).toBe(true);

    let rejectFinished = false;
    let rejectError: unknown = null;
    const rejectPromise = safeUnmountHelper(localTracker, instance2, rejectingUnmount)
      .then(() => {
        rejectFinished = true;
      })
      .catch((err) => {
        rejectError = err;
      });

    try {
      await Promise.resolve();
      expect(rejectUnmountInvoked).toBe(true);
      expect(rejectFinished).toBe(false);
      expect(localTracker.hasInstance(instance2)).toBe(true); // Retained while pending rejection
    } finally {
      rejectDeferred.settleIfPending();
      await rejectPromise;
    }
    expect(rejectFinished).toBe(false);
    expect(rejectError).toBeInstanceOf(Error);
    expect((rejectError as Error).message).toBe('Controllable unmount failure');
    expect(localTracker.hasInstance(instance2)).toBe(false); // Ownership reconciled/unregistered on failure

    // Guaranteed actual Svelte disposal of instance2 after rejection reconciliation
    await finalDisposeInstance2();
    expect(instance2Unmounted).toBe(true);

    // 3. Normal svelte unmount execution via safeUnmount wrapper
    let instance3Unmounted = false;
    const instance3 = safeMountHelper(localTracker, TopBar, {
      target: localTarget,
      props: { isIsolatedTrial: false },
    });
    const finalDisposeInstance3 = async () => {
      if (!instance3Unmounted) {
        instance3Unmounted = true;
        await unmount(instance3);
      }
    };
    tracker.registerDisposer(finalDisposeInstance3);
    expect(localTracker.hasInstance(instance3)).toBe(true);
    await safeUnmountHelper(localTracker, instance3);
    instance3Unmounted = true;
    expect(localTracker.hasInstance(instance3)).toBe(false);
    expect(instance3Unmounted).toBe(true);
  });

  it('executeLifecycleTeardown propagates normal Error and falsy rejections, awaits pending owned work, restores native globals descriptor, and completes teardown', async () => {
    // Subcase 1: Falsy rejection with undefined is truthfully propagated and not swallowed
    const trackerFalsy = new TestCleanupTracker();
    trackerFalsy.registerDisposer(async () => {
      return Promise.reject(undefined);
    });

    const testTarget1 = document.createElement('div');
    document.body.appendChild(testTarget1);
    let mockRestore1Called = false;
    let mockFlush1Called = false;

    // Set a known preexisting descriptor on __TAURI_INTERNALS__
    const originalPreexisting = { value: { customFlag: 42 }, configurable: true, writable: true };
    Object.defineProperty(window, '__TAURI_INTERNALS__', originalPreexisting);

    // Pollute the property during test
    (window as any).__TAURI_INTERNALS__ = { polluted: true };

    let falsyErrorCaught: unknown = "NOT_THROWN";
    let falsyThrown = false;
    try {
      await executeLifecycleTeardown({
        tracker: trackerFalsy,
        target: testTarget1,
        preexistingDescriptor: originalPreexisting,
        restoreMocks: () => { mockRestore1Called = true; },
        flush: async () => { mockFlush1Called = true; },
      });
    } catch (err) {
      falsyThrown = true;
      falsyErrorCaught = err;
    }

    expect(falsyThrown).toBe(true);
    expect(falsyErrorCaught).toBeUndefined(); // Truthfully thrown undefined!
    expect(mockRestore1Called).toBe(true);
    expect(mockFlush1Called).toBe(true);
    expect(testTarget1.parentNode).toBeNull();
    // Preexisting descriptor restored
    expect((window as any).__TAURI_INTERNALS__.customFlag).toBe(42);

    // Subcase 2: Normal Error propagation and descriptor absence restoration
    const trackerNormal = new TestCleanupTracker();
    trackerNormal.registerDisposer(async () => {
      throw new Error('Normal teardown error');
    });

    const testTarget2 = document.createElement('div');
    document.body.appendChild(testTarget2);
    let mockRestore2Called = false;

    // Simulate preexisting absence (undefined descriptor)
    delete (window as any).__TAURI_INTERNALS__;
    (window as any).__TAURI_INTERNALS__ = { tempFlag: true };

    let normalErrorCaught: unknown = null;
    try {
      await executeLifecycleTeardown({
        tracker: trackerNormal,
        target: testTarget2,
        preexistingDescriptor: undefined,
        restoreMocks: () => { mockRestore2Called = true; },
        flush: flushUi,
      });
    } catch (err) {
      normalErrorCaught = err;
    }

    expect(normalErrorCaught).toBeInstanceOf(Error);
    expect((normalErrorCaught as Error).message).toBe('Normal teardown error');
    expect(mockRestore2Called).toBe(true);
    expect(testTarget2.parentNode).toBeNull();
    expect((window as any).__TAURI_INTERNALS__).toBeUndefined();

    // Subcase 3: Cleanup remains awaited while owned work is pending, with guaranteed settlement
    const trackerAsync = new TestCleanupTracker();
    let asyncDisposerFinished = false;
    const delayedDeferred = tracker.createDeferred<void>();

    trackerAsync.registerDisposer(async () => {
      await delayedDeferred.promise;
      asyncDisposerFinished = true;
    });

    let teardownResolved = false;
    const teardownPromise = executeLifecycleTeardown({
      tracker: trackerAsync,
      target: null,
      preexistingDescriptor: undefined,
      restoreMocks: () => {},
      flush: flushUi,
    }).then(() => {
      teardownResolved = true;
    });

    try {
      // Verify teardown is still awaiting while owned work is pending
      await Promise.resolve();
      expect(teardownResolved).toBe(false);
      expect(asyncDisposerFinished).toBe(false);
    } finally {
      // Guaranteed settlement and await even if earlier assertions fail
      delayedDeferred.settleIfPending();
      await teardownPromise;
    }
    expect(teardownResolved).toBe(true);
    expect(asyncDisposerFinished).toBe(true);

    // Subcase 4: Meaningful failure-path proof: delayed async work rejecting during teardown
    const trackerDelayedFail = new TestCleanupTracker();
    let failDisposerExecuted = false;
    const delayedFailDeferred = tracker.createDeferred<void>();

    trackerDelayedFail.registerDisposer(async () => {
      await delayedFailDeferred.promise;
      failDisposerExecuted = true;
      throw new Error('Delayed teardown disposer failure');
    });

    let delayedTeardownFinished = false;
    let delayedTeardownError: unknown = null;
    const delayedFailPromise = executeLifecycleTeardown({
      tracker: trackerDelayedFail,
      target: null,
      preexistingDescriptor: undefined,
      restoreMocks: () => {},
      flush: flushUi,
    })
      .then(() => {
        delayedTeardownFinished = true;
      })
      .catch((err) => {
        delayedTeardownError = err;
      });

    try {
      await Promise.resolve();
      expect(delayedTeardownFinished).toBe(false);
      expect(failDisposerExecuted).toBe(false);
    } finally {
      delayedFailDeferred.settleIfPending();
      await delayedFailPromise;
    }
    expect(delayedTeardownFinished).toBe(false);
    expect(failDisposerExecuted).toBe(true);
    expect(delayedTeardownError).toBeInstanceOf(Error);
    expect((delayedTeardownError as Error).message).toBe('Delayed teardown disposer failure');
  });

  it('getRuntimeProfileStatus invokes native get_runtime_profile_status and validates IPC payload contract', async () => {
    // Enable Tauri environment flag
    (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};

    const rawNativePayload: RuntimeProfileStatus = {
      isIsolatedTrial: true,
      profileDir: 'D:\\test_profile',
      dataDir: 'D:\\test_profile\\data',
      stagingDir: 'D:\\test_profile\\staging',
      webview2Dir: 'D:\\test_profile\\webview2',
      memoryOnlyCredentials: true,
      sshAgentSupported: false,
    };

    invokeMock.mockResolvedValueOnce(rawNativePayload);

    const result = await getRuntimeProfileStatus();

    expect(invokeMock).toHaveBeenCalledTimes(1);
    expect(invokeMock).toHaveBeenCalledWith('get_runtime_profile_status');
    expect(result).toEqual(rawNativePayload);
    expect(result.isIsolatedTrial).toBe(true);
    expect(result.memoryOnlyCredentials).toBe(true);
    expect(result.profileDir).toBe('D:\\test_profile');
    expect(result.dataDir).toBe('D:\\test_profile\\data');
    expect(result.stagingDir).toBe('D:\\test_profile\\staging');
    expect(result.webview2Dir).toBe('D:\\test_profile\\webview2');
    expect(result.sshAgentSupported).toBe(false);

    // Explicit literal true capability
    invokeMock.mockResolvedValueOnce({
      isIsolatedTrial: false,
      memoryOnlyCredentials: false,
      profileDir: null,
      dataDir: null,
      stagingDir: null,
      webview2Dir: null,
      sshAgentSupported: true,
    });
    const resultTrue = await getRuntimeProfileStatus();
    expect(resultTrue.sshAgentSupported).toBe(true);

    // Missing legacy capability defaults to false
    invokeMock.mockResolvedValueOnce({
      isIsolatedTrial: false,
      memoryOnlyCredentials: false,
    });
    const resultMissing = await getRuntimeProfileStatus();
    expect(resultMissing.sshAgentSupported).toBe(false);

    // Malformed non-boolean capability defaults to false (accepts only literal true)
    invokeMock.mockResolvedValueOnce({
      isIsolatedTrial: false,
      memoryOnlyCredentials: false,
      sshAgentSupported: 'true',
    });
    const resultMalformedCap = await getRuntimeProfileStatus();
    expect(resultMalformedCap.sshAgentSupported).toBe(false);

    // Malformed required booleans reject
    invokeMock.mockResolvedValueOnce({
      isIsolatedTrial: 'not-a-boolean',
      memoryOnlyCredentials: false,
    });
    await expect(getRuntimeProfileStatus()).rejects.toThrow('isIsolatedTrial must be a boolean');

    invokeMock.mockResolvedValueOnce({
      isIsolatedTrial: false,
      memoryOnlyCredentials: 123,
    });
    await expect(getRuntimeProfileStatus()).rejects.toThrow('memoryOnlyCredentials must be a boolean');

    // Non-object payload rejects
    invokeMock.mockResolvedValueOnce(null);
    await expect(getRuntimeProfileStatus()).rejects.toThrow('Invalid runtime profile status: expected an object');

    // Negative case: verify error propagation across IPC boundary
    invokeMock.mockRejectedValueOnce(new Error('Tauri IPC dispatch error'));
    await expect(getRuntimeProfileStatus()).rejects.toThrow('Tauri IPC dispatch error');
  });
});
