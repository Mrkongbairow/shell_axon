import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount } from 'svelte';

const { invokeMock } = vi.hoisted(() => ({ invokeMock: vi.fn() }));
vi.mock('@tauri-apps/api/core', () => ({ invoke: invokeMock }));

import ConnectionManager from '../components/ConnectionManager.svelte';
import App from '../App.svelte';
import SshAgentConnectionHarness from './fixtures/SshAgentConnectionHarness.svelte';
import { getRuntimeProfileStatus } from '../services/tauriClient';
import * as tauriClient from '../services/tauriClient';
import type { HostItem, RuntimeProfileStatus, SessionInfo } from '../types/workspace';
import {
  TestCleanupTracker,
  executeLifecycleTeardown,
  flushUi,
  safeMountHelper,
  safeUnmountHelper,
} from './fixtures/trialCleanupHelper';

describe('SSH Agent Authentication UI Capability & Guard Regressions', () => {
  let target: HTMLElement;
  let tracker: TestCleanupTracker;
  let preexistingTauriInternalsDesc: PropertyDescriptor | undefined;

  function safeMount<T extends Record<string, any>>(
    component: any,
    options: { target: HTMLElement; props?: T }
  ): ReturnType<typeof mount> {
    return safeMountHelper(tracker, component, options);
  }

  async function safeUnmount(instance: ReturnType<typeof mount>): Promise<void> {
    await safeUnmountHelper(tracker, instance);
  }

  function getRequiredElement<T extends HTMLElement>(container: HTMLElement, selector: string, description: string): T {
    const el = container.querySelector(selector) as T | null;
    if (!el) {
      throw new Error(`Required UI element not found: ${description} (selector: '${selector}')`);
    }
    return el;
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

  it('1. getRuntimeProfileStatus validates native IPC payload shape, canonical capability only, and defaults missing/malformed/snake_case to false', async () => {
    // Enable Tauri environment flag
    (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};

    // 1a. Explicit literal true
    invokeMock.mockResolvedValueOnce({
      isIsolatedTrial: false,
      memoryOnlyCredentials: false,
      profileDir: null,
      dataDir: 'C:\\data',
      stagingDir: null,
      webview2Dir: null,
      sshAgentSupported: true,
    });
    const statusTrue = await getRuntimeProfileStatus();
    expect(statusTrue.sshAgentSupported).toBe(true);
    expect(statusTrue.isIsolatedTrial).toBe(false);
    expect(statusTrue.memoryOnlyCredentials).toBe(false);

    // 1b. Explicit literal false
    invokeMock.mockResolvedValueOnce({
      isIsolatedTrial: false,
      memoryOnlyCredentials: false,
      sshAgentSupported: false,
    });
    const statusFalse = await getRuntimeProfileStatus();
    expect(statusFalse.sshAgentSupported).toBe(false);

    // 1c. Missing capability defaults to false
    invokeMock.mockResolvedValueOnce({
      isIsolatedTrial: false,
      memoryOnlyCredentials: false,
    });
    const statusMissing = await getRuntimeProfileStatus();
    expect(statusMissing.sshAgentSupported).toBe(false);

    // 1d. Canonical missing/null/nonboolean while snake_case alias is true MUST still evaluate to false
    invokeMock.mockResolvedValueOnce({
      isIsolatedTrial: false,
      memoryOnlyCredentials: false,
      ssh_agent_supported: true,
    });
    const statusMissingWithAlias = await getRuntimeProfileStatus();
    expect(statusMissingWithAlias.sshAgentSupported).toBe(false);

    invokeMock.mockResolvedValueOnce({
      isIsolatedTrial: false,
      memoryOnlyCredentials: false,
      sshAgentSupported: null,
      ssh_agent_supported: true,
    });
    const statusNullWithAlias = await getRuntimeProfileStatus();
    expect(statusNullWithAlias.sshAgentSupported).toBe(false);

    invokeMock.mockResolvedValueOnce({
      isIsolatedTrial: false,
      memoryOnlyCredentials: false,
      sshAgentSupported: 'true',
      ssh_agent_supported: true,
    });
    const statusStringWithAlias = await getRuntimeProfileStatus();
    expect(statusStringWithAlias.sshAgentSupported).toBe(false);

    invokeMock.mockResolvedValueOnce({
      isIsolatedTrial: false,
      memoryOnlyCredentials: false,
      sshAgentSupported: 1,
      ssh_agent_supported: true,
    });
    const statusNumWithAlias = await getRuntimeProfileStatus();
    expect(statusNumWithAlias.sshAgentSupported).toBe(false);

    // 1e. Malformed required booleans reject
    invokeMock.mockResolvedValueOnce({
      isIsolatedTrial: 'invalid',
      memoryOnlyCredentials: false,
    });
    await expect(getRuntimeProfileStatus()).rejects.toThrow('isIsolatedTrial must be a boolean');

    invokeMock.mockResolvedValueOnce({
      isIsolatedTrial: false,
      memoryOnlyCredentials: null,
    });
    await expect(getRuntimeProfileStatus()).rejects.toThrow('memoryOnlyCredentials must be a boolean');

    // 1f. Non-object or array payloads reject
    invokeMock.mockResolvedValueOnce(null);
    await expect(getRuntimeProfileStatus()).rejects.toThrow('Invalid runtime profile status: expected an object');

    invokeMock.mockResolvedValueOnce([1, 2, 3]);
    await expect(getRuntimeProfileStatus()).rejects.toThrow('Invalid runtime profile status: expected an object');

    // 1g. Native IPC dispatch rejection propagates
    invokeMock.mockRejectedValueOnce(new Error('Tauri command failure'));
    await expect(getRuntimeProfileStatus()).rejects.toThrow('Tauri command failure');

    // 1h. Browser fallback defaults to false
    delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
    const browserStatus = await getRuntimeProfileStatus();
    expect(browserStatus.sshAgentSupported).toBe(false);
  });

  it('2. Handler-level form submit denial for already-selected legacy Agent under pending, error, trial, memory-only, false, and missing capability with zero save/connect/secret calls, and recovery after permitted status', async () => {
    const legacyAgentHost: HostItem = {
      id: 'legacy-agent-denial-1',
      name: 'legacy-bastion',
      host: '10.10.10.10',
      port: 22,
      protocol: 'SSH',
      os: 'Linux',
      latencyMs: 10,
      username: 'ops',
      authMethod: 'agent',
      group: '未分组',
      status: 'offline',
      isFavorite: false,
      isDemo: false,
    };

    const onSaveHost = vi.fn().mockImplementation(async (hostData) => ({
      ...hostData,
      id: 'legacy-agent-denial-1',
      os: 'Linux',
      latencyMs: 12,
      status: 'online',
      isFavorite: false,
    }));
    const onConnectHost = vi.fn().mockResolvedValue({ status: 'connected' } as SessionInfo);
    const setHostCredentialsSpy = vi.spyOn(tauriClient, 'setHostCredentials');

    const harness = safeMount(SshAgentConnectionHarness, {
      target,
      props: {
        hosts: [legacyAgentHost],
        sshAgentSupported: true,
        isLoadingRuntimeProfile: true, // 1. Pending
        isIsolatedTrial: false,
        memoryOnlyCredentials: false,
        profileLoadError: null,
        onSaveHost,
        onConnectHost,
      },
    });
    await flushUi();

    const editBtn = getRequiredElement<HTMLButtonElement>(target, '.action-btn.edit-btn', 'Edit button');
    editBtn.click();
    await flushUi();

    const form = getRequiredElement<HTMLFormElement>(target, '.modal-form', 'Modal form');
    const agentRadio = getRequiredElement<HTMLInputElement>(target, '[data-testid="auth-radio-agent"]', 'Agent radio');
    expect(agentRadio.checked).toBe(true);

    // Negative State 1: Pending
    form.dispatchEvent(new Event('submit'));
    await flushUi();
    expect(onSaveHost).toHaveBeenCalledTimes(0);
    expect(onConnectHost).toHaveBeenCalledTimes(0);
    expect(setHostCredentialsSpy).toHaveBeenCalledTimes(0);
    let alert = getRequiredElement<HTMLElement>(target, '[role="alert"]', 'Form error alert');
    expect(alert.textContent).toContain('SSH Agent 状态正在检测中，暂不可用');

    // Negative State 2: Error
    (harness as any).setIsLoadingRuntimeProfile(false);
    (harness as any).setProfileLoadError('Daemon failure');
    await flushUi();
    form.dispatchEvent(new Event('submit'));
    await flushUi();
    expect(onSaveHost).toHaveBeenCalledTimes(0);
    expect(onConnectHost).toHaveBeenCalledTimes(0);
    expect(setHostCredentialsSpy).toHaveBeenCalledTimes(0);
    alert = getRequiredElement<HTMLElement>(target, '[role="alert"]', 'Form error alert');
    expect(alert.textContent).toContain('SSH Agent 运行时状态读取失败（Daemon failure），暂不可用');

    // Negative State 3: Trial
    (harness as any).setProfileLoadError(null);
    (harness as any).setIsIsolatedTrial(true);
    await flushUi();
    form.dispatchEvent(new Event('submit'));
    await flushUi();
    expect(onSaveHost).toHaveBeenCalledTimes(0);
    expect(onConnectHost).toHaveBeenCalledTimes(0);
    expect(setHostCredentialsSpy).toHaveBeenCalledTimes(0);
    alert = getRequiredElement<HTMLElement>(target, '[role="alert"]', 'Form error alert');
    expect(alert.textContent).toContain('独立试验会话与内存凭据模式下不支持使用 SSH Agent');

    // Negative State 4: Memory-only
    (harness as any).setIsIsolatedTrial(false);
    (harness as any).setMemoryOnlyCredentials(true);
    await flushUi();
    form.dispatchEvent(new Event('submit'));
    await flushUi();
    expect(onSaveHost).toHaveBeenCalledTimes(0);
    expect(onConnectHost).toHaveBeenCalledTimes(0);
    expect(setHostCredentialsSpy).toHaveBeenCalledTimes(0);
    alert = getRequiredElement<HTMLElement>(target, '[role="alert"]', 'Form error alert');
    expect(alert.textContent).toContain('独立试验会话与内存凭据模式下不支持使用 SSH Agent');

    // Negative State 5: Capability false
    (harness as any).setMemoryOnlyCredentials(false);
    (harness as any).setSshAgentSupported(false);
    await flushUi();
    form.dispatchEvent(new Event('submit'));
    await flushUi();
    expect(onSaveHost).toHaveBeenCalledTimes(0);
    expect(onConnectHost).toHaveBeenCalledTimes(0);
    expect(setHostCredentialsSpy).toHaveBeenCalledTimes(0);
    alert = getRequiredElement<HTMLElement>(target, '[role="alert"]', 'Form error alert');
    expect(alert.textContent).toContain('当前系统构建不支持 SSH Agent 认证');

    // Negative State 6: Capability missing / undefined
    (harness as any).setSshAgentSupported(undefined as unknown as boolean);
    await flushUi();
    form.dispatchEvent(new Event('submit'));
    await flushUi();
    expect(onSaveHost).toHaveBeenCalledTimes(0);
    expect(onConnectHost).toHaveBeenCalledTimes(0);
    expect(setHostCredentialsSpy).toHaveBeenCalledTimes(0);
    alert = getRequiredElement<HTMLElement>(target, '[role="alert"]', 'Form error alert');
    expect(alert.textContent).toContain('当前系统构建不支持 SSH Agent 认证');

    // Permitted state recovery: transition to supported
    (harness as any).setSshAgentSupported(true);
    await flushUi();

    // Now submit succeeds
    form.dispatchEvent(new Event('submit'));
    await flushUi();

    expect(onSaveHost).toHaveBeenCalledTimes(1);
    expect(onSaveHost).toHaveBeenCalledWith(
      expect.objectContaining({
        id: 'legacy-agent-denial-1',
        authMethod: 'agent',
      })
    );
    expect(onConnectHost).toHaveBeenCalledTimes(1);
    expect(onConnectHost).toHaveBeenCalledWith(
      expect.objectContaining({
        id: 'legacy-agent-denial-1',
        authMethod: 'agent',
      })
    );
    expect(setHostCredentialsSpy).toHaveBeenCalledTimes(0);
  });

  it('3. App delayed initial status, failure, retry button in real SSH form, in-flight deduplication, and enabling Agent upon success', async () => {
    const initialDeferred = tracker.createDeferred<RuntimeProfileStatus>();
    const retryDeferred = tracker.createDeferred<RuntimeProfileStatus>();

    let getRuntimeProfileStatusCallCount = 0;
    vi.spyOn(tauriClient, 'getRuntimeProfileStatus').mockImplementation(() => {
      getRuntimeProfileStatusCallCount++;
      if (getRuntimeProfileStatusCallCount === 1) {
        return initialDeferred.promise;
      }
      return retryDeferred.promise;
    });

    vi.spyOn(tauriClient, 'listHosts').mockResolvedValue([]);
    vi.spyOn(tauriClient, 'listActiveSessions').mockResolvedValue([]);
    vi.spyOn(tauriClient, 'listHostGroups').mockResolvedValue([]);
    vi.spyOn(tauriClient, 'listRecentHosts').mockResolvedValue({ entries: [], lastError: null });

    try {
      safeMount(App, { target });
      await flushUi();

      // Open new host modal while initial runtime profile read is still pending
      const addBtn = getRequiredElement<HTMLButtonElement>(target, 'button[title="新建主机连接"]', 'Create Host button');
      addBtn.click();
      await flushUi();

      // Form is real SSH form with default key_file auth
      const keyRadio = getRequiredElement<HTMLInputElement>(target, '[data-testid="auth-radio-key_file"]', 'Key file radio');
      expect(keyRadio.checked).toBe(true);

      // Assert pending presentation, disabled Agent, and exactly one profile read while pending
      expect(getRuntimeProfileStatusCallCount).toBe(1);

      const agentRadio = getRequiredElement<HTMLInputElement>(target, '[data-testid="auth-radio-agent"]', 'SSH Agent radio');
      expect(agentRadio.disabled).toBe(true);
      const agentPill = agentRadio.closest('.auth-pill');
      expect(agentPill?.textContent).toContain('不可用');

      const pendingPill = getRequiredElement<HTMLElement>(target, '[data-testid="pending-credential-pill"]', 'Pending credential pill');
      expect(pendingPill.textContent).toContain('检测中');
      expect(target.querySelector('[data-testid="profile-error-banner"]')).toBeNull();

      // Now reject the initial request and retain all existing failure/retry/duplicate-click/success checks
      initialDeferred.reject(new Error('Native profile daemon unavailable'));
      await flushUi();

      // Profile error banner is shown with retry button
      const errorBanner = getRequiredElement<HTMLElement>(target, '[data-testid="profile-error-banner"]', 'Profile error banner');
      expect(errorBanner.textContent).toContain('Native profile daemon unavailable');
      expect(target.querySelector('[data-testid="pending-credential-pill"]')).toBeNull();

      const retryBtn = getRequiredElement<HTMLButtonElement>(target, '[data-testid="btn-retry-runtime-profile"]', 'Retry button');
      expect(retryBtn.disabled).toBe(false);

      // Switch to password: retry button remains visible and active in real SSH form
      const pwdRadio = getRequiredElement<HTMLInputElement>(target, '[data-testid="auth-radio-password"]', 'Password radio');
      pwdRadio.click();
      await flushUi();
      expect(pwdRadio.checked).toBe(true);
      expect(target.querySelector('[data-testid="btn-retry-runtime-profile"]')).not.toBeNull();

      // Click retry button to initiate recovery
      retryBtn.click();
      await flushUi();

      // While retry is pending, clicking retry again must deduplicate (return in-flight task)
      expect(getRuntimeProfileStatusCallCount).toBe(2);
      retryBtn.click();
      await flushUi();
      expect(getRuntimeProfileStatusCallCount).toBe(2); // Still 2, deduplicated!

      // Agent is still disabled while pending
      expect(agentRadio.disabled).toBe(true);

      // Resolve the retry promise with permitted status
      retryDeferred.resolve({
        isIsolatedTrial: false,
        memoryOnlyCredentials: false,
        profileDir: null,
        dataDir: null,
        stagingDir: null,
        webview2Dir: null,
        sshAgentSupported: true,
      });
      await flushUi();

      // Now error banner is gone and Agent is enabled!
      expect(target.querySelector('[data-testid="profile-error-banner"]')).toBeNull();
      expect(agentRadio.disabled).toBe(false);
      expect(agentPill?.textContent).not.toContain('不可用');
    } finally {
      // Settle BOTH initial and retry deferred reads if pending, and flush before guaranteed unmount
      initialDeferred.settleIfPending({
        isIsolatedTrial: false,
        memoryOnlyCredentials: false,
        profileDir: null,
        dataDir: null,
        stagingDir: null,
        webview2Dir: null,
        sshAgentSupported: false,
      });
      retryDeferred.settleIfPending({
        isIsolatedTrial: false,
        memoryOnlyCredentials: false,
        profileDir: null,
        dataDir: null,
        stagingDir: null,
        webview2Dir: null,
        sshAgentSupported: false,
      });
      await flushUi();
    }
  });

  it('4. Agent save-and-connect with retained saved credential status, hidden drafts across all modes, and deferred save with auth switching => zero credential writes and saved object connect', async () => {
    const existingHost: HostItem = {
      id: 'host-multi-draft-99',
      name: 'Multi Draft Bastion',
      host: 'bastion.corp.local',
      port: 22,
      protocol: 'SSH',
      os: 'Linux',
      latencyMs: 15,
      username: 'devops',
      authMethod: 'password',
      group: '生产环境',
      status: 'offline',
      isFavorite: false,
      isDemo: false,
    };

    vi.spyOn(tauriClient, 'getHostCredentialStatus').mockResolvedValue({
      hostId: 'host-multi-draft-99',
      hasPassword: true,
      hasPrivateKey: true,
      hasPassphrase: true,
    });

    let resolveSave: ((val: HostItem) => void) | undefined;
    const savePromise = new Promise<HostItem>((resolve) => {
      resolveSave = resolve;
    });

    const onSaveHost = vi.fn().mockImplementation(() => savePromise);
    const onConnectHost = vi.fn().mockResolvedValue({ status: 'connected' } as SessionInfo);
    const setHostCredentialsSpy = vi.spyOn(tauriClient, 'setHostCredentials');

    try {
      safeMount(ConnectionManager, {
        target,
        props: {
          hosts: [existingHost],
          sshAgentSupported: true,
          isLoadingRuntimeProfile: false,
          isIsolatedTrial: false,
          memoryOnlyCredentials: false,
          profileLoadError: null,
          onSaveHost,
          onConnectHost,
        },
      });
      await flushUi();

      const editBtn = getRequiredElement<HTMLButtonElement>(target, '.action-btn.edit-btn', 'Edit button');
      editBtn.click();
      await flushUi();

      // In password tab: enter draft password
      const pwdInput = getRequiredElement<HTMLInputElement>(target, '[data-testid="input-host-password"]', 'Password input');
      pwdInput.value = 'draft-secret-password-123';
      pwdInput.dispatchEvent(new Event('input'));
      await flushUi();

      // Switch to key_file tab: enter draft keyPath, privateKey, passphrase
      const keyRadio = getRequiredElement<HTMLInputElement>(target, '[data-testid="auth-radio-key_file"]', 'Key file radio');
      keyRadio.click();
      await flushUi();

      const keySummary = getRequiredElement<HTMLElement>(target, '[data-testid="key-details-summary"]', 'Key details summary');
      keySummary.click();
      await flushUi();

      const keyPathInput = getRequiredElement<HTMLInputElement>(target, '[data-testid="input-host-keypath"]', 'Key path input');
      keyPathInput.value = 'C:\\secrets\\id_rsa';
      keyPathInput.dispatchEvent(new Event('input'));

      const keyContentArea = getRequiredElement<HTMLTextAreaElement>(target, '[data-testid="input-host-privkey"]', 'Private key textarea');
      keyContentArea.value = '-----BEGIN OPENSSH PRIVATE KEY-----\ndraft\n-----END OPENSSH PRIVATE KEY-----';
      keyContentArea.dispatchEvent(new Event('input'));

      const passphraseInput = getRequiredElement<HTMLInputElement>(target, '[data-testid="input-host-passphrase"]', 'Passphrase input');
      passphraseInput.value = 'draft-passphrase';
      passphraseInput.dispatchEvent(new Event('input'));
      await flushUi();

      // Now switch to SSH Agent: all draft inputs, key details disclosure, and vault pills must be hidden
      const agentRadio = getRequiredElement<HTMLInputElement>(target, '[data-testid="auth-radio-agent"]', 'Agent radio');
      agentRadio.click();
      await flushUi();

      expect(target.querySelector('[data-testid="input-host-password"]')).toBeNull();
      expect(target.querySelector('[data-testid="input-host-keypath"]')).toBeNull();
      expect(target.querySelector('[data-testid="input-host-privkey"]')).toBeNull();
      expect(target.querySelector('[data-testid="input-host-passphrase"]')).toBeNull();
      expect(target.querySelector('[data-testid="key-details-disclosure"]')).toBeNull();
      expect(target.querySelector('.vault-secure-pill')).toBeNull();

      // Agent tip is shown
      const agentTip = getRequiredElement<HTMLElement>(target, '[data-testid="agent-tip"]', 'Agent tip');
      expect(agentTip.textContent).toContain('OpenSSH Agent');

      // Submit form with Agent auth
      const submitBtn = getRequiredElement<HTMLButtonElement>(target, '[data-testid="btn-connect-host"]', 'Save and connect button');
      submitBtn.click();
      await flushUi();

      // Save is in flight! While save is awaiting, simulate auth switching (click password radio)
      expect(onSaveHost).toHaveBeenCalledTimes(1);
      const pwdRadioAgain = getRequiredElement<HTMLInputElement>(target, '[data-testid="auth-radio-password"]', 'Password radio');
      pwdRadioAgain.click();
      await flushUi();

      // Now resolve the deferred onSaveHost
      resolveSave!({
        ...existingHost,
        authMethod: 'agent',
        status: 'online',
      });
      await flushUi();

      // Submitted Agent intent controls:
      // 1. onSaveHost was called with authMethod='agent' and keyPath=undefined
      expect(onSaveHost).toHaveBeenCalledWith(
        expect.objectContaining({
          id: 'host-multi-draft-99',
          authMethod: 'agent',
          keyPath: undefined,
        })
      );

      // 2. setHostCredentials was NEVER called (0 calls) — draft passwords/keys/passphrases are never written!
      expect(setHostCredentialsSpy).toHaveBeenCalledTimes(0);

      // 3. onConnectHost was called exactly once with the saved host object
      expect(onConnectHost).toHaveBeenCalledTimes(1);
      expect(onConnectHost).toHaveBeenCalledWith(
        expect.objectContaining({
          id: 'host-multi-draft-99',
          authMethod: 'agent',
          status: 'online',
        })
      );
    } finally {
      if (resolveSave) {
        resolveSave({
          ...existingHost,
          status: 'offline',
        });
      }
    }
  });

  it('5. Absent or void save callback prevents fabricated connection across Agent and non-Agent, while positive saved host connects exactly once', async () => {
    // 5a. Agent host with onSaveHost returning void => onConnectHost NOT called
    const voidSaveMock = vi.fn().mockResolvedValue(undefined);
    const connectMockA = vi.fn().mockResolvedValue({ status: 'connected' } as SessionInfo);

    const compA = safeMount(ConnectionManager, {
      target,
      props: {
        hosts: [],
        sshAgentSupported: true,
        isLoadingRuntimeProfile: false,
        isIsolatedTrial: false,
        memoryOnlyCredentials: false,
        profileLoadError: null,
        onSaveHost: voidSaveMock,
        onConnectHost: connectMockA,
      },
    });
    await flushUi();

    let addBtn = getRequiredElement<HTMLButtonElement>(target, 'button[title="新建主机连接"]', 'Create Host button');
    addBtn.click();
    await flushUi();

    getRequiredElement<HTMLInputElement>(target, '#f-name', 'Host Name').value = 'Void Agent Host';
    getRequiredElement<HTMLInputElement>(target, '#f-name', 'Host Name').dispatchEvent(new Event('input'));
    getRequiredElement<HTMLInputElement>(target, '#f-host', 'Host Address').value = '192.168.1.10';
    getRequiredElement<HTMLInputElement>(target, '#f-host', 'Host Address').dispatchEvent(new Event('input'));
    getRequiredElement<HTMLInputElement>(target, '#f-user', 'SSH Username').value = 'admin';
    getRequiredElement<HTMLInputElement>(target, '#f-user', 'SSH Username').dispatchEvent(new Event('input'));

    getRequiredElement<HTMLInputElement>(target, '[data-testid="auth-radio-agent"]', 'Agent radio').click();
    await flushUi();

    getRequiredElement<HTMLButtonElement>(target, '[data-testid="btn-connect-host"]', 'Save and connect button').click();
    await flushUi();

    expect(voidSaveMock).toHaveBeenCalledTimes(1);
    expect(connectMockA).toHaveBeenCalledTimes(0); // NO fabricated host connected!

    await safeUnmount(compA);
    await flushUi();

    // 5b. Agent host with onSaveHost omitted/absent => onConnectHost NOT called
    const connectMockB = vi.fn().mockResolvedValue({ status: 'connected' } as SessionInfo);
    const compB = safeMount(ConnectionManager, {
      target,
      props: {
        hosts: [],
        sshAgentSupported: true,
        isLoadingRuntimeProfile: false,
        isIsolatedTrial: false,
        memoryOnlyCredentials: false,
        profileLoadError: null,
        onSaveHost: undefined,
        onConnectHost: connectMockB,
      },
    });
    await flushUi();

    addBtn = getRequiredElement<HTMLButtonElement>(target, 'button[title="新建主机连接"]', 'Create Host button');
    addBtn.click();
    await flushUi();

    getRequiredElement<HTMLInputElement>(target, '#f-name', 'Host Name').value = 'Absent Save Agent Host';
    getRequiredElement<HTMLInputElement>(target, '#f-name', 'Host Name').dispatchEvent(new Event('input'));
    getRequiredElement<HTMLInputElement>(target, '#f-host', 'Host Address').value = '192.168.1.11';
    getRequiredElement<HTMLInputElement>(target, '#f-host', 'Host Address').dispatchEvent(new Event('input'));
    getRequiredElement<HTMLInputElement>(target, '#f-user', 'SSH Username').value = 'admin';
    getRequiredElement<HTMLInputElement>(target, '#f-user', 'SSH Username').dispatchEvent(new Event('input'));

    getRequiredElement<HTMLInputElement>(target, '[data-testid="auth-radio-agent"]', 'Agent radio').click();
    await flushUi();

    getRequiredElement<HTMLButtonElement>(target, '[data-testid="btn-connect-host"]', 'Save and connect button').click();
    await flushUi();

    expect(connectMockB).toHaveBeenCalledTimes(0); // NO connection!

    await safeUnmount(compB);
    await flushUi();

    // 5c. Non-Agent (password) host with onSaveHost returning void => onConnectHost NOT called
    const voidSaveMockNonAgent = vi.fn().mockResolvedValue(undefined);
    const connectMockC = vi.fn().mockResolvedValue({ status: 'connected' } as SessionInfo);

    const compC = safeMount(ConnectionManager, {
      target,
      props: {
        hosts: [],
        sshAgentSupported: true,
        isLoadingRuntimeProfile: false,
        isIsolatedTrial: false,
        memoryOnlyCredentials: false,
        profileLoadError: null,
        onSaveHost: voidSaveMockNonAgent,
        onConnectHost: connectMockC,
      },
    });
    await flushUi();

    addBtn = getRequiredElement<HTMLButtonElement>(target, 'button[title="新建主机连接"]', 'Create Host button');
    addBtn.click();
    await flushUi();

    getRequiredElement<HTMLInputElement>(target, '#f-name', 'Host Name').value = 'Void Non-Agent Host';
    getRequiredElement<HTMLInputElement>(target, '#f-name', 'Host Name').dispatchEvent(new Event('input'));
    getRequiredElement<HTMLInputElement>(target, '#f-host', 'Host Address').value = '192.168.1.12';
    getRequiredElement<HTMLInputElement>(target, '#f-host', 'Host Address').dispatchEvent(new Event('input'));
    getRequiredElement<HTMLInputElement>(target, '#f-user', 'SSH Username').value = 'admin';
    getRequiredElement<HTMLInputElement>(target, '#f-user', 'SSH Username').dispatchEvent(new Event('input'));

    getRequiredElement<HTMLInputElement>(target, '[data-testid="auth-radio-password"]', 'Password radio').click();
    await flushUi();
    getRequiredElement<HTMLInputElement>(target, '[data-testid="input-host-password"]', 'Password input').value = 'pass123';
    getRequiredElement<HTMLInputElement>(target, '[data-testid="input-host-password"]', 'Password input').dispatchEvent(new Event('input'));
    await flushUi();

    getRequiredElement<HTMLButtonElement>(target, '[data-testid="btn-connect-host"]', 'Save and connect button').click();
    await flushUi();

    expect(voidSaveMockNonAgent).toHaveBeenCalledTimes(1);
    expect(connectMockC).toHaveBeenCalledTimes(0); // Preexisting behavior preserved: no connection!

    await safeUnmount(compC);
    await flushUi();

    // 5d. Positive case: onSaveHost returns a saved HostItem => onConnectHost called with that exact object
    const realSavedHost: HostItem = {
      id: 'saved-host-positive-77',
      name: 'Real Saved Host',
      host: '192.168.1.20',
      port: 22,
      protocol: 'SSH',
      os: 'Debian GNU/Linux',
      latencyMs: 8,
      username: 'root',
      authMethod: 'agent',
      group: '未分组',
      status: 'online',
      isFavorite: true,
      isDemo: false,
    };
    const positiveSaveMock = vi.fn().mockResolvedValue(realSavedHost);
    const positiveConnectMock = vi.fn().mockResolvedValue({ status: 'connected' } as SessionInfo);

    const compD = safeMount(ConnectionManager, {
      target,
      props: {
        hosts: [],
        sshAgentSupported: true,
        isLoadingRuntimeProfile: false,
        isIsolatedTrial: false,
        memoryOnlyCredentials: false,
        profileLoadError: null,
        onSaveHost: positiveSaveMock,
        onConnectHost: positiveConnectMock,
      },
    });
    await flushUi();

    addBtn = getRequiredElement<HTMLButtonElement>(target, 'button[title="新建主机连接"]', 'Create Host button');
    addBtn.click();
    await flushUi();

    getRequiredElement<HTMLInputElement>(target, '#f-name', 'Host Name').value = 'Real Saved Host';
    getRequiredElement<HTMLInputElement>(target, '#f-name', 'Host Name').dispatchEvent(new Event('input'));
    getRequiredElement<HTMLInputElement>(target, '#f-host', 'Host Address').value = '192.168.1.20';
    getRequiredElement<HTMLInputElement>(target, '#f-host', 'Host Address').dispatchEvent(new Event('input'));
    getRequiredElement<HTMLInputElement>(target, '#f-user', 'SSH Username').value = 'root';
    getRequiredElement<HTMLInputElement>(target, '#f-user', 'SSH Username').dispatchEvent(new Event('input'));

    getRequiredElement<HTMLInputElement>(target, '[data-testid="auth-radio-agent"]', 'Agent radio').click();
    await flushUi();

    getRequiredElement<HTMLButtonElement>(target, '[data-testid="btn-connect-host"]', 'Save and connect button').click();
    await flushUi();

    expect(positiveSaveMock).toHaveBeenCalledTimes(1);
    expect(positiveConnectMock).toHaveBeenCalledTimes(1);
    expect(positiveConnectMock).toHaveBeenCalledWith(realSavedHost);

    await safeUnmount(compD);
    await flushUi();
  });

  it('6. Legacy unsupported Agent host remains editable with concise explanation, blocks invalid submit, and allows switching to supported auth', async () => {
    const legacyAgentHost: HostItem = {
      id: 'legacy-agent-host-99',
      name: 'legacy-bastion',
      host: '192.168.1.50',
      port: 22,
      protocol: 'SSH',
      os: 'Linux',
      latencyMs: 10,
      username: 'ops',
      authMethod: 'agent',
      group: '生产环境',
      status: 'offline',
      isFavorite: false,
      isDemo: false,
    };

    const onSaveHost = vi.fn().mockImplementation(async (hostData) => ({
      ...hostData,
      id: 'legacy-agent-host-99',
      os: 'Linux',
      latencyMs: 10,
      status: 'online',
      isFavorite: false,
    }));
    const onConnectHost = vi.fn().mockResolvedValue({ status: 'connected' } as SessionInfo);

    safeMount(ConnectionManager, {
      target,
      props: {
        hosts: [legacyAgentHost],
        sshAgentSupported: false, // Unsupported in this build/profile
        isLoadingRuntimeProfile: false,
        onSaveHost,
        onConnectHost,
      },
    });
    await flushUi();

    const editBtn = getRequiredElement<HTMLButtonElement>(target, '.action-btn.edit-btn', 'Edit Host button');
    editBtn.click();
    await flushUi();

    const agentRadio = getRequiredElement<HTMLInputElement>(target, '[data-testid="auth-radio-agent"]', 'Agent radio');
    expect(agentRadio.checked).toBe(true);

    const agentPill = agentRadio.closest('.auth-pill');
    expect(agentPill?.textContent).toContain('不可用');

    // Warning tip explains unsupported status without pipe wording
    const warningTip = getRequiredElement<HTMLElement>(target, '[data-testid="agent-unsupported-tip"]', 'Agent unsupported warning');
    expect(warningTip.textContent).toContain('当前系统构建不支持 SSH Agent 认证');

    // Meaningful negative submit check: attempting to submit Agent when unsupported must be blocked
    const form = getRequiredElement<HTMLFormElement>(target, '.modal-form', 'Modal form');
    form.dispatchEvent(new Event('submit'));
    await flushUi();

    expect(onSaveHost).not.toHaveBeenCalled();
    expect(onConnectHost).not.toHaveBeenCalled();

    const alert = getRequiredElement<HTMLElement>(target, '[role="alert"]', 'Form error alert');
    expect(alert.textContent).toContain('SSH Agent');
    expect(alert.textContent).toContain('当前系统构建不支持 SSH Agent 认证');

    // User switches to supported authentication (key_file)
    const keyRadio = getRequiredElement<HTMLInputElement>(target, '[data-testid="auth-radio-key_file"]', 'Key file radio');
    keyRadio.click();
    await flushUi();

    expect(keyRadio.checked).toBe(true);
    expect(agentRadio.checked).toBe(false);
    expect(agentRadio.disabled).toBe(true); // Once switched away, Agent is disabled

    const keyPathInput = getRequiredElement<HTMLInputElement>(target, '[data-testid="input-host-keypath"]', 'Key path input');
    keyPathInput.value = 'C:\\Users\\admin\\.ssh\\id_ed25519';
    keyPathInput.dispatchEvent(new Event('input'));
    await flushUi();

    form.dispatchEvent(new Event('submit'));
    await flushUi();

    expect(onSaveHost).toHaveBeenCalledTimes(1);
    expect(onSaveHost).toHaveBeenCalledWith(
      expect.objectContaining({
        id: 'legacy-agent-host-99',
        authMethod: 'key_file',
        keyPath: 'C:\\Users\\admin\\.ssh\\id_ed25519',
      })
    );
    expect(onConnectHost).toHaveBeenCalledTimes(1);
  });

  it('7. Real credential-clear controls activation (password, private key, passphrase) with visible pending-clear feedback, switching to supported non-demo Agent => zero credential writes including clears and returned saved HostItem connect', async () => {
    const existingHost: HostItem = {
      id: 'host-clear-controls-77',
      name: 'Clear Bastion',
      host: 'bastion-clear.corp.local',
      port: 22,
      protocol: 'SSH',
      os: 'Linux',
      latencyMs: 14,
      username: 'devops',
      authMethod: 'password',
      keyPath: 'C:\\Users\\devops\\.ssh\\id_ed25519',
      group: '生产环境',
      status: 'offline',
      isFavorite: false,
      isDemo: false,
    };

    vi.spyOn(tauriClient, 'getHostCredentialStatus').mockResolvedValue({
      hostId: 'host-clear-controls-77',
      hasPassword: true,
      hasPrivateKey: true,
      hasPassphrase: true,
      keyPath: 'C:\\Users\\devops\\.ssh\\id_ed25519',
    });

    const savedHostItem: HostItem = {
      ...existingHost,
      authMethod: 'agent',
      keyPath: undefined,
      status: 'online',
    };

    const onSaveHost = vi.fn().mockResolvedValue(savedHostItem);
    const onConnectHost = vi.fn().mockResolvedValue({ status: 'connected' } as SessionInfo);
    const setHostCredentialsSpy = vi.spyOn(tauriClient, 'setHostCredentials');

    safeMount(ConnectionManager, {
      target,
      props: {
        hosts: [existingHost],
        sshAgentSupported: true,
        isLoadingRuntimeProfile: false,
        isIsolatedTrial: false,
        memoryOnlyCredentials: false,
        profileLoadError: null,
        onSaveHost,
        onConnectHost,
      },
    });
    await flushUi();

    // 1. Open edit modal for existing host with saved credentials
    const editBtn = getRequiredElement<HTMLButtonElement>(target, '.action-btn.edit-btn', 'Edit button');
    editBtn.click();
    await flushUi();

    // 2. In password tab: saved password indicator is present, click real clear password button
    const pwdCredRow = getRequiredElement<HTMLElement>(target, '.cred-status-row', 'Password credential status row');
    const clearPwdBtn = getRequiredElement<HTMLButtonElement>(pwdCredRow, 'button.btn-text-danger', 'Clear password button');
    expect(clearPwdBtn.textContent?.trim()).toBe('清除密码');
    clearPwdBtn.click();
    await flushUi();

    // Assert visible pending-clear feedback in password tab
    const pwdClearingBadge = getRequiredElement<HTMLElement>(pwdCredRow, '.clearing-badge', 'Password clearing badge');
    expect(pwdClearingBadge.textContent?.trim()).toBe('将在保存时清除');
    expect(pwdCredRow.querySelector('button.btn-text-danger')).toBeNull();

    // 3. Switch to key_file tab: enter draft keyPath and open disclosure for private key & passphrase clear controls
    const keyRadio = getRequiredElement<HTMLInputElement>(target, '[data-testid="auth-radio-key_file"]', 'Key file radio');
    keyRadio.click();
    await flushUi();
    expect(keyRadio.checked).toBe(true);

    const keyPathInput = getRequiredElement<HTMLInputElement>(target, '[data-testid="input-host-keypath"]', 'Key path input');
    keyPathInput.value = 'C:\\draft\\hidden_key_rsa';
    keyPathInput.dispatchEvent(new Event('input'));
    await flushUi();

    const keySummary = getRequiredElement<HTMLElement>(target, '[data-testid="key-details-summary"]', 'Key details summary');
    keySummary.click();
    await flushUi();

    // Click real clear private-key button and assert visible pending-clear feedback
    const privKeyCredRow = getRequiredElement<HTMLElement>(target, 'label[for="f-privkey"]', 'Private key label').closest('.cred-status-row') as HTMLElement;
    const clearPrivKeyBtn = getRequiredElement<HTMLButtonElement>(privKeyCredRow, 'button.btn-text-danger', 'Clear private key button');
    expect(clearPrivKeyBtn.textContent?.trim()).toBe('清除钥匙串私钥');
    clearPrivKeyBtn.click();
    await flushUi();

    const privKeyClearingBadge = getRequiredElement<HTMLElement>(privKeyCredRow, '.clearing-badge', 'Private key clearing badge');
    expect(privKeyClearingBadge.textContent?.trim()).toBe('将在保存时清除');
    expect(privKeyCredRow.querySelector('button.btn-text-danger')).toBeNull();

    // Click real clear passphrase button and assert visible pending-clear feedback
    const passphraseCredRow = getRequiredElement<HTMLElement>(target, 'label[for="f-passphrase"]', 'Passphrase label').closest('.cred-status-row') as HTMLElement;
    const clearPassphraseBtn = getRequiredElement<HTMLButtonElement>(passphraseCredRow, 'button.btn-text-danger', 'Clear passphrase button');
    expect(clearPassphraseBtn.textContent?.trim()).toBe('清除短语');
    clearPassphraseBtn.click();
    await flushUi();

    const passphraseClearingBadge = getRequiredElement<HTMLElement>(passphraseCredRow, '.clearing-badge', 'Passphrase clearing badge');
    expect(passphraseClearingBadge.textContent?.trim()).toBe('将在保存时清除');
    expect(passphraseCredRow.querySelector('button.btn-text-danger')).toBeNull();

    // 4. Switch to supported non-demo Agent
    const agentRadio = getRequiredElement<HTMLInputElement>(target, '[data-testid="auth-radio-agent"]', 'Agent radio');
    expect(agentRadio.disabled).toBe(false);
    agentRadio.click();
    await flushUi();
    expect(agentRadio.checked).toBe(true);

    // Assert draft and clear controls are hidden under Agent mode
    expect(target.querySelector('[data-testid="input-host-password"]')).toBeNull();
    expect(target.querySelector('[data-testid="input-host-keypath"]')).toBeNull();
    expect(target.querySelector('[data-testid="input-host-privkey"]')).toBeNull();
    expect(target.querySelector('[data-testid="input-host-passphrase"]')).toBeNull();
    expect(target.querySelector('[data-testid="key-details-disclosure"]')).toBeNull();

    // 5. Save and submit form
    const submitBtn = getRequiredElement<HTMLButtonElement>(target, '[data-testid="btn-connect-host"]', 'Save and connect button');
    submitBtn.click();
    await flushUi();

    // 6. Assertions:
    // a. onSaveHost called with authMethod='agent' and keyPath=undefined (no hidden keyPath!)
    expect(onSaveHost).toHaveBeenCalledTimes(1);
    expect(onSaveHost).toHaveBeenCalledWith(
      expect.objectContaining({
        id: 'host-clear-controls-77',
        authMethod: 'agent',
        keyPath: undefined,
        isDemo: false,
      })
    );

    // b. ZERO setHostCredentials calls, including clears! (Agent auth does not touch OS keyring)
    expect(setHostCredentialsSpy).toHaveBeenCalledTimes(0);

    // c. Exactly one connect with returned saved HostItem
    expect(onConnectHost).toHaveBeenCalledTimes(1);
    expect(onConnectHost).toHaveBeenCalledWith(savedHostItem);
  });
});
