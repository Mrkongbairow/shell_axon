import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';

const { invokeMock } = vi.hoisted(() => ({ invokeMock: vi.fn() }));
vi.mock('@tauri-apps/api/core', () => ({ invoke: invokeMock }));

import SettingsModal from '../components/SettingsModal.svelte';
import LocalDataStatusPanel from '../components/LocalDataStatusPanel.svelte';
import LocalDataStatusSettingsHarness from './fixtures/LocalDataStatusSettingsHarness.svelte';
import {
  getLocalDataInventory,
  validateLocalDataInventory,
} from '../services/tauriClient';
import type { LocalDataInventory } from '../types/workspace';
import {
  TestCleanupTracker,
  executeLifecycleTeardown,
  flushUi,
  safeMountHelper,
  safeUnmountHelper,
} from './fixtures/trialCleanupHelper';

describe('Local Data Status Panel and IPC Contract', () => {
  let target: HTMLElement;
  let tracker: TestCleanupTracker;
  let preexistingTauriInternalsDesc: PropertyDescriptor | undefined;

  async function flushAsync(turns = 6): Promise<void> {
    for (let i = 0; i < turns; i++) {
      await Promise.resolve();
      await tick();
    }
  }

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

  const standardSixFileInventory: LocalDataInventory = {
    dataDirectory: 'D:\\data\\shellaxon',
    files: [
      { filename: 'hosts.json', description: '主机配置（不含密钥或密码）', exists: true, sizeBytes: 1024 },
      { filename: 'host_groups.json', description: '主机分组', exists: true, sizeBytes: 512 },
      { filename: 'known_hosts.json', description: '已固定的 SSH 主机密钥指纹', exists: true, sizeBytes: 256 },
      { filename: 'settings.json', description: '应用设置与 AI 供应商配置（不含 API Key）', exists: true, sizeBytes: 2048 },
      { filename: 'conversations_v2.json', description: 'AI 助手会话历史', exists: false, sizeBytes: 0 },
      { filename: 'workspace_layout.json', description: '工作区布局', exists: true, sizeBytes: 4096 },
    ],
    hostsWithCredentials: ['host-1', 'host-2'],
    credentialQueryFailed: false,
  };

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

  describe('Tauri IPC client and payload validation', () => {
    it('rejects getLocalDataInventory in browser preview mode without synthesizing data', async () => {
      delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;

      await expect(getLocalDataInventory()).rejects.toThrow(
        '浏览器预览环境无法直接访问本地存储目录'
      );
      expect(invokeMock).not.toHaveBeenCalled();
    });

    it('invokes native get_local_data_inventory and validates valid IPC payload', async () => {
      (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};
      invokeMock.mockResolvedValueOnce(standardSixFileInventory);

      const res = await getLocalDataInventory();
      expect(invokeMock).toHaveBeenCalledTimes(1);
      expect(invokeMock).toHaveBeenCalledWith('get_local_data_inventory');
      expect(res.dataDirectory).toBe('D:\\data\\shellaxon');
      expect(res.files).toHaveLength(6);
      expect(res.files[0]?.filename).toBe('hosts.json');
      expect(res.files[0]?.sizeBytes).toBe(1024);
      expect(res.credentialQueryFailed).toBe(false);
    });

    it('preserves validated directory and filename text verbatim without trimming stored paths', () => {
      const inventoryWithWhitespace: LocalDataInventory = {
        dataDirectory: '  D:\\data\\shellaxon  ',
        files: [
          { filename: ' hosts.json ', description: '主机配置', exists: true, sizeBytes: 1024 },
        ],
        hostsWithCredentials: [],
        credentialQueryFailed: false,
      };
      const validated = validateLocalDataInventory(inventoryWithWhitespace);
      expect(validated.dataDirectory).toBe('  D:\\data\\shellaxon  ');
      expect(validated.files[0]?.filename).toBe(' hosts.json ');
    });

    it('strictly validates schema and rejects malformed native payloads', () => {
      expect(() => validateLocalDataInventory(null)).toThrow('expected an object');
      expect(() => validateLocalDataInventory('not-an-object')).toThrow('expected an object');
      expect(() => validateLocalDataInventory([])).toThrow('expected an object');

      expect(() =>
        validateLocalDataInventory({ dataDirectory: '', files: [], hostsWithCredentials: [], credentialQueryFailed: false })
      ).toThrow('dataDirectory must be a non-empty string');
      expect(() =>
        validateLocalDataInventory({ dataDirectory: '   ', files: [], hostsWithCredentials: [], credentialQueryFailed: false })
      ).toThrow('dataDirectory must be a non-empty string');
      expect(() =>
        validateLocalDataInventory({ dataDirectory: 123, files: [], hostsWithCredentials: [], credentialQueryFailed: false })
      ).toThrow('dataDirectory must be a non-empty string');

      expect(() =>
        validateLocalDataInventory({ dataDirectory: 'C:\\dir', files: 'not-array', hostsWithCredentials: [], credentialQueryFailed: false })
      ).toThrow('files must be an array');

      expect(() =>
        validateLocalDataInventory({
          dataDirectory: 'C:\\dir',
          files: [{ filename: '', description: 'd', exists: true, sizeBytes: 10 }],
          hostsWithCredentials: [],
          credentialQueryFailed: false,
        })
      ).toThrow('filename must be a non-empty string');

      expect(() =>
        validateLocalDataInventory({
          dataDirectory: 'C:\\dir',
          files: [{ filename: '   ', description: 'd', exists: true, sizeBytes: 10 }],
          hostsWithCredentials: [],
          credentialQueryFailed: false,
        })
      ).toThrow('filename must be a non-empty string');

      expect(() =>
        validateLocalDataInventory({
          dataDirectory: 'C:\\dir',
          files: [{ filename: 'test.json', description: 123, exists: true, sizeBytes: 10 }],
          hostsWithCredentials: [],
          credentialQueryFailed: false,
        })
      ).toThrow('description must be a string');

      expect(() =>
        validateLocalDataInventory({
          dataDirectory: 'C:\\dir',
          files: [{ filename: 'test.json', description: 'd', exists: 'true', sizeBytes: 10 }],
          hostsWithCredentials: [],
          credentialQueryFailed: false,
        })
      ).toThrow('exists must be a boolean');

      expect(() =>
        validateLocalDataInventory({
          dataDirectory: 'C:\\dir',
          files: [{ filename: 'test.json', description: 'd', exists: true, sizeBytes: -1 }],
          hostsWithCredentials: [],
          credentialQueryFailed: false,
        })
      ).toThrow('sizeBytes must be a non-negative integer');

      expect(() =>
        validateLocalDataInventory({
          dataDirectory: 'C:\\dir',
          files: [{ filename: 'test.json', description: 'd', exists: true, sizeBytes: 3.14 }],
          hostsWithCredentials: [],
          credentialQueryFailed: false,
        })
      ).toThrow('sizeBytes must be a non-negative integer');

      expect(() =>
        validateLocalDataInventory({
          dataDirectory: 'C:\\dir',
          files: [],
          hostsWithCredentials: 'not-an-array',
          credentialQueryFailed: false,
        })
      ).toThrow('hostsWithCredentials must be an array of strings');

      expect(() =>
        validateLocalDataInventory({
          dataDirectory: 'C:\\dir',
          files: [],
          hostsWithCredentials: ['host-1', 42],
          credentialQueryFailed: false,
        })
      ).toThrow('hostsWithCredentials must be an array of strings');

      expect(() =>
        validateLocalDataInventory({
          dataDirectory: 'C:\\dir',
          files: [],
          hostsWithCredentials: [],
          credentialQueryFailed: 'false',
        })
      ).toThrow('credentialQueryFailed must be a boolean');
    });
  });

  describe('Mounted UI lifecycle and lazy disclosure', () => {
    it('does not invoke inventory IPC when SettingsModal opens or across other tabs', async () => {
      (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};

      invokeMock.mockImplementation(async (cmd: string) => {
        if (cmd === 'get_local_data_inventory') return standardSixFileInventory;
        if (cmd === 'list_ai_providers') return [];
        if (cmd === 'get_app_settings') {
          return {
            executionMode: 'SuggestOnly',
            defaultAiProviderId: 'deepseek',
            terminalFontSize: 13,
            terminalScrollbackLines: 1000,
            autoRedactContext: true,
            maxContextBytes: 32768,
          };
        }
        if (cmd === 'get_audit_events') return [];
        if (cmd === 'get_known_hosts') return [];
        if (cmd === 'get_security_policy_summary') {
          return {
            revision: 1,
            mode: 'ConfirmPerOperation',
            modeDescription: '单次确认模式',
            allowGenericShellAutoExec: false,
            allowedCapabilities: ['file:read'],
            maxProposalValiditySecs: 300,
            requireHumanConfirmation: true,
            allowCrossHostOperations: false,
          };
        }
        return null;
      });

      const component = safeMount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: () => {},
        },
      });

      await flushAsync();

      const getLocalCallsBeforeAudit = invokeMock.mock.calls.filter(([cmd]) => cmd === 'get_local_data_inventory');
      expect(getLocalCallsBeforeAudit.length).toBe(0);

      // Providers tab is active by default in redesigned model settings
      const providersTab = target.querySelector('[data-testid="tab-providers"]') as HTMLElement | null;
      expect(providersTab).not.toBeNull();
      expect(providersTab!.getAttribute('aria-selected')).toBe('true');
      providersTab!.click();
      await flushAsync();
      expect(providersTab!.getAttribute('aria-selected')).toBe('true');
      expect(invokeMock.mock.calls.filter(([cmd]) => cmd === 'get_local_data_inventory').length).toBe(0);

      // Switch to preferences tab
      const prefsTab = target.querySelector('[data-testid="tab-preferences"]') as HTMLElement | null;
      expect(prefsTab).not.toBeNull();
      expect(prefsTab!.getAttribute('aria-selected')).toBe('false');
      prefsTab!.click();
      await flushAsync();
      expect(prefsTab!.getAttribute('aria-selected')).toBe('true');
      expect(invokeMock.mock.calls.filter(([cmd]) => cmd === 'get_local_data_inventory').length).toBe(0);

      // Switch to audit tab
      const auditTab = target.querySelector('[data-testid="tab-audit-log"]') as HTMLElement | null;
      expect(auditTab).not.toBeNull();
      expect(auditTab!.getAttribute('aria-selected')).toBe('false');
      auditTab!.click();
      await flushAsync();
      expect(auditTab!.getAttribute('aria-selected')).toBe('true');

      // LocalDataStatusPanel is mounted in audit branch, but default-collapsed
      const panel = target.querySelector('[data-testid="local-data-status-panel"]');
      expect(panel).not.toBeNull();
      const toggle = target.querySelector('[data-testid="local-data-status-toggle"]') as HTMLButtonElement | null;
      expect(toggle).not.toBeNull();
      expect(toggle!.getAttribute('aria-expanded')).toBe('false');

      // Still NO inventory IPC call while collapsed
      expect(invokeMock.mock.calls.filter(([cmd]) => cmd === 'get_local_data_inventory').length).toBe(0);

      // Now explicitly expand the disclosure
      toggle!.click();
      await flushAsync();
      expect(toggle!.getAttribute('aria-expanded')).toBe('true');

      // NOW it is invoked on first explicit expansion
      expect(invokeMock.mock.calls.filter(([cmd]) => cmd === 'get_local_data_inventory').length).toBe(1);

      await safeUnmount(component);
    });

    it('renders mapped native result truthfully without inventing paths, verdicts, or credential claims', async () => {
      (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};
      invokeMock.mockImplementation(async (cmd: string) => {
        if (cmd === 'get_local_data_inventory') return standardSixFileInventory;
        return null;
      });

      const component = safeMount(LocalDataStatusPanel, {
        target,
        props: {
          isIsolatedTrial: false,
        },
      });

      await flushAsync();

      const toggle = target.querySelector('[data-testid="local-data-status-toggle"]') as HTMLButtonElement;
      toggle.click();
      await flushAsync();

      const dirEl = target.querySelector('[data-testid="local-data-directory"]');
      expect(dirEl).not.toBeNull();
      expect(dirEl?.textContent?.trim()).toBe('D:\\data\\shellaxon');

      const modeTag = target.querySelector('[data-testid="profile-mode-tag"]');
      expect(modeTag?.textContent).toContain('标准模式（默认存储目录）');

      const rows = target.querySelectorAll('[data-testid^="local-data-row-"]');
      expect(rows.length).toBe(6);

      const hostsRow = target.querySelector('[data-testid="local-data-row-hosts.json"]');
      expect(hostsRow?.textContent).toContain('hosts.json');
      expect(hostsRow?.textContent).toContain('主机配置（不含密钥或密码）');
      expect(hostsRow?.textContent).toContain('已存在');
      expect(hostsRow?.textContent).toContain('1024 字节');

      const convRow = target.querySelector('[data-testid="local-data-row-conversations_v2.json"]');
      expect(convRow?.textContent).toContain('conversations_v2.json');
      expect(convRow?.textContent).toContain('未生成');
      expect(convRow?.textContent).toContain('—');

      const fullText = target.textContent ?? '';
      expect(fullText).not.toContain('100% 完整');
      expect(fullText).not.toContain('磁盘空间充足');
      expect(fullText).not.toContain('凭据已安全配置');
      expect(fullText).not.toContain('凭据存在');
      expect(fullText).not.toContain('host-1 凭据正常');
      expect(fullText).not.toContain('后端预置声明');

      await safeUnmount(component);
    });

    it('faithfully distinguishes true zero-byte file from absent file', async () => {
      (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};
      const inventoryWithZeroAndAbsent: LocalDataInventory = {
        dataDirectory: 'D:\\data\\shellaxon',
        files: [
          { filename: 'empty_created.json', description: '空配置', exists: true, sizeBytes: 0 },
          { filename: 'never_created.json', description: '未生成配置', exists: false, sizeBytes: 0 },
        ],
        hostsWithCredentials: [],
        credentialQueryFailed: false,
      };

      invokeMock.mockImplementation(async (cmd: string) => {
        if (cmd === 'get_local_data_inventory') return inventoryWithZeroAndAbsent;
        return null;
      });

      const component = safeMount(LocalDataStatusPanel, {
        target,
        props: {},
      });

      await flushAsync();

      const toggle = target.querySelector('[data-testid="local-data-status-toggle"]') as HTMLButtonElement;
      toggle.click();
      await flushAsync();

      const emptyStatus = target.querySelector('[data-testid="status-empty_created.json"]');
      expect(emptyStatus?.textContent?.trim()).toBe('已存在');
      const emptyRow = target.querySelector('[data-testid="local-data-row-empty_created.json"]');
      expect(emptyRow?.textContent).toContain('0 字节');

      const absentStatus = target.querySelector('[data-testid="status-never_created.json"]');
      expect(absentStatus?.textContent?.trim()).toBe('未生成');
      const absentRow = target.querySelector('[data-testid="local-data-row-never_created.json"]');
      expect(absentRow?.textContent).toContain('—');

      await safeUnmount(component);
    });

    it('displays explicit unavailable feedback in browser preview mode with retry button', async () => {
      delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;

      const component = safeMount(LocalDataStatusPanel, {
        target,
        props: {},
      });

      await flushAsync();

      const toggle = target.querySelector('[data-testid="local-data-status-toggle"]') as HTMLButtonElement;
      toggle.click();
      await flushAsync();

      const errorEl = target.querySelector('[data-testid="local-data-error"]');
      expect(errorEl).not.toBeNull();
      expect(errorEl?.textContent).toContain('浏览器预览环境无法直接访问本地存储目录');

      const retryBtn = target.querySelector('[data-testid="local-data-retry-btn"]');
      expect(retryBtn).not.toBeNull();
      expect(target.querySelector('[data-testid="local-data-directory"]')).toBeNull();

      await safeUnmount(component);
    });

    it('allows collapse and reopen while read is pending without extra IPC dispatch and preserves single-flight read', async () => {
      (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};

      const deferred = tracker.createDeferred<LocalDataInventory>(standardSixFileInventory);
      invokeMock.mockImplementation(async (cmd: string) => {
        if (cmd === 'get_local_data_inventory') return deferred.promise;
        return null;
      });

      const component = safeMount(LocalDataStatusPanel, {
        target,
        props: {},
      });

      await flushAsync();

      const toggle = target.querySelector('[data-testid="local-data-status-toggle"]') as HTMLButtonElement;
      expect(toggle).not.toBeNull();
      expect(toggle.getAttribute('aria-expanded')).toBe('false');

      // Expand disclosure -> read starts in flight
      toggle.click();
      await flushAsync(10);

      // Disclosure toggle MUST NOT be disabled while read is pending
      expect(toggle.disabled).toBe(false);
      expect(toggle.getAttribute('aria-expanded')).toBe('true');
      expect(target.querySelector('[data-testid="local-data-loading"]')).not.toBeNull();

      // Refresh button is rendered and disabled while busy
      const refreshBtn = target.querySelector('[data-testid="local-data-refresh-btn"]') as HTMLButtonElement | null;
      expect(refreshBtn).not.toBeNull();
      expect(refreshBtn!.disabled).toBe(true);

      expect(invokeMock.mock.calls.filter(([cmd]) => cmd === 'get_local_data_inventory').length).toBe(1);

      // User collapses while read is pending
      toggle.click();
      await flushAsync();
      expect(toggle.getAttribute('aria-expanded')).toBe('false');
      expect(target.querySelector('[data-testid="local-data-status-body"]')).toBeNull();

      // No second IPC dispatched by collapse
      expect(invokeMock.mock.calls.filter(([cmd]) => cmd === 'get_local_data_inventory').length).toBe(1);

      // User reopens while SAME physical read is pending
      toggle.click();
      await flushAsync();
      expect(toggle.getAttribute('aria-expanded')).toBe('true');
      expect(target.querySelector('[data-testid="local-data-loading"]')).not.toBeNull();

      // Still exactly 1 call dispatched!
      expect(invokeMock.mock.calls.filter(([cmd]) => cmd === 'get_local_data_inventory').length).toBe(1);

      // Read finally settles
      deferred.resolve(standardSixFileInventory);
      await flushAsync();

      // Table renders with data
      expect(target.querySelector('[data-testid="local-data-loading"]')).toBeNull();
      expect(target.querySelector('[data-testid="local-data-table"]')).not.toBeNull();
      expect(invokeMock.mock.calls.filter(([cmd]) => cmd === 'get_local_data_inventory').length).toBe(1);

      await safeUnmount(component);
    });

    it('allows collapse while read is pending and caches settled response for living instance', async () => {
      (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};

      const deferred = tracker.createDeferred<LocalDataInventory>(standardSixFileInventory);
      invokeMock.mockImplementation(async (cmd: string) => {
        if (cmd === 'get_local_data_inventory') return deferred.promise;
        return null;
      });

      const component = safeMount(LocalDataStatusPanel, {
        target,
        props: {},
      });

      await flushAsync();

      const toggle = target.querySelector('[data-testid="local-data-status-toggle"]') as HTMLButtonElement;
      toggle.click();
      await flushAsync(10);

      expect(invokeMock.mock.calls.filter(([cmd]) => cmd === 'get_local_data_inventory').length).toBe(1);

      // Collapse while pending
      toggle.click();
      await flushAsync();
      expect(toggle.getAttribute('aria-expanded')).toBe('false');

      // Deferred resolves while collapsed
      deferred.resolve(standardSixFileInventory);
      await flushAsync();

      // Panel remains collapsed; no auto mutation or DOM leakage
      expect(toggle.getAttribute('aria-expanded')).toBe('false');
      expect(target.querySelector('[data-testid="local-data-status-body"]')).toBeNull();

      // Reopen living instance: cached inventory renders immediately without new IPC
      toggle.click();
      await flushAsync();
      expect(toggle.getAttribute('aria-expanded')).toBe('true');
      expect(target.querySelector('[data-testid="local-data-table"]')).not.toBeNull();
      expect(invokeMock.mock.calls.filter(([cmd]) => cmd === 'get_local_data_inventory').length).toBe(1);

      await safeUnmount(component);
    });

    it('allows collapse while read is pending and preserves rejection error on reopen with retry', async () => {
      (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};

      const deferred = tracker.createDeferred<LocalDataInventory>(standardSixFileInventory);
      let callCount = 0;
      invokeMock.mockImplementation(async (cmd: string) => {
        if (cmd === 'get_local_data_inventory') {
          callCount++;
          if (callCount === 1) return deferred.promise;
          return standardSixFileInventory;
        }
        return null;
      });

      const component = safeMount(LocalDataStatusPanel, {
        target,
        props: {},
      });

      await flushAsync();

      const toggle = target.querySelector('[data-testid="local-data-status-toggle"]') as HTMLButtonElement;
      toggle.click();
      await flushAsync(10);

      // Collapse while pending
      toggle.click();
      await flushAsync();
      expect(toggle.getAttribute('aria-expanded')).toBe('false');

      // Reject while collapsed
      deferred.reject(new Error('Storage disk unmounted'));
      await flushAsync();

      // Reopen: error message and retry button are present
      toggle.click();
      await flushAsync();
      expect(toggle.getAttribute('aria-expanded')).toBe('true');

      const errorEl = target.querySelector('[data-testid="local-data-error"]');
      expect(errorEl).not.toBeNull();
      expect(errorEl?.textContent).toContain('读取失败：Storage disk unmounted');
      expect(callCount).toBe(1);

      // Retry recovers
      const retryBtn = target.querySelector('[data-testid="local-data-retry-btn"]') as HTMLButtonElement;
      expect(retryBtn).not.toBeNull();
      retryBtn.click();
      await flushAsync();

      expect(callCount).toBe(2);
      expect(target.querySelector('[data-testid="local-data-error"]')).toBeNull();
      expect(target.querySelector('[data-testid="local-data-table"]')).not.toBeNull();

      await safeUnmount(component);
    });

    it('displays visible error on malformed native payload and recovers on fresh refresh', async () => {
      (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};

      let callCount = 0;
      invokeMock.mockImplementation(async (cmd: string) => {
        if (cmd === 'get_local_data_inventory') {
          callCount++;
          if (callCount === 1) {
            // Malformed payload: missing files array
            return { dataDirectory: 'D:\\data', files: 'not-array' };
          }
          return standardSixFileInventory;
        }
        return null;
      });

      const component = safeMount(LocalDataStatusPanel, {
        target,
        props: {},
      });

      await flushAsync();

      const toggle = target.querySelector('[data-testid="local-data-status-toggle"]') as HTMLButtonElement;
      toggle.click();
      await flushAsync();

      const errorEl = target.querySelector('[data-testid="local-data-error"]');
      expect(errorEl).not.toBeNull();
      expect(errorEl?.textContent).toContain('Invalid local data inventory: files must be an array');

      // Click retry
      const retryBtn = target.querySelector('[data-testid="local-data-retry-btn"]') as HTMLButtonElement;
      expect(retryBtn).not.toBeNull();
      retryBtn.click();
      await flushAsync();

      expect(callCount).toBe(2);
      expect(target.querySelector('[data-testid="local-data-error"]')).toBeNull();
      expect(target.querySelector('[data-testid="local-data-table"]')).not.toBeNull();

      await safeUnmount(component);
    });

    it('handles initial error and recovers on retry', async () => {
      (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};

      let fail = true;
      invokeMock.mockImplementation(async (cmd: string) => {
        if (cmd === 'get_local_data_inventory') {
          if (fail) throw new Error('Native storage query failed');
          return standardSixFileInventory;
        }
        return null;
      });

      const component = safeMount(LocalDataStatusPanel, {
        target,
        props: {},
      });

      await flushAsync();

      const toggle = target.querySelector('[data-testid="local-data-status-toggle"]') as HTMLButtonElement;
      toggle.click();
      await flushAsync();

      const errorEl = target.querySelector('[data-testid="local-data-error"]');
      expect(errorEl).not.toBeNull();
      expect(errorEl?.textContent).toContain('读取失败：Native storage query failed');

      fail = false;
      const retryBtn = target.querySelector('[data-testid="local-data-retry-btn"]') as HTMLButtonElement;
      retryBtn.click();
      await flushAsync();

      expect(target.querySelector('[data-testid="local-data-error"]')).toBeNull();
      expect(target.querySelector('[data-testid="local-data-table"]')).not.toBeNull();

      await safeUnmount(component);
    });

    it('displays stale-refresh warning and preserves previous snapshot on refresh failure', async () => {
      (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};

      let callCount = 0;
      invokeMock.mockImplementation(async (cmd: string) => {
        if (cmd === 'get_local_data_inventory') {
          callCount++;
          if (callCount === 1) return standardSixFileInventory;
          throw new Error('Storage access timeout');
        }
        return null;
      });

      const component = safeMount(LocalDataStatusPanel, {
        target,
        props: {},
      });

      await flushAsync();

      const toggle = target.querySelector('[data-testid="local-data-status-toggle"]') as HTMLButtonElement;
      toggle.click();
      await flushAsync();

      expect(target.querySelector('[data-testid="local-data-table"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="local-data-stale-badge"]')).toBeNull();

      const refreshBtn = target.querySelector('[data-testid="local-data-refresh-btn"]') as HTMLButtonElement;
      refreshBtn.click();
      await flushAsync();

      expect(target.querySelector('[data-testid="local-data-table"]')).not.toBeNull();

      const staleBadge = target.querySelector('[data-testid="local-data-stale-badge"]');
      expect(staleBadge).not.toBeNull();
      expect(staleBadge?.textContent).toContain('历史快照（刷新未成功）');

      const staleError = target.querySelector('[data-testid="local-data-stale-error"]');
      expect(staleError).not.toBeNull();
      expect(staleError?.textContent).toContain('刷新失败：Storage access timeout。以下为此前读取的历史快照，尚未刷新。');

      await safeUnmount(component);
    });

    it('handles tab departure and unmount with in-flight request, ignoring old resolution after replacement panel begins fresh request', async () => {
      (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};

      const deferredOld = tracker.createDeferred<LocalDataInventory>(standardSixFileInventory);
      const deferredFresh = tracker.createDeferred<LocalDataInventory>({
        ...standardSixFileInventory,
        dataDirectory: 'D:\\data\\shellaxon_fresh',
      });
      let inventoryCallCount = 0;

      invokeMock.mockImplementation(async (cmd: string) => {
        if (cmd === 'get_local_data_inventory') {
          inventoryCallCount++;
          if (inventoryCallCount === 1) return deferredOld.promise;
          return deferredFresh.promise;
        }
        if (cmd === 'list_ai_providers') return [];
        if (cmd === 'get_app_settings') {
          return {
            executionMode: 'SuggestOnly',
            defaultAiProviderId: 'deepseek',
            terminalFontSize: 13,
            terminalScrollbackLines: 1000,
            autoRedactContext: true,
            maxContextBytes: 32768,
          };
        }
        if (cmd === 'get_audit_events') return [];
        if (cmd === 'get_known_hosts') return [];
        if (cmd === 'get_security_policy_summary') {
          return {
            revision: 1,
            mode: 'ConfirmPerOperation',
            modeDescription: '单次确认模式',
            allowGenericShellAutoExec: false,
            allowedCapabilities: ['file:read'],
            maxProposalValiditySecs: 300,
            requireHumanConfirmation: true,
            allowCrossHostOperations: false,
          };
        }
        return null;
      });

      const component = safeMount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: () => {},
        },
      });

      await flushAsync(25);

      // Switch to audit tab
      const auditTab = target.querySelector('[data-testid="tab-audit-log"]') as HTMLElement | null;
      expect(auditTab).not.toBeNull();
      auditTab!.click();
      await flushAsync(20);

      // Expand disclosure in panel #1 -> read #1 starts in flight
      const toggle1 = target.querySelector('[data-testid="local-data-status-toggle"]') as HTMLButtonElement | null;
      expect(toggle1).not.toBeNull();
      toggle1!.click();
      await flushAsync(15);

      expect(inventoryCallCount).toBe(1);

      // User departs to preferences tab while read #1 is still pending
      const prefsTab = target.querySelector('[data-testid="tab-preferences"]') as HTMLElement | null;
      expect(prefsTab).not.toBeNull();
      prefsTab!.click();
      await flushAsync();

      // Return to audit tab -> replacement panel #2 mounts default collapsed
      auditTab!.click();
      await flushAsync();

      const toggle2 = target.querySelector('[data-testid="local-data-status-toggle"]') as HTMLButtonElement | null;
      expect(toggle2).not.toBeNull();
      expect(toggle2!.getAttribute('aria-expanded')).toBe('false');

      // Expand panel #2 -> fresh read #2 starts in flight
      toggle2!.click();
      await flushAsync(15);
      expect(inventoryCallCount).toBe(2);
      expect(target.querySelector('[data-testid="local-data-loading"]')).not.toBeNull();

      // NOW old read #1 resolves while panel #2 is waiting for read #2
      deferredOld.resolve(standardSixFileInventory);
      await flushAsync();

      // Replacement panel #2 MUST remain in flight with its own loading state, NOT adopting old data
      expect(target.querySelector('[data-testid="local-data-loading"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="local-data-directory"]')).toBeNull();
      expect(inventoryCallCount).toBe(2);

      // Now fresh read #2 resolves
      deferredFresh.resolve({
        ...standardSixFileInventory,
        dataDirectory: 'D:\\data\\shellaxon_fresh',
      });
      await flushAsync();

      // Panel #2 renders fresh data
      expect(target.querySelector('[data-testid="local-data-loading"]')).toBeNull();
      const dirEl = target.querySelector('[data-testid="local-data-directory"]');
      expect(dirEl?.textContent?.trim()).toBe('D:\\data\\shellaxon_fresh');
      expect(inventoryCallCount).toBe(2);

      await safeUnmount(component);
    });

    it('handles tab departure and unmount with in-flight request, ignoring old rejection after replacement panel shows fresh data', async () => {
      (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};

      const deferredOld = tracker.createDeferred<LocalDataInventory>(standardSixFileInventory);
      let inventoryCallCount = 0;

      invokeMock.mockImplementation(async (cmd: string) => {
        if (cmd === 'get_local_data_inventory') {
          inventoryCallCount++;
          if (inventoryCallCount === 1) return deferredOld.promise;
          return {
            ...standardSixFileInventory,
            dataDirectory: 'D:\\data\\fresh_after_rejection',
          };
        }
        if (cmd === 'list_ai_providers') return [];
        if (cmd === 'get_app_settings') {
          return {
            executionMode: 'SuggestOnly',
            defaultAiProviderId: 'deepseek',
            terminalFontSize: 13,
            terminalScrollbackLines: 1000,
            autoRedactContext: true,
            maxContextBytes: 32768,
          };
        }
        if (cmd === 'get_audit_events') return [];
        if (cmd === 'get_known_hosts') return [];
        if (cmd === 'get_security_policy_summary') {
          return {
            revision: 1,
            mode: 'ConfirmPerOperation',
            modeDescription: '单次确认模式',
            allowGenericShellAutoExec: false,
            allowedCapabilities: ['file:read'],
            maxProposalValiditySecs: 300,
            requireHumanConfirmation: true,
            allowCrossHostOperations: false,
          };
        }
        return null;
      });

      const component = safeMount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: () => {},
        },
      });

      await flushAsync(25);

      const auditTab = target.querySelector('[data-testid="tab-audit-log"]') as HTMLElement | null;
      expect(auditTab).not.toBeNull();
      auditTab!.click();
      await flushAsync(20);

      // Expand disclosure in panel #1 -> read #1 starts in flight
      const toggle1 = target.querySelector('[data-testid="local-data-status-toggle"]') as HTMLButtonElement | null;
      expect(toggle1).not.toBeNull();
      toggle1!.click();
      await flushAsync(15);
      expect(inventoryCallCount).toBe(1);

      // User departs to preferences tab
      const prefsTab = target.querySelector('[data-testid="tab-preferences"]') as HTMLElement | null;
      expect(prefsTab).not.toBeNull();
      prefsTab!.click();
      await flushAsync();

      // Return to audit tab -> replacement panel #2 mounts
      auditTab!.click();
      await flushAsync();

      const toggle2 = target.querySelector('[data-testid="local-data-status-toggle"]') as HTMLButtonElement | null;
      expect(toggle2).not.toBeNull();
      toggle2!.click();
      await flushAsync();

      // Fresh read #2 has resolved and displayed fresh data
      expect(inventoryCallCount).toBe(2);
      const dirEl = target.querySelector('[data-testid="local-data-directory"]');
      expect(dirEl?.textContent?.trim()).toBe('D:\\data\\fresh_after_rejection');

      // NOW old read #1 rejects
      deferredOld.reject(new Error('Old storage query aborted'));
      await flushAsync();

      // Panel #2 must NOT show any error banner or be corrupted
      expect(target.querySelector('[data-testid="local-data-error"]')).toBeNull();
      expect(target.querySelector('[data-testid="local-data-stale-error"]')).toBeNull();
      expect(target.querySelector('[data-testid="local-data-directory"]')?.textContent?.trim()).toBe('D:\\data\\fresh_after_rejection');
      expect(inventoryCallCount).toBe(2);

      await safeUnmount(component);
    });

    it('handles modal close and reopen with in-flight request, maintaining fresh request ownership', async () => {
      (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};

      const deferredOld = tracker.createDeferred<LocalDataInventory>(standardSixFileInventory);
      const deferredFresh = tracker.createDeferred<LocalDataInventory>({
        ...standardSixFileInventory,
        dataDirectory: 'D:\\data\\reopened_modal',
      });
      let inventoryCallCount = 0;

      invokeMock.mockImplementation(async (cmd: string) => {
        if (cmd === 'get_local_data_inventory') {
          inventoryCallCount++;
          if (inventoryCallCount === 1) return deferredOld.promise;
          return deferredFresh.promise;
        }
        if (cmd === 'list_ai_providers') return [];
        if (cmd === 'get_app_settings') {
          return {
            executionMode: 'SuggestOnly',
            defaultAiProviderId: 'deepseek',
            terminalFontSize: 13,
            terminalScrollbackLines: 1000,
            autoRedactContext: true,
            maxContextBytes: 32768,
          };
        }
        if (cmd === 'get_audit_events') return [];
        if (cmd === 'get_known_hosts') return [];
        if (cmd === 'get_security_policy_summary') {
          return {
            revision: 1,
            mode: 'ConfirmPerOperation',
            modeDescription: '单次确认模式',
            allowGenericShellAutoExec: false,
            allowedCapabilities: ['file:read'],
            maxProposalValiditySecs: 300,
            requireHumanConfirmation: true,
            allowCrossHostOperations: false,
          };
        }
        return null;
      });

      const harness = safeMount(LocalDataStatusSettingsHarness, {
        target,
        props: {
          initialOpen: true,
        },
      });

      await flushAsync(25);

      // Navigate to audit tab
      const auditTab = target.querySelector('[data-testid="tab-audit-log"]') as HTMLElement | null;
      expect(auditTab).not.toBeNull();
      auditTab!.click();
      await flushAsync(20);

      // Expand disclosure in panel #1 -> read #1 starts in flight
      const toggle1 = target.querySelector('[data-testid="local-data-status-toggle"]') as HTMLButtonElement | null;
      expect(toggle1).not.toBeNull();
      toggle1!.click();
      await flushAsync(15);
      expect(inventoryCallCount).toBe(1);

      // Close the modal entirely via harness
      harness.setIsOpen(false);
      await flushAsync();
      expect(target.querySelector('[data-testid="settings-modal"]')).toBeNull();

      // Reopen modal via harness
      harness.setIsOpen(true);
      await flushAsync(25);

      // Navigate to audit tab again
      const auditTab2 = target.querySelector('[data-testid="tab-audit-log"]') as HTMLElement | null;
      expect(auditTab2).not.toBeNull();
      auditTab2!.click();
      await flushAsync(20);

      // Panel in remounted modal starts collapsed
      const toggle2 = target.querySelector('[data-testid="local-data-status-toggle"]') as HTMLButtonElement | null;
      expect(toggle2).not.toBeNull();
      expect(toggle2!.getAttribute('aria-expanded')).toBe('false');

      // Expand panel #2 -> read #2 starts in flight
      toggle2!.click();
      await flushAsync(15);
      expect(inventoryCallCount).toBe(2);
      expect(target.querySelector('[data-testid="local-data-loading"]')).not.toBeNull();

      // Settle old read #1 with rejection
      deferredOld.reject(new Error('Old modal request cancelled'));
      await flushAsync();

      // Replacement panel #2 is still loading fresh data without error
      expect(target.querySelector('[data-testid="local-data-error"]')).toBeNull();
      expect(target.querySelector('[data-testid="local-data-loading"]')).not.toBeNull();

      // Fresh read #2 resolves
      deferredFresh.resolve({
        ...standardSixFileInventory,
        dataDirectory: 'D:\\data\\reopened_modal',
      });
      await flushAsync();

      expect(target.querySelector('[data-testid="local-data-loading"]')).toBeNull();
      const dirEl = target.querySelector('[data-testid="local-data-directory"]');
      expect(dirEl?.textContent?.trim()).toBe('D:\\data\\reopened_modal');
      expect(inventoryCallCount).toBe(2);

      await safeUnmount(harness);
    });

    it('truthfully presents isolated trial profile path vs normal production profile', async () => {
      (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};

      const trialInventory: LocalDataInventory = {
        ...standardSixFileInventory,
        dataDirectory: 'C:\\Users\\test\\AppData\\Local\\Temp\\shellaxon_trial_x89f',
      };
      invokeMock.mockImplementation(async (cmd: string) => {
        if (cmd === 'get_local_data_inventory') return trialInventory;
        return null;
      });

      const trialComponent = safeMount(LocalDataStatusPanel, {
        target,
        props: {
          isIsolatedTrial: true,
          memoryOnlyCredentials: true,
        },
      });

      await flushAsync();

      const trialToggle = target.querySelector('[data-testid="local-data-status-toggle"]') as HTMLButtonElement;
      trialToggle.click();
      await flushAsync();

      const trialModeTag = target.querySelector('[data-testid="profile-mode-tag"]');
      expect(trialModeTag?.textContent).toContain('独立试用环境（隔离存储，凭据仅在内存）');

      const trialDir = target.querySelector('[data-testid="local-data-directory"]');
      expect(trialDir?.textContent?.trim()).toBe('C:\\Users\\test\\AppData\\Local\\Temp\\shellaxon_trial_x89f');

      await safeUnmount(trialComponent);

      target.innerHTML = '';

      const errInventory: LocalDataInventory = {
        ...standardSixFileInventory,
        dataDirectory: 'D:\\production\\data',
      };
      invokeMock.mockImplementation(async (cmd: string) => {
        if (cmd === 'get_local_data_inventory') return errInventory;
        return null;
      });

      const unverifiedComponent = safeMount(LocalDataStatusPanel, {
        target,
        props: {
          profileLoadError: 'Broker offline',
        },
      });

      await flushAsync();

      const unverifiedToggle = target.querySelector('[data-testid="local-data-status-toggle"]') as HTMLButtonElement;
      unverifiedToggle.click();
      await flushAsync();

      const unverifiedModeTag = target.querySelector('[data-testid="profile-mode-tag"]');
      expect(unverifiedModeTag?.textContent).toContain('运行环境未验证 (Broker offline)');
      const unverifiedDir = target.querySelector('[data-testid="local-data-directory"]');
      expect(unverifiedDir?.textContent?.trim()).toBe('D:\\production\\data');

      await safeUnmount(unverifiedComponent);
    });

    it('renders empty list state when backend returns empty files array', async () => {
      (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};

      const emptyInventory: LocalDataInventory = {
        dataDirectory: 'D:\\empty_axon',
        files: [],
        hostsWithCredentials: [],
        credentialQueryFailed: false,
      };

      invokeMock.mockImplementation(async (cmd: string) => {
        if (cmd === 'get_local_data_inventory') return emptyInventory;
        return null;
      });

      const component = safeMount(LocalDataStatusPanel, {
        target,
        props: {},
      });

      await flushAsync();

      const toggle = target.querySelector('[data-testid="local-data-status-toggle"]') as HTMLButtonElement;
      toggle.click();
      await flushAsync();

      expect(target.querySelector('[data-testid="local-data-empty"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="local-data-table"]')).toBeNull();

      await safeUnmount(component);
    });
  });
});
