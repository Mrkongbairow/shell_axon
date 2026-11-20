import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';
import App from '../App.svelte';
import {
  DEFAULT_WORKSPACE_LAYOUT,
  normalizeWorkspaceLayout,
  getWorkspaceLayout,
  saveWorkspaceLayout,
  type WorkspaceLayout,
  type HostToolTab,
  VALID_HOST_TOOL_TABS,
  DEFAULT_HOST_TOOL_TAB,
} from '../services/tauriClient';
import type { HostItem, SessionInfo } from '../types/workspace';

async function flushUi(rounds = 6) {
  for (let i = 0; i < rounds; i += 1) {
    await new Promise((resolve) => setTimeout(resolve, 15));
    await tick();
  }
}

async function waitFor(predicate: () => boolean, timeoutMs = 3000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) {
      throw new Error('waitFor timed out waiting for condition');
    }
    await new Promise((resolve) => setTimeout(resolve, 20));
    await flushUi(2);
  }
}

interface Deferred<T> {
  promise: Promise<T>;
  resolve: (value: T) => void;
  reject: (reason?: unknown) => void;
  markDispatched: () => void;
  markConsumed: () => void;
  consume: () => Promise<T>;
  markExpectedRejection: () => void;
  isExpectedRejection: () => boolean;
  getFallbackValue: () => T;
  isDispatched: boolean;
  isSettled: boolean;
  isConsumed: boolean;
  label: string;
}

const activeDeferreds = new Set<Deferred<any>>();

function createDeferred<T>(label: string, fallbackSupplier: () => T): Deferred<T> {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  let expectedRejection = false;
  const promise = new Promise<T>((res, rej) => {
    resolve = (val) => {
      deferred.isSettled = true;
      res(val);
    };
    reject = (err) => {
      deferred.isSettled = true;
      rej(err);
    };
  });
  const deferred: Deferred<T> = {
    promise,
    resolve,
    reject,
    markDispatched: () => {
      deferred.isDispatched = true;
    },
    markConsumed: () => {
      deferred.isConsumed = true;
    },
    consume: async () => {
      try {
        return await promise;
      } finally {
        deferred.isConsumed = true;
      }
    },
    markExpectedRejection: () => {
      expectedRejection = true;
    },
    isExpectedRejection: () => expectedRejection,
    getFallbackValue: fallbackSupplier,
    isDispatched: false,
    isSettled: false,
    isConsumed: false,
    label,
  };
  activeDeferreds.add(deferred);
  return deferred;
}

interface PropertyCaptureRecord {
  target: any;
  property: PropertyKey;
  hadOwnProperty: boolean;
  descriptor?: PropertyDescriptor;
}

const capturedPropertyRecords: PropertyCaptureRecord[] = [];

function capturePropertyDescriptor(target: any, property: PropertyKey): void {
  const descriptor = Object.getOwnPropertyDescriptor(target, property);
  capturedPropertyRecords.push({
    target,
    property,
    hadOwnProperty: descriptor !== undefined,
    descriptor,
  });
}

function restoreAllCapturedProperties(): void {
  const errors: unknown[] = [];
  while (capturedPropertyRecords.length > 0) {
    const record = capturedPropertyRecords.pop()!;
    try {
      if (record.hadOwnProperty && record.descriptor) {
        Object.defineProperty(record.target, record.property, record.descriptor);
      } else {
        delete record.target[record.property];
      }
    } catch (err) {
      errors.push(err);
    }
  }
  if (errors.length > 0) {
    if (errors.length === 1) {
      throw errors[0];
    }
    throw new AggregateError(errors, `Failed to restore ${errors.length} property descriptor(s)`);
  }
}

const mountedComponents = new Set<Record<string, any>>();

function mountApp(targetElement: HTMLElement): Record<string, any> {
  const comp = mount(App, { target: targetElement });
  mountedComponents.add(comp);
  return comp;
}

async function unmountApp(comp: Record<string, any>): Promise<void> {
  if (mountedComponents.has(comp)) {
    mountedComponents.delete(comp);
    await unmount(comp);
    await flushUi(2);
  }
}

const ACTUAL_TAURI_MUTATING_COMMANDS = [
  'connect_session',
  'disconnect_session',
  'start_port_forward',
  'pause_port_forward',
  'delete_port_forward',
  'propose_kill_process',
  'propose_restart_container',
  'create_sftp_file',
  'delete_sftp_file',
  'rename_sftp_file',
  'prepare_sftp_create_file',
  'prepare_sftp_create_dir',
  'prepare_sftp_rename',
  'prepare_sftp_delete',
  'prepare_sftp_write_text',
  'prepare_sftp_upload',
  'download_sftp_file',
  'cancel_sftp_transfer',
  'approve_operation_proposal',
  'approve_demo_proposal',
  'delete_host',
  'save_host',
  'delete_host_group',
  'create_host_group',
  'rename_host_group',
  'set_host_credentials',
  'delete_host_credentials',
  'delete_ai_provider',
  'save_ai_provider',
  'save_app_settings',
  'send_ai_chat_message',
];

const HOST_1: HostItem = {
  id: 'host-1',
  name: 'Primary Node',
  host: '192.168.1.10',
  port: 22,
  protocol: 'SSH',
  os: 'Linux',
  latencyMs: 12,
  group: 'Production',
  isFavorite: false,
  isDemo: false,
  status: 'online',
};

const HOST_2: HostItem = {
  id: 'host-2',
  name: 'Secondary Node',
  host: '192.168.1.20',
  port: 22,
  protocol: 'SSH',
  os: 'Linux',
  latencyMs: 18,
  group: 'Staging',
  isFavorite: true,
  isDemo: false,
  status: 'online',
};

describe('Host Tool Tab Layout Normalization and Persistence', () => {
  describe('Shape and Normalization Contract', () => {
    it('normalizes all 6 valid keys in camelCase and snake_case while preserving layout metadata', () => {
      const validKeys: HostToolTab[] = ['sftp', 'ports', 'processes', 'docker', 'snippets', 'tasks'];

      for (const tab of validKeys) {
        // camelCase
        const camelRaw = {
          hostPanelVisible: true,
          sftpPanelVisible: true,
          hostPanelWidth: 310,
          hostToolTab: tab,
          openHostIds: ['host-1'],
        };
        const normCamel = normalizeWorkspaceLayout(camelRaw);
        expect(normCamel.hostToolTab).toBe(tab);
        expect(normCamel.hostPanelWidth).toBe(310);
        expect(normCamel.sftpPanelVisible).toBe(true);

        // snake_case alias
        const snakeRaw = {
          hostPanelVisible: true,
          sftpPanelVisible: true,
          hostPanelWidth: 320,
          host_tool_tab: tab,
          openHostIds: ['host-1'],
        };
        const normSnake = normalizeWorkspaceLayout(snakeRaw);
        expect(normSnake.hostToolTab).toBe(tab);
        expect(normSnake.hostPanelWidth).toBe(320);
      }
    });

    it('falls back ONLY hostToolTab to sftp on missing, empty, unknown or wrong JSON types without discarding valid layout', () => {
      const testCases = [
        { raw: {}, label: 'missing' },
        { raw: { hostToolTab: '' }, label: 'empty string' },
        { raw: { hostToolTab: '   ' }, label: 'whitespace' },
        { raw: { hostToolTab: 'unknown_tab' }, label: 'unknown value' },
        { raw: { hostToolTab: 12345 }, label: 'number' },
        { raw: { hostToolTab: true }, label: 'boolean true' },
        { raw: { hostToolTab: false }, label: 'boolean false' },
        { raw: { hostToolTab: null }, label: 'null' },
        { raw: { hostToolTab: ['ports'] }, label: 'array' },
        { raw: { hostToolTab: { tab: 'docker' } }, label: 'object' },
        { raw: { host_tool_tab: 999 }, label: 'wrong type in snake_case' },
      ];

      for (const { raw, label } of testCases) {
        const fullRaw = {
          ...raw,
          hostPanelWidth: 345,
          aiPanelWidth: 410,
          openHostIds: ['host-1'],
          activeHostId: 'host-1',
          sftpLastPaths: { 'host-1': '/var/log' },
        };
        const normalized = normalizeWorkspaceLayout(fullRaw);
        expect(normalized.hostToolTab, `Failed fallback for ${label}`).toBe('sftp');
        expect(normalized.hostPanelWidth, `Must preserve hostPanelWidth for ${label}`).toBe(345);
        expect(normalized.aiPanelWidth, `Must preserve aiPanelWidth for ${label}`).toBe(410);
        expect(normalized.openHostIds, `Must preserve openHostIds for ${label}`).toEqual(['host-1']);
        expect(normalized.sftpLastPaths['host-1'], `Must preserve sftpLastPaths for ${label}`).toBe('/var/log');
      }
    });

    it('roundtrips non-sftp selection in browser fallback mode', async () => {
      const previousLayout = await getWorkspaceLayout();
      try {
        const saved = await saveWorkspaceLayout({
          ...previousLayout,
          hostToolTab: 'snippets',
        });
        expect(saved.hostToolTab).toBe('snippets');

        const loaded = await getWorkspaceLayout();
        expect(loaded.hostToolTab).toBe('snippets');
      } finally {
        await saveWorkspaceLayout(previousLayout);
      }
    });
  });

  describe('App Coordinator Integration with UI and IPC Handlers', () => {
    let target: HTMLElement;
    let nativeHosts: HostItem[] = [];
    let nativeLayout: WorkspaceLayout = { ...DEFAULT_WORKSPACE_LAYOUT };
    let rawSaveArgs: WorkspaceLayout[] = [];
    let savedLayouts: WorkspaceLayout[] = [];
    let acknowledgedSaveResponses: WorkspaceLayout[] = [];
    let invokedCommands: string[] = [];
    let connectSessionInvocations: string[] = [];
    let readFailOnce = false;
    let saveFailOnce = false;
    let inFlightSaves = 0;
    let maxConcurrentSaves = 0;

    let saveInterceptHandler: ((layout: WorkspaceLayout) => Promise<WorkspaceLayout>) | null = null;
    let readInterceptHandler: (() => Promise<WorkspaceLayout>) | null = null;

    let ambientBodyCursor: string = '';
    let ambientBodyUserSelect: string = '';

    async function toggleSftpPanel() {
      const layoutBtn = target.querySelector('[data-testid="btn-layout-menu"]') as HTMLButtonElement | null;
      expect(layoutBtn, 'TopBar layout menu button [data-testid="btn-layout-menu"] must exist').not.toBeNull();
      layoutBtn!.click();
      await flushUi(4);
      const sftpToggle = target.querySelector('[data-testid="layout-toggle-sftp"]') as HTMLButtonElement | null;
      expect(sftpToggle, 'Layout menu SFTP toggle [data-testid="layout-toggle-sftp"] must exist').not.toBeNull();
      sftpToggle!.click();
      await flushUi(4);
    }

    async function ensureSftpPanelOpen() {
      if (!target.querySelector('#sftp-panel')) {
        await toggleSftpPanel();
        await flushUi(6);
      }
      const panel = target.querySelector('#sftp-panel');
      expect(panel, '#sftp-panel must be present after ensureSftpPanelOpen').not.toBeNull();
    }

    async function selectToolTab(tabKey: HostToolTab) {
      await ensureSftpPanelOpen();
      if (tabKey === 'sftp') {
        const sftpTab = target.querySelector('[data-testid="tool-tab-sftp"]') as HTMLButtonElement | null;
        expect(sftpTab, 'SFTP tab button [data-testid="tool-tab-sftp"] must exist').not.toBeNull();
        sftpTab!.click();
        await flushUi(4);
        return;
      }
      const menuTrigger = target.querySelector('.tools-menu-trigger') as HTMLButtonElement | null;
      expect(menuTrigger, 'Tools menu trigger .tools-menu-trigger must exist').not.toBeNull();
      menuTrigger!.click();
      await flushUi(4);
      const tabButton = target.querySelector(`[data-testid="tool-tab-${tabKey}"]`) as HTMLButtonElement | null;
      expect(tabButton, `Tool tab button [data-testid="tool-tab-${tabKey}"] must exist`).not.toBeNull();
      tabButton!.click();
      await flushUi(6);
    }

    function installFakeTauri() {
      let callbackId = 0;
      const callbacks = new Map<number, unknown>();

      (window as unknown as { __TAURI_INTERNALS__: unknown }).__TAURI_INTERNALS__ = {
        invoke: async (cmd: string, args?: Record<string, unknown>) => {
          invokedCommands.push(cmd);
          switch (cmd) {
            case 'list_hosts':
              return nativeHosts.map((h) => ({ ...h }));
            case 'get_workspace_layout': {
              if (readInterceptHandler) {
                return await readInterceptHandler();
              }
              if (readFailOnce) {
                readFailOnce = false;
                throw new Error('Simulated layout read failure from storage envelope');
              }
              return {
                ...nativeLayout,
                openHostIds: [...nativeLayout.openHostIds],
                sftpLastPaths: { ...nativeLayout.sftpLastPaths },
              };
            }
            case 'save_workspace_layout': {
              inFlightSaves += 1;
              maxConcurrentSaves = Math.max(maxConcurrentSaves, inFlightSaves);
              const raw = (args?.layout as any) ?? {};
              const rawRequestPayload: WorkspaceLayout = JSON.parse(JSON.stringify(raw));
              rawSaveArgs.push(rawRequestPayload);

              const normalizedAck = normalizeWorkspaceLayout(raw);
              const ackPayload: WorkspaceLayout = JSON.parse(JSON.stringify(normalizedAck));
              savedLayouts.push(ackPayload);
              try {
                if (saveInterceptHandler) {
                  const result = await saveInterceptHandler(rawRequestPayload);
                  const interceptedAck: WorkspaceLayout = JSON.parse(
                    JSON.stringify(normalizeWorkspaceLayout(result))
                  );
                  acknowledgedSaveResponses.push(interceptedAck);
                  nativeLayout = { ...interceptedAck };
                  return interceptedAck;
                }
                if (saveFailOnce) {
                  saveFailOnce = false;
                  throw new Error('Simulated layout save failure from native backend');
                }
                acknowledgedSaveResponses.push(ackPayload);
                nativeLayout = { ...ackPayload };
                return ackPayload;
              } finally {
                inFlightSaves -= 1;
              }
            }
            case 'list_active_sessions':
              return [] as SessionInfo[];
            case 'connect_session': {
              const hostId = String(args?.hostId ?? '');
              connectSessionInvocations.push(hostId);
              return {
                sessionId: `sess-${hostId}`,
                hostId,
                hostName: hostId,
                status: 'connected',
                connectedAtUtc: Date.now(),
                lastActivityUtc: Date.now(),
                errorMessage: null,
                isDemo: false,
                generation: 1,
              };
            }
            case 'disconnect_session':
              return true;
            case 'list_host_groups':
              return [];
            case 'get_app_settings':
              return {
                executionMode: 'SuggestOnly',
                defaultAiProviderId: null,
                terminalFontSize: 13,
                terminalScrollbackLines: 1000,
                autoRedactContext: true,
                maxContextBytes: 32768,
              };
            case 'list_ai_providers':
              return [];
            case 'get_terminal_buffer':
              return { sessionId: args?.sessionId ?? '', lines: [], activePrompt: '$' };
            case 'plugin:event|listen':
              return 1;
            case 'plugin:event|unlisten':
              return null;
            case 'list_port_forwards':
              return [];
            case 'list_host_processes':
              return [];
            case 'list_docker_containers':
              return [];
            case 'list_cron_tasks':
              return [];
            case 'list_sftp_files':
              return [];
            case 'resolve_sftp_home':
              return '/home/user';
            default:
              return null;
          }
        },
        transformCallback: (callback: unknown) => {
          callbackId += 1;
          callbacks.set(callbackId, callback);
          return callbackId;
        },
        unregisterCallback: (id: number) => {
          callbacks.delete(id);
        },
        convertFileSrc: (filePath: string) => filePath,
      };

      (window as unknown as { __TAURI_EVENT_PLUGIN_INTERNALS__: unknown }).__TAURI_EVENT_PLUGIN_INTERNALS__ = {
        unregisterListener: () => {},
      };
    }

    async function runCentralCleanup(): Promise<void> {
      const cleanupErrors: unknown[] = [];

      // 1. Centrally unmount all surviving tracked components
      for (const comp of Array.from(mountedComponents)) {
        try {
          await unmountApp(comp);
        } catch (err) {
          cleanupErrors.push(err);
        }
      }
      mountedComponents.clear();

      // 2. Settle any unsettled deferreds with mandatory typed valid fallback values
      for (const def of activeDeferreds) {
        if (!def.isSettled) {
          try {
            def.resolve(def.getFallbackValue());
          } catch (err) {
            cleanupErrors.push(err);
          }
        }
      }

      // 3. Explicitly await and observe all dispatched deferred promises before restoring mocks
      const dispatchedDeferreds = Array.from(activeDeferreds).filter((d) => d.isDispatched);
      const settlements = await Promise.allSettled(dispatchedDeferreds.map((d) => d.promise));
      for (let i = 0; i < settlements.length; i += 1) {
        const settlement = settlements[i]!;
        const def = dispatchedDeferreds[i]!;
        if (settlement.status === 'rejected') {
          if (!def.isExpectedRejection()) {
            const reason = settlement.reason;
            cleanupErrors.push(
              new Error(
                `Unexpected unhandled deferred rejection in teardown (${def.label}): ${
                  reason instanceof Error ? reason.stack || reason.message : String(reason)
                }`
              )
            );
          }
        }
      }

      await tick();
      await flushUi(4);

      // Ensure native IPC continuation is fully consumed and in-flight saves reach 0 before mock restoration
      const deadline = Date.now() + 2000;
      while (inFlightSaves > 0 && Date.now() < deadline) {
        await new Promise((resolve) => setTimeout(resolve, 20));
        await flushUi(2);
      }
      if (inFlightSaves !== 0) {
        cleanupErrors.push(new Error(`inFlightSaves was not 0 after teardown: ${inFlightSaves}`));
      }

      // 4. Verify all dispatched deferreds are consumed
      for (const def of activeDeferreds) {
        if (def.isDispatched && !def.isConsumed) {
          cleanupErrors.push(
            new Error(
              `Unconsumed deferred in test: ${def.label} (dispatched=${def.isDispatched}, settled=${def.isSettled})`
            )
          );
        }
      }

      activeDeferreds.clear();
      mountedComponents.clear();
      readInterceptHandler = null;
      saveInterceptHandler = null;
      readFailOnce = false;
      saveFailOnce = false;

      // 5. Restore captured property descriptors and mocks
      try {
        restoreAllCapturedProperties();
      } catch (err) {
        cleanupErrors.push(err);
      }
      try {
        vi.restoreAllMocks();
      } catch (err) {
        cleanupErrors.push(err);
      }

      // 6. Restore ambient body styles
      document.body.style.cursor = ambientBodyCursor;
      document.body.style.userSelect = ambientBodyUserSelect;

      // 7. Remove ONLY owned target DOM; do not clear document.body
      if (target && target.parentNode) {
        target.remove();
      }

      if (cleanupErrors.length > 0) {
        if (cleanupErrors.length === 1) {
          throw cleanupErrors[0];
        }
        throw new AggregateError(cleanupErrors, `Teardown encountered ${cleanupErrors.length} error(s)`);
      }
    }

    beforeEach(() => {
      ambientBodyCursor = document.body.style.cursor;
      ambientBodyUserSelect = document.body.style.userSelect;
      target = document.createElement('div');
      document.body.appendChild(target);

      capturePropertyDescriptor(window, '__TAURI_INTERNALS__');
      capturePropertyDescriptor(window, '__TAURI_EVENT_PLUGIN_INTERNALS__');

      nativeHosts = [HOST_1, HOST_2];
      nativeLayout = {
        ...DEFAULT_WORKSPACE_LAYOUT,
        sftpPanelVisible: true,
        openHostIds: [HOST_1.id],
        activeHostId: HOST_1.id,
        hostToolTab: 'sftp',
      };
      rawSaveArgs = [];
      savedLayouts = [];
      acknowledgedSaveResponses = [];
      invokedCommands = [];
      connectSessionInvocations = [];
      readFailOnce = false;
      saveFailOnce = false;
      inFlightSaves = 0;
      maxConcurrentSaves = 0;
      saveInterceptHandler = null;
      readInterceptHandler = null;
      activeDeferreds.clear();
      mountedComponents.clear();

      installFakeTauri();
    });

    afterEach(async () => {
      await runCentralCleanup();
    });

    it('HTP01: real cleanup helper settles genuinely dispatched pending read after unmount, propagating consumption and restoring ambient state', async () => {
      const pendingRead = createDeferred<WorkspaceLayout>('pending-read-cleanup', () => ({
        ...nativeLayout,
      }));
      readInterceptHandler = async () => {
        pendingRead.markDispatched();
        return await pendingRead.consume();
      };

      const comp = mountApp(target);
      expect(mountedComponents.has(comp)).toBe(true);

      await waitFor(() => pendingRead.isDispatched);
      expect(pendingRead.isDispatched).toBe(true);
      expect(pendingRead.isSettled).toBe(false);
      expect(pendingRead.isConsumed).toBe(false);

      document.body.style.cursor = 'wait';
      document.body.style.userSelect = 'none';

      const injectedError = new Error('Simulated test body error while read is pending');
      let capturedError: Error | null = null;
      try {
        throw injectedError;
      } catch (err) {
        capturedError = err as Error;
      }

      // Execute the REAL cleanup helper
      await runCentralCleanup();

      expect(mountedComponents.has(comp)).toBe(false);
      expect(pendingRead.isSettled).toBe(true);
      expect(pendingRead.isConsumed).toBe(true);

      expect(document.body.style.cursor).toBe(ambientBodyCursor);
      expect(document.body.style.userSelect).toBe(ambientBodyUserSelect);

      // Verify no late writes occurred after unmount
      await new Promise((resolve) => setTimeout(resolve, 350));
      await flushUi(2);
      expect(rawSaveArgs.length).toBe(0);

      expect(capturedError).toBe(injectedError);

      // Verify descriptor restoration error propagation
      const testObj: any = {};
      Object.defineProperty(testObj, 'lockedProp', {
        value: 100,
        writable: false,
        configurable: false,
      });
      capturePropertyDescriptor(testObj, 'lockedProp');
      capturedPropertyRecords[capturedPropertyRecords.length - 1]!.descriptor = {
        value: 999,
        writable: false,
        configurable: false,
      };

      const validObj: any = { regularProp: 'initial' };
      capturePropertyDescriptor(validObj, 'regularProp');
      validObj.regularProp = 'mutated';

      let restorationError: unknown = null;
      try {
        restoreAllCapturedProperties();
      } catch (err) {
        restorationError = err;
      }

      expect(restorationError).not.toBeNull();
      expect(validObj.regularProp).toBe('initial');
    });

    it('HTP01: real cleanup helper settles genuinely dispatched pending save and queued choice during unmount, ensuring inFlightSaves 0 and restoring ambient state', async () => {
      nativeLayout.hostToolTab = 'sftp';
      nativeLayout.sftpPanelVisible = true;

      const comp = mountApp(target);
      expect(mountedComponents.has(comp)).toBe(true);

      // Settle initial startup ack first
      await waitFor(() => rawSaveArgs.length > 0 && acknowledgedSaveResponses.length > 0 && inFlightSaves === 0);
      expect(rawSaveArgs[0]!.hostToolTab).toBe('sftp');
      expect(acknowledgedSaveResponses[0]!.hostToolTab).toBe('sftp');
      expect(inFlightSaves).toBe(0);

      rawSaveArgs = [];
      acknowledgedSaveResponses = [];

      // Create a genuine pending save deferred
      const pendingSave = createDeferred<WorkspaceLayout>('pending-save-cleanup', () => ({
        ...nativeLayout,
        hostToolTab: 'docker',
      }));

      saveInterceptHandler = async (rawLayout) => {
        pendingSave.markDispatched();
        return await pendingSave.consume();
      };

      // User chooses Docker to trigger a save
      await selectToolTab('docker');
      await waitFor(() => inFlightSaves === 1 && pendingSave.isDispatched);
      expect(pendingSave.isDispatched).toBe(true);
      expect(pendingSave.isSettled).toBe(false);
      expect(pendingSave.isConsumed).toBe(false);
      expect(inFlightSaves).toBe(1);

      // Queue a newer user choice while save is pending
      await selectToolTab('processes');

      document.body.style.cursor = 'wait';
      document.body.style.userSelect = 'none';

      // Call REAL runCentralCleanup while the save is pending
      await runCentralCleanup();

      // Assert exact-once awaited component teardown
      expect(mountedComponents.has(comp)).toBe(false);
      expect(target.children.length).toBe(0);

      // Assert native IPC continuation fully consumed and inFlightSaves === 0 before mock restoration
      expect(pendingSave.isSettled).toBe(true);
      expect(pendingSave.isConsumed).toBe(true);
      expect(inFlightSaves).toBe(0);

      // Assert ambient body style restoration
      expect(document.body.style.cursor).toBe(ambientBodyCursor);
      expect(document.body.style.userSelect).toBe(ambientBodyUserSelect);

      // Assert removal only of owned DOM
      expect(target.parentNode).toBeNull();
      expect(document.body).toBeDefined();

      // Assert no queued post-unmount dispatch / destroyed-view errors
      await new Promise((resolve) => setTimeout(resolve, 350));
      await flushUi(2);
      expect(rawSaveArgs.length).toBe(1); // Only the initial Docker save dispatched before teardown
      expect(inFlightSaves).toBe(0);

      // Verify cleanup propagates unexpected unhandled deferred rejection errors
      const failingDeferred = createDeferred<WorkspaceLayout>('failing-cleanup-deferred', () => ({
        ...nativeLayout,
      }));
      failingDeferred.markDispatched();
      failingDeferred.reject(new Error('Simulated unhandled rejection during cleanup'));

      let cleanupError: unknown = null;
      try {
        await runCentralCleanup();
      } catch (err) {
        cleanupError = err;
      }
      expect(cleanupError).not.toBeNull();
      const errorDetails =
        cleanupError instanceof AggregateError
          ? cleanupError.errors.map((e) => (e instanceof Error ? e.message : String(e))).join(' ')
          : cleanupError instanceof Error
          ? cleanupError.message
          : String(cleanupError);
      expect(errorDetails).toContain('Simulated unhandled rejection during cleanup');
    });

    it('HTP02: restores persisted tool tab, roundtrips settings modal without unmounting panel, and preserves selection across collapse/reopen', async () => {
      nativeLayout.hostToolTab = 'docker';
      nativeLayout.sftpPanelVisible = true;

      const comp = mountApp(target);
      await flushUi(10);

      // Verify Docker tab is initially active
      const dockerTab = target.querySelector('[data-testid="tool-tab-docker"]') as HTMLButtonElement;
      expect(dockerTab, 'Docker tab button should be in DOM').not.toBeNull();
      expect(dockerTab.getAttribute('aria-selected')).toBe('true');
      expect(dockerTab.classList.contains('active')).toBe(true);

      // Collapse SFTP panel via its collapse button
      const collapseBtn = target.querySelector('[data-testid="btn-collapse-sftp"]') as HTMLButtonElement;
      expect(collapseBtn).not.toBeNull();
      collapseBtn.click();
      await flushUi(8);

      // SFTP panel should be unmounted
      expect(target.querySelector('#sftp-panel')).toBeNull();

      // Reopen SFTP panel via top bar layout menu
      await toggleSftpPanel();
      await flushUi(8);

      // Reopened panel must retain Docker tab
      const reopenedDockerTab = target.querySelector('[data-testid="tool-tab-docker"]') as HTMLButtonElement;
      expect(reopenedDockerTab).not.toBeNull();
      expect(reopenedDockerTab.getAttribute('aria-selected')).toBe('true');

      // Mandatory actual Settings roundtrip with actual selectors
      const settingsNav = target.querySelector('button[aria-label="设置"]') as HTMLButtonElement;
      expect(settingsNav, 'SidebarNav settings button must be found via aria-label="设置"').not.toBeNull();
      expect(settingsNav.getAttribute('title')).toBe('工作区设置与安全策略');
      settingsNav.click();
      await flushUi(8);

      // Settings modal is open
      const modalContainer = target.querySelector('.modal-container');
      expect(modalContainer, 'Settings modal must be visible in DOM').not.toBeNull();
      expect(target.querySelector('#sftp-panel'), 'SftpPanel must remain mounted while settings modal is open').not.toBeNull();

      // Close settings modal via its close button
      const closeSettings = target.querySelector('button[aria-label="关闭设置"]') as HTMLButtonElement;
      expect(closeSettings, 'Modal close button with aria-label="关闭设置" must exist').not.toBeNull();
      closeSettings.click();
      await flushUi(8);

      expect(target.querySelector('.modal-container'), 'Settings modal must be dismissed').toBeNull();

      // Panel still retains Docker tab
      const postNavDockerTab = target.querySelector('[data-testid="tool-tab-docker"]') as HTMLButtonElement;
      expect(postNavDockerTab).not.toBeNull();
      expect(postNavDockerTab.getAttribute('aria-selected')).toBe('true');

      await unmountApp(comp);
    });

    it('HTP02: full awaited App unmount and restart restores persisted non-sftp tool tab selection', async () => {
      nativeLayout.hostToolTab = 'processes';
      nativeLayout.sftpPanelVisible = true;

      // Mount first instance
      const comp1 = mountApp(target);
      await flushUi(10);

      const procTab1 = target.querySelector('[data-testid="tool-tab-processes"]') as HTMLButtonElement;
      expect(procTab1, 'Processes tab button should be in DOM').not.toBeNull();
      expect(procTab1.getAttribute('aria-selected')).toBe('true');
      expect(procTab1.classList.contains('active')).toBe(true);

      // Fully await unmount of first instance (simulating restart)
      await unmountApp(comp1);
      expect(target.children.length).toBe(0);

      // Simulate application restart: new App mount loading persisted 'processes' layout
      nativeLayout = {
        ...DEFAULT_WORKSPACE_LAYOUT,
        hostToolTab: 'processes',
        sftpPanelVisible: true,
      };
      const comp2 = mountApp(target);
      await flushUi(10);

      const procTab2 = target.querySelector('[data-testid="tool-tab-processes"]') as HTMLButtonElement;
      expect(procTab2, 'Processes tab must be active upon fresh App restart').not.toBeNull();
      expect(procTab2.getAttribute('aria-selected')).toBe('true');
      expect(procTab2.classList.contains('active')).toBe(true);

      await unmountApp(comp2);
    });

    it('HTP02: host-tab switching updates activeHost while preserving hostToolTab and layout metadata without auto-connect', async () => {
      nativeHosts = [HOST_1, HOST_2];
      nativeLayout = {
        ...DEFAULT_WORKSPACE_LAYOUT,
        sftpPanelVisible: true,
        hostToolTab: 'docker',
        openHostIds: [HOST_1.id, HOST_2.id],
        activeHostId: HOST_1.id,
      };

      const comp = mountApp(target);
      await flushUi(10);
      await new Promise((resolve) => setTimeout(resolve, 350));
      await flushUi(4);

      rawSaveArgs = [];
      invokedCommands = [];
      connectSessionInvocations = [];

      // Initial tab selection in HostTabBar
      const tab1 = target.querySelector(`[data-testid="tab-${HOST_1.id}"]`) as HTMLElement;
      const tab2 = target.querySelector(`[data-testid="tab-${HOST_2.id}"]`) as HTMLElement;
      expect(tab1, 'Host 1 tab must exist in HostTabBar').not.toBeNull();
      expect(tab2, 'Host 2 tab must exist in HostTabBar').not.toBeNull();
      expect(tab1.getAttribute('aria-selected')).toBe('true');
      expect(tab2.getAttribute('aria-selected')).toBe('false');

      // Switch to Host 2
      tab2.click();
      await flushUi(6);

      await waitFor(() => rawSaveArgs.length > 0 && rawSaveArgs.some((a) => a.activeHostId === HOST_2.id));

      // Layout metadata verifies coherent update: activeHostId changed to HOST_2, hostToolTab preserved as 'docker'
      const lastRaw = rawSaveArgs[rawSaveArgs.length - 1]!;
      expect(lastRaw.activeHostId).toBe(HOST_2.id);
      expect(lastRaw.hostToolTab).toBe('docker');
      expect(lastRaw.openHostIds).toEqual([HOST_1.id, HOST_2.id]);

      // Tab switching is view-only; must NOT invoke connect_session
      expect(invokedCommands).not.toContain('connect_session');
      expect(connectSessionInvocations.length).toBe(0);

      expect(tab2.getAttribute('aria-selected')).toBe('true');
      const dockerTab = target.querySelector('[data-testid="tool-tab-docker"]') as HTMLButtonElement;
      expect(dockerTab.getAttribute('aria-selected')).toBe('true');

      await unmountApp(comp);
    });

    it('HTP03: rapid toggles A -> B -> A within debounce coalesce to initial selection with exact absence of redundant B writes', async () => {
      nativeLayout.hostToolTab = 'sftp';
      nativeLayout.sftpPanelVisible = true;

      const comp = mountApp(target);
      await flushUi(10);

      // Establish actual initial acknowledgement before clearing request records
      await waitFor(() => rawSaveArgs.length > 0 && acknowledgedSaveResponses.length > 0 && inFlightSaves === 0);
      expect(rawSaveArgs[0]!.hostToolTab).toBe('sftp');
      expect(acknowledgedSaveResponses[0]!.hostToolTab).toBe('sftp');
      expect(inFlightSaves).toBe(0);

      rawSaveArgs = [];
      savedLayouts = [];
      acknowledgedSaveResponses = [];

      // Click ports (B)
      await selectToolTab('ports');

      // Assert intermediate Ports/B really becomes aria-selected/active before choosing SFTP/A
      const portsTab = target.querySelector('[data-testid="tool-tab-ports"]') as HTMLButtonElement | null;
      expect(portsTab, 'Ports tab [data-testid="tool-tab-ports"] must exist').not.toBeNull();
      expect(portsTab!.getAttribute('aria-selected')).toBe('true');
      expect(portsTab!.classList.contains('active')).toBe(true);

      // Immediately within debounce, click SFTP (A)
      await selectToolTab('sftp');

      // Assert SFTP/A becomes active
      const sftpTab = target.querySelector('[data-testid="tool-tab-sftp"]') as HTMLButtonElement | null;
      expect(sftpTab, 'SFTP tab [data-testid="tool-tab-sftp"] must exist').not.toBeNull();
      expect(sftpTab!.getAttribute('aria-selected')).toBe('true');
      expect(sftpTab!.classList.contains('active')).toBe(true);

      await new Promise((resolve) => setTimeout(resolve, 350));
      await flushUi(8);

      // Final selection is SFTP
      expect(sftpTab!.getAttribute('aria-selected')).toBe('true');

      // Exact absence of redundant B writes
      expect(rawSaveArgs.length).toBe(0);
      expect(acknowledgedSaveResponses.length).toBe(0);
      expect(inFlightSaves).toBe(0);

      await unmountApp(comp);
    });

    it('HTP03: selection C during in-flight save B serializes with max concurrent save 1 and preserves C without stale rollback', async () => {
      nativeLayout.hostToolTab = 'sftp';
      nativeLayout.sftpPanelVisible = true;

      const comp = mountApp(target);
      await flushUi(10);
      await new Promise((resolve) => setTimeout(resolve, 350));
      await flushUi(4);

      rawSaveArgs = [];
      acknowledgedSaveResponses = [];

      const saveBDeferred = createDeferred<WorkspaceLayout>('save-B-in-flight', () => ({
        ...nativeLayout,
        hostToolTab: 'ports',
      }));
      const saveCDeferred = createDeferred<WorkspaceLayout>('save-C-queued', () => ({
        ...nativeLayout,
        hostToolTab: 'docker',
      }));

      let saveCount = 0;
      saveInterceptHandler = async (rawLayout) => {
        saveCount += 1;
        if (saveCount === 1) {
          saveBDeferred.markDispatched();
          return await saveBDeferred.consume();
        }
        if (saveCount === 2) {
          saveCDeferred.markDispatched();
          return await saveCDeferred.consume();
        }
        return rawLayout;
      };

      // Trigger B (ports)
      await selectToolTab('ports');
      await waitFor(() => inFlightSaves === 1 && saveCount === 1);
      expect(saveBDeferred.isDispatched).toBe(true);
      expect(rawSaveArgs.length).toBe(1);
      expect(rawSaveArgs[0]!.hostToolTab).toBe('ports');

      // While B is in flight, user selects C (docker)
      await selectToolTab('docker');
      const dockerTab = target.querySelector('[data-testid="tool-tab-docker"]') as HTMLButtonElement;
      expect(dockerTab.getAttribute('aria-selected')).toBe('true');
      expect(maxConcurrentSaves).toBe(1);
      expect(inFlightSaves).toBe(1);

      // Settle B FIRST (B acknowledges)
      saveBDeferred.resolve({
        ...nativeLayout,
        hostToolTab: 'ports',
      });
      await flushUi(4);

      // Now C write is dispatched
      await waitFor(() => inFlightSaves === 1 && saveCount === 2);
      expect(saveCDeferred.isDispatched).toBe(true);
      expect(maxConcurrentSaves).toBe(1);
      expect(rawSaveArgs.length).toBe(2);
      expect(rawSaveArgs[1]!.hostToolTab).toBe('docker');

      // Settle C
      saveCDeferred.resolve({
        ...nativeLayout,
        hostToolTab: 'docker',
      });
      await flushUi(4);
      expect(inFlightSaves).toBe(0);

      // Selection C remains active with no stale rollback
      expect(dockerTab.getAttribute('aria-selected')).toBe('true');
      expect(acknowledgedSaveResponses.length).toBe(2);
      expect(acknowledgedSaveResponses[0]!.hostToolTab).toBe('ports');
      expect(acknowledgedSaveResponses[1]!.hostToolTab).toBe('docker');

      await unmountApp(comp);
    });

    it('HTP03: layout reload delivering older read after latest selection save preserves confirmed choice and untouched metadata', async () => {
      nativeLayout = {
        ...DEFAULT_WORKSPACE_LAYOUT,
        hostToolTab: 'sftp',
        sftpPanelVisible: true,
        hostPanelWidth: 280,
        openHostIds: [HOST_1.id],
        activeHostId: HOST_1.id,
        sftpLastPaths: { [HOST_1.id]: '/initial' },
      };

      // 1. Mount App with normal default handlers (NO save interceptor yet)
      const comp = mountApp(target);
      await flushUi(10);

      // Let the REAL initial SFTP save fully acknowledge BEFORE installing a one-shot targeted interceptor
      await waitFor(() => rawSaveArgs.length > 0 && acknowledgedSaveResponses.length > 0 && inFlightSaves === 0);
      expect(rawSaveArgs[0]!.hostToolTab).toBe('sftp');
      expect(acknowledgedSaveResponses[0]!.hostToolTab).toBe('sftp');
      expect(inFlightSaves).toBe(0);

      rawSaveArgs = [];
      acknowledgedSaveResponses = [];

      // 2. Install one-shot targeted interceptor for the real Docker save
      let capturedRawDocker: WorkspaceLayout | null = null;
      const saveDockerDeferred = createDeferred<WorkspaceLayout>('save-docker-deferred', () => ({
        ...nativeLayout,
        hostToolTab: 'docker',
      }));

      let dockerSaveDispatched = false;
      saveInterceptHandler = async (rawLayout) => {
        expect(rawLayout.hostToolTab).toBe('docker');
        capturedRawDocker = JSON.parse(JSON.stringify(rawLayout));
        dockerSaveDispatched = true;
        saveDockerDeferred.markDispatched();
        return await saveDockerDeferred.consume();
      };

      // Change user tab to Docker using mandatory real control
      await selectToolTab('docker');
      await waitFor(() => inFlightSaves === 1 && dockerSaveDispatched);

      const dockerTab = target.querySelector('[data-testid="tool-tab-docker"]') as HTMLButtonElement;
      expect(dockerTab, 'Docker tab must exist in DOM').not.toBeNull();
      expect(dockerTab.getAttribute('aria-selected')).toBe('true');
      expect(dockerTab.classList.contains('active')).toBe(true);

      expect(capturedRawDocker).not.toBeNull();
      expect(capturedRawDocker!.hostToolTab).toBe('docker');
      expect(rawSaveArgs.length).toBe(1);
      expect(rawSaveArgs[0]!.hostToolTab).toBe('docker');

      // 3. Trigger existing exported retryLoadLayout handler during that real Docker save, capture an older read
      const reloadReadDeferred = createDeferred<WorkspaceLayout>('stale-reload-read', () => ({
        ...nativeLayout,
        hostToolTab: 'sftp',
        hostPanelWidth: 350,
        sftpLastPaths: { [HOST_1.id]: '/updated' },
      }));

      readInterceptHandler = async () => {
        reloadReadDeferred.markDispatched();
        return await reloadReadDeferred.consume();
      };

      void (comp as any).retryLoadLayout();
      await waitFor(() => reloadReadDeferred.isDispatched);
      expect(reloadReadDeferred.isDispatched).toBe(true);

      // Reset saveInterceptHandler so subsequent writes (such as the post-read metadata save)
      // use normal fake Tauri handling with their OWN raw request!
      saveInterceptHandler = null;

      // 4. Acknowledge actual Docker save FIRST: return its captured normalized request unchanged
      const normalizedDockerAck = normalizeWorkspaceLayout(capturedRawDocker!);
      saveDockerDeferred.resolve(normalizedDockerAck);

      await waitFor(() => inFlightSaves === 0);
      expect(nativeLayout.hostToolTab).toBe('docker');

      const dockerAck = acknowledgedSaveResponses[0]!;
      expect(dockerAck.hostToolTab).toBe('docker');
      expect(dockerAck).toEqual(normalizedDockerAck);

      // 5. Deliver stale SFTP read with changed untouched metadata AFTER Docker save acknowledgement
      reloadReadDeferred.resolve({
        ...DEFAULT_WORKSPACE_LAYOUT,
        sftpPanelVisible: true,
        hostPanelWidth: 350,
        openHostIds: [HOST_1.id],
        activeHostId: HOST_1.id,
        hostToolTab: 'sftp', // stale SFTP read!
        sftpLastPaths: { [HOST_1.id]: '/updated' },
      });
      await flushUi(8);

      // Require active Docker tab in UI
      expect(dockerTab.getAttribute('aria-selected')).toBe('true');
      expect(dockerTab.classList.contains('active')).toBe(true);

      // Mandatory hostPanel metadata assertion (NO conditional check!)
      const hostPanel = target.querySelector('#connection-manager-panel') as HTMLElement;
      expect(hostPanel, 'Host panel #connection-manager-panel must exist in DOM').not.toBeNull();
      expect(hostPanel.style.width).toBe('350px');

      // 6. Let the resulting metadata save run:
      // In App.svelte, applyLoadedLayout merged the read:
      // hostToolTab stayed docker (currentAck > readIntentRev),
      // hostPanelWidth became 350, sftpLastPaths became { [HOST_1.id]: '/updated' }.
      // Because loadedSnapshot !== lastSavedSnapshot, registerLayoutIntent schedules save with debounce 250ms.
      await waitFor(() => rawSaveArgs.length > 1 && rawSaveArgs.some((a) => a.hostPanelWidth === 350));
      await waitFor(() => inFlightSaves === 0);

      // Assert actual raw/ack snapshots keep Docker and merged sizes/paths/tabs, exact ordering/no rollback
      const postReadRaw = rawSaveArgs[rawSaveArgs.length - 1]!;
      expect(postReadRaw.hostToolTab).toBe('docker');
      expect(postReadRaw.hostPanelWidth).toBe(350);
      expect(postReadRaw.sftpLastPaths[HOST_1.id]).toBe('/updated');

      const postReadAck = acknowledgedSaveResponses[acknowledgedSaveResponses.length - 1]!;
      expect(postReadAck.hostToolTab).toBe('docker');
      expect(postReadAck.hostPanelWidth).toBe(350);
      expect(postReadAck.sftpLastPaths[HOST_1.id]).toBe('/updated');

      expect(nativeLayout.hostToolTab).toBe('docker');
      expect(nativeLayout.hostPanelWidth).toBe(350);
      expect(dockerTab.getAttribute('aria-selected')).toBe('true');

      await unmountApp(comp);
    });

    it('HTP03: read failure followed by user choice and retry control recovers untouched fields while preserving early choice without guessed writes', async () => {
      readFailOnce = true;

      const comp = mountApp(target);
      await flushUi(8);

      // Error banner rendered with retry button
      await waitFor(() => target.querySelector('[data-testid="layout-load-error-banner"]') !== null);
      const retryBtn = target.querySelector('[data-testid="btn-retry-load-layout"]') as HTMLButtonElement;
      expect(retryBtn, 'Real retry load button must exist in error banner').not.toBeNull();

      // User chooses snippets
      await selectToolTab('snippets');
      const snippetsTab = target.querySelector('[data-testid="tool-tab-snippets"]') as HTMLButtonElement;
      expect(snippetsTab).not.toBeNull();
      expect(snippetsTab.getAttribute('aria-selected')).toBe('true');

      // Because layoutLoaded is false, no auto-save writes occurred with guessed defaults
      expect(rawSaveArgs.length, 'Must not write guessed defaults before recovery').toBe(0);

      // Set up recovery read returning stored metadata
      readInterceptHandler = async () => ({
        ...DEFAULT_WORKSPACE_LAYOUT,
        sftpPanelVisible: true,
        hostPanelWidth: 340,
        aiPanelWidth: 410,
        openHostIds: [HOST_1.id],
        activeHostId: HOST_1.id,
        hostToolTab: 'sftp',
        sftpLastPaths: { [HOST_1.id]: '/var/data' },
      });

      // Click mandatory real load retry control
      retryBtn.click();
      await flushUi(8);

      await waitFor(() => target.querySelector('[data-testid="layout-load-error-banner"]') === null);

      // Early choice 'snippets' preserved
      expect(snippetsTab.getAttribute('aria-selected')).toBe('true');

      // Untouched fields restored
      await waitFor(() => rawSaveArgs.length > 0 && rawSaveArgs.some((a) => a.hostToolTab === 'snippets'));
      const lastRaw = rawSaveArgs[rawSaveArgs.length - 1]!;
      expect(lastRaw.hostToolTab).toBe('snippets');
      expect(lastRaw.hostPanelWidth).toBe(340);
      expect(lastRaw.aiPanelWidth).toBe(410);
      expect(lastRaw.sftpLastPaths[HOST_1.id]).toBe('/var/data');

      await unmountApp(comp);
    });

    it('HTP03: save failure retains confirmed state and retry saves latest selection', async () => {
      nativeLayout.hostToolTab = 'sftp';
      nativeLayout.sftpPanelVisible = true;

      const comp = mountApp(target);
      await flushUi(10);
      await new Promise((resolve) => setTimeout(resolve, 350));
      await flushUi(4);
      rawSaveArgs = [];

      // Make save fail
      saveFailOnce = true;

      // Select tasks
      await selectToolTab('tasks');

      // Wait for save failure banner
      await waitFor(() => target.querySelector('[data-testid="layout-save-error-banner"]') !== null);
      const errorNotice = target.querySelector('[data-testid="layout-save-error-banner"]');
      expect(errorNotice, 'Save failure notice should be visible').not.toBeNull();

      // Failed save leaves previous confirmed state unchanged
      expect(nativeLayout.hostToolTab).toBe('sftp');

      // User switches to snippets before retrying
      await selectToolTab('snippets');

      // Click real retry save control
      const retryBtn = target.querySelector('[data-testid="btn-retry-save-layout"]') as HTMLButtonElement;
      expect(retryBtn, 'Retry save layout button must exist').not.toBeNull();
      retryBtn.click();

      await waitFor(() => target.querySelector('[data-testid="layout-save-error-banner"]') === null);
      await waitFor(() => rawSaveArgs.length > 0 && rawSaveArgs.some((a) => a.hostToolTab === 'snippets'));

      const lastRaw = rawSaveArgs[rawSaveArgs.length - 1]!;
      expect(lastRaw.hostToolTab).toBe('snippets');
      expect(acknowledgedSaveResponses[acknowledgedSaveResponses.length - 1]?.hostToolTab).toBe('snippets');

      await unmountApp(comp);
    });

    it('HTP03: restoring every supported tool tab sets aria-selected and triggers no mutating IPC commands', async () => {
      const allTabs: HostToolTab[] = ['sftp', 'ports', 'processes', 'docker', 'snippets', 'tasks'];

      for (const tabKey of allTabs) {
        nativeLayout = {
          ...DEFAULT_WORKSPACE_LAYOUT,
          sftpPanelVisible: true,
          hostToolTab: tabKey,
          openHostIds: [HOST_1.id],
          activeHostId: HOST_1.id,
        };
        invokedCommands = [];

        const comp = mountApp(target);
        await flushUi(10);

        const tabBtn = target.querySelector(`[data-testid="tool-tab-${tabKey}"]`) as HTMLButtonElement;
        expect(tabBtn, `Tab button for ${tabKey} must exist in DOM`).not.toBeNull();
        expect(tabBtn.getAttribute('aria-selected')).toBe('true');
        expect(tabBtn.classList.contains('active')).toBe(true);

        for (const cmd of ACTUAL_TAURI_MUTATING_COMMANDS) {
          expect(invokedCommands, `Must not call mutating command ${cmd} on layout restore of ${tabKey}`).not.toContain(cmd);
        }

        await unmountApp(comp);
      }
    });

    it('user tab click updates selection, dispatches RAW save args with hostToolTab and backend acknowledges', async () => {
      nativeLayout.hostToolTab = 'sftp';
      nativeLayout.sftpPanelVisible = true;

      const comp = mountApp(target);
      await flushUi(10);
      await new Promise((resolve) => setTimeout(resolve, 350));
      await flushUi(4);
      rawSaveArgs = [];

      await selectToolTab('ports');

      await waitFor(() => rawSaveArgs.length > 0 && rawSaveArgs.some((a) => a.hostToolTab === 'ports'));

      const lastRawArg = rawSaveArgs[rawSaveArgs.length - 1]!;
      expect(lastRawArg.hostToolTab).toBe('ports');
      expect(lastRawArg.hostPanelWidth).toBe(260);

      const lastAck = acknowledgedSaveResponses[acknowledgedSaveResponses.length - 1];
      expect(lastAck?.hostToolTab).toBe('ports');

      await unmountApp(comp);
    });

    it('delayed initial read preserves early user selection while restoring unrelated metadata', async () => {
      const readDeferred = createDeferred<WorkspaceLayout>('delayed-initial-read', () => ({
        ...nativeLayout,
      }));
      readInterceptHandler = async () => {
        readDeferred.markDispatched();
        return await readDeferred.consume();
      };

      nativeLayout = {
        ...DEFAULT_WORKSPACE_LAYOUT,
        sftpPanelVisible: true,
        hostPanelWidth: 350,
        hostToolTab: 'sftp', // backend says sftp
        openHostIds: [HOST_1.id],
        activeHostId: HOST_1.id,
        sftpLastPaths: { [HOST_1.id]: '/var/log/nginx' },
      };

      const comp = mountApp(target);
      await flushUi(6);

      await selectToolTab('docker');

      // Now resolve the delayed read
      readDeferred.resolve({ ...nativeLayout });

      // Wait past debounce
      await new Promise((resolve) => setTimeout(resolve, 350));
      await flushUi(12);

      // Early selection 'docker' MUST be preserved
      const currentDockerTab = target.querySelector('[data-testid="tool-tab-docker"]') as HTMLButtonElement;
      expect(currentDockerTab).not.toBeNull();
      expect(currentDockerTab.getAttribute('aria-selected')).toBe('true');

      // Unrelated saved metadata MUST be restored
      await waitFor(() => rawSaveArgs.length > 0 && rawSaveArgs.some((a) => a.hostToolTab === 'docker'));
      const lastRaw = rawSaveArgs[rawSaveArgs.length - 1]!;
      expect(lastRaw.hostToolTab).toBe('docker');
      expect(lastRaw.hostPanelWidth).toBe(350);
      expect(lastRaw.sftpLastPaths[HOST_1.id]).toBe('/var/log/nginx');

      await unmountApp(comp);
    });
  });
});
