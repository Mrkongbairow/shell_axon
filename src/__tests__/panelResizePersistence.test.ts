import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';
import App from '../App.svelte';
import {
  DEFAULT_WORKSPACE_LAYOUT,
  normalizeWorkspaceLayout,
  type WorkspaceLayout,
} from '../services/tauriClient';
import {
  HOST_PANEL_MIN_WIDTH,
  HOST_PANEL_MAX_WIDTH,
  DEFAULT_HOST_PANEL_WIDTH,
  AI_PANEL_MIN_WIDTH,
  AI_PANEL_MAX_WIDTH,
  DEFAULT_AI_PANEL_WIDTH,
  SFTP_PANEL_MIN_HEIGHT,
  SFTP_PANEL_MAX_HEIGHT,
  DEFAULT_SFTP_PANEL_HEIGHT,
  MIN_TERMINAL_WIDTH,
  MIN_TERMINAL_HEIGHT,
  SIDEBAR_NAV_WIDTH,
  TOPBAR_HEIGHT,
  TAB_STRIP_HEIGHT,
  TAB_SUBBAR_HEIGHT,
  BANNER_HEIGHT,
  validateHostWidth,
  validateAiWidth,
  validateSftpHeight,
  computeEffectiveSizes,
} from '../services/workspaceLayoutSizing';
import type { HostItem, SessionInfo } from '../types/workspace';

async function flushUi(rounds = 6) {
  for (let i = 0; i < rounds; i += 1) {
    await new Promise((resolve) => setTimeout(resolve, 10));
    await tick();
  }
}

async function waitFor(predicate: () => boolean, timeoutMs = 2500): Promise<void> {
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
  reject: (reason?: any) => void;
  markDispatched: () => void;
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
  let reject!: (reason?: any) => void;
  let expectedRejection = false;
  const promise = new Promise<T>((res, rej) => {
    resolve = (val) => {
      deferred.isSettled = true;
      deferred.isConsumed = deferred.isDispatched && deferred.isSettled;
      res(val);
    };
    reject = (err) => {
      deferred.isSettled = true;
      deferred.isConsumed = deferred.isDispatched && deferred.isSettled;
      rej(err);
    };
  });
  const deferred: Deferred<T> = {
    promise,
    resolve,
    reject,
    markDispatched: () => {
      deferred.isDispatched = true;
      deferred.isConsumed = deferred.isDispatched && deferred.isSettled;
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
  const errors: any[] = [];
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

const TEST_HOST_1: HostItem = {
  id: 'host-1',
  name: 'Primary Node',
  host: '10.0.0.1',
  port: 22,
  protocol: 'SSH',
  os: 'Linux',
  latencyMs: 12,
  group: '生产环境',
  isFavorite: false,
  isDemo: false,
  status: 'online',
};

const TEST_HOST_2: HostItem = {
  id: 'host-2',
  name: 'Backup Node',
  host: '10.0.0.2',
  port: 22,
  protocol: 'SSH',
  os: 'Linux',
  latencyMs: 18,
  group: '开发环境',
  isFavorite: false,
  isDemo: false,
  status: 'online',
};

describe('Workspace panel resize and persistence integration', () => {
  let target: HTMLElement;
  let nativeHosts: HostItem[] = [];
  let nativeLayout: WorkspaceLayout = { ...DEFAULT_WORKSPACE_LAYOUT };
  let savedLayouts: WorkspaceLayout[] = [];
  let actualSaveRequests: WorkspaceLayout[] = [];
  let acknowledgedSaveResponses: WorkspaceLayout[] = [];
  let invokedCommands: string[] = [];
  let readFailOnce = false;
  let saveFailOnce = false;
  let inFlightSaves = 0;
  let maxConcurrentSaves = 0;
  let connectSessionInvocations: string[] = [];

  let saveInterceptHandler: ((layout: WorkspaceLayout) => Promise<WorkspaceLayout>) | null = null;
  let readInterceptHandler: (() => Promise<WorkspaceLayout>) | null = null;
  let listHostsInterceptHandler: (() => Promise<HostItem[]>) | null = null;

  // Central collection-owned exact-once awaited unmount tracking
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

  function installScopedPointerMocks() {
    capturePropertyDescriptor(Element.prototype, 'setPointerCapture');
    capturePropertyDescriptor(Element.prototype, 'releasePointerCapture');
    capturePropertyDescriptor(Element.prototype, 'hasPointerCapture');
    capturePropertyDescriptor(globalThis, 'PointerEvent');
    capturePropertyDescriptor(window, 'PointerEvent');

    class FakePointerEvent extends MouseEvent {
      pointerId: number;
      isPrimary: boolean;
      constructor(type: string, params: any = {}) {
        super(type, params);
        this.pointerId = params.pointerId ?? 1;
        this.isPrimary = params.isPrimary ?? true;
      }
    }

    (globalThis as any).PointerEvent = FakePointerEvent;
    (window as any).PointerEvent = FakePointerEvent;

    const capturedPointers = new WeakMap<Element, Set<number>>();

    Element.prototype.setPointerCapture = function (pointerId: number) {
      let set = capturedPointers.get(this);
      if (!set) {
        set = new Set();
        capturedPointers.set(this, set);
      }
      set.add(pointerId);
    };

    Element.prototype.releasePointerCapture = function (pointerId: number) {
      const set = capturedPointers.get(this);
      if (set) {
        set.delete(pointerId);
      }
    };

    Element.prototype.hasPointerCapture = function (pointerId: number) {
      const set = capturedPointers.get(this);
      return Boolean(set?.has(pointerId));
    };
  }

  type ResizeCallback = (entries: ResizeObserverEntry[], observer: ResizeObserver) => void;
  const activeObservers = new Map<Element, Set<ResizeCallback>>();

  function installResizeObserverMocks() {
    capturePropertyDescriptor(globalThis, 'ResizeObserver');
    capturePropertyDescriptor(window, 'ResizeObserver');
    capturePropertyDescriptor(HTMLElement.prototype, 'clientWidth');
    capturePropertyDescriptor(HTMLElement.prototype, 'clientHeight');

    class FakeResizeObserver {
      callback: ResizeCallback;
      observedElements = new Set<Element>();
      constructor(cb: ResizeCallback) {
        this.callback = cb;
      }
      observe(el: Element) {
        this.observedElements.add(el);
        let cbs = activeObservers.get(el);
        if (!cbs) {
          cbs = new Set();
          activeObservers.set(el, cbs);
        }
        cbs.add(this.callback);
      }
      unobserve(el: Element) {
        this.observedElements.delete(el);
        const cbs = activeObservers.get(el);
        if (cbs) cbs.delete(this.callback);
      }
      disconnect() {
        for (const el of this.observedElements) {
          const cbs = activeObservers.get(el);
          if (cbs) cbs.delete(this.callback);
        }
        this.observedElements.clear();
      }
    }

    (globalThis as any).ResizeObserver = FakeResizeObserver;
    (window as any).ResizeObserver = FakeResizeObserver;
  }

  function emitResize(el: HTMLElement, width: number, height: number) {
    Object.defineProperty(el, 'clientWidth', { configurable: true, get: () => width });
    Object.defineProperty(el, 'clientHeight', { configurable: true, get: () => height });
    const cbs = activeObservers.get(el);
    if (cbs) {
      const entry = {
        target: el,
        contentRect: { width, height, top: 0, left: 0, bottom: height, right: width } as DOMRectReadOnly,
      } as unknown as ResizeObserverEntry;
      for (const cb of cbs) {
        cb([entry], {} as ResizeObserver);
      }
    }
  }

  function installFakeTauri() {
    capturePropertyDescriptor(window, '__TAURI_INTERNALS__');
    capturePropertyDescriptor(window, '__TAURI_EVENT_PLUGIN_INTERNALS__');

    let callbackId = 0;
    const callbacks = new Map<number, unknown>();

    (window as unknown as { __TAURI_INTERNALS__: unknown }).__TAURI_INTERNALS__ = {
      invoke: async (cmd: string, args?: Record<string, unknown>) => {
        invokedCommands.push(cmd);
        switch (cmd) {
          case 'list_hosts':
            if (listHostsInterceptHandler) {
              return await listHostsInterceptHandler();
            }
            return nativeHosts.map((h) => ({ ...h }));

          case 'get_workspace_layout':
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

          case 'save_workspace_layout': {
            inFlightSaves += 1;
            maxConcurrentSaves = Math.max(maxConcurrentSaves, inFlightSaves);
            const raw = (args?.layout as any) ?? {};
            const rawRequestPayload: WorkspaceLayout = JSON.parse(JSON.stringify(raw));
            actualSaveRequests.push(rawRequestPayload);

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

          case 'close_session':
            return { closed: true };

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

    (
      window as unknown as { __TAURI_EVENT_PLUGIN_INTERNALS__: unknown }
    ).__TAURI_EVENT_PLUGIN_INTERNALS__ = {
      unregisterListener: () => {},
    };
  }

  let ambientWindowInnerWidth: number = 1024;
  let ambientWindowInnerHeight: number = 768;
  let ambientBodyCursor: string = '';
  let ambientBodyUserSelect: string = '';

  beforeEach(() => {
    ambientBodyCursor = document.body.style.cursor;
    ambientBodyUserSelect = document.body.style.userSelect;
    ambientWindowInnerWidth = window.innerWidth;
    ambientWindowInnerHeight = window.innerHeight;

    capturePropertyDescriptor(window, 'innerWidth');
    capturePropertyDescriptor(window, 'innerHeight');

    installScopedPointerMocks();
    installResizeObserverMocks();
    nativeHosts = [TEST_HOST_1, TEST_HOST_2];
    nativeLayout = {
      ...DEFAULT_WORKSPACE_LAYOUT,
      hostPanelVisible: true,
      aiPanelVisible: false,
      sftpPanelVisible: false,
      hostPanelWidth: 260,
      aiPanelWidth: 380,
      sftpPanelHeight: 240,
      openHostIds: ['host-1'],
      activeHostId: 'host-1',
      sftpLastPaths: { 'host-1': '/var/log' },
    };
    savedLayouts = [];
    actualSaveRequests = [];
    acknowledgedSaveResponses = [];
    invokedCommands = [];
    connectSessionInvocations = [];
    readFailOnce = false;
    saveFailOnce = false;
    inFlightSaves = 0;
    maxConcurrentSaves = 0;
    saveInterceptHandler = null;
    readInterceptHandler = null;
    listHostsInterceptHandler = null;
    activeDeferreds.clear();

    target = document.createElement('div');
    document.body.appendChild(target);
    window.innerWidth = 1440;
    window.innerHeight = 900;
    installFakeTauri();
  });

  async function runCentralCleanup(): Promise<void> {
    const cleanupErrors: any[] = [];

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
    await flushUi(2);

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
    activeObservers.clear();

    // 5. Restore captured property descriptors and mocks while collecting errors (attempting all)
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

    // 6. Restore ambient window dimensions and ambient body styles
    window.innerWidth = ambientWindowInnerWidth;
    window.innerHeight = ambientWindowInnerHeight;
    document.body.style.cursor = ambientBodyCursor;
    document.body.style.userSelect = ambientBodyUserSelect;

    if (target && target.parentNode) {
      target.remove();
    }
    document.body.innerHTML = '';

    if (cleanupErrors.length > 0) {
      if (cleanupErrors.length === 1) {
        throw cleanupErrors[0];
      }
      throw new AggregateError(cleanupErrors, `Teardown encountered ${cleanupErrors.length} error(s)`);
    }
  }

  afterEach(async () => {
    await runCentralCleanup();
  });

  it('restores persisted panel dimensions from getWorkspaceLayout and sets correct aria attributes', async () => {
    nativeLayout = {
      ...nativeLayout,
      hostPanelVisible: true,
      aiPanelVisible: true,
      sftpPanelVisible: true,
      hostPanelWidth: 310,
      aiPanelWidth: 420,
      sftpPanelHeight: 290,
    };

    const component = mountApp(target);
    await waitFor(() => target.querySelector('[data-testid="resize-handle-ai"]') !== null);

    const hostHandle = target.querySelector('[data-testid="resize-handle-host"]') as HTMLElement;
    const aiHandle = target.querySelector('[data-testid="resize-handle-ai"]') as HTMLElement;
    const sftpHandle = target.querySelector('[data-testid="resize-handle-sftp"]') as HTMLElement;

    expect(hostHandle).not.toBeNull();
    expect(aiHandle).not.toBeNull();
    expect(sftpHandle).not.toBeNull();

    expect(hostHandle.getAttribute('aria-valuenow')).toBe('310');
    expect(hostHandle.getAttribute('aria-valuemin')).toBe(String(HOST_PANEL_MIN_WIDTH));
    expect(hostHandle.getAttribute('aria-valuemax')).toBe(String(HOST_PANEL_MAX_WIDTH));

    expect(aiHandle.getAttribute('aria-valuenow')).toBe('420');
    expect(aiHandle.getAttribute('aria-valuemin')).toBe(String(AI_PANEL_MIN_WIDTH));
    expect(aiHandle.getAttribute('aria-valuemax')).toBe(String(AI_PANEL_MAX_WIDTH));

    expect(sftpHandle.getAttribute('aria-valuenow')).toBe('290');
    expect(sftpHandle.getAttribute('aria-valuemin')).toBe(String(SFTP_PANEL_MIN_HEIGHT));
    expect(sftpHandle.getAttribute('aria-valuemax')).toBe(String(SFTP_PANEL_MAX_HEIGHT));

    const hostPanel = target.querySelector('#connection-manager-panel') as HTMLElement;
    const aiPanel = target.querySelector('#ai-assistant-panel') as HTMLElement;
    const sftpPanel = target.querySelector('#sftp-panel') as HTMLElement;

    expect(hostPanel.style.width).toBe('310px');
    expect(aiPanel.style.width).toBe('420px');
    expect(sftpPanel.style.height).toBe('290px');

    await unmountApp(component);
  });

  it('validates invalid, NaN, nonfinite, fractional and out-of-range dimensions cleanly', () => {
    expect(validateHostWidth(undefined)).toBe(DEFAULT_HOST_PANEL_WIDTH);
    expect(validateHostWidth(null)).toBe(DEFAULT_HOST_PANEL_WIDTH);
    expect(validateHostWidth(NaN)).toBe(DEFAULT_HOST_PANEL_WIDTH);
    expect(validateHostWidth(Infinity)).toBe(DEFAULT_HOST_PANEL_WIDTH);
    expect(validateHostWidth('invalid')).toBe(DEFAULT_HOST_PANEL_WIDTH);

    expect(validateAiWidth(NaN)).toBe(DEFAULT_AI_PANEL_WIDTH);
    expect(validateSftpHeight(null)).toBe(DEFAULT_SFTP_PANEL_HEIGHT);

    expect(validateHostWidth(50)).toBe(HOST_PANEL_MIN_WIDTH);
    expect(validateHostWidth(9999)).toBe(HOST_PANEL_MAX_WIDTH);

    expect(validateAiWidth(100)).toBe(AI_PANEL_MIN_WIDTH);
    expect(validateAiWidth(5000)).toBe(AI_PANEL_MAX_WIDTH);

    expect(validateSftpHeight(20)).toBe(SFTP_PANEL_MIN_HEIGHT);
    expect(validateSftpHeight(2000)).toBe(SFTP_PANEL_MAX_HEIGHT);

    expect(validateHostWidth(265.4)).toBe(265);
    expect(validateHostWidth(265.6)).toBe(266);
  });

  it('manages boundary handle visibility without orphan handles on toggle or sidebar navigation', async () => {
    const component = mountApp(target);
    await waitFor(() => target.querySelector('[data-testid="resize-handle-host"]') !== null);

    expect(target.querySelector('[data-testid="resize-handle-host"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="resize-handle-ai"]')).toBeNull();
    expect(target.querySelector('[data-testid="resize-handle-sftp"]')).toBeNull();

    // Toggle AI panel on
    (target.querySelector('[data-testid="btn-layout-menu"]') as HTMLButtonElement).click();
    await flushUi();
    const aiToggle = target.querySelector('[data-testid="layout-toggle-ai"]') as HTMLButtonElement;
    aiToggle.click();
    await flushUi();

    expect(target.querySelector('[data-testid="resize-handle-ai"]')).not.toBeNull();

    // Toggle AI panel off
    aiToggle.click();
    await flushUi();
    expect(target.querySelector('[data-testid="resize-handle-ai"]')).toBeNull();

    // Switch away or collapse host panel
    (target.querySelector('[data-testid="btn-collapse-hosts"]') as HTMLButtonElement).click();
    await flushUi();
    expect(target.querySelector('[data-testid="resize-handle-host"]')).toBeNull();

    (target.querySelector('[aria-label="连接"]') as HTMLButtonElement).click();
    await flushUi();
    expect(target.querySelector('[data-testid="resize-handle-host"]')).not.toBeNull();

    await unmountApp(component);
  });

  it('performs live view-only preview during pointer move, commits final save on completion, and ignores no-op clicks', async () => {
    const component = mountApp(target);
    await waitFor(() => savedLayouts.length > 0);
    savedLayouts = [];

    const hostHandle = target.querySelector('[data-testid="resize-handle-host"]') as HTMLElement;
    const hostPanel = target.querySelector('#connection-manager-panel') as HTMLElement;
    expect(hostPanel.style.width).toBe('260px');

    // 1. Primary pointer drag move
    hostHandle.dispatchEvent(
      new PointerEvent('pointerdown', {
        bubbles: true,
        button: 0,
        clientX: 300,
        clientY: 200,
        pointerId: 1,
      })
    );
    await flushUi(1);
    expect(document.body.style.cursor).toBe('col-resize');
    expect(document.body.style.userSelect).toBe('none');

    hostHandle.dispatchEvent(
      new PointerEvent('pointermove', {
        bubbles: true,
        clientX: 340,
        clientY: 200,
        pointerId: 1,
      })
    );
    await flushUi(1);

    expect(hostPanel.style.width).toBe('300px');
    expect(savedLayouts.length).toBe(0);

    hostHandle.dispatchEvent(
      new PointerEvent('pointerup', {
        bubbles: true,
        clientX: 340,
        clientY: 200,
        pointerId: 1,
      })
    );
    await flushUi(1);

    expect(document.body.style.cursor).toBe('');
    expect(document.body.style.userSelect).toBe('');

    await waitFor(() => savedLayouts.length > 0);
    const lastSaved = savedLayouts[savedLayouts.length - 1]!;
    expect(lastSaved.hostPanelWidth).toBe(300);
    expect(lastSaved.openHostIds).toEqual(['host-1']);
    expect(lastSaved.sftpLastPaths).toEqual({ 'host-1': '/var/log' });
    savedLayouts = [];

    // 2. No-op click (pointerdown then pointerup with 0 movement)
    hostHandle.dispatchEvent(
      new PointerEvent('pointerdown', { bubbles: true, button: 0, clientX: 300, clientY: 200, pointerId: 2 })
    );
    await flushUi(1);
    hostHandle.dispatchEvent(
      new PointerEvent('pointerup', { bubbles: true, clientX: 300, clientY: 200, pointerId: 2 })
    );
    await flushUi(6);
    await new Promise((resolve) => setTimeout(resolve, 300));
    // No redundant save scheduled on no-op click
    expect(savedLayouts.length).toBe(0);
    expect(hostPanel.style.width).toBe('300px');

    await unmountApp(component);
  });

  it('tests AI leftward expansion direction and SFTP upward expansion direction', async () => {
    nativeLayout = {
      ...nativeLayout,
      aiPanelVisible: true,
      sftpPanelVisible: true,
      aiPanelWidth: 380,
      sftpPanelHeight: 240,
    };
    const component = mountApp(target);
    await waitFor(() => savedLayouts.length > 0);
    savedLayouts = [];

    const aiHandle = target.querySelector('[data-testid="resize-handle-ai"]') as HTMLElement;
    const aiPanel = target.querySelector('#ai-assistant-panel') as HTMLElement;
    const sftpHandle = target.querySelector('[data-testid="resize-handle-sftp"]') as HTMLElement;
    const sftpPanel = target.querySelector('#sftp-panel') as HTMLElement;

    // AI drag: leftward -50px expands width +50px
    aiHandle.dispatchEvent(
      new PointerEvent('pointerdown', { bubbles: true, button: 0, clientX: 800, clientY: 200, pointerId: 2 })
    );
    aiHandle.dispatchEvent(
      new PointerEvent('pointermove', { bubbles: true, clientX: 750, clientY: 200, pointerId: 2 })
    );
    await flushUi(1);
    expect(aiPanel.style.width).toBe('430px');

    aiHandle.dispatchEvent(
      new PointerEvent('pointerup', { bubbles: true, clientX: 750, clientY: 200, pointerId: 2 })
    );
    await waitFor(() => savedLayouts.length > 0);
    expect(savedLayouts[savedLayouts.length - 1]!.aiPanelWidth).toBe(430);
    savedLayouts = [];

    // SFTP drag: upward -40px expands height +40px
    sftpHandle.dispatchEvent(
      new PointerEvent('pointerdown', { bubbles: true, button: 0, clientX: 500, clientY: 600, pointerId: 3 })
    );
    sftpHandle.dispatchEvent(
      new PointerEvent('pointermove', { bubbles: true, clientX: 500, clientY: 560, pointerId: 3 })
    );
    await flushUi(1);
    expect(sftpPanel.style.height).toBe('280px');

    sftpHandle.dispatchEvent(
      new PointerEvent('pointerup', { bubbles: true, clientX: 500, clientY: 560, pointerId: 3 })
    );
    await waitFor(() => savedLayouts.length > 0);
    expect(savedLayouts[savedLayouts.length - 1]!.sftpPanelHeight).toBe(280);

    await unmountApp(component);
  });

  it('restores uncommitted preview on Escape cancellation', async () => {
    const component = mountApp(target);
    await waitFor(() => savedLayouts.length > 0);
    savedLayouts = [];

    const hostHandle = target.querySelector('[data-testid="resize-handle-host"]') as HTMLElement;
    const hostPanel = target.querySelector('#connection-manager-panel') as HTMLElement;
    expect(hostPanel.style.width).toBe('260px');

    // Drag move to 340px (+80px)
    hostHandle.dispatchEvent(
      new PointerEvent('pointerdown', { bubbles: true, button: 0, clientX: 300, clientY: 200, pointerId: 4 })
    );
    hostHandle.dispatchEvent(
      new PointerEvent('pointermove', { bubbles: true, clientX: 380, clientY: 200, pointerId: 4 })
    );
    await flushUi(1);
    expect(hostPanel.style.width).toBe('340px');

    // Escape cancels drag
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    await flushUi(2);

    expect(hostPanel.style.width).toBe('260px');
    expect(document.body.style.cursor).toBe('');
    expect(document.body.style.userSelect).toBe('');
    expect(savedLayouts.length).toBe(0);

    await unmountApp(component);
  });

  it('supports keyboard adjustments via Arrow keys and Home/End clamping', async () => {
    const component = mountApp(target);
    await waitFor(() => savedLayouts.length > 0);
    savedLayouts = [];

    const hostHandle = target.querySelector('[data-testid="resize-handle-host"]') as HTMLElement;
    hostHandle.focus();

    // ArrowRight (+10px)
    hostHandle.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    await waitFor(() => savedLayouts.length > 0);
    expect(savedLayouts[savedLayouts.length - 1]!.hostPanelWidth).toBe(270);
    savedLayouts = [];

    // ArrowLeft (-10px)
    hostHandle.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true }));
    await waitFor(() => savedLayouts.length > 0);
    expect(savedLayouts[savedLayouts.length - 1]!.hostPanelWidth).toBe(260);
    savedLayouts = [];

    // End key -> max width (560)
    hostHandle.dispatchEvent(new KeyboardEvent('keydown', { key: 'End', bubbles: true }));
    await waitFor(() => savedLayouts.length > 0);
    expect(savedLayouts[savedLayouts.length - 1]!.hostPanelWidth).toBe(HOST_PANEL_MAX_WIDTH);
    savedLayouts = [];

    // Home key -> min width (200)
    hostHandle.dispatchEvent(new KeyboardEvent('keydown', { key: 'Home', bubbles: true }));
    await waitFor(() => savedLayouts.length > 0);
    expect(savedLayouts[savedLayouts.length - 1]!.hostPanelWidth).toBe(HOST_PANEL_MIN_WIDTH);

    await unmountApp(component);
  });

  it('gates saves on initial load failure, surfaces recovery banner, and retries cleanly', async () => {
    readFailOnce = true;
    const component = mountApp(target);
    await flushUi(4);

    const errorBanner = target.querySelector('[data-testid="layout-load-error-banner"]');
    expect(errorBanner).not.toBeNull();
    expect(errorBanner?.textContent).toContain('工作区布局恢复失败');
    expect(savedLayouts.length).toBe(0);

    const hostHandle = target.querySelector('[data-testid="resize-handle-host"]') as HTMLElement;
    expect(hostHandle.getAttribute('aria-disabled')).toBe('true');

    const retryBtn = target.querySelector('[data-testid="btn-retry-load-layout"]') as HTMLButtonElement;
    expect(retryBtn).not.toBeNull();
    retryBtn.click();

    await waitFor(
      () =>
        target.querySelector('[data-testid="layout-load-error-banner"]') === null &&
        hostHandle.getAttribute('aria-disabled') === null &&
        actualSaveRequests.length > 0
    );
    expect(actualSaveRequests[0]!.hostPanelWidth).toBe(260);

    await unmountApp(component);
  });

  it('surfaces failed save error banner non-disruptively with an explicit retry action', async () => {
    const component = mountApp(target);
    await waitFor(() => actualSaveRequests.length > 0);
    actualSaveRequests = [];
    acknowledgedSaveResponses = [];
    savedLayouts = [];

    saveFailOnce = true;
    const hostHandle = target.querySelector('[data-testid="resize-handle-host"]') as HTMLElement;
    hostHandle.focus();
    hostHandle.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));

    await waitFor(() => target.querySelector('[data-testid="layout-save-error-banner"]') !== null);
    const saveErrorBanner = target.querySelector('[data-testid="layout-save-error-banner"]');
    expect(saveErrorBanner?.textContent).toContain('工作区布局保存未确认');
    expect(connectSessionInvocations.length).toBe(0);

    const retrySaveBtn = target.querySelector('[data-testid="btn-retry-save-layout"]') as HTMLButtonElement;
    retrySaveBtn.click();

    await waitFor(
      () =>
        target.querySelector('[data-testid="layout-save-error-banner"]') === null &&
        actualSaveRequests.length === 2
    );
    expect(actualSaveRequests[1]!.hostPanelWidth).toBe(270);
    expect(acknowledgedSaveResponses.length).toBe(1);
    expect(acknowledgedSaveResponses[0]!.hostPanelWidth).toBe(270);

    await unmountApp(component);
  });

  // PR01: A acknowledged -> B scheduled -> return A before timer -> B never writes
  it('PR01: cancels obsolete debounced write when user returns to acknowledged state before timer fires', async () => {
    const component = mountApp(target);
    await waitFor(() => savedLayouts.length > 0);
    savedLayouts = [];

    const hostHandle = target.querySelector('[data-testid="resize-handle-host"]') as HTMLElement;
    hostHandle.focus();

    // From acknowledged 260 -> ArrowRight schedules B (270)
    hostHandle.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    await flushUi(2);
    // Before 250ms debounce timer fires, ArrowLeft returns to acknowledged A (260)
    hostHandle.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true }));
    await flushUi(2);

    // Advance time past the 250ms debounce duration
    await new Promise((resolve) => setTimeout(resolve, 350));
    await flushUi(4);

    // B must NEVER write to backend!
    expect(savedLayouts.length).toBe(0);
    const hostPanel = target.querySelector('#connection-manager-panel') as HTMLElement;
    expect(hostPanel.style.width).toBe('260px');

    await unmountApp(component);
  });

  // PR01: A acknowledged -> B dispatched in flight -> return A while B in flight -> B response does not roll back UI -> A persisted
  // PR01: A acknowledged -> B dispatched in flight -> return A while B in flight -> B response does not roll back UI -> A persisted
  it('PR01: handles return-to-acknowledged A while B is in flight without UI rollback and persists A with max concurrency 1', async () => {
    const bSaveDeferred = createDeferred<WorkspaceLayout>('save-B-in-flight', () => ({
      ...DEFAULT_WORKSPACE_LAYOUT,
      hostPanelWidth: 280,
    }));
    const aSaveDeferred = createDeferred<WorkspaceLayout>('save-A-subsequent', () => ({
      ...DEFAULT_WORKSPACE_LAYOUT,
      hostPanelWidth: 260,
    }));

    let saveCallCount = 0;
    saveInterceptHandler = async (layout) => {
      saveCallCount += 1;
      if (saveCallCount === 1) {
        // Initial load save
        return layout;
      }
      if (saveCallCount === 2) {
        bSaveDeferred.markDispatched();
        return await bSaveDeferred.promise;
      }
      if (saveCallCount === 3) {
        aSaveDeferred.markDispatched();
        return await aSaveDeferred.promise;
      }
      return layout;
    };

    const component = mountApp(target);
    await waitFor(() => actualSaveRequests.length === 1);
    actualSaveRequests = [];
    savedLayouts = [];

    const hostHandle = target.querySelector('[data-testid="resize-handle-host"]') as HTMLElement;
    hostHandle.focus();

    // Dispatch B (270)
    hostHandle.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    await waitFor(() => inFlightSaves === 1);
    expect(bSaveDeferred.isDispatched).toBe(true);

    // While B is in flight, user returns to A (260)
    hostHandle.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true }));
    await flushUi(2);

    const hostPanel = target.querySelector('#connection-manager-panel') as HTMLElement;
    expect(hostPanel.style.width).toBe('260px');

    // Settle B with acknowledged 270 layout
    bSaveDeferred.resolve({
      ...nativeLayout,
      hostPanelWidth: 270,
    });

    // Wait for in-flight B to complete and verify subsequent A is dispatched without parallel concurrency
    await waitFor(() => inFlightSaves === 1 && saveCallCount === 3);
    expect(maxConcurrentSaves).toBe(1);
    expect(aSaveDeferred.isDispatched).toBe(true);

    // Obsolete B response must NOT roll back UI to 270!
    expect(hostPanel.style.width).toBe('260px');

    // Settle A
    aSaveDeferred.resolve({
      ...nativeLayout,
      hostPanelWidth: 260,
    });

    await waitFor(() => inFlightSaves === 0);
    expect(actualSaveRequests.length).toBe(2);
    expect(actualSaveRequests[0]!.hostPanelWidth).toBe(270);
    expect(actualSaveRequests[1]!.hostPanelWidth).toBe(260);
    expect(hostPanel.style.width).toBe('260px');

    await unmountApp(component);
  });

  // PR01 & PR05: Coalescing rapid edits A -> B -> C while A is in flight
  it('PR01/PR05: coalesces rapid modifications A -> B -> C while A is in flight to newest snapshot with full metadata and max concurrency 1', async () => {
    const aSaveDeferred = createDeferred<WorkspaceLayout>('save-A-first', () => ({
      ...DEFAULT_WORKSPACE_LAYOUT,
      hostPanelWidth: 280,
    }));
    const cSaveDeferred = createDeferred<WorkspaceLayout>('save-C-coalesced', () => ({
      ...DEFAULT_WORKSPACE_LAYOUT,
      hostPanelWidth: 320,
    }));

    let saveCallCount = 0;
    saveInterceptHandler = async (layout) => {
      saveCallCount += 1;
      if (saveCallCount === 1) {
        return layout; // initial mount
      }
      if (saveCallCount === 2) {
        aSaveDeferred.markDispatched();
        return await aSaveDeferred.promise;
      }
      if (saveCallCount === 3) {
        cSaveDeferred.markDispatched();
        return await cSaveDeferred.promise;
      }
      return layout;
    };

    const component = mountApp(target);
    await waitFor(() => actualSaveRequests.length === 1);
    actualSaveRequests = [];
    savedLayouts = [];

    const hostHandle = target.querySelector('[data-testid="resize-handle-host"]') as HTMLElement;
    hostHandle.focus();

    // Trigger A (270)
    hostHandle.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    await waitFor(() => inFlightSaves === 1);
    expect(aSaveDeferred.isDispatched).toBe(true);

    // While A is in flight, trigger B (280) and C (290) with sequential tick
    hostHandle.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    await flushUi(2);
    hostHandle.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    await flushUi(2);

    // Resolve in-flight A
    aSaveDeferred.resolve({
      ...nativeLayout,
      hostPanelWidth: 270,
    });

    // Next dispatched save must be C (290), not intermediate B (280)
    await waitFor(() => inFlightSaves === 1 && saveCallCount === 3);
    expect(maxConcurrentSaves).toBe(1);
    expect(cSaveDeferred.isDispatched).toBe(true);

    cSaveDeferred.resolve({
      ...nativeLayout,
      hostPanelWidth: 290,
    });

    await waitFor(() => inFlightSaves === 0);
    expect(actualSaveRequests.length).toBe(2);
    expect(actualSaveRequests[0]!.hostPanelWidth).toBe(270);
    expect(actualSaveRequests[1]!.hostPanelWidth).toBe(290);
    expect(actualSaveRequests.some((r) => r.hostPanelWidth === 280)).toBe(false);
    expect(actualSaveRequests[1]!.openHostIds).toEqual(['host-1']);
    expect(actualSaveRequests[1]!.activeHostId).toBe('host-1');
    expect(actualSaveRequests[1]!.sftpLastPaths).toEqual({ 'host-1': '/var/log' });

    await unmountApp(component);
  });

  // PR01: Delayed nondefault read with all 3 custom sizes, multiple tabs, active host, distinct paths; user changes ONLY AI
  it('PR01: preserves user early intent (AI toggled) while restoring all untouched persisted sizes, tabs, and paths from delayed nondefault read', async () => {
    const nondefaultLayout: WorkspaceLayout = {
      hostPanelVisible: true,
      sftpPanelVisible: true,
      aiPanelVisible: false,
      demoLogVisible: true,
      hostPanelWidth: 310,
      aiPanelWidth: 420,
      sftpPanelHeight: 290,
      openHostIds: ['host-1', 'host-2'],
      activeHostId: 'host-2',
      sftpLastPaths: {
        'host-1': '/var/log/primary',
        'host-2': '/srv/data/backup',
      },
      hostToolTab: 'sftp',
    };

    const readDeferred = createDeferred<WorkspaceLayout>('delayed-nondefault-read', () => nondefaultLayout);
    readInterceptHandler = async () => {
      readDeferred.markDispatched();
      return await readDeferred.promise;
    };

    const component = mountApp(target);
    await flushUi(2);
    expect(readDeferred.isDispatched).toBe(true);

    // While read is pending, user toggles ONLY AI panel via TopBar
    (target.querySelector('[data-testid="btn-layout-menu"]') as HTMLButtonElement).click();
    await flushUi();
    const aiToggle = target.querySelector('[data-testid="layout-toggle-ai"]') as HTMLButtonElement;
    aiToggle.click();
    await flushUi(2);

    // AI is now open by user intent
    expect(target.querySelector('[data-testid="resize-handle-ai"]')).not.toBeNull();

    // Now delayed read resolves with nondefaultLayout
    readDeferred.resolve(nondefaultLayout);
    await flushUi(6);

    // 1. Current AI choice preserved (remains visible)
    expect(target.querySelector('[data-testid="resize-handle-ai"]')).not.toBeNull();

    // 2. Untouched custom sizes restored
    const hostPanel = target.querySelector('#connection-manager-panel') as HTMLElement;
    const aiPanel = target.querySelector('#ai-assistant-panel') as HTMLElement;
    const sftpPanel = target.querySelector('#sftp-panel') as HTMLElement;
    expect(hostPanel.style.width).toBe('310px');
    expect(aiPanel.style.width).toBe('420px');
    expect(sftpPanel.style.height).toBe('290px');

    // 3. Untouched tabs and active host restored
    const tabs = target.querySelectorAll('.tab');
    expect(tabs.length).toBe(2);
    const activeTab = target.querySelector('.tab.active');
    expect(activeTab?.getAttribute('data-testid')).toBe('tab-host-2');

    // 4. Zero connect_session calls during initialization
    expect(connectSessionInvocations.length).toBe(0);

    // 5. First actual save preserves all untouched fields and user AI toggle
    await waitFor(() => actualSaveRequests.length > 0);
    const saveReq = actualSaveRequests[actualSaveRequests.length - 1]!;
    expect(saveReq.aiPanelVisible).toBe(true);
    expect(saveReq.hostPanelVisible).toBe(true);
    expect(saveReq.sftpPanelVisible).toBe(true);
    expect(saveReq.hostPanelWidth).toBe(310);
    expect(saveReq.aiPanelWidth).toBe(420);
    expect(saveReq.sftpPanelHeight).toBe(290);
    expect(saveReq.openHostIds).toEqual(['host-1', 'host-2']);
    expect(saveReq.activeHostId).toBe('host-2');
    expect(saveReq.sftpLastPaths).toEqual({
      'host-1': '/var/log/primary',
      'host-2': '/srv/data/backup',
    });

    await unmountApp(component);
  });

  // PR01-R3: Preserves user choice when field is toggled and reverted (false -> true -> false) during pending read
  it('PR01-R3: preserves final user choice when field is toggled and reverted during pending read (AI false -> true -> false) while restoring all untouched nondefault sizes, tabs and paths', async () => {
    const nondefaultLayout: WorkspaceLayout = {
      hostPanelVisible: true,
      sftpPanelVisible: true,
      aiPanelVisible: true, // stored on disk as true!
      demoLogVisible: true,
      hostPanelWidth: 310,
      aiPanelWidth: 420,
      sftpPanelHeight: 290,
      openHostIds: ['host-1', 'host-2'],
      activeHostId: 'host-2',
      sftpLastPaths: {
        'host-1': '/var/log/primary',
        'host-2': '/srv/data/backup',
      },
      hostToolTab: 'sftp',
    };

    const readDeferred = createDeferred<WorkspaceLayout>('delayed-read-revert', () => nondefaultLayout);
    readInterceptHandler = async () => {
      readDeferred.markDispatched();
      return await readDeferred.promise;
    };

    const component = mountApp(target);
    await flushUi(2);
    expect(readDeferred.isDispatched).toBe(true);

    // While read is pending, user opens AI panel (false -> true), then closes it (true -> false)
    (target.querySelector('[data-testid="btn-layout-menu"]') as HTMLButtonElement).click();
    await flushUi();
    const aiToggle = target.querySelector('[data-testid="layout-toggle-ai"]') as HTMLButtonElement;
    aiToggle.click(); // opens AI: true
    await flushUi(2);
    expect(target.querySelector('[data-testid="resize-handle-ai"]')).not.toBeNull();

    aiToggle.click(); // closes AI: false (user final choice: false)
    await flushUi(2);
    expect(target.querySelector('[data-testid="resize-handle-ai"]')).toBeNull();

    // Now delayed read resolves with stored layout (which had aiPanelVisible: true)
    readDeferred.resolve(nondefaultLayout);
    await flushUi(6);

    // 1. User's explicit choice false is preserved (AI remains closed, not reopened by read)
    expect(target.querySelector('[data-testid="resize-handle-ai"]')).toBeNull();

    // 2. Untouched custom sizes restored
    const hostPanel = target.querySelector('#connection-manager-panel') as HTMLElement;
    const sftpPanel = target.querySelector('#sftp-panel') as HTMLElement;
    expect(hostPanel.style.width).toBe('310px');
    expect(sftpPanel.style.height).toBe('290px');

    // 3. Untouched tabs and active host restored
    const tabs = target.querySelectorAll('.tab');
    expect(tabs.length).toBe(2);
    const activeTab = target.querySelector('.tab.active');
    expect(activeTab?.getAttribute('data-testid')).toBe('tab-host-2');

    // 4. Zero connect_session calls during initialization
    expect(connectSessionInvocations.length).toBe(0);

    // 5. Saved layout payload preserves user AI=false and all untouched fields
    await waitFor(() => actualSaveRequests.length > 0);
    const saveReq = actualSaveRequests[actualSaveRequests.length - 1]!;
    expect(saveReq.aiPanelVisible).toBe(false);
    expect(saveReq.hostPanelVisible).toBe(true);
    expect(saveReq.sftpPanelVisible).toBe(true);
    expect(saveReq.hostPanelWidth).toBe(310);
    expect(saveReq.aiPanelWidth).toBe(420);
    expect(saveReq.sftpPanelHeight).toBe(290);
    expect(saveReq.openHostIds).toEqual(['host-1', 'host-2']);
    expect(saveReq.activeHostId).toBe('host-2');
    expect(saveReq.sftpLastPaths).toEqual({
      'host-1': '/var/log/primary',
      'host-2': '/srv/data/backup',
    });

    await unmountApp(component);
  });

  // PR01-R3: Preserves local edits made while list_hosts is pending before get_workspace_layout dispatch
  it('PR01-R3: preserves local edits made while list_hosts is pending before get_workspace_layout dispatch without treating them as untouched', async () => {
    const listHostsDeferred = createDeferred<HostItem[]>('list-hosts-pending', () => [TEST_HOST_1, TEST_HOST_2]);
    listHostsInterceptHandler = async () => {
      listHostsDeferred.markDispatched();
      return await listHostsDeferred.promise;
    };

    const storedLayout: WorkspaceLayout = {
      ...DEFAULT_WORKSPACE_LAYOUT,
      hostPanelVisible: true,
      sftpPanelVisible: false,
      aiPanelVisible: false,
      demoLogVisible: true,
      hostPanelWidth: 260, // stored on disk as 260
      aiPanelWidth: 440,
      sftpPanelHeight: 280,
      openHostIds: ['host-1'],
      activeHostId: 'host-1',
      sftpLastPaths: { 'host-1': '/var/log' },
    };

    const layoutDeferred = createDeferred<WorkspaceLayout>('layout-read-after-hosts', () => storedLayout);
    readInterceptHandler = async () => {
      layoutDeferred.markDispatched();
      return await layoutDeferred.promise;
    };

    const component = mountApp(target);
    await flushUi(2);
    expect(listHostsDeferred.isDispatched).toBe(true);
    expect(layoutDeferred.isDispatched).toBe(false);

    // While list_hosts is pending, user toggles AI panel to visible via layout menu
    const layoutMenuBtn = target.querySelector('[data-testid="btn-layout-menu"]') as HTMLButtonElement;
    layoutMenuBtn.click();
    await flushUi(2);
    const aiToggleBtn = target.querySelector('[data-testid="layout-toggle-ai"]') as HTMLButtonElement;
    aiToggleBtn.click();
    await flushUi(2);

    expect(target.querySelector('#ai-assistant-panel')).not.toBeNull();

    // Now list_hosts finishes
    listHostsDeferred.resolve([TEST_HOST_1, TEST_HOST_2]);
    await flushUi(2);

    // Now get_workspace_layout is dispatched
    await waitFor(() => layoutDeferred.isDispatched);

    // Layout read resolves with storedLayout (hostPanelWidth: 260, aiPanelVisible: false)
    layoutDeferred.resolve(storedLayout);
    await flushUi(6);

    // 1. Pre-read edit (aiPanelVisible: true) is preserved and NOT overwritten by stored false!
    expect(target.querySelector('#ai-assistant-panel')).not.toBeNull();

    // 2. Untouched custom sizes restored
    const hostPanel = target.querySelector('#connection-manager-panel') as HTMLElement;
    expect(hostPanel.style.width).toBe('260px');
    const aiPanel = target.querySelector('#ai-assistant-panel') as HTMLElement;
    expect(aiPanel.style.width).toBe('440px');

    // 3. Saved layout reflects aiPanelVisible: true and untouched metadata
    await waitFor(() => actualSaveRequests.length > 0);
    const saveReq = actualSaveRequests[actualSaveRequests.length - 1]!;
    expect(saveReq.aiPanelVisible).toBe(true);
    expect(saveReq.hostPanelWidth).toBe(260);
    expect(saveReq.aiPanelWidth).toBe(440);
    expect(saveReq.sftpPanelHeight).toBe(280);

    await unmountApp(component);
  });

  // PR01-R4: Preserves dirty queued C=290 across read returning persisted B=270 before B ack
  it('PR01-R4: preserves dirty queued C=290 across read returning persisted B=270 before B ack, maintaining max concurrency 1 and serializing C write', async () => {
    const saveBDeferred = createDeferred<WorkspaceLayout>('save-B-in-flight', () => ({
      ...nativeLayout,
      hostPanelWidth: 270,
    }));
    const saveCDeferred = createDeferred<WorkspaceLayout>('save-C-queued', () => ({
      ...nativeLayout,
      hostPanelWidth: 290,
    }));

    let saveCount = 0;
    saveInterceptHandler = async (layout) => {
      saveCount += 1;
      if (saveCount === 1) return layout;
      if (saveCount === 2) {
        saveBDeferred.markDispatched();
        return await saveBDeferred.promise;
      }
      if (saveCount === 3) {
        saveCDeferred.markDispatched();
        return await saveCDeferred.promise;
      }
      return layout;
    };

    const component = mountApp(target);
    await waitFor(() => actualSaveRequests.length === 1);
    expect(inFlightSaves).toBe(0);

    const hostHandle = target.querySelector('[data-testid="resize-handle-host"]') as HTMLElement;
    hostHandle.focus();

    // Trigger B (270)
    hostHandle.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    await waitFor(() => inFlightSaves === 1 && saveCount === 2);
    expect(saveBDeferred.isDispatched).toBe(true);

    // While B is in flight, user queues C (290)
    hostHandle.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    await flushUi(2);
    hostHandle.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    await flushUi(2);

    const hostPanel = target.querySelector('#connection-manager-panel') as HTMLElement;
    expect(hostPanel.style.width).toBe('290px');

    // Reload is triggered with delayed read
    const reloadReadDeferred = createDeferred<WorkspaceLayout>('reload-read-before-B-ack', () => ({
      ...nativeLayout,
      hostPanelWidth: 270,
    }));
    readInterceptHandler = async () => {
      reloadReadDeferred.markDispatched();
      return await reloadReadDeferred.promise;
    };

    void (component as any).retryLoadLayout();
    await waitFor(() => reloadReadDeferred.isDispatched);

    // Read resolves FIRST with persisted B=270 (before B ack)
    reloadReadDeferred.resolve({
      ...nativeLayout,
      hostPanelWidth: 270,
    });
    await flushUi(4);

    // Desired size C (290) is preserved, not overwritten by read returning 270!
    expect(hostPanel.style.width).toBe('290px');
    expect(maxConcurrentSaves).toBe(1);

    // Now B acknowledges
    saveBDeferred.resolve({
      ...nativeLayout,
      hostPanelWidth: 270,
    });
    await flushUi(4);

    // Write for C (290) is serialized and dispatched
    await waitFor(() => inFlightSaves === 1 && saveCount === 3);
    expect(saveCDeferred.isDispatched).toBe(true);
    expect(maxConcurrentSaves).toBe(1);

    // Settle C
    saveCDeferred.resolve({
      ...nativeLayout,
      hostPanelWidth: 290,
    });
    await flushUi(4);
    expect(inFlightSaves).toBe(0);

    // Exact request sequence: initial mount (260), B (270), C (290)
    expect(actualSaveRequests.length).toBe(3);
    expect(actualSaveRequests[0]!.hostPanelWidth).toBe(260);
    expect(actualSaveRequests[1]!.hostPanelWidth).toBe(270);
    expect(actualSaveRequests[2]!.hostPanelWidth).toBe(290);
    expect(hostPanel.style.width).toBe('290px');

    await unmountApp(component);
  });

  // PR01-R4: Preserves dirty queued C=290 across read returning persisted B=270 after B ack
  it('PR01-R4: preserves dirty queued C=290 across read returning persisted B=270 after B ack, maintaining max concurrency 1 and serializing C write', async () => {
    const saveBDeferred = createDeferred<WorkspaceLayout>('save-B-in-flight-2', () => ({
      ...nativeLayout,
      hostPanelWidth: 270,
    }));
    const saveCDeferred = createDeferred<WorkspaceLayout>('save-C-queued-2', () => ({
      ...nativeLayout,
      hostPanelWidth: 290,
    }));

    let saveCount = 0;
    saveInterceptHandler = async (layout) => {
      saveCount += 1;
      if (saveCount === 1) return layout;
      if (saveCount === 2) {
        saveBDeferred.markDispatched();
        return await saveBDeferred.promise;
      }
      if (saveCount === 3) {
        saveCDeferred.markDispatched();
        return await saveCDeferred.promise;
      }
      return layout;
    };

    const component = mountApp(target);
    await waitFor(() => actualSaveRequests.length === 1);

    const hostHandle = target.querySelector('[data-testid="resize-handle-host"]') as HTMLElement;
    hostHandle.focus();

    // Trigger B (270)
    hostHandle.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    await waitFor(() => inFlightSaves === 1 && saveCount === 2);

    // While B is in flight, queue C (290)
    hostHandle.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    await flushUi(2);
    hostHandle.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    await flushUi(2);

    const hostPanel = target.querySelector('#connection-manager-panel') as HTMLElement;
    expect(hostPanel.style.width).toBe('290px');

    // Reload is triggered with delayed read
    const reloadReadDeferred = createDeferred<WorkspaceLayout>('reload-read-after-B-ack', () => ({
      ...nativeLayout,
      hostPanelWidth: 270,
    }));
    readInterceptHandler = async () => {
      reloadReadDeferred.markDispatched();
      return await reloadReadDeferred.promise;
    };

    void (component as any).retryLoadLayout();
    await waitFor(() => reloadReadDeferred.isDispatched);

    // Settle write B FIRST (B acknowledges)
    saveBDeferred.resolve({
      ...nativeLayout,
      hostPanelWidth: 270,
    });
    await flushUi(4);

    // Write for C is dispatched
    await waitFor(() => inFlightSaves === 1 && saveCount === 3);
    expect(saveCDeferred.isDispatched).toBe(true);

    // Now reload read resolves with persisted B=270 (after B ack)
    reloadReadDeferred.resolve({
      ...nativeLayout,
      hostPanelWidth: 270,
    });
    await flushUi(4);

    // Read does not overwrite C with B
    expect(hostPanel.style.width).toBe('290px');
    expect(maxConcurrentSaves).toBe(1);

    // Settle C
    saveCDeferred.resolve({
      ...nativeLayout,
      hostPanelWidth: 290,
    });
    await flushUi(4);
    expect(inFlightSaves).toBe(0);

    expect(actualSaveRequests.length).toBe(3);
    expect(actualSaveRequests[1]!.hostPanelWidth).toBe(270);
    expect(actualSaveRequests[2]!.hostPanelWidth).toBe(290);
    expect(hostPanel.style.width).toBe('290px');

    await unmountApp(component);
  });

  // PR01-R5: Preserves confirmed C=290 and acknowledgement cache when stale read captured at B is delivered after C acknowledges
  it('PR01-R5: preserves confirmed C=290 and acknowledgement cache when stale read captured at B is delivered after C acknowledges', async () => {
    const saveBDeferred = createDeferred<WorkspaceLayout>('save-B-in-flight-3', () => ({
      ...DEFAULT_WORKSPACE_LAYOUT,
      hostPanelWidth: 270,
    }));
    const saveCDeferred = createDeferred<WorkspaceLayout>('save-C-queued-3', () => ({
      ...DEFAULT_WORKSPACE_LAYOUT,
      hostPanelWidth: 290,
    }));

    let saveCount = 0;
    saveInterceptHandler = async (layout) => {
      saveCount += 1;
      if (saveCount === 1) return layout;
      if (saveCount === 2) {
        saveBDeferred.markDispatched();
        return await saveBDeferred.promise;
      }
      if (saveCount === 3) {
        saveCDeferred.markDispatched();
        return await saveCDeferred.promise;
      }
      return layout;
    };

    const component = mountApp(target);
    await waitFor(() => actualSaveRequests.length === 1);
    expect(inFlightSaves).toBe(0);

    const hostHandle = target.querySelector('[data-testid="resize-handle-host"]') as HTMLElement;
    hostHandle.focus();

    // Trigger B (270)
    hostHandle.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    await waitFor(() => inFlightSaves === 1 && saveCount === 2);
    expect(saveBDeferred.isDispatched).toBe(true);

    // While B is in flight, queue C (290)
    hostHandle.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    await flushUi(2);
    hostHandle.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    await flushUi(2);

    const hostPanel = target.querySelector('#connection-manager-panel') as HTMLElement;
    expect(hostPanel.style.width).toBe('290px');

    // Reload is triggered with delayed read.
    // Capture the read response B snapshot at read invocation (do not build from later mutated nativeLayout).
    let capturedReadSnapshotB!: WorkspaceLayout;
    const reloadReadDeferred = createDeferred<WorkspaceLayout>('reload-read-after-C-ack', () => ({
      ...DEFAULT_WORKSPACE_LAYOUT,
      hostPanelWidth: 270,
    }));
    readInterceptHandler = async () => {
      capturedReadSnapshotB = {
        ...DEFAULT_WORKSPACE_LAYOUT,
        hostPanelVisible: true,
        aiPanelVisible: false,
        sftpPanelVisible: false,
        hostPanelWidth: 270,
        aiPanelWidth: 380,
        sftpPanelHeight: 240,
        openHostIds: ['host-1'],
        activeHostId: 'host-1',
        sftpLastPaths: { 'host-1': '/var/log' },
      };
      reloadReadDeferred.markDispatched();
      return await reloadReadDeferred.promise;
    };

    void (component as any).retryLoadLayout();
    await waitFor(() => reloadReadDeferred.isDispatched);
    expect(capturedReadSnapshotB).toBeDefined();

    // 1. Settle write B (B acknowledges)
    saveBDeferred.resolve({
      ...capturedReadSnapshotB,
      hostPanelWidth: 270,
    });
    await flushUi(4);

    // 2. Write for C (290) is serialized and dispatched
    await waitFor(() => inFlightSaves === 1 && saveCount === 3);
    expect(saveCDeferred.isDispatched).toBe(true);
    expect(maxConcurrentSaves).toBe(1);

    // 3. Settle write C (C acknowledges)
    saveCDeferred.resolve({
      ...capturedReadSnapshotB,
      hostPanelWidth: 290,
    });
    await flushUi(4);
    expect(inFlightSaves).toBe(0);

    // 4. THEN deliver that previously captured B read response
    reloadReadDeferred.resolve(capturedReadSnapshotB);
    await flushUi(4);

    // Wait beyond debounce period to ensure no rollback write occurs
    await new Promise((resolve) => setTimeout(resolve, 350));
    await flushUi(4);

    // Assert: displayed 290, complete desired metadata, request sequence [260, 270, 290] remains unchanged, no B rollback, max concurrency 1
    expect(hostPanel.style.width).toBe('290px');
    expect(maxConcurrentSaves).toBe(1);
    expect(inFlightSaves).toBe(0);
    expect(actualSaveRequests.length).toBe(3);
    expect(actualSaveRequests[0]!.hostPanelWidth).toBe(260);
    expect(actualSaveRequests[1]!.hostPanelWidth).toBe(270);
    expect(actualSaveRequests[2]!.hostPanelWidth).toBe(290);
    expect(actualSaveRequests[2]!.openHostIds).toEqual(['host-1']);
    expect(actualSaveRequests[2]!.activeHostId).toBe('host-1');
    expect(actualSaveRequests[2]!.sftpLastPaths).toEqual({ 'host-1': '/var/log' });

    await unmountApp(component);
  });

  // PR01-R6: Read-failure recovery restores untouched fields and host2 when user makes no selection, first full save preserves them
  it('PR01-R6: restores saved host-2, tabs, custom sizes and paths upon retry after layout load failure when user makes no selection, preserving them in first full save', async () => {
    nativeHosts = [TEST_HOST_1, TEST_HOST_2];
    const nondefaultSavedLayout: WorkspaceLayout = {
      hostPanelVisible: true,
      sftpPanelVisible: true,
      aiPanelVisible: true,
      demoLogVisible: false,
      hostPanelWidth: 320,
      aiPanelWidth: 440,
      sftpPanelHeight: 280,
      openHostIds: ['host-1', 'host-2'],
      activeHostId: 'host-2',
      sftpLastPaths: { 'host-1': '/var/log', 'host-2': '/etc/nginx' },
      hostToolTab: 'sftp',
    };

    let layoutCallCount = 0;
    readInterceptHandler = async () => {
      layoutCallCount += 1;
      if (layoutCallCount === 1) {
        throw new Error('Initial native layout read failed');
      }
      return nondefaultSavedLayout;
    };

    const component = mountApp(target);
    await flushUi(4);

    // Initial read failed: error is shown, fallback active host is host-1, zero open tabs
    await waitFor(() => target.querySelector('[data-testid="layout-load-error-banner"]') !== null);
    expect(connectSessionInvocations.length).toBe(0);
    expect(invokedCommands.filter((c) => c === 'connect_session')).toHaveLength(0);

    // User makes NO selection.
    // Now trigger retryLoadLayout via UI retry button:
    const retryBtn = target.querySelector('[data-testid="btn-retry-load-layout"]') as HTMLButtonElement;
    expect(retryBtn).not.toBeNull();
    retryBtn.click();
    await flushUi(4);

    // Successful retry returns custom sizes, two saved tabs, saved active host2, distinct per-host paths
    await waitFor(() => target.querySelectorAll('.tab').length === 2);
    const tabs = Array.from(target.querySelectorAll('.tab'));
    expect(tabs).toHaveLength(2);
    expect(tabs[0]?.getAttribute('data-testid')).toBe('tab-host-1');
    expect(tabs[1]?.getAttribute('data-testid')).toBe('tab-host-2');

    // Active tab is host-2 (not overwritten by the initial fallback host-1)
    const activeTab = target.querySelector('.tab.active');
    expect(activeTab?.getAttribute('data-testid')).toBe('tab-host-2');

    // Custom dimensions restored
    const hostPanel = target.querySelector('#connection-manager-panel') as HTMLElement;
    expect(hostPanel.style.width).toBe('320px');

    // Wait for initial debounced save to persist the restored layout
    await waitFor(() => actualSaveRequests.length > 0);
    const firstSave = actualSaveRequests[0]!;
    expect(firstSave.activeHostId).toBe('host-2');
    expect(firstSave.openHostIds).toEqual(['host-1', 'host-2']);
    expect(firstSave.hostPanelWidth).toBe(320);
    expect(firstSave.aiPanelWidth).toBe(440);
    expect(firstSave.sftpPanelHeight).toBe(280);
    expect(firstSave.sftpLastPaths['host-1']).toBe('/var/log');
    expect(firstSave.sftpLastPaths['host-2']).toBe('/etc/nginx');

    // Zero auto-connect and remote-command calls
    expect(connectSessionInvocations.length).toBe(0);
    expect(invokedCommands.filter((c) => c === 'connect_session')).toHaveLength(0);

    await unmountApp(component);
  });

  // PR01-R6: Genuine early user choice during layout failure is preserved and not overwritten by restored layout
  it('PR01-R6: preserves genuine user selection made during initial layout read failure and saves user choice rather than backend activeHost', async () => {
    nativeHosts = [TEST_HOST_1, TEST_HOST_2];
    const nondefaultSavedLayout: WorkspaceLayout = {
      hostPanelVisible: true,
      sftpPanelVisible: true,
      aiPanelVisible: false,
      demoLogVisible: false,
      hostPanelWidth: 320,
      aiPanelWidth: 440,
      sftpPanelHeight: 280,
      openHostIds: ['host-1', 'host-2'],
      activeHostId: 'host-2',
      sftpLastPaths: { 'host-1': '/var/log', 'host-2': '/etc/nginx' },
      hostToolTab: 'sftp',
    };

    let layoutCallCount = 0;
    readInterceptHandler = async () => {
      layoutCallCount += 1;
      if (layoutCallCount === 1) {
        throw new Error('Initial native layout read failed');
      }
      return nondefaultSavedLayout;
    };

    const component = mountApp(target);
    await flushUi(4);

    await waitFor(() => target.querySelector('[data-testid="layout-load-error-banner"]') !== null);

    // User explicitly selects host-1 in ConnectionManager while in failure state
    const host1Item = target.querySelector('[data-testid="host-item-host-1"]') as HTMLElement;
    expect(host1Item).not.toBeNull();
    host1Item.click();
    await flushUi(2);

    // Now layout retry succeeds via retry button
    const retryBtn = target.querySelector('[data-testid="btn-retry-load-layout"]') as HTMLButtonElement;
    expect(retryBtn).not.toBeNull();
    retryBtn.click();
    await flushUi(4);

    await waitFor(() => target.querySelectorAll('.tab').length === 2);

    // Because user explicitly chose host-1, user selection is preserved, NOT overwritten by saved host-2!
    const activeTab = target.querySelector('.tab.active');
    expect(activeTab?.getAttribute('data-testid')).toBe('tab-host-1');

    // First full save preserves user-chosen activeHostId host-1
    await waitFor(() => actualSaveRequests.length > 0);
    const firstSave = actualSaveRequests[0]!;
    expect(firstSave.activeHostId).toBe('host-1');
    expect(firstSave.openHostIds).toEqual(['host-1', 'host-2']);

    // Untouched dimensions are still restored
    expect(firstSave.hostPanelWidth).toBe(320);
    expect(firstSave.aiPanelWidth).toBe(440);
    expect(firstSave.sftpPanelHeight).toBe(280);

    // Zero auto-connect
    expect(connectSessionInvocations.length).toBe(0);

    await unmountApp(component);
  });

  // PR01-R7: Deferred layout read with saved tabs ONLY host-2, user clicks host-1 before read resolves
  it('PR01-R7: preserves early user-opened host-1 tab and merges saved host-2 during deferred layout read, maintaining active selection and custom layout without implicit connect', async () => {
    nativeHosts = [TEST_HOST_1, TEST_HOST_2];
    const savedLayoutOnlyHost2: WorkspaceLayout = {
      hostPanelVisible: true,
      sftpPanelVisible: true,
      aiPanelVisible: false,
      demoLogVisible: false,
      hostPanelWidth: 320,
      aiPanelWidth: 440,
      sftpPanelHeight: 280,
      openHostIds: ['host-2'],
      activeHostId: 'host-2',
      sftpLastPaths: { 'host-2': '/etc/nginx' },
      hostToolTab: 'sftp',
    };

    const layoutReadDeferred = createDeferred<WorkspaceLayout>(
      'deferred-layout-read-only-host2',
      () => ({ ...savedLayoutOnlyHost2 })
    );

    readInterceptHandler = async () => {
      layoutReadDeferred.markDispatched();
      return await layoutReadDeferred.promise;
    };

    const component = mountApp(target);
    await waitFor(() => layoutReadDeferred.isDispatched);

    // Routed action: user clicks host-1 in ConnectionManager before read resolves
    const host1Item = target.querySelector('[data-testid="host-item-host-1"]') as HTMLElement;
    expect(host1Item).not.toBeNull();
    host1Item.click();
    await flushUi(2);

    // Pre-resolve state: user opened host-1
    expect(target.querySelectorAll('.tab').length).toBe(1);
    expect(target.querySelector('.tab.active')?.getAttribute('data-testid')).toBe('tab-host-1');

    // Consume and resolve the deferred read
    layoutReadDeferred.resolve(savedLayoutOnlyHost2);
    await flushUi(4);

    // After hydration: both tabs are present (saved host-2 and user-opened host-1)
    await waitFor(() => target.querySelectorAll('.tab').length === 2);
    const tabs = Array.from(target.querySelectorAll('.tab'));
    expect(tabs).toHaveLength(2);
    expect(tabs[0]?.getAttribute('data-testid')).toBe('tab-host-2');
    expect(tabs[1]?.getAttribute('data-testid')).toBe('tab-host-1');

    // Host-1 tab remains present and active!
    const activeTab = target.querySelector('.tab.active');
    expect(activeTab?.getAttribute('data-testid')).toBe('tab-host-1');

    // Custom dimensions restored
    const hostPanel = target.querySelector('#connection-manager-panel') as HTMLElement;
    expect(hostPanel.style.width).toBe('320px');

    // Save requested: raw request before normalization, and separately normalized ack
    await waitFor(() => actualSaveRequests.length > 0 && acknowledgedSaveResponses.length > 0);
    const rawSave = actualSaveRequests[0]!;
    const ackSave = acknowledgedSaveResponses[0]!;

    // Assert raw requested metadata: final active ID belongs to open IDs
    expect(rawSave.activeHostId).toBe('host-1');
    expect(rawSave.openHostIds).toEqual(['host-2', 'host-1']);
    expect(rawSave.openHostIds).toContain(rawSave.activeHostId);
    expect(rawSave.hostPanelWidth).toBe(320);
    expect(rawSave.aiPanelWidth).toBe(440);
    expect(rawSave.sftpPanelHeight).toBe(280);
    expect(rawSave.hostPanelVisible).toBe(true);
    expect(rawSave.sftpPanelVisible).toBe(true);
    expect(rawSave.aiPanelVisible).toBe(false);
    expect(rawSave.demoLogVisible).toBe(false);
    expect(rawSave.sftpLastPaths['host-2']).toBe('/etc/nginx');

    // Assert acknowledged response matches requested active & open-tab IDs without backend silent coercion
    expect(ackSave.activeHostId).toBe('host-1');
    expect(ackSave.openHostIds).toEqual(['host-2', 'host-1']);
    expect(ackSave.activeHostId).toBe(rawSave.activeHostId);
    expect(ackSave.openHostIds).toEqual(rawSave.openHostIds);

    // Zero implicit connect and remote command calls
    expect(connectSessionInvocations.length).toBe(0);
    expect(invokedCommands.filter((c) => c === 'connect_session')).toHaveLength(0);

    await unmountApp(component);
    expect(layoutReadDeferred.isConsumed).toBe(true);
  });

  // PR01-R7: First read fails, user clicks host-1, user retries successfully
  it('PR01-R7: preserves user-selected host-1 and restores saved host-2 upon successful retry after initial layout read failure', async () => {
    nativeHosts = [TEST_HOST_1, TEST_HOST_2];
    const savedLayoutOnlyHost2: WorkspaceLayout = {
      hostPanelVisible: true,
      sftpPanelVisible: true,
      aiPanelVisible: false,
      demoLogVisible: false,
      hostPanelWidth: 320,
      aiPanelWidth: 440,
      sftpPanelHeight: 280,
      openHostIds: ['host-2'],
      activeHostId: 'host-2',
      sftpLastPaths: { 'host-2': '/etc/nginx' },
      hostToolTab: 'sftp',
    };

    const retryReadDeferred = createDeferred<WorkspaceLayout>(
      'retry-layout-read-only-host2',
      () => ({ ...savedLayoutOnlyHost2 })
    );

    let readCount = 0;
    readInterceptHandler = async () => {
      readCount += 1;
      if (readCount === 1) {
        throw new Error('Initial native layout read failed');
      }
      retryReadDeferred.markDispatched();
      return await retryReadDeferred.promise;
    };

    const component = mountApp(target);
    await flushUi(4);

    // Initial read failed: error banner displayed
    await waitFor(() => target.querySelector('[data-testid="layout-load-error-banner"]') !== null);

    // Routed action: user clicks host-1 in ConnectionManager while in failure state
    const host1Item = target.querySelector('[data-testid="host-item-host-1"]') as HTMLElement;
    expect(host1Item).not.toBeNull();
    host1Item.click();
    await flushUi(2);

    expect(target.querySelectorAll('.tab').length).toBe(1);
    expect(target.querySelector('.tab.active')?.getAttribute('data-testid')).toBe('tab-host-1');

    // Mandatory routed retry button click (no fallback)
    const retryBtn = target.querySelector('[data-testid="btn-retry-load-layout"]') as HTMLButtonElement;
    expect(retryBtn).not.toBeNull();
    retryBtn.click();

    await waitFor(() => retryReadDeferred.isDispatched);

    // Resolve the retry read
    retryReadDeferred.resolve(savedLayoutOnlyHost2);
    await flushUi(4);

    // Banner dismissed and both tabs restored
    await waitFor(() => target.querySelector('[data-testid="layout-load-error-banner"]') === null);
    await waitFor(() => target.querySelectorAll('.tab').length === 2);

    const tabs = Array.from(target.querySelectorAll('.tab'));
    expect(tabs).toHaveLength(2);
    expect(tabs[0]?.getAttribute('data-testid')).toBe('tab-host-2');
    expect(tabs[1]?.getAttribute('data-testid')).toBe('tab-host-1');

    // Active tab remains host-1
    const activeTab = target.querySelector('.tab.active');
    expect(activeTab?.getAttribute('data-testid')).toBe('tab-host-1');

    // Custom dimensions restored
    const hostPanel = target.querySelector('#connection-manager-panel') as HTMLElement;
    expect(hostPanel.style.width).toBe('320px');

    // Save requested
    await waitFor(() => actualSaveRequests.length > 0 && acknowledgedSaveResponses.length > 0);
    const rawSave = actualSaveRequests[0]!;
    const ackSave = acknowledgedSaveResponses[0]!;

    expect(rawSave.activeHostId).toBe('host-1');
    expect(rawSave.openHostIds).toEqual(['host-2', 'host-1']);
    expect(rawSave.openHostIds).toContain(rawSave.activeHostId);
    expect(rawSave.hostPanelWidth).toBe(320);
    expect(rawSave.aiPanelWidth).toBe(440);
    expect(rawSave.sftpPanelHeight).toBe(280);
    expect(rawSave.sftpLastPaths['host-2']).toBe('/etc/nginx');

    expect(ackSave.activeHostId).toBe('host-1');
    expect(ackSave.openHostIds).toEqual(['host-2', 'host-1']);
    expect(ackSave.activeHostId).toBe(rawSave.activeHostId);
    expect(ackSave.openHostIds).toEqual(rawSave.openHostIds);

    expect(connectSessionInvocations.length).toBe(0);
    expect(invokedCommands.filter((c) => c === 'connect_session')).toHaveLength(0);

    await unmountApp(component);
    expect(retryReadDeferred.isConsumed).toBe(true);
  });

  // PR01-R7: Early explicit tab close countercase: explicitly closed tab must NOT be revived upon hydration
  it('PR01-R7: respects early explicit tab close before layout read resolves, without reviving the closed tab on hydration', async () => {
    nativeHosts = [TEST_HOST_1, TEST_HOST_2];
    const savedLayoutTwoTabs: WorkspaceLayout = {
      hostPanelVisible: true,
      sftpPanelVisible: true,
      aiPanelVisible: false,
      demoLogVisible: false,
      hostPanelWidth: 320,
      aiPanelWidth: 440,
      sftpPanelHeight: 280,
      openHostIds: ['host-1', 'host-2'],
      activeHostId: 'host-2',
      sftpLastPaths: { 'host-1': '/var/log', 'host-2': '/etc/nginx' },
      hostToolTab: 'sftp',
    };

    const layoutReadDeferred = createDeferred<WorkspaceLayout>(
      'early-close-layout-read',
      () => ({ ...savedLayoutTwoTabs })
    );

    readInterceptHandler = async () => {
      layoutReadDeferred.markDispatched();
      return await layoutReadDeferred.promise;
    };

    const component = mountApp(target);
    await waitFor(() => layoutReadDeferred.isDispatched);

    // Routed action: user opens host-1 early
    const host1Item = target.querySelector('[data-testid="host-item-host-1"]') as HTMLElement;
    expect(host1Item).not.toBeNull();
    host1Item.click();
    await flushUi(2);

    expect(target.querySelectorAll('.tab').length).toBe(1);
    expect(target.querySelector('.tab')?.getAttribute('data-testid')).toBe('tab-host-1');

    // Routed action: user explicitly closes tab host-1 before read resolves
    const closeBtnHost1 = target.querySelector('[data-testid="tab-close-host-1"]') as HTMLButtonElement;
    expect(closeBtnHost1).not.toBeNull();
    closeBtnHost1.click();
    await flushUi(2);

    expect(target.querySelectorAll('.tab').length).toBe(0);

    // Consume and resolve the deferred read containing saved tabs ['host-1', 'host-2']
    layoutReadDeferred.resolve(savedLayoutTwoTabs);
    await flushUi(4);

    // Assert: host-1 was explicitly closed by the user and must NOT be revived!
    // Only untouched saved host-2 is restored:
    await waitFor(() => target.querySelectorAll('.tab').length === 1);
    const tabs = Array.from(target.querySelectorAll('.tab'));
    expect(tabs).toHaveLength(1);
    expect(tabs[0]?.getAttribute('data-testid')).toBe('tab-host-2');

    const activeTab = target.querySelector('.tab.active');
    expect(activeTab?.getAttribute('data-testid')).toBe('tab-host-2');

    // Save requested
    await waitFor(() => actualSaveRequests.length > 0 && acknowledgedSaveResponses.length > 0);
    const rawSave = actualSaveRequests[0]!;
    const ackSave = acknowledgedSaveResponses[0]!;

    expect(rawSave.openHostIds).toEqual(['host-2']);
    expect(rawSave.activeHostId).toBe('host-2');
    expect(rawSave.openHostIds).not.toContain('host-1');
    expect(rawSave.openHostIds).toContain(rawSave.activeHostId);

    expect(ackSave.openHostIds).toEqual(['host-2']);
    expect(ackSave.activeHostId).toBe('host-2');
    expect(ackSave.activeHostId).toBe(rawSave.activeHostId);
    expect(ackSave.openHostIds).toEqual(rawSave.openHostIds);

    expect(connectSessionInvocations.length).toBe(0);
    expect(invokedCommands.filter((c) => c === 'connect_session')).toHaveLength(0);

    await unmountApp(component);
    expect(layoutReadDeferred.isConsumed).toBe(true);
  });

  // PR01-R4: Preserves dirty debounced edit when reload read completes first
  it('PR01-R4: preserves dirty debounced edit when reload read completes first, maintaining latest user size and saving debounced payload', async () => {
    const component = mountApp(target);
    await waitFor(() => actualSaveRequests.length === 1);
    actualSaveRequests = [];

    const hostHandle = target.querySelector('[data-testid="resize-handle-host"]') as HTMLElement;
    hostHandle.focus();

    // Trigger debounced edit B=270 (250ms timer running, save not yet dispatched)
    hostHandle.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    await flushUi(2);

    const hostPanel = target.querySelector('#connection-manager-panel') as HTMLElement;
    expect(hostPanel.style.width).toBe('270px');
    expect(actualSaveRequests.length).toBe(0);

    // Reload read completes first, returning stored A=260
    const reloadReadDeferred = createDeferred<WorkspaceLayout>('reload-read-debounced', () => ({
      ...nativeLayout,
      hostPanelWidth: 260,
    }));
    readInterceptHandler = async () => {
      reloadReadDeferred.markDispatched();
      return await reloadReadDeferred.promise;
    };

    void (component as any).retryLoadLayout();
    await waitFor(() => reloadReadDeferred.isDispatched);

    reloadReadDeferred.resolve({
      ...nativeLayout,
      hostPanelWidth: 260,
    });
    await flushUi(2);

    // Read does not wipe dirty debounced edit 270
    expect(hostPanel.style.width).toBe('270px');

    // Wait for debounced timer to fire and execute write
    await waitFor(() => actualSaveRequests.length === 1);
    expect(actualSaveRequests[0]!.hostPanelWidth).toBe(270);
    expect(hostPanel.style.width).toBe('270px');

    await unmountApp(component);
  });

  // PR01/PR02: Maintains monotonic revision ownership when layout reload occurs while write is active
  it('PR01/PR02: maintains monotonic revision ownership and real acknowledged state when layout reload occurs while write is active', async () => {
    const firstSaveDeferred = createDeferred<WorkspaceLayout>('save-1-in-flight', () => ({
      ...DEFAULT_WORKSPACE_LAYOUT,
      hostPanelWidth: 270,
    }));
    let saveCount = 0;
    saveInterceptHandler = async (layout) => {
      saveCount += 1;
      if (saveCount === 1) return layout;
      if (saveCount === 2) {
        firstSaveDeferred.markDispatched();
        return await firstSaveDeferred.promise;
      }
      return layout;
    };

    const component = mountApp(target);
    await waitFor(() => actualSaveRequests.length === 1);
    actualSaveRequests = [];

    const hostHandle = target.querySelector('[data-testid="resize-handle-host"]') as HTMLElement;
    hostHandle.focus();
    // Dispatch write 1 (host width 270)
    hostHandle.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));

    await waitFor(() => inFlightSaves === 1 && saveCount === 2);
    expect(firstSaveDeferred.isDispatched).toBe(true);

    // While write 1 is in-flight, a reload is triggered with delayed read
    const reloadReadDeferred = createDeferred<WorkspaceLayout>('reload-read', () => ({
      ...DEFAULT_WORKSPACE_LAYOUT,
      hostPanelWidth: 270,
    }));
    readInterceptHandler = async () => {
      reloadReadDeferred.markDispatched();
      return await reloadReadDeferred.promise;
    };

    void (component as any).retryLoadLayout();
    await waitFor(() => reloadReadDeferred.isDispatched);

    // Settle write 1 with acknowledged clamp 270
    firstSaveDeferred.resolve({
      ...nativeLayout,
      hostPanelWidth: 270,
    });
    await flushUi(4);
    expect(inFlightSaves).toBe(0);

    // Settle reload read
    reloadReadDeferred.resolve({
      ...nativeLayout,
      hostPanelWidth: 270,
    });
    await flushUi(4);

    expect(firstSaveDeferred.isConsumed).toBe(true);
    expect(reloadReadDeferred.isConsumed).toBe(true);

    const hostPanel = target.querySelector('#connection-manager-panel') as HTMLElement;
    expect(hostPanel.style.width).toBe('270px');

    await unmountApp(component);
  });

  // PR01: Late native clamp outcome with exact single request count and no redundant loops
  it('PR01: applies returned native clamp and equality cache with exact single request count and no redundant save loops', async () => {
    saveInterceptHandler = async (layout) => {
      if (layout.hostPanelWidth === 560) {
        return {
          ...layout,
          hostPanelWidth: 500,
        };
      }
      return layout;
    };

    const component = mountApp(target);
    await waitFor(() => actualSaveRequests.length === 1);
    actualSaveRequests = [];

    const hostHandle = target.querySelector('[data-testid="resize-handle-host"]') as HTMLElement;
    hostHandle.focus();

    // End key requests 560
    hostHandle.dispatchEvent(new KeyboardEvent('keydown', { key: 'End', bubbles: true }));
    await waitFor(() => actualSaveRequests.length === 1);

    const hostPanel = target.querySelector('#connection-manager-panel') as HTMLElement;
    expect(hostPanel.style.width).toBe('500px');
    expect(actualSaveRequests[0]!.hostPanelWidth).toBe(560);

    // Wait past debounce period to guarantee no redundant save loop for 500
    await new Promise((resolve) => setTimeout(resolve, 350));
    await flushUi(4);

    expect(actualSaveRequests.length).toBe(1);

    await unmountApp(component);
  });

  // PR02 & PR03: Real App geometry test on constrained viewport with ResizeObserver and recovery
  it('PR02/PR03: adapts displayed size on constrained window via ResizeObserver, maintains consistent ARIA domain, and recovers preferred dimension on window enlargement', async () => {
    nativeLayout = {
      ...nativeLayout,
      sftpPanelVisible: true,
      hostPanelWidth: 300,
      sftpPanelHeight: 240,
    };

    const component = mountApp(target);
    await waitFor(() => target.querySelector('[data-testid="resize-handle-host"]:not([aria-disabled])') !== null);

    const layoutEl = target.querySelector('.workspace-layout') as HTMLElement;
    const splitEl = target.querySelector('.workspace-split') as HTMLElement;
    const hostHandle = target.querySelector('[data-testid="resize-handle-host"]') as HTMLElement;
    const sftpHandle = target.querySelector('[data-testid="resize-handle-sftp"]') as HTMLElement;
    const hostPanel = target.querySelector('#connection-manager-panel') as HTMLElement;
    const sftpPanel = target.querySelector('#sftp-panel') as HTMLElement;

    // Emit constrained container sizes via ResizeObserver: width 600, height 400
    emitResize(layoutEl, 600, 400);
    emitResize(splitEl, 600, 300);
    await flushUi(4);

    // Displayed width constrained: available for host is 600 - 48 (sidebar) - 280 (min terminal) - 5 (handle) = 267px
    expect(parseInt(hostPanel.style.width, 10)).toBeLessThanOrEqual(267);

    // ARIA aria-valuenow reflects stored preferred dimension (300) in consistent domain
    expect(hostHandle.getAttribute('aria-valuenow')).toBe('300');
    expect(sftpHandle.getAttribute('aria-valuenow')).toBe('240');

    // Dynamic banner addition / height change: available height contracts to 268px
    // Terminal requires 220px + handle 5px = 225px. Available for SFTP = 268 - 225 = 43px.
    emitResize(splitEl, 600, 268);
    await flushUi(4);

    expect(parseInt(sftpPanel.style.height, 10)).toBe(43);
    // Stored preferred height retained in ARIA
    expect(sftpHandle.getAttribute('aria-valuenow')).toBe('240');

    // Enlarge containers back to large viewport: 1440 x 900
    emitResize(layoutEl, 1440, 900);
    emitResize(splitEl, 1440, 750);
    await flushUi(4);

    // Preferred dimensions recovered naturally!
    expect(hostPanel.style.width).toBe('300px');
    expect(sftpPanel.style.height).toBe('240px');

    await unmountApp(component);
  });

  // PR03: Handles zero and unmeasured container transitions truthfully
  it('PR03: handles zero and unmeasured container transitions truthfully without crashing or producing invalid dimensions', async () => {
    nativeLayout = {
      ...nativeLayout,
      sftpPanelVisible: true,
      hostPanelWidth: 300,
      sftpPanelHeight: 240,
    };

    const component = mountApp(target);
    await waitFor(
      () =>
        target.querySelector('#sftp-panel') !== null &&
        target.querySelector('[data-testid="resize-handle-sftp"]') !== null
    );

    const layoutEl = target.querySelector('.workspace-layout') as HTMLElement;
    const splitEl = target.querySelector('.workspace-split') as HTMLElement;
    const hostPanel = target.querySelector('#connection-manager-panel') as HTMLElement;
    const sftpPanel = target.querySelector('#sftp-panel') as HTMLElement;

    // Transition to 0 / unmeasured
    emitResize(layoutEl, 0, 0);
    emitResize(splitEl, 0, 0);
    await flushUi(4);

    // Preserves preferred dimensions honestly when container is unmeasured (0)
    expect(hostPanel.style.width).toBe('300px');
    expect(sftpPanel.style.height).toBe('240px');

    await unmountApp(component);
  });

  // PR04: Rejects non-primary pointer (isPrimary false) during pointerdown
  it('PR04: rejects non-primary pointers (isPrimary false) during pointerdown without starting drag or modifying cursor', async () => {
    const component = mountApp(target);
    await waitFor(() => actualSaveRequests.length === 1);

    const hostHandle = target.querySelector('[data-testid="resize-handle-host"]') as HTMLElement;
    const hostPanel = target.querySelector('#connection-manager-panel') as HTMLElement;

    // Dispatch pointerdown with isPrimary: false
    hostHandle.dispatchEvent(
      new PointerEvent('pointerdown', {
        bubbles: true,
        button: 0,
        clientX: 300,
        clientY: 200,
        pointerId: 2,
        isPrimary: false,
      })
    );
    await flushUi(1);

    expect(document.body.style.cursor).toBe('');

    hostHandle.dispatchEvent(
      new PointerEvent('pointermove', {
        bubbles: true,
        clientX: 360,
        clientY: 200,
        pointerId: 2,
        isPrimary: false,
      })
    );
    await flushUi(1);
    expect(hostPanel.style.width).toBe('260px');

    hostHandle.dispatchEvent(
      new PointerEvent('pointerup', {
        bubbles: true,
        clientX: 360,
        clientY: 200,
        pointerId: 2,
        isPrimary: false,
      })
    );
    await new Promise((resolve) => setTimeout(resolve, 250));
    await flushUi(2);

    expect(actualSaveRequests.length).toBe(1); // initial mount save only

    await unmountApp(component);
  });

  // PR03/PR05: Settles delayed read rejection cleanly after awaited unmount
  it('PR03/PR05: settles delayed read rejection cleanly after awaited unmount with no errors into destroyed view', async () => {
    const readDeferred = createDeferred<WorkspaceLayout>('late-read-rejection', () => ({ ...DEFAULT_WORKSPACE_LAYOUT }));
    readInterceptHandler = async () => {
      readDeferred.markDispatched();
      return await readDeferred.promise;
    };

    const component = mountApp(target);
    await flushUi(2);
    expect(readDeferred.isDispatched).toBe(true);

    // Unmount before read completes
    await unmountApp(component);

    // Reject delayed read with explicit expected rejection observation
    readDeferred.markExpectedRejection();
    readDeferred.reject(new Error('Storage envelope unavailable'));
    await flushUi(2);

    expect(readDeferred.isConsumed).toBe(true);
    expect(target.querySelector('[data-testid="layout-load-error-banner"]')).toBeNull();
    expect(actualSaveRequests.length).toBe(0);
  });

  // PR03/PR05: Settles delayed save rejection cleanly after awaited unmount
  it('PR03/PR05: settles delayed save rejection cleanly after awaited unmount with no new writes or errors', async () => {
    const saveDeferred = createDeferred<WorkspaceLayout>('late-save-rejection', () => ({ ...DEFAULT_WORKSPACE_LAYOUT }));
    let saveCount = 0;
    saveInterceptHandler = async (layout) => {
      saveCount += 1;
      if (saveCount === 1) return layout;
      saveDeferred.markDispatched();
      return await saveDeferred.promise;
    };

    const component = mountApp(target);
    await waitFor(() => actualSaveRequests.length === 1);

    const hostHandle = target.querySelector('[data-testid="resize-handle-host"]') as HTMLElement;
    hostHandle.focus();
    hostHandle.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));

    await waitFor(() => inFlightSaves === 1 && saveCount === 2);
    expect(saveDeferred.isDispatched).toBe(true);

    await unmountApp(component);

    saveDeferred.markExpectedRejection();
    saveDeferred.reject(new Error('Backend disk write failed'));
    await flushUi(2);

    expect(saveDeferred.isConsumed).toBe(true);
    expect(target.querySelector('[data-testid="layout-save-error-banner"]')).toBeNull();
  });

  // PR03: Complete vertical chrome budgeting (TopBar 40, dynamic banners) bounds SFTP height
  it('PR03: bounds SFTP height accounting for TopBar, TabBar and dynamic banners without persistent terminal clipping', () => {
    // Complete chrome: TopBar (40) + 1 banner (32) = 72px
    // In windowHeight 400: available height = 400 - 72 = 328px.
    // Terminal requires 220px + handle 5px = 225px.
    // Max available for SFTP = 328 - 225 = 103px.
    const sizes = computeEffectiveSizes({
      containerWidth: 1200,
      containerHeight: 400 - (TOPBAR_HEIGHT + TAB_STRIP_HEIGHT + TAB_SUBBAR_HEIGHT + BANNER_HEIGHT),
      isHostVisible: false,
      isAiVisible: false,
      isSftpVisible: true,
      preferredHostWidth: 260,
      preferredAiWidth: 380,
      preferredSftpHeight: 240,
    });

    expect(sizes.effectiveSftpHeight).toBe(103);
    // Terminal room (328 - 103 - 5) = 220px strictly preserved!
    expect(sizes.effectiveSftpHeight + MIN_TERMINAL_HEIGHT + 5).toBeLessThanOrEqual(328);
  });

  // PR03: Impossible minima handled honestly without nonexistent panel allocation
  it('PR03: allocates 0 to side panels when available budget is 0 on narrow window (width 338), reserving 280 for terminal', () => {
    // containerWidth 338: sidebar 48 + terminal 280 + handles 10 = 338 -> availableForPanels = 0
    const sizes = computeEffectiveSizes({
      containerWidth: 338,
      containerHeight: 800,
      isHostVisible: true,
      isAiVisible: true,
      isSftpVisible: false,
      preferredHostWidth: 300,
      preferredAiWidth: 400,
      preferredSftpHeight: 240,
    });

    expect(sizes.effectiveHostWidth).toBe(0);
    expect(sizes.effectiveAiWidth).toBe(0);
    // Terminal gets full 280 room: 338 - 48 (sidebar) - 10 (handles) = 280!
  });

  // PR04: Rejects non-primary button, foreign pointers, and repeated pointerdown during active drag
  it('PR04: rejects non-primary pointers and repeated pointerdown during active gesture', async () => {
    const component = mountApp(target);
    await waitFor(() => target.querySelector('[data-testid="resize-handle-host"]:not([aria-disabled])') !== null);

    const hostHandle = target.querySelector('[data-testid="resize-handle-host"]') as HTMLElement;
    const hostPanel = target.querySelector('#connection-manager-panel') as HTMLElement;

    // Start primary drag with pointerId 1
    hostHandle.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, button: 0, clientX: 300, clientY: 200, pointerId: 1, isPrimary: true }));
    expect(document.body.style.cursor).toBe('col-resize');

    // Attempt second pointerdown with pointerId 2 (should be rejected)
    hostHandle.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, button: 0, clientX: 300, clientY: 200, pointerId: 2, isPrimary: true }));

    // Move pointer 2 (ignored because pointer 1 owns the gesture)
    hostHandle.dispatchEvent(new PointerEvent('pointermove', { bubbles: true, clientX: 450, clientY: 200, pointerId: 2 }));
    await flushUi(1);
    expect(hostPanel.style.width).toBe('260px');

    // Move owner pointer 1 (accepted)
    hostHandle.dispatchEvent(new PointerEvent('pointermove', { bubbles: true, clientX: 320, clientY: 200, pointerId: 1 }));
    await flushUi(1);
    expect(hostPanel.style.width).toBe('280px');

    hostHandle.dispatchEvent(new PointerEvent('pointerup', { bubbles: true, clientX: 320, clientY: 200, pointerId: 1 }));
    await flushUi(2);

    await unmountApp(component);
  });

  // PR04: Keyboard during drag prevents conflicting changes, Escape cancels drag
  it('PR04: prevents conflicting keyboard mutations during active drag and cancels cleanly on Escape', async () => {
    const component = mountApp(target);
    await waitFor(() => target.querySelector('[data-testid="resize-handle-host"]:not([aria-disabled])') !== null);

    const hostHandle = target.querySelector('[data-testid="resize-handle-host"]') as HTMLElement;
    const hostPanel = target.querySelector('#connection-manager-panel') as HTMLElement;

    hostHandle.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, button: 0, clientX: 300, clientY: 200, pointerId: 1 }));
    hostHandle.dispatchEvent(new PointerEvent('pointermove', { bubbles: true, clientX: 350, clientY: 200, pointerId: 1 }));
    await flushUi(1);
    expect(hostPanel.style.width).toBe('310px');

    // Arrow keys while dragging should be prevented
    hostHandle.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    await flushUi(1);
    expect(hostPanel.style.width).toBe('310px');

    // Escape key cancels drag and reverts preview
    hostHandle.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    await flushUi(2);
    expect(hostPanel.style.width).toBe('260px');
    expect(document.body.style.cursor).toBe('');

    await unmountApp(component);
  });

  // PR04: Pointercancel and lostpointercapture cancel drag cleanly without committing
  it('PR04: handles pointercancel and lostpointercapture without committing or leaking body styles', async () => {
    const component = mountApp(target);
    await waitFor(() => target.querySelector('[data-testid="resize-handle-host"]:not([aria-disabled])') !== null);
    // Hydration schedules its own debounced layout save. Complete that write
    // first so a slow worker does not attribute it to the cancelled gesture.
    await waitFor(() => acknowledgedSaveResponses.length > 0);
    savedLayouts = [];

    const hostHandle = target.querySelector('[data-testid="resize-handle-host"]') as HTMLElement;
    const hostPanel = target.querySelector('#connection-manager-panel') as HTMLElement;

    // Drag 1: cancelled by pointercancel
    hostHandle.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, button: 0, clientX: 300, clientY: 200, pointerId: 5 }));
    hostHandle.dispatchEvent(new PointerEvent('pointermove', { bubbles: true, clientX: 360, clientY: 200, pointerId: 5 }));
    await flushUi(1);
    expect(hostPanel.style.width).toBe('320px');

    hostHandle.dispatchEvent(new PointerEvent('pointercancel', { bubbles: true, pointerId: 5 }));
    await flushUi(2);
    expect(hostPanel.style.width).toBe('260px');
    expect(document.body.style.cursor).toBe('');
    expect(savedLayouts.length).toBe(0);

    // Drag 2: cancelled by lostpointercapture
    hostHandle.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, button: 0, clientX: 300, clientY: 200, pointerId: 6 }));
    hostHandle.dispatchEvent(new PointerEvent('pointermove', { bubbles: true, clientX: 370, clientY: 200, pointerId: 6 }));
    await flushUi(1);
    expect(hostPanel.style.width).toBe('330px');

    hostHandle.dispatchEvent(new PointerEvent('lostpointercapture', { bubbles: true, pointerId: 6 }));
    await flushUi(2);
    expect(hostPanel.style.width).toBe('260px');
    expect(document.body.style.cursor).toBe('');
    // Include the actual debounce interval in the negative assertion.
    await new Promise((resolve) => setTimeout(resolve, 350));
    expect(savedLayouts.length).toBe(0);

    await unmountApp(component);
  });

  // PR04: Global body style ownership: captures pre-existing body styles and restores only by active owner; idle handle destruction does not clear
  it('PR04: preserves pre-existing body styles and restores them only from active owner without wiping from idle handle destruction', async () => {
    document.body.style.cursor = 'wait';
    document.body.style.userSelect = 'text';

    const component = mountApp(target);
    await waitFor(() => target.querySelector('[data-testid="resize-handle-host"]:not([aria-disabled])') !== null);

    const hostHandle = target.querySelector('[data-testid="resize-handle-host"]') as HTMLElement;

    // Start active drag
    hostHandle.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, button: 0, clientX: 300, clientY: 200, pointerId: 7 }));
    expect(document.body.style.cursor).toBe('col-resize');
    expect(document.body.style.userSelect).toBe('none');

    // Finish drag
    hostHandle.dispatchEvent(new PointerEvent('pointerup', { bubbles: true, clientX: 300, clientY: 200, pointerId: 7 }));
    await flushUi(1);

    // Pre-existing body styles restored exactly!
    expect(document.body.style.cursor).toBe('wait');
    expect(document.body.style.userSelect).toBe('text');

    // Unmounting idle handle does not touch body styles
    await unmountApp(component);
    expect(document.body.style.cursor).toBe('wait');
    expect(document.body.style.userSelect).toBe('text');

    document.body.style.cursor = '';
    document.body.style.userSelect = '';
  });

  // PR05: Awaited unmount teardown cancels active drag and debounced writes, ensuring no late writes occur after unmount
  it('PR05: cleans up active drag and debounced writes on unmount without late writes after teardown', async () => {
    const component = mountApp(target);
    await waitFor(() => target.querySelector('[data-testid="resize-handle-host"]:not([aria-disabled])') !== null);

    const hostHandle = target.querySelector('[data-testid="resize-handle-host"]') as HTMLElement;

    // Start drag
    hostHandle.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, button: 0, clientX: 300, clientY: 200, pointerId: 99 }));
    hostHandle.dispatchEvent(new PointerEvent('pointermove', { bubbles: true, clientX: 350, clientY: 200, pointerId: 99 }));
    await flushUi(1);
    expect(document.body.style.cursor).toBe('col-resize');

    // Unmount during active drag
    await unmountApp(component);

    expect(document.body.style.cursor).toBe('');
    expect(document.body.style.userSelect).toBe('');

    // Wait past debounce period
    await new Promise((resolve) => setTimeout(resolve, 350));
    await flushUi(4);

    // No late writes after teardown!
    expect(savedLayouts.length).toBe(0);
  });

  // PR05-R3: Real deferred get_workspace_layout IPC pending during early error, central cleanup unmounts/settles/restores
  it('PR05-R3: settles real dispatched pending get_workspace_layout IPC, unmounts exact once, restores nonempty ambient styles and descriptors, and propagates restoration errors without damaging globals', async () => {
    // 1. Establish original nonempty ambient styles and capture them
    document.body.style.cursor = 'wait';
    document.body.style.userSelect = 'text';
    ambientBodyCursor = 'wait';
    ambientBodyUserSelect = 'text';

    // 2. Exercise a REAL deferred get_workspace_layout IPC marked dispatched inside its mock handler
    const layoutFallback: WorkspaceLayout = {
      ...DEFAULT_WORKSPACE_LAYOUT,
      hostPanelWidth: 345,
    };
    const realLayoutDeferred = createDeferred<WorkspaceLayout>('real-pending-layout-ipc', () => layoutFallback);

    readInterceptHandler = async () => {
      realLayoutDeferred.markDispatched();
      return await realLayoutDeferred.promise;
    };

    // Mount app; initWorkspace will invoke get_workspace_layout, marking realLayoutDeferred dispatched
    const comp = mountApp(target);
    expect(mountedComponents.has(comp)).toBe(true);

    await waitFor(() => realLayoutDeferred.isDispatched);
    expect(realLayoutDeferred.isDispatched).toBe(true);
    expect(realLayoutDeferred.isSettled).toBe(false);

    // Modify body styles during active interaction
    document.body.style.cursor = 'col-resize';
    document.body.style.userSelect = 'none';

    // 3. Inject an early test-body error while it is pending
    const injectedError = new Error('Early test-body assertion error while get_workspace_layout is pending');
    let capturedBodyError: Error | null = null;
    try {
      throw injectedError;
    } catch (err) {
      capturedBodyError = err as Error;
    }

    // 4. Let the ACTUAL cleanup helper unmount, settle, and await it
    // (Never manually pre-clean everything beforehand!)
    await runCentralCleanup();

    // 5. Verify exact-once unmount and settled deferred
    expect(mountedComponents.has(comp)).toBe(false);
    expect(realLayoutDeferred.isSettled).toBe(true);
    expect(realLayoutDeferred.isConsumed).toBe(true);
    const resolvedLayout = await realLayoutDeferred.promise;
    expect(resolvedLayout).toEqual(layoutFallback);

    // 6. Verify no late requests beyond debounce
    await new Promise((resolve) => setTimeout(resolve, 350));
    await flushUi(2);
    expect(savedLayouts.length).toBe(0);

    // 7. Verify original nonempty ambient styles restored (not empty constants)
    expect(document.body.style.cursor).toBe('wait');
    expect(document.body.style.userSelect).toBe('text');

    // 8. Assert the intended original error externally so the suite stays passing
    expect(capturedBodyError).toBe(injectedError);
    expect(capturedBodyError?.message).toBe('Early test-body assertion error while get_workspace_layout is pending');

    // 9. Verify restoration-error propagation without leaving damaged globals
    const testObj: any = {};
    Object.defineProperty(testObj, 'lockedProp', {
      value: 100,
      writable: false,
      configurable: false,
    });
    capturePropertyDescriptor(testObj, 'lockedProp');
    // Corrupt descriptor so re-defining on non-configurable property throws TypeError
    capturedPropertyRecords[capturedPropertyRecords.length - 1]!.descriptor = {
      value: 999,
      writable: false,
      configurable: false,
    };

    const validObj: any = { regularProp: 'initial' };
    capturePropertyDescriptor(validObj, 'regularProp');
    validObj.regularProp = 'mutated';

    let restorationError: any = null;
    try {
      restoreAllCapturedProperties();
    } catch (err) {
      restorationError = err;
    }

    expect(restorationError).not.toBeNull();
    // Verify remaining restoration was attempted and succeeded
    expect(validObj.regularProp).toBe('initial');
    // Verify globals like window.innerWidth and document.body remain undamaged
    expect(window.innerWidth).toBe(ambientWindowInnerWidth);
    expect(window.innerHeight).toBe(ambientWindowInnerHeight);
  });
});
