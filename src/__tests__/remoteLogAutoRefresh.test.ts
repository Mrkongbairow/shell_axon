import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mount, tick, unmount, flushSync } from 'svelte';

const { invokeMock } = vi.hoisted(() => ({ invokeMock: vi.fn() }));
vi.mock('@tauri-apps/api/core', () => ({ invoke: invokeMock }));

import RemoteLogPanel from '../components/RemoteLogPanel.svelte';
import RemoteLogPanelHarness from './fixtures/RemoteLogPanelHarness.svelte';
import type { HostItem, SessionInfo, RemoteLogTailResponse } from '../types/workspace';

async function flushUi(rounds = 6, stepMs = 10) {
  for (let i = 0; i < rounds; i++) {
    flushSync();
    if (vi.isFakeTimers() && stepMs > 0) {
      await vi.advanceTimersByTimeAsync(stepMs);
    } else {
      await Promise.resolve();
    }
    await tick();
  }
}

function setInputValue(input: HTMLInputElement, value: string) {
  input.value = value;
  input.dispatchEvent(new Event('input', { bubbles: true }));
  flushSync();
}

const REAL_HOST: HostItem = {
  id: 'prod-srv-01',
  name: 'Production Server 1',
  host: '192.168.1.50',
  port: 22,
  protocol: 'SSH',
  os: 'Ubuntu 22.04',
  latencyMs: 12,
  group: '生产环境',
  status: 'online',
  isFavorite: true,
  isDemo: false,
};

const REAL_HOST_B: HostItem = {
  id: 'prod-srv-02',
  name: 'Production Server 2',
  host: '192.168.1.51',
  port: 22,
  protocol: 'SSH',
  os: 'Ubuntu 22.04',
  latencyMs: 15,
  group: '生产环境',
  status: 'online',
  isFavorite: false,
  isDemo: false,
};

const REAL_SESSION: SessionInfo = {
  sessionId: 'sess-prod-99',
  hostId: 'prod-srv-01',
  hostName: 'Production Server 1',
  status: 'connected',
  connectedAtUtc: 1760000000,
  lastActivityUtc: 1760000100,
  isDemo: false,
  generation: 3,
};

const REAL_SESSION_B: SessionInfo = {
  sessionId: 'sess-prod-100',
  hostId: 'prod-srv-02',
  hostName: 'Production Server 2',
  status: 'connected',
  connectedAtUtc: 1760000000,
  lastActivityUtc: 1760000100,
  isDemo: false,
  generation: 1,
};

const DEMO_HOST: HostItem = {
  id: 'demo-srv-01',
  name: 'Demo Server',
  host: '127.0.0.1',
  port: 22,
  protocol: 'SSH',
  os: 'Debian 12',
  latencyMs: 1,
  group: '演示环境',
  status: 'online',
  isFavorite: false,
  isDemo: true,
};

const DEMO_SESSION: SessionInfo = {
  sessionId: 'sess-demo-01',
  hostId: 'demo-srv-01',
  hostName: 'Demo Server',
  status: 'connected',
  connectedAtUtc: 1760000000,
  lastActivityUtc: 1760000100,
  isDemo: true,
  generation: 1,
};

function makeSnapshotResponse(overrides: Partial<RemoteLogTailResponse> = {}): RemoteLogTailResponse {
  return {
    snapshotId: 'snap-12345',
    hostId: REAL_HOST.id,
    sessionId: REAL_SESSION.sessionId,
    generation: REAL_SESSION.generation,
    path: '/var/log/syslog',
    content: 'Oct 29 12:00:00 server systemd[1]: Started Service.\nOct 29 12:01:00 server app[42]: Ready.',
    lineCount: 2,
    readBytes: 90,
    totalBytes: 90,
    truncated: false,
    isEmpty: false,
    timestampUtc: 1760000000,
    sourceTimestampUtc: 1760000000,
    snapshotStatus: 'eligible',
    expiresAtUtc: 1760000300,
    ...overrides,
  };
}

interface TrackedDeferred<T = any> {
  id: string;
  promise: Promise<T>;
  resolve: (value: T) => void;
  reject: (err: any) => void;
}

interface PropertyCaptureRecord {
  target: any;
  property: PropertyKey;
  hadOwnProperty: boolean;
  descriptor?: PropertyDescriptor;
}

describe('RemoteLogPanel Opt-in Automatic Snapshot Refresh', () => {
  let target: HTMLElement;
  const activeDeferreds: TrackedDeferred[] = [];
  const mountedComponents = new Set<Record<string, any>>();
  const capturedPropertyRecords: PropertyCaptureRecord[] = [];

  function capturePropertyDescriptor(tgt: any, prop: PropertyKey): void {
    if (capturedPropertyRecords.some((record) => record.target === tgt && record.property === prop)) {
      return;
    }
    const descriptor = Object.getOwnPropertyDescriptor(tgt, prop);
    capturedPropertyRecords.push({
      target: tgt,
      property: prop,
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
      if (errors.length === 1) throw errors[0];
      throw new AggregateError(errors, `Failed to restore ${errors.length} property descriptor(s)`);
    }
  }

  function setDocumentVisibility(state: DocumentVisibilityState) {
    capturePropertyDescriptor(document, 'visibilityState');
    capturePropertyDescriptor(document, 'hidden');
    Object.defineProperty(document, 'visibilityState', {
      configurable: true,
      get: () => state,
    });
    Object.defineProperty(document, 'hidden', {
      configurable: true,
      get: () => state === 'hidden',
    });
    document.dispatchEvent(new Event('visibilitychange'));
  }

  function createDeferred<T = any>(id = 'deferred'): TrackedDeferred<T> {
    let resolve!: (value: T) => void;
    let reject!: (err: any) => void;
    const promise = new Promise<T>((res, rej) => {
      resolve = res;
      reject = rej;
    });
    const def: TrackedDeferred<T> = { id, promise, resolve, reject };
    activeDeferreds.push(def);
    return def;
  }

  function mountTracked<T extends Record<string, any>>(comp: any, options: any): T {
    const instance = mount(comp, options) as T;
    mountedComponents.add(instance);
    return instance;
  }

  async function unmountAllTracked(): Promise<void> {
    const errors: unknown[] = [];
    for (const comp of Array.from(mountedComponents)) {
      try {
        mountedComponents.delete(comp);
        await unmount(comp);
        await flushUi(2);
      } catch (err) {
        errors.push(err);
      }
    }
    if (errors.length > 0) {
      if (errors.length === 1) throw errors[0];
      throw new AggregateError(errors, `Failed to unmount ${errors.length} component(s)`);
    }
  }

  beforeEach(() => {
    vi.useFakeTimers();
    target = document.createElement('div');
    document.body.appendChild(target);
    invokeMock.mockReset();
    activeDeferreds.length = 0;
    capturePropertyDescriptor(window, '__TAURI_INTERNALS__');
    capturePropertyDescriptor(document, 'visibilityState');
    capturePropertyDescriptor(document, 'hidden');
    (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {};
  });

  afterEach(async () => {
    const teardownErrors: unknown[] = [];

    // 1. Settle/consume all owned deferred IPC before restoring mocks
    for (const def of activeDeferreds) {
      try {
        def.resolve(makeSnapshotResponse());
      } catch (err) {
        teardownErrors.push(err);
      }
    }
    activeDeferreds.length = 0;

    // 2. Await unmount of all tracked components
    try {
      await unmountAllTracked();
    } catch (err) {
      teardownErrors.push(err);
    }

    // 3. Restore all captured property descriptors (document visibility/hidden, window.__TAURI_INTERNALS__)
    try {
      restoreAllCapturedProperties();
    } catch (err) {
      teardownErrors.push(err);
    }

    // 4. Restore fake timers and mocks
    try {
      vi.clearAllTimers();
      vi.useRealTimers();
    } catch (err) {
      teardownErrors.push(err);
    }

    try {
      invokeMock.mockReset();
    } catch (err) {
      teardownErrors.push(err);
    }

    // 5. Remove only this suite's owned target
    try {
      if (target && target.parentNode) {
        target.parentNode.removeChild(target);
      }
    } catch (err) {
      teardownErrors.push(err);
    }

    // 6. Propagate any aggregated teardown errors
    if (teardownErrors.length > 0) {
      if (teardownErrors.length === 1) throw teardownErrors[0];
      throw new AggregateError(teardownErrors, `Teardown failed with ${teardownErrors.length} errors`);
    }
  });

  it('1. default state: auto-refresh is OFF on mount, zero reads, button disabled until manual load', async () => {
    mountTracked(RemoteLogPanel, {
      target,
      props: {
        activeHost: REAL_HOST,
        activeSession: REAL_SESSION,
      },
    });
    await flushUi();

    // Mode tag indicates manual refresh backward-compatible text
    const modeTag = target.querySelector('[data-testid="remote-log-mode-tag"]') as HTMLElement;
    expect(modeTag).not.toBeNull();
    expect(modeTag.textContent?.trim()).toBe('快照模式 · 手动刷新');

    // Auto refresh button exists and is disabled
    const autoBtn = target.querySelector('[data-testid="btn-auto-refresh-remote-log"]') as HTMLButtonElement;
    expect(autoBtn).not.toBeNull();
    expect(autoBtn.disabled).toBe(true);
    expect(autoBtn.textContent?.trim()).toBe('自动刷新（5秒）');
    expect(autoBtn.title).toContain('5 秒');

    // Zero IPC reads dispatched on mount
    expect(invokeMock).not.toHaveBeenCalled();

    // Advancing fake time does not dispatch any reads
    await vi.advanceTimersByTimeAsync(10_000);
    await flushUi();
    expect(invokeMock).not.toHaveBeenCalled();
  });

  it('2. manual initial load enables auto-refresh button; explicit enable schedules next read after 5000ms without duplicating load', async () => {
    invokeMock.mockResolvedValue(makeSnapshotResponse());

    mountTracked(RemoteLogPanel, {
      target,
      props: {
        activeHost: REAL_HOST,
        activeSession: REAL_SESSION,
      },
    });
    await flushUi();

    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/syslog');

    const loadBtn = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;
    loadBtn.click();
    await flushUi();

    // Exactly 1 manual IPC load
    expect(invokeMock).toHaveBeenCalledTimes(1);

    // Auto-refresh button is now enabled
    const autoBtn = target.querySelector('[data-testid="btn-auto-refresh-remote-log"]') as HTMLButtonElement;
    expect(autoBtn.disabled).toBe(false);
    expect(autoBtn.textContent?.trim()).toBe('自动刷新（5秒）');

    // Explicit opt-in click
    autoBtn.click();
    await flushUi();

    // Button updates to Pause state
    expect(autoBtn.textContent?.trim()).toContain('暂停自动刷新');
    expect(autoBtn.title).toBe('暂停自动刷新');

    // Header tag updates to active auto-refresh
    const modeTag = target.querySelector('[data-testid="remote-log-mode-tag"]') as HTMLElement;
    expect(modeTag.textContent?.trim()).toBe('快照模式 · 自动刷新（5秒）');

    // Crucial: NO immediate duplicate read! Still 1 read call.
    expect(invokeMock).toHaveBeenCalledTimes(1);

    // Advancing 4000ms: still no duplicate read
    await vi.advanceTimersByTimeAsync(4000);
    await flushUi(4, 0);
    expect(invokeMock).toHaveBeenCalledTimes(1);

    // Advancing remaining 1000ms triggers the next read
    await vi.advanceTimersByTimeAsync(1000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(2);
  });

  it('3. one tick exact payload and confirmed path matching confirmed origin', async () => {
    invokeMock.mockResolvedValue(makeSnapshotResponse());

    mountTracked(RemoteLogPanel, {
      target,
      props: {
        activeHost: REAL_HOST,
        activeSession: REAL_SESSION,
      },
    });
    await flushUi();

    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/syslog');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();

    const autoBtn = target.querySelector('[data-testid="btn-auto-refresh-remote-log"]') as HTMLButtonElement;
    autoBtn.click();
    await flushUi();

    // Fast-forward 5000ms
    await vi.advanceTimersByTimeAsync(5000);
    await flushUi();

    expect(invokeMock).toHaveBeenCalledTimes(2);
    expect(invokeMock).toHaveBeenLastCalledWith('read_remote_log_tail', {
      req: {
        hostId: 'prod-srv-01',
        sessionId: 'sess-prod-99',
        generation: 3,
        path: '/var/log/syslog',
      },
    });
  });

  it('4. slow request pacing: unresolved read stays single-flight across intervals, schedules next read 5000ms from settlement', async () => {
    let callCount = 0;
    const slowDeferred = createDeferred<RemoteLogTailResponse>('slow-read');

    invokeMock.mockImplementation((cmd: string, args: any) => {
      callCount++;
      if (callCount === 1) {
        return Promise.resolve(makeSnapshotResponse());
      }
      if (callCount === 2) {
        return slowDeferred.promise;
      }
      return Promise.resolve(makeSnapshotResponse({ content: 'Updated after slow read' }));
    });

    mountTracked(RemoteLogPanel, {
      target,
      props: {
        activeHost: REAL_HOST,
        activeSession: REAL_SESSION,
      },
    });
    await flushUi();

    // Initial manual load
    setInputValue(target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement, '/var/log/syslog');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(1);

    // Enable auto refresh
    (target.querySelector('[data-testid="btn-auto-refresh-remote-log"]') as HTMLButtonElement).click();
    await flushUi();

    // At 5000ms, tick 1 fires, triggering the slowDeferred read
    await vi.advanceTimersByTimeAsync(5000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(2);

    // Advance 5000ms more (t = 10000ms): slow read is still unresolved
    await vi.advanceTimersByTimeAsync(5000);
    await flushUi();
    // Single flight guard: ZERO parallel reads dispatched!
    expect(invokeMock).toHaveBeenCalledTimes(2);

    // Advance 5000ms more (t = 15000ms): still unresolved, no reads stacked
    await vi.advanceTimersByTimeAsync(5000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(2);

    // Now slow read resolves
    slowDeferred.resolve(makeSnapshotResponse({ content: 'Slow read resolved at last' }));
    await flushUi();

    // Crucial: NO catch-up burst or immediate dispatch upon resolution!
    expect(invokeMock).toHaveBeenCalledTimes(2);

    // Next read is scheduled exactly 5000ms AFTER settlement!
    await vi.advanceTimersByTimeAsync(4000);
    await flushUi(4, 0);
    expect(invokeMock).toHaveBeenCalledTimes(2);

    await vi.advanceTimersByTimeAsync(1000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(3);
  });

  it('5. manual refresh while enabled clears old scheduled tick and restarts cadence after settlement', async () => {
    invokeMock.mockResolvedValue(makeSnapshotResponse());

    mountTracked(RemoteLogPanel, {
      target,
      props: {
        activeHost: REAL_HOST,
        activeSession: REAL_SESSION,
      },
    });
    await flushUi();

    setInputValue(target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement, '/var/log/syslog');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(1);

    (target.querySelector('[data-testid="btn-auto-refresh-remote-log"]') as HTMLButtonElement).click();
    await flushUi();

    // Advance 2000ms into the 5000ms cadence
    await vi.advanceTimersByTimeAsync(2000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(1);

    // User triggers manual refresh
    const refreshBtn = target.querySelector('[data-testid="btn-refresh-remote-log"]') as HTMLButtonElement;
    refreshBtn.click();
    await flushUi();

    // Manual refresh dispatched immediately
    expect(invokeMock).toHaveBeenCalledTimes(2);

    // Advance 3000ms (which would have been the 5000ms mark of the old tick):
    // Old tick was cancelled, so no second dispatch at this point!
    await vi.advanceTimersByTimeAsync(3000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(2);

    // Advance 2000ms more (total 5000ms from the manual refresh settlement)
    await vi.advanceTimersByTimeAsync(2000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(3);
  });

  it('6. pause while pending: pause control remains usable during read; late settlement updates snapshot but never resurrects schedule', async () => {
    let callCount = 0;
    const pendingDeferred = createDeferred<RemoteLogTailResponse>('pending-read');

    invokeMock.mockImplementation(() => {
      callCount++;
      if (callCount === 1) return Promise.resolve(makeSnapshotResponse());
      return pendingDeferred.promise;
    });

    mountTracked(RemoteLogPanel, {
      target,
      props: {
        activeHost: REAL_HOST,
        activeSession: REAL_SESSION,
      },
    });
    await flushUi();

    setInputValue(target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement, '/var/log/syslog');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();

    const autoBtn = target.querySelector('[data-testid="btn-auto-refresh-remote-log"]') as HTMLButtonElement;
    autoBtn.click();
    await flushUi();

    // Tick fires at 5000ms
    await vi.advanceTimersByTimeAsync(5000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(2);

    // Auto-refresh pause button is NOT disabled during read!
    expect(autoBtn.disabled).toBe(false);
    expect(autoBtn.textContent?.trim()).toContain('暂停自动刷新');

    // Click pause while read is in-flight
    autoBtn.click();
    await flushUi();

    // Mode immediately reverts to manual
    expect(autoBtn.textContent?.trim()).toBe('自动刷新（5秒）');
    const modeTag = target.querySelector('[data-testid="remote-log-mode-tag"]') as HTMLElement;
    expect(modeTag.textContent?.trim()).toBe('快照模式 · 手动刷新');

    // Now the in-flight read settles
    pendingDeferred.resolve(makeSnapshotResponse({ content: 'Late resolved content after pause' }));
    await flushUi();

    // Snapshot is updated with the resolved content
    const contentPre = target.querySelector('[data-testid="remote-log-text"]') as HTMLElement;
    expect(contentPre.textContent).toContain('Late resolved content after pause');

    // Crucial: no future auto-reads are scheduled; advance time by 20s
    await vi.advanceTimersByTimeAsync(20_000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(2);
  });

  it('7. path editing stops auto mode immediately and invalidates scheduled ticks', async () => {
    invokeMock.mockResolvedValue(makeSnapshotResponse());

    mountTracked(RemoteLogPanel, {
      target,
      props: {
        activeHost: REAL_HOST,
        activeSession: REAL_SESSION,
      },
    });
    await flushUi();

    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/syslog');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();

    const autoBtn = target.querySelector('[data-testid="btn-auto-refresh-remote-log"]') as HTMLButtonElement;
    autoBtn.click();
    await flushUi();
    expect(autoBtn.textContent?.trim()).toContain('暂停自动刷新');

    // User edits the path input
    setInputValue(pathInput, '/var/log/nginx.log');
    await flushUi();

    // Auto mode is stopped immediately
    expect(autoBtn.textContent?.trim()).toBe('自动刷新（5秒）');
    expect(autoBtn.disabled).toBe(true); // Disabled because new path is not yet loaded

    const modeTag = target.querySelector('[data-testid="remote-log-mode-tag"]') as HTMLElement;
    expect(modeTag.textContent?.trim()).toBe('快照模式 · 手动刷新');

    // Advance 10s: zero further reads dispatched
    await vi.advanceTimersByTimeAsync(10_000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(1);
  });

  it('8. host/session transitions (A->B->A, reconnect, generation, Demo, invalid binding) stop auto mode and require explicit load and opt-in', async () => {
    invokeMock.mockResolvedValue(makeSnapshotResponse());

    const harness = mountTracked(RemoteLogPanelHarness, {
      target,
      props: {
        initialHost: REAL_HOST,
        initialSession: REAL_SESSION,
      },
    });
    await flushUi();

    // Load and enable auto mode
    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/syslog');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();

    const autoBtn = target.querySelector('[data-testid="btn-auto-refresh-remote-log"]') as HTMLButtonElement;
    autoBtn.click();
    await flushUi();
    expect(autoBtn.textContent?.trim()).toContain('暂停自动刷新');

    // A -> B transition
    harness.setHost(REAL_HOST_B);
    harness.setSession(REAL_SESSION_B);
    await flushUi();

    // Auto mode stopped
    expect(autoBtn.textContent?.trim()).toBe('自动刷新（5秒）');
    expect(autoBtn.disabled).toBe(true);

    // B -> A transition back
    harness.setHost(REAL_HOST);
    harness.setSession(REAL_SESSION);
    await flushUi();

    // Auto mode does NOT restart automatically
    expect(autoBtn.textContent?.trim()).toBe('自动刷新（5秒）');
    expect(autoBtn.disabled).toBe(true); // Snapshot was cleared on transition, requires manual load first
    await vi.advanceTimersByTimeAsync(10_000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(1);

    // Re-load and re-enable
    setInputValue(pathInput, '/var/log/syslog');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();
    autoBtn.click();
    await flushUi();
    expect(autoBtn.textContent?.trim()).toContain('暂停自动刷新');

    // Disconnect transition
    harness.setSession({ ...REAL_SESSION, status: 'disconnected' });
    await flushUi();
    expect(autoBtn.textContent?.trim()).toBe('自动刷新（5秒）');
    expect(autoBtn.disabled).toBe(true);

    // Reconnect does NOT auto-restart
    harness.setSession({ ...REAL_SESSION, status: 'connected' });
    await flushUi();
    expect(autoBtn.textContent?.trim()).toBe('自动刷新（5秒）');
    expect(autoBtn.disabled).toBe(true);

    // Demo transition
    harness.setHost(DEMO_HOST);
    harness.setSession(DEMO_SESSION);
    await flushUi();
    expect(autoBtn.disabled).toBe(true);
    expect(target.querySelector('[data-testid="remote-log-demo-notice"]')).not.toBeNull();
  });

  it('9. close / collapse cancels auto mode and cleans up timers; late completion does not resurrect scheduler', async () => {
    const onCollapse = vi.fn();
    const lateDeferred = createDeferred<RemoteLogTailResponse>('late-deferred');
    let callCount = 0;

    invokeMock.mockImplementation(() => {
      callCount++;
      if (callCount === 1) return Promise.resolve(makeSnapshotResponse());
      return lateDeferred.promise;
    });

    const panel = mountTracked(RemoteLogPanel, {
      target,
      props: {
        activeHost: REAL_HOST,
        activeSession: REAL_SESSION,
        onCollapse,
      },
    });
    await flushUi();

    setInputValue(target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement, '/var/log/syslog');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();

    (target.querySelector('[data-testid="btn-auto-refresh-remote-log"]') as HTMLButtonElement).click();
    await flushUi();

    // Tick at 5000ms
    await vi.advanceTimersByTimeAsync(5000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(2);

    // Click collapse button
    const collapseBtn = target.querySelector('[data-testid="btn-collapse-remote-log"]') as HTMLButtonElement;
    collapseBtn.click();
    await flushUi();
    expect(onCollapse).toHaveBeenCalledTimes(1);

    // Unmount panel
    mountedComponents.delete(panel);
    await unmount(panel);
    await flushUi();

    // Settle late read after unmount
    lateDeferred.resolve(makeSnapshotResponse({ content: 'Resolved after unmount' }));
    await flushUi();

    // Advance fake time: no timers spinning, no crashes
    await vi.advanceTimersByTimeAsync(15_000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(2);
  });

  it('10. document hidden suspends scheduling with visible status; visible resumes only unchanged origin with fresh 5000ms delay', async () => {
    invokeMock.mockResolvedValue(makeSnapshotResponse());

    mountTracked(RemoteLogPanel, {
      target,
      props: {
        activeHost: REAL_HOST,
        activeSession: REAL_SESSION,
      },
    });
    await flushUi();

    setInputValue(target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement, '/var/log/syslog');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();

    const autoBtn = target.querySelector('[data-testid="btn-auto-refresh-remote-log"]') as HTMLButtonElement;
    autoBtn.click();
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(1);

    // Suspend by hiding document
    setDocumentVisibility('hidden');
    await flushUi();

    // Mode tag indicates suspended
    const modeTag = target.querySelector('[data-testid="remote-log-mode-tag"]') as HTMLElement;
    expect(modeTag.textContent?.trim()).toBe('快照模式 · 自动刷新已挂起');

    // Visible status banner
    expect(target.querySelector('[data-testid="remote-log-auto-suspended"]')).not.toBeNull();

    // Advance 20s while hidden: ZERO new reads dispatched!
    await vi.advanceTimersByTimeAsync(20_000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(1);

    // Bring document back to visible
    setDocumentVisibility('visible');
    await flushUi();

    // Suspended banner is gone, tag back to active
    expect(target.querySelector('[data-testid="remote-log-auto-suspended"]')).toBeNull();
    expect(modeTag.textContent?.trim()).toBe('快照模式 · 自动刷新（5秒）');

    // Crucial: NO catch-up burst! Next read occurs only after a fresh 5000ms delay
    expect(invokeMock).toHaveBeenCalledTimes(1);

    await vi.advanceTimersByTimeAsync(4000);
    await flushUi(4, 0);
    expect(invokeMock).toHaveBeenCalledTimes(1);

    await vi.advanceTimersByTimeAsync(1000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(2);
  });

  it('11. user pause while hidden defeats automatic resume upon becoming visible', async () => {
    invokeMock.mockResolvedValue(makeSnapshotResponse());

    mountTracked(RemoteLogPanel, {
      target,
      props: {
        activeHost: REAL_HOST,
        activeSession: REAL_SESSION,
      },
    });
    await flushUi();

    setInputValue(target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement, '/var/log/syslog');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();

    const autoBtn = target.querySelector('[data-testid="btn-auto-refresh-remote-log"]') as HTMLButtonElement;
    autoBtn.click();
    await flushUi();

    setDocumentVisibility('hidden');
    await flushUi();
    expect(target.querySelector('[data-testid="remote-log-auto-suspended"]')).not.toBeNull();

    // User explicitly pauses while hidden
    autoBtn.click();
    await flushUi();
    expect(autoBtn.textContent?.trim()).toBe('自动刷新（5秒）');
    expect(target.querySelector('[data-testid="remote-log-auto-suspended"]')).toBeNull();

    // Document becomes visible
    setDocumentVisibility('visible');
    await flushUi();

    // Does NOT resume!
    expect(autoBtn.textContent?.trim()).toBe('自动刷新（5秒）');
    await vi.advanceTimersByTimeAsync(10_000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(1);
  });

  it('12. read failure or metadata mismatch stops auto refresh with concise feedback; successful empty snapshot continues auto mode', async () => {
    let callCount = 0;
    invokeMock.mockImplementation(() => {
      callCount++;
      if (callCount === 1) return Promise.resolve(makeSnapshotResponse());
      return Promise.reject(new Error('SFTP connection timed out'));
    });

    mountTracked(RemoteLogPanel, {
      target,
      props: {
        activeHost: REAL_HOST,
        activeSession: REAL_SESSION,
      },
    });
    await flushUi();

    setInputValue(target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement, '/var/log/syslog');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();

    const autoBtn = target.querySelector('[data-testid="btn-auto-refresh-remote-log"]') as HTMLButtonElement;
    autoBtn.click();
    await flushUi();

    // Tick at 5000ms triggers rejection
    await vi.advanceTimersByTimeAsync(5000);
    await flushUi();

    // Auto mode is stopped
    expect(autoBtn.textContent?.trim()).toBe('自动刷新（5秒）');
    const modeTag = target.querySelector('[data-testid="remote-log-mode-tag"]') as HTMLElement;
    expect(modeTag.textContent?.trim()).toBe('快照模式 · 手动刷新');

    // Concise failure feedback displayed
    const errorBanner = target.querySelector('[data-testid="remote-log-error"]') as HTMLElement;
    expect(errorBanner).not.toBeNull();
    expect(errorBanner.textContent).toContain('SFTP connection timed out（自动刷新已停止）');

    // Previous snapshot content remains visible in DOM
    expect(target.querySelector('[data-testid="remote-log-content"]')).not.toBeNull();

    // No retry loop! Advancing time does not make further calls
    await vi.advanceTimersByTimeAsync(15_000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(2);

    // Empty successful snapshot test: empty snapshot does NOT stop auto mode
    callCount = 0;
    invokeMock.mockImplementation(() => {
      callCount++;
      if (callCount === 1) return Promise.resolve(makeSnapshotResponse());
      return Promise.resolve(makeSnapshotResponse({ isEmpty: true, readBytes: 0, content: '' }));
    });

    // Re-enable auto mode via manual reload
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();
    autoBtn.click();
    await flushUi();

    // Tick at 5000ms returns empty snapshot
    await vi.advanceTimersByTimeAsync(5000);
    await flushUi();

    // Empty state is rendered
    expect(target.querySelector('[data-testid="remote-log-empty"]')).not.toBeNull();

    // Auto mode CONTINUES!
    expect(autoBtn.textContent?.trim()).toContain('暂停自动刷新');
    expect(modeTag.textContent?.trim()).toBe('快照模式 · 自动刷新（5秒）');

    // Metadata mismatch test:
    invokeMock.mockResolvedValueOnce(makeSnapshotResponse({ path: '/unrelated/path' }));
    await vi.advanceTimersByTimeAsync(5000);
    await flushUi();

    // Metadata mismatch stops auto mode
    expect(autoBtn.textContent?.trim()).toBe('自动刷新（5秒）');
    const mismatchBanner = target.querySelector('[data-testid="remote-log-error"]') as HTMLElement;
    expect(mismatchBanner.textContent).toContain('与当前请求不匹配，已拒绝渲染（自动刷新已停止）');
  });

  it('13. AI boundary: auto ticks emit zero staging or AI actions; user explicit staging pauses auto mode', async () => {
    invokeMock.mockResolvedValue(makeSnapshotResponse());
    const onStageLogContext = vi.fn();

    mountTracked(RemoteLogPanel, {
      target,
      props: {
        activeHost: REAL_HOST,
        activeSession: REAL_SESSION,
        onStageLogContext,
      },
    });
    await flushUi();

    setInputValue(target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement, '/var/log/syslog');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();

    const autoBtn = target.querySelector('[data-testid="btn-auto-refresh-remote-log"]') as HTMLButtonElement;
    autoBtn.click();
    await flushUi();

    // Run 3 consecutive auto-refresh ticks
    await vi.advanceTimersByTimeAsync(5000);
    await flushUi();
    await vi.advanceTimersByTimeAsync(5000);
    await flushUi();
    await vi.advanceTimersByTimeAsync(5000);
    await flushUi();

    expect(invokeMock).toHaveBeenCalledTimes(4); // 1 manual + 3 auto
    // Auto ticks must NEVER trigger staging or AI actions
    expect(onStageLogContext).not.toHaveBeenCalled();

    // Now user explicitly clicks "加入 AI 上下文"
    const stageBtn = target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement;
    expect(stageBtn).not.toBeNull();
    stageBtn.click();
    await flushUi();

    // Staging callback called exactly once with current snapshot metadata
    expect(onStageLogContext).toHaveBeenCalledTimes(1);
    expect(onStageLogContext).toHaveBeenCalledWith(
      expect.objectContaining({
        snapshotId: 'snap-12345',
        hostId: 'prod-srv-01',
        sessionId: 'sess-prod-99',
        generation: 3,
        path: '/var/log/syslog',
      })
    );

    // Auto mode is paused upon user staging
    expect(autoBtn.textContent?.trim()).toBe('自动刷新（5秒）');
    const modeTag = target.querySelector('[data-testid="remote-log-mode-tag"]') as HTMLElement;
    expect(modeTag.textContent?.trim()).toBe('快照模式 · 手动刷新');

    // Further time advance does not trigger any reads
    await vi.advanceTimersByTimeAsync(15_000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(4);
  });

  it('14. canonical path: raw input with whitespace and repeated/dot segments loads and auto-refreshes canonical path without premature stop', async () => {
    invokeMock.mockResolvedValue(makeSnapshotResponse());

    mountTracked(RemoteLogPanel, {
      target,
      props: {
        activeHost: REAL_HOST,
        activeSession: REAL_SESSION,
      },
    });
    await flushUi();

    // User types raw path with leading/trailing spaces and repeated slashes / dot segments
    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '  /var//log/./syslog  ');

    const loadBtn = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;
    loadBtn.click();
    await flushUi();

    // First manual read dispatched with canonical path '/var/log/syslog'
    expect(invokeMock).toHaveBeenCalledTimes(1);
    expect(invokeMock).toHaveBeenLastCalledWith('read_remote_log_tail', {
      req: {
        hostId: 'prod-srv-01',
        sessionId: 'sess-prod-99',
        generation: 3,
        path: '/var/log/syslog',
      },
    });

    // Input value in DOM is preserved and not rewritten
    expect(pathInput.value).toBe('  /var//log/./syslog  ');

    // Auto-refresh button is enabled
    const autoBtn = target.querySelector('[data-testid="btn-auto-refresh-remote-log"]') as HTMLButtonElement;
    expect(autoBtn.disabled).toBe(false);

    // Explicit opt-in click
    autoBtn.click();
    await flushUi();
    expect(autoBtn.textContent?.trim()).toContain('暂停自动刷新');

    const modeTag = target.querySelector('[data-testid="remote-log-mode-tag"]') as HTMLElement;
    expect(modeTag.textContent?.trim()).toBe('快照模式 · 自动刷新（5秒）');

    // Advance 5000ms: first auto tick fires
    await vi.advanceTimersByTimeAsync(5000);
    await flushUi();

    // Crucial AR02 check: Auto mode must NOT silently switch itself off on the first tick!
    expect(autoBtn.textContent?.trim()).toContain('暂停自动刷新');
    expect(modeTag.textContent?.trim()).toBe('快照模式 · 自动刷新（5秒）');

    // Auto tick dispatched with confirmed canonical path
    expect(invokeMock).toHaveBeenCalledTimes(2);
    expect(invokeMock).toHaveBeenLastCalledWith('read_remote_log_tail', {
      req: {
        hostId: 'prod-srv-01',
        sessionId: 'sess-prod-99',
        generation: 3,
        path: '/var/log/syslog',
      },
    });

    // User edits input to a different path
    setInputValue(pathInput, '/var/log/nginx.log');
    await flushUi();

    // Actual edit immediately stops auto mode and disables button until new successful load
    expect(autoBtn.textContent?.trim()).toBe('自动刷新（5秒）');
    expect(autoBtn.disabled).toBe(true);
    expect(modeTag.textContent?.trim()).toBe('快照模式 · 手动刷新');

    // Advance 10s: zero further reads dispatched
    await vi.advanceTimersByTimeAsync(10_000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(2);
  });

  it('15. pending auto read -> hidden -> visible -> pending beyond 5s -> settlement -> exactly one next read 5000ms later; pause defeats late restart', async () => {
    let callCount = 0;
    const slowPendingDeferred = createDeferred<RemoteLogTailResponse>('slow-pending-read');
    const lateAfterPauseDeferred = createDeferred<RemoteLogTailResponse>('late-pause-read');

    invokeMock.mockImplementation((_cmd: string, _args: any) => {
      callCount++;
      if (callCount === 1) return Promise.resolve(makeSnapshotResponse());
      if (callCount === 2) return slowPendingDeferred.promise;
      if (callCount === 3) return Promise.resolve(makeSnapshotResponse({ content: 'Post-settlement tick content' }));
      return lateAfterPauseDeferred.promise;
    });

    mountTracked(RemoteLogPanel, {
      target,
      props: {
        activeHost: REAL_HOST,
        activeSession: REAL_SESSION,
      },
    });
    await flushUi();

    // Step 1: Initial manual load
    setInputValue(target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement, '/var/log/syslog');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(1);

    // Step 2: Enable auto refresh
    const autoBtn = target.querySelector('[data-testid="btn-auto-refresh-remote-log"]') as HTMLButtonElement;
    autoBtn.click();
    await flushUi();

    // Step 3: Advance 5000ms to fire tick 1, initiating slowPendingDeferred
    await vi.advanceTimersByTimeAsync(5000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(2);

    // Step 4: Window becomes hidden while read is pending
    setDocumentVisibility('hidden');
    await flushUi();
    expect(target.querySelector('[data-testid="remote-log-auto-suspended"]')).not.toBeNull();
    const modeTag = target.querySelector('[data-testid="remote-log-mode-tag"]') as HTMLElement;
    expect(modeTag.textContent?.trim()).toBe('快照模式 · 自动刷新已挂起');

    // Step 5: Window becomes visible again while read remains pending
    setDocumentVisibility('visible');
    await flushUi();
    expect(target.querySelector('[data-testid="remote-log-auto-suspended"]')).toBeNull();
    expect(modeTag.textContent?.trim()).toBe('快照模式 · 自动刷新（5秒）');

    // Step 6: Advance fake time by 6000ms (more than 5s while visible, but earlier read is still pending)
    await vi.advanceTimersByTimeAsync(6000);
    await flushUi();
    // Coordination proof: ZERO parallel or premature reads dispatched while read is pending!
    expect(invokeMock).toHaveBeenCalledTimes(2);

    // Advance another 5000ms (total 11s pending while visible): still exactly 2 calls
    await vi.advanceTimersByTimeAsync(5000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(2);

    // Step 7: The pending physical read settles
    slowPendingDeferred.resolve(makeSnapshotResponse({ content: 'Slow read finished while visible' }));
    await flushUi();

    // No catch-up burst or duplicate call immediately on settlement
    expect(invokeMock).toHaveBeenCalledTimes(2);

    // Step 8: Advance 4000ms from settlement: still no tick
    await vi.advanceTimersByTimeAsync(4000);
    await flushUi(4, 0);
    expect(invokeMock).toHaveBeenCalledTimes(2);

    // Step 9: Advance remaining 1000ms (total 5000ms from settlement): exactly ONE next read dispatched!
    await vi.advanceTimersByTimeAsync(1000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(3);

    // Step 10: Tick 2 runs and dispatches call 4 (lateAfterPauseDeferred)
    // Advance 5000ms to trigger next read
    await vi.advanceTimersByTimeAsync(5000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(4);

    // User pauses while read 4 is pending
    autoBtn.click();
    await flushUi();
    expect(autoBtn.textContent?.trim()).toBe('自动刷新（5秒）');
    expect(modeTag.textContent?.trim()).toBe('快照模式 · 手动刷新');

    // Now read 4 settles late
    lateAfterPauseDeferred.resolve(makeSnapshotResponse({ content: 'Late after pause' }));
    await flushUi();

    // Advance 20,000ms: old completion must NEVER restart auto mode!
    await vi.advanceTimersByTimeAsync(20_000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(4);
  });

  it('16. generation-only change and mismatched session.hostId stop auto mode immediately', async () => {
    invokeMock.mockResolvedValue(makeSnapshotResponse());

    const harness = mountTracked(RemoteLogPanelHarness, {
      target,
      props: {
        initialHost: REAL_HOST,
        initialSession: REAL_SESSION,
      },
    });
    await flushUi();

    // Load and enable auto mode
    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/syslog');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();

    const autoBtn = target.querySelector('[data-testid="btn-auto-refresh-remote-log"]') as HTMLButtonElement;
    autoBtn.click();
    await flushUi();
    expect(autoBtn.textContent?.trim()).toContain('暂停自动刷新');

    // Case A: Generation-only transition (same host, same session, generation 3 -> 4)
    harness.setSession({ ...REAL_SESSION, generation: 4 });
    await flushUi();

    // Auto mode is immediately stopped
    expect(autoBtn.textContent?.trim()).toBe('自动刷新（5秒）');
    expect(autoBtn.disabled).toBe(true);
    const modeTag = target.querySelector('[data-testid="remote-log-mode-tag"]') as HTMLElement;
    expect(modeTag.textContent?.trim()).toBe('快照模式 · 手动刷新');

    // Advance 10s: zero further reads
    await vi.advanceTimersByTimeAsync(10_000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(1);

    // Case B: Re-load and re-enable with generation 4
    invokeMock.mockResolvedValueOnce(makeSnapshotResponse({ generation: 4 }));
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(2);

    autoBtn.click();
    await flushUi();
    expect(autoBtn.textContent?.trim()).toContain('暂停自动刷新');

    // Mismatched session.hostId transition: activeHost is 'prod-srv-01', but session reports hostId 'prod-srv-02'
    harness.setSession({ ...REAL_SESSION, generation: 4, hostId: 'prod-srv-02' });
    await flushUi();

    // Invalid binding immediately stops auto mode
    expect(autoBtn.textContent?.trim()).toBe('自动刷新（5秒）');
    expect(autoBtn.disabled).toBe(true);
    expect(modeTag.textContent?.trim()).toBe('快照模式 · 手动刷新');

    // Advance 10s: zero further reads
    await vi.advanceTimersByTimeAsync(10_000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(2);
  });

  it('17. context change while hidden defeats visibility resume', async () => {
    invokeMock.mockResolvedValue(makeSnapshotResponse());

    const harness = mountTracked(RemoteLogPanelHarness, {
      target,
      props: {
        initialHost: REAL_HOST,
        initialSession: REAL_SESSION,
      },
    });
    await flushUi();

    // Initial load and enable
    setInputValue(target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement, '/var/log/syslog');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();

    const autoBtn = target.querySelector('[data-testid="btn-auto-refresh-remote-log"]') as HTMLButtonElement;
    autoBtn.click();
    await flushUi();
    expect(autoBtn.textContent?.trim()).toContain('暂停自动刷新');

    // Window becomes hidden
    setDocumentVisibility('hidden');
    await flushUi();
    expect(target.querySelector('[data-testid="remote-log-auto-suspended"]')).not.toBeNull();

    // Context changes while hidden: session disconnects
    harness.setSession({ ...REAL_SESSION, status: 'disconnected' });
    await flushUi();

    // Window becomes visible again
    setDocumentVisibility('visible');
    await flushUi();

    // Visibility resume MUST BE DEFEATED!
    expect(autoBtn.textContent?.trim()).toBe('自动刷新（5秒）');
    expect(autoBtn.disabled).toBe(true);
    const modeTag = target.querySelector('[data-testid="remote-log-mode-tag"]') as HTMLElement;
    expect(modeTag.textContent?.trim()).toBe('快照模式 · 手动刷新');
    expect(target.querySelector('[data-testid="remote-log-auto-suspended"]')).toBeNull();

    // Advance 15s: zero further reads dispatched
    await vi.advanceTimersByTimeAsync(15_000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(1);
  });

  it('18. actual unmount/remount of same origin with old read pending: late completion ignored and new instance defaults OFF', async () => {
    let callCount = 0;
    const oldInstancePendingDeferred = createDeferred<RemoteLogTailResponse>('instance-1-pending');

    invokeMock.mockImplementation((_cmd: string, _args: any) => {
      callCount++;
      if (callCount === 1) return Promise.resolve(makeSnapshotResponse());
      if (callCount === 2) return oldInstancePendingDeferred.promise;
      if (callCount === 3) return Promise.resolve(makeSnapshotResponse({ content: 'Instance 2 manual load' }));
      return Promise.resolve(makeSnapshotResponse({ content: 'Instance 2 auto tick' }));
    });

    // Mount Instance 1
    const instance1 = mountTracked(RemoteLogPanel, {
      target,
      props: {
        activeHost: REAL_HOST,
        activeSession: REAL_SESSION,
      },
    });
    await flushUi();

    // Instance 1 manual load
    setInputValue(target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement, '/var/log/syslog');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(1);

    // Instance 1 enable auto refresh
    const autoBtn1 = target.querySelector('[data-testid="btn-auto-refresh-remote-log"]') as HTMLButtonElement;
    autoBtn1.click();
    await flushUi();

    // Tick 1 fires for Instance 1, initiating oldInstancePendingDeferred
    await vi.advanceTimersByTimeAsync(5000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(2);

    // Actual unmount of Instance 1 while old read is pending
    mountedComponents.delete(instance1);
    await unmount(instance1);
    await flushUi();

    // Mount Instance 2 with the exact same host and session origin
    const instance2 = mountTracked(RemoteLogPanel, {
      target,
      props: {
        activeHost: REAL_HOST,
        activeSession: REAL_SESSION,
      },
    });
    await flushUi();

    // Instance 2 MUST default to OFF
    const autoBtn2 = target.querySelector('[data-testid="btn-auto-refresh-remote-log"]') as HTMLButtonElement;
    expect(autoBtn2.disabled).toBe(true);
    expect(autoBtn2.textContent?.trim()).toBe('自动刷新（5秒）');
    const modeTag2 = target.querySelector('[data-testid="remote-log-mode-tag"]') as HTMLElement;
    expect(modeTag2.textContent?.trim()).toBe('快照模式 · 手动刷新');

    // Old pending read from Instance 1 now settles late
    oldInstancePendingDeferred.resolve(makeSnapshotResponse({ content: 'Old late completion from Instance 1' }));
    await flushUi();

    // Crucial: Instance 2 is completely unaffected by old completion!
    // No duplicate reads, auto mode remains OFF
    expect(invokeMock).toHaveBeenCalledTimes(2);
    expect(autoBtn2.disabled).toBe(true);
    expect(modeTag2.textContent?.trim()).toBe('快照模式 · 手动刷新');

    // Advance 15s: zero further reads
    await vi.advanceTimersByTimeAsync(15_000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(2);

    // Instance 2 can perform its own manual load and explicit enable
    const pathInput2 = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput2, '/var/log/syslog');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(3);

    expect(autoBtn2.disabled).toBe(false);
    autoBtn2.click();
    await flushUi();
    expect(autoBtn2.textContent?.trim()).toContain('暂停自动刷新');

    // Advance 5000ms: Instance 2 schedules its own tick
    await vi.advanceTimersByTimeAsync(5000);
    await flushUi();
    expect(invokeMock).toHaveBeenCalledTimes(4);
  });

  it('19. isolation regression: ambient property capture/set/restore helpers preserve and restore exact descriptors or absence across repeated visibility transitions with Tauri already captured', () => {
    // 1. Initial baseline: verify Tauri internals is already captured by beforeEach
    expect(capturedPropertyRecords.some((r) => r.target === window && r.property === '__TAURI_INTERNALS__')).toBe(true);

    // Record original presence / descriptors of document visibility properties
    const originalVisibilityDesc = Object.getOwnPropertyDescriptor(document, 'visibilityState');
    const originalHiddenDesc = Object.getOwnPropertyDescriptor(document, 'hidden');
    const hadOwnVisibility = Object.prototype.hasOwnProperty.call(document, 'visibilityState');
    const hadOwnHidden = Object.prototype.hasOwnProperty.call(document, 'hidden');

    // 2. Multiple hidden/visible changes with Tauri already captured
    setDocumentVisibility('hidden');
    expect(document.visibilityState).toBe('hidden');
    expect(document.hidden).toBe(true);
    expect(Object.prototype.hasOwnProperty.call(document, 'visibilityState')).toBe(true);
    expect(Object.prototype.hasOwnProperty.call(document, 'hidden')).toBe(true);

    setDocumentVisibility('visible');
    expect(document.visibilityState).toBe('visible');
    expect(document.hidden).toBe(false);

    setDocumentVisibility('hidden');
    expect(document.visibilityState).toBe('hidden');
    expect(document.hidden).toBe(true);

    // Verify properties were captured exactly once without replacing saved baseline
    const visibilityRecords = capturedPropertyRecords.filter((r) => r.target === document && r.property === 'visibilityState');
    const hiddenRecords = capturedPropertyRecords.filter((r) => r.target === document && r.property === 'hidden');
    expect(visibilityRecords.length).toBe(1);
    expect(hiddenRecords.length).toBe(1);
    expect(visibilityRecords[0]!.hadOwnProperty).toBe(hadOwnVisibility);
    expect(visibilityRecords[0]!.descriptor).toEqual(originalVisibilityDesc);
    expect(hiddenRecords[0]!.hadOwnProperty).toBe(hadOwnHidden);
    expect(hiddenRecords[0]!.descriptor).toEqual(originalHiddenDesc);

    // 3. Actual restore
    restoreAllCapturedProperties();

    // Verify capture queue is fully unwound
    expect(capturedPropertyRecords.length).toBe(0);

    // 4. Exact original descriptor/absence restored for all affected properties
    expect(Object.prototype.hasOwnProperty.call(document, 'visibilityState')).toBe(hadOwnVisibility);
    expect(Object.prototype.hasOwnProperty.call(document, 'hidden')).toBe(hadOwnHidden);
    expect(Object.getOwnPropertyDescriptor(document, 'visibilityState')).toEqual(originalVisibilityDesc);
    expect(Object.getOwnPropertyDescriptor(document, 'hidden')).toEqual(originalHiddenDesc);

    // Document getters revert to prototype defaults (visible / not hidden)
    expect(document.visibilityState).toBe('visible');
    expect(document.hidden).toBe(false);

    // Window Tauri internals restored to original absence / descriptor
    expect(Object.prototype.hasOwnProperty.call(window, '__TAURI_INTERNALS__')).toBe(false);
    expect(Object.getOwnPropertyDescriptor(window, '__TAURI_INTERNALS__')).toBeUndefined();
  });
});
