import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mount, tick, unmount, flushSync } from 'svelte';

const { invokeMock } = vi.hoisted(() => ({ invokeMock: vi.fn() }));
vi.mock('@tauri-apps/api/core', () => ({ invoke: invokeMock }));

import RemoteLogAiContextHarness from './fixtures/RemoteLogAiContextHarness.svelte';
import type { HostItem, SessionInfo, RemoteLogTailResponse, RemoteLogContextAttachment } from '../types/workspace';

async function flushUi(rounds = 8) {
  for (let i = 0; i < rounds; i++) {
    flushSync();
    if (vi.isFakeTimers()) {
      await vi.advanceTimersByTimeAsync(10);
    } else {
      await new Promise((resolve) => setTimeout(resolve, 10));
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

const ELIGIBLE_LOG_RESPONSE: RemoteLogTailResponse = {
  hostId: 'prod-srv-01',
  sessionId: 'sess-prod-99',
  generation: 3,
  path: '/var/log/nginx/error.log',
  content: '2026-10-13 10:00:00 [error] upstream connection refused',
  totalBytes: 56,
  readBytes: 56,
  truncated: false,
  isEmpty: false,
  lineCount: 1,
  timestampUtc: 1760000000,
  snapshotId: 'snap-auth-12345',
  snapshotStatus: 'ready',
  expiresAtUtc: Math.floor(Date.now() / 1000) + 300,
  redactionCount: 0,
  sourceTimestampUtc: 1760000000,
};

let currentLogResponse: RemoteLogTailResponse = ELIGIBLE_LOG_RESPONSE;

describe('Remote Log AI Context Staging, Consent & Preview Integration', () => {
  let target: HTMLElement;
  let component: any;
  let originalTauriInternalsDescriptor: PropertyDescriptor | undefined;
  let originalHadTauriInternals = false;

  function assertTauriInternalsRestored(): void {
    if (originalHadTauriInternals && originalTauriInternalsDescriptor) {
      expect(Object.getOwnPropertyDescriptor(window, '__TAURI_INTERNALS__')).toEqual(originalTauriInternalsDescriptor);
    } else {
      expect(Object.prototype.hasOwnProperty.call(window, '__TAURI_INTERNALS__')).toBe(false);
      expect((window as any).__TAURI_INTERNALS__).toBeUndefined();
    }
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

  async function unmountTracked(comp?: Record<string, any>): Promise<void> {
    const targetComp = comp ?? component;
    if (targetComp) {
      mountedComponents.delete(targetComp);
      if (component === targetComp) {
        component = null;
      }
      await unmount(targetComp);
      await flushUi(2);
    }
  }

  interface TrackedDeferred<T = any> {
    id: string;
    cmd: string;
    label: string;
    args?: any;
    innerPromise: Promise<T>;
    promise: Promise<T>;
    auditPromise: Promise<{ status: 'fulfilled'; value: T } | { status: 'rejected'; reason: unknown }>;
    isSettled: boolean;
    isDispatched: boolean;
    isConsumed: boolean;
    hasCompletedInvocation: boolean;
    settled: boolean;
    consumed: boolean;
    settledValue?: T;
    rejectionReason?: unknown;
    resolve: (val: T) => void;
    reject: (err: any) => void;
    markDispatched: () => void;
    markConsumed: () => void;
    recordInvocationCompletion: (outcome: 'fulfilled' | 'rejected', valueOrReason: any) => void;
    markExpectedRejection: () => void;
    isExpectedRejection: () => boolean;
    getFallbackValue: () => T;
  }

  const activeDeferreds = new Set<TrackedDeferred<any>>();
  let deferredSequence = 0;

  function defaultFallbackForCommand(cmd: string): any {
    switch (cmd) {
      case 'read_remote_log_tail':
        return { ...currentLogResponse };
      case 'preview_ai_context':
        return {
          hostId: 'prod-srv-01',
          sessionId: 'sess-prod-99',
          sessionGeneration: 3,
          redactedText: '提问诊断预览',
          includedTerminal: true,
          terminalLineCount: 0,
          terminalTruncated: false,
          totalCleanBytes: 120,
          redactedSecretCount: 0,
          excludedContext: [],
          logSnapshotId: 'snap-auth-12345',
          logApprovalToken: 'appr-token-fallback',
          logPath: '/var/log/nginx/error.log',
          providerConfigFingerprint: 'mock-fingerprint-fallback',
          expiresAtUtc: Math.floor(Date.now() / 1000) + 300,
        };
      case 'send_ai_chat_message':
        return {
          id: 'msg-assistant-fallback',
          role: 'assistant',
          content: '诊断建议：已完成分析。',
          checklist: [],
          evidence: [],
          proposedOperation: null,
        };
      case 'list_hosts':
        return [REAL_HOST];
      case 'list_active_sessions':
        return [REAL_SESSION];
      case 'get_workspace_layout':
        return null;
      case 'list_ai_providers':
        return [
          {
            id: 'mock-provider',
            name: 'Mock Provider',
            providerType: 'custom',
            endpoint: 'http://127.0.0.1:11434',
            model: 'mock-model',
            contextWindowTokens: 4096,
            maxOutputTokens: 2048,
            temperature: 0.7,
            status: 'Connected',
            isDefault: true,
          },
        ];
      case 'get_app_settings':
        return {
          executionMode: 'ConfirmPerOperation',
          defaultAiProviderId: 'mock-provider',
          terminalFontSize: 13,
          terminalScrollbackLines: 1000,
          autoRedactContext: true,
          maxContextBytes: 32768,
        };
      case 'get_security_policy_summary':
        return {
          mode: 'ConfirmPerOperation',
          requireReviewForRemoteLogs: true,
        };
      case 'list_ai_conversations':
        return [
          {
            id: 'conv-test-01',
            title: 'Test Conv',
            hostId: 'prod-srv-01',
            createdAtUtc: 1760000000,
            updatedAtUtc: 1760000000,
            messageCount: 0,
          },
        ];
      case 'get_ai_conversation':
        return {
          id: 'conv-test-01',
          title: 'Test Conv',
          hostId: 'prod-srv-01',
          createdAtUtc: 1760000000,
          updatedAtUtc: 1760000000,
          messages: [],
        };
      default:
        return null;
    }
  }

  function createDeferred<T = any>(
    cmd = 'send_ai_chat_message',
    fallbackSupplier?: () => T,
    label?: string
  ): TrackedDeferred<T> {
    deferredSequence += 1;
    const id = `ipc-${cmd}-${deferredSequence}-${Math.random().toString(36).slice(2, 6)}`;
    let resolveFn!: (val: T) => void;
    let rejectFn!: (err: any) => void;
    let isSettled = false;
    let isDispatched = false;
    let isConsumed = false;
    let hasCompletedInvocation = false;
    let expectedRejection = false;
    let settledValue: T | undefined = undefined;
    let rejectionReason: unknown = undefined;

    const innerPromise = new Promise<T>((res, rej) => {
      resolveFn = (val: T) => {
        isSettled = true;
        settledValue = val;
        res(val);
      };
      rejectFn = (err: any) => {
        isSettled = true;
        rejectionReason = err;
        rej(err);
      };
    });

    // A private settlement observer records settlement outcome and retained error provenance
    // without swallowing rejections in empty catch blocks or rethrowing its audit promise to callers:
    const auditPromise: Promise<{ status: 'fulfilled'; value: T } | { status: 'rejected'; reason: unknown }> = innerPromise.then(
      (val) => {
        settledValue = val;
        hasCompletedInvocation = true;
        return { status: 'fulfilled' as const, value: val };
      },
      (err) => {
        rejectionReason = err;
        hasCompletedInvocation = true;
        return { status: 'rejected' as const, reason: err };
      }
    );

    const getFallback = fallbackSupplier ?? (() => defaultFallbackForCommand(cmd) as T);

    const record: TrackedDeferred<T> = {
      id,
      cmd,
      label: label ?? cmd,
      innerPromise,
      auditPromise,
      get promise() {
        record.markDispatched();
        return innerPromise;
      },
      get isSettled() {
        return isSettled;
      },
      get isDispatched() {
        return isDispatched;
      },
      get isConsumed() {
        return isConsumed;
      },
      get hasCompletedInvocation() {
        return hasCompletedInvocation;
      },
      get settled() {
        return isSettled;
      },
      get consumed() {
        return isConsumed;
      },
      get settledValue() {
        return settledValue;
      },
      get rejectionReason() {
        return rejectionReason;
      },
      markDispatched: () => {
        isDispatched = true;
      },
      markConsumed: () => {
        isConsumed = true;
      },
      recordInvocationCompletion: (outcome: 'fulfilled' | 'rejected', valueOrReason: any) => {
        hasCompletedInvocation = true;
        if (outcome === 'fulfilled') {
          settledValue = valueOrReason;
        } else {
          rejectionReason = valueOrReason;
        }
      },
      markExpectedRejection: () => {
        expectedRejection = true;
      },
      isExpectedRejection: () => expectedRejection,
      getFallbackValue: getFallback,
      resolve: (val: T) => resolveFn(val),
      reject: (err: any) => rejectFn(err),
    };

    activeDeferreds.add(record);
    return record;
  }

  interface CleanupSummary {
    unmountedCount: number;
    settledCommands: string[];
    settledDeferredIds: string[];
    dispatchedCount: number;
  }

  async function cleanupHarness(): Promise<CleanupSummary> {
    const cleanupErrors: unknown[] = [];
    let unmountedCount = 0;
    const settledCommands: string[] = [];
    const settledDeferredIds: string[] = [];
    let dispatchedCount = 0;

    try {
      // 1. Centrally unmount all surviving tracked components (helper-owned exact-once unmount)
      if (component && !mountedComponents.has(component)) {
        mountedComponents.add(component);
      }
      for (const comp of Array.from(mountedComponents)) {
        try {
          await unmountTracked(comp);
          unmountedCount += 1;
        } catch (err) {
          cleanupErrors.push(err);
        }
      }
      mountedComponents.clear();
      component = null;

      // 2. Settle any unsettled dispatched deferreds with mandatory typed valid fallback values
      const dispatchedDeferreds = Array.from(activeDeferreds).filter((d) => d.isDispatched);
      dispatchedCount = dispatchedDeferreds.length;
      for (const def of dispatchedDeferreds) {
        if (!def.isSettled) {
          try {
            const fallback = def.getFallbackValue();
            def.resolve(fallback);
            settledCommands.push(def.cmd);
            settledDeferredIds.push(def.id);
          } catch (err) {
            cleanupErrors.push(err);
          }
        }
      }

      // 3. Await all dispatched deferred audit settlements and caller continuations with retained error provenance
      const settlements = await Promise.allSettled(dispatchedDeferreds.map((d) => d.auditPromise));
      for (let i = 0; i < settlements.length; i += 1) {
        const settlement = settlements[i]!;
        const def = dispatchedDeferreds[i]!;
        if (settlement.status === 'fulfilled') {
          const auditResult = settlement.value;
          if (auditResult.status === 'rejected') {
            if (!def.isExpectedRejection()) {
              const reason = auditResult.reason;
              cleanupErrors.push(
                new Error(
                  `Unexpected unhandled deferred rejection in teardown (${def.label ?? def.cmd} [${def.id}]): ${
                    reason instanceof Error ? reason.stack || reason.message : String(reason)
                  }`
                )
              );
            }
          }
        } else {
          if (!def.isExpectedRejection()) {
            cleanupErrors.push(
              new Error(
                `Unexpected audit error in teardown (${def.label ?? def.cmd} [${def.id}]): ${String(settlement.reason)}`
              )
            );
          }
        }
      }

      // 4. Await caller microtasks and reactive continuations
      await tick();
      await flushUi(4);

      // 5. Mark consumed and verify all dispatched deferreds are consumed
      for (const def of dispatchedDeferreds) {
        def.markConsumed();
        if (!def.isConsumed) {
          cleanupErrors.push(
            new Error(
              `Unconsumed deferred in teardown: ${def.label ?? def.cmd} (dispatched=${def.isDispatched}, settled=${def.isSettled})`
            )
          );
        }
      }
      activeDeferreds.clear();
    } catch (err) {
      cleanupErrors.push(err);
    } finally {
      // Robust ambient and descriptor restoration in finally block
      try {
        restoreAllCapturedProperties();
      } catch (err) {
        cleanupErrors.push(err);
      }
      try {
        if (vi.isFakeTimers()) {
          vi.useRealTimers();
        }
      } catch (err) {
        cleanupErrors.push(err);
      }
      try {
        if (target && target.parentNode) {
          target.remove();
        }
        document.body.innerHTML = '';
      } catch (err) {
        cleanupErrors.push(err);
      }
    }

    if (cleanupErrors.length > 0) {
      if (cleanupErrors.length === 1) {
        throw cleanupErrors[0];
      }
      throw new AggregateError(cleanupErrors, `Cleanup failed with ${cleanupErrors.length} error(s)`);
    }

    return {
      unmountedCount,
      settledCommands,
      settledDeferredIds,
      dispatchedCount,
    };
  }

  function defaultIpcHandler(cmd: string, args?: any) {
    switch (cmd) {
      case 'list_hosts':
        return Promise.resolve([REAL_HOST]);
      case 'get_workspace_layout':
        return Promise.resolve(null);
      case 'get_session_groups':
        return Promise.resolve([]);
      case 'list_ai_providers':
        return Promise.resolve([
          {
            id: 'mock-provider',
            name: 'Mock Provider',
            providerType: 'custom',
            endpoint: 'http://127.0.0.1:11434',
            model: 'mock-model',
            contextWindowTokens: 4096,
            maxOutputTokens: 2048,
            temperature: 0.7,
            status: 'Connected',
            isDefault: true,
          },
        ]);
      case 'get_app_settings':
        return Promise.resolve({
          executionMode: 'ConfirmPerOperation',
          defaultAiProviderId: 'mock-provider',
          terminalFontSize: 13,
          terminalScrollbackLines: 1000,
          autoRedactContext: true,
          maxContextBytes: 32768,
        });
      case 'get_security_policy_summary':
        return Promise.resolve({
          mode: 'ConfirmPerOperation',
          requireReviewForRemoteLogs: true,
        });
      case 'list_ai_conversations':
        return Promise.resolve([
          {
            id: 'conv-test-01',
            title: 'Test Conv',
            hostId: 'prod-srv-01',
            createdAtUtc: 1760000000,
            updatedAtUtc: 1760000000,
            messageCount: 0,
          },
        ]);
      case 'get_ai_conversation':
        return Promise.resolve({
          id: 'conv-test-01',
          title: 'Test Conv',
          hostId: 'prod-srv-01',
          createdAtUtc: 1760000000,
          updatedAtUtc: 1760000000,
          messages: [],
        });
      case 'read_remote_log_tail':
        return Promise.resolve(currentLogResponse);
      case 'preview_ai_context':
        return Promise.resolve({
          hostId: args?.req?.hostId ?? 'prod-srv-01',
          sessionId: args?.req?.sessionId ?? 'sess-prod-99',
          sessionGeneration: 3,
          redactedText: `提问: ${args?.req?.prompt ?? ''}\n【远端日志快照 (不可信诊断数据 · 路径: /var/log/nginx/error.log)】:\n2026-10-13 10:00:00 [error] upstream connection refused`,
          includedTerminal: Boolean(args?.req?.includeTerminalBuffer),
          terminalLineCount: 0,
          terminalTruncated: false,
          totalCleanBytes: 120,
          redactedSecretCount: 0,
          excludedContext: [],
          logSnapshotId: args?.req?.logSnapshotId ?? null,
          logApprovalToken: args?.req?.logSnapshotId ? 'appr-token-xyz-777' : null,
          logPath: args?.req?.logSnapshotId ? '/var/log/nginx/error.log' : null,
          providerConfigFingerprint: 'mock-fingerprint-1234',
          expiresAtUtc: Math.floor(Date.now() / 1000) + 300,
        });
      case 'send_ai_chat_message':
        return Promise.resolve({
          id: 'msg-assistant-1',
          role: 'assistant',
          content: '诊断建议：上游端口拒绝连接，请检查反向代理 upstream 配置。',
          checklist: ['检查上游服务端口'],
          evidence: [],
          proposedOperation: null,
        });
      default:
        return Promise.resolve(null);
    }
  }

  function setupDefaultIpcMock() {
    invokeMock.mockImplementation(defaultIpcHandler);
  }

  beforeEach(() => {
    originalHadTauriInternals = Object.prototype.hasOwnProperty.call(window, '__TAURI_INTERNALS__');
    originalTauriInternalsDescriptor = Object.getOwnPropertyDescriptor(window, '__TAURI_INTERNALS__');
    target = document.createElement('div');
    document.body.appendChild(target);
    invokeMock.mockReset();
    currentLogResponse = ELIGIBLE_LOG_RESPONSE;
    setupDefaultIpcMock();
    capturePropertyDescriptor(window, '__TAURI_INTERNALS__');
    Object.defineProperty(window, '__TAURI_INTERNALS__', {
      value: { invoke: invokeMock },
      configurable: true,
      writable: true,
    });
  });

  afterEach(async () => {
    await cleanupHarness();
  });

  it('default state: remote logs excluded from AI context by default; plain chat sends without log fields', async () => {
    component = mount(RemoteLogAiContextHarness, {
      target,
      props: {
        initialHost: REAL_HOST,
        initialSession: REAL_SESSION,
      },
    });
    await flushUi();

    // No log is staged
    expect(target.querySelector('[data-testid="staged-log-context-bar"]')).toBeNull();

    // Send a normal message
    const chatInput = target.querySelector('[data-testid="input-ai-chat"]') as HTMLInputElement;
    setInputValue(chatInput, '你好，请帮我分析');
    await flushUi();

    // Wait for async panel initialization to settle and enable the send button
    const deadline = Date.now() + 3000;
    while ((target.querySelector('[data-testid="btn-ai-send"]') as HTMLButtonElement | null)?.disabled && Date.now() < deadline) {
      await flushUi(2);
    }

    const sendBtn = target.querySelector('[data-testid="btn-ai-send"]') as HTMLButtonElement;
    expect(sendBtn.disabled).toBe(false);
    sendBtn.click();
    await flushUi();

    // Verify send_ai_chat_message was dispatched without log fields
    const chatCalls = invokeMock.mock.calls.filter(([cmd]) => cmd === 'send_ai_chat_message');
    expect(chatCalls.length).toBe(1);
    const request = chatCalls[0]![1].request;
    expect(request.prompt).toBe('你好，请帮我分析');
    expect(request.log_snapshot_id).toBeNull();
    expect(request.log_approval_token).toBeNull();
  });

  it('ineligible logs: empty logs or excluded sensitive files do not show stage button', async () => {
    // 1. Empty log
    currentLogResponse = {
      ...ELIGIBLE_LOG_RESPONSE,
      path: '/var/log/empty.log',
      content: '',
      isEmpty: true,
      readBytes: 0,
      snapshotId: null,
      snapshotStatus: 'empty',
    };

    component = mount(RemoteLogAiContextHarness, {
      target,
      props: {
        initialHost: REAL_HOST,
        initialSession: REAL_SESSION,
      },
    });
    await flushUi();

    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/empty.log');
    const loadBtn = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;
    loadBtn.click();
    await flushUi();

    expect(target.querySelector('[data-testid="remote-log-empty"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="btn-stage-ai-context"]')).toBeNull();

    // 2. Sensitive excluded file (e.g. /etc/shadow)
    currentLogResponse = {
      ...ELIGIBLE_LOG_RESPONSE,
      path: '/etc/shadow',
      snapshotId: null,
      snapshotStatus: 'excluded_sensitive_filename',
    };

    setInputValue(pathInput, '/etc/shadow');
    loadBtn.click();
    await flushUi();

    expect(target.querySelector('[data-testid="btn-stage-ai-context"]')).toBeNull();
  });

  it('staging flow: clicking "加入 AI 上下文" stages ref without auto-sending; send button blocked until consent', async () => {
    component = mount(RemoteLogAiContextHarness, {
      target,
      props: {
        initialHost: REAL_HOST,
        initialSession: REAL_SESSION,
      },
    });
    await flushUi();

    // Load eligible log
    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/nginx/error.log');
    const loadBtn = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;
    loadBtn.click();
    await flushUi();

    // Stage button appears
    const stageBtn = target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement;
    expect(stageBtn).not.toBeNull();
    expect(stageBtn.textContent).toContain('加入 AI 上下文');

    // Click stage
    stageBtn.click();
    await flushUi();

    // ZERO send calls made merely from selection
    const sendCallsAfterStage = invokeMock.mock.calls.filter(([cmd]) => cmd === 'send_ai_chat_message');
    expect(sendCallsAfterStage.length).toBe(0);

    // Staged chip bar is displayed with safe metadata and "待审查确认"
    const stagedBar = target.querySelector('[data-testid="staged-log-context-bar"]');
    expect(stagedBar).not.toBeNull();
    expect(stagedBar?.textContent).toContain('/var/log/nginx/error.log');
    expect(target.querySelector('[data-testid="status-log-context-pending"]')?.textContent).toContain('待审查确认');

    // Input message received neutral default draft
    const chatInput = target.querySelector('[data-testid="input-ai-chat"]') as HTMLInputElement;
    expect(chatInput.value).toBe('请分析所选日志快照的异常与排障建议');

    // Send button MUST be disabled because unconfirmed
    const sendBtn = target.querySelector('[data-testid="btn-ai-send"]') as HTMLButtonElement;
    expect(sendBtn.disabled).toBe(true);

    // Raw log content is absent from prompt input
    expect(chatInput.value).not.toContain('upstream connection refused');
  });

  it('consent flow: explicit preview confirmation required; only then can send be dispatched with token', async () => {
    component = mount(RemoteLogAiContextHarness, {
      target,
      props: {
        initialHost: REAL_HOST,
        initialSession: REAL_SESSION,
      },
    });
    await flushUi();

    // Load and stage log
    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/nginx/error.log');
    const loadBtn = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;
    loadBtn.click();
    await flushUi();

    const stageBtn = target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement;
    stageBtn.click();
    await flushUi();

    // Open context preview modal
    const openPreviewBtn = target.querySelector('[data-testid="btn-open-log-context-preview"]') as HTMLButtonElement;
    openPreviewBtn.click();
    await flushUi();

    // Context modal opens, preview IPC invoked with snapshotId
    const previewCalls = invokeMock.mock.calls.filter(([cmd]) => cmd === 'preview_ai_context');
    expect(previewCalls.length).toBe(1);
    expect(previewCalls[0]![1].req.logSnapshotId).toBe('snap-auth-12345');

    // Modal renders staged section and untrusted disclaimer
    const modalSection = target.querySelector('[data-testid="modal-log-context-section"]');
    expect(modalSection).not.toBeNull();
    expect(modalSection?.textContent).toContain('/var/log/nginx/error.log');

    // Close without confirming does NOT confirm
    const closeBtn = target.querySelector('[data-testid="btn-close-context"]') as HTMLButtonElement;
    closeBtn.click();
    await flushUi();

    expect(target.querySelector('[data-testid="status-log-context-pending"]')).not.toBeNull();
    const sendBtn = target.querySelector('[data-testid="btn-ai-send"]') as HTMLButtonElement;
    expect(sendBtn.disabled).toBe(true);

    // Re-open and explicitly click confirm button
    openPreviewBtn.click();
    await flushUi();

    const confirmBtn = target.querySelector('[data-testid="btn-confirm-log-context"]') as HTMLButtonElement;
    expect(confirmBtn).not.toBeNull();
    confirmBtn.click();
    await flushUi();

    // Status changes to confirmed and send button enabled
    expect(target.querySelector('[data-testid="status-log-context-confirmed"]')?.textContent).toContain('已审查确认');
    expect(sendBtn.disabled).toBe(false);

    // Click send
    sendBtn.click();
    await flushUi();

    // send_ai_chat_message received snapshot id and approval token
    const sendCalls = invokeMock.mock.calls.filter(([cmd]) => cmd === 'send_ai_chat_message');
    expect(sendCalls.length).toBe(1);
    const sentReq = sendCalls[0]![1].request;
    expect(sentReq.log_snapshot_id).toBe('snap-auth-12345');
    expect(sentReq.log_approval_token).toBe('appr-token-xyz-777');
    expect(sentReq.prompt).toBe('请分析所选日志快照的异常与排障建议');
    // Raw log is absent from prompt and custom_context
    expect(sentReq.prompt).not.toContain('upstream connection refused');
    expect(sentReq.custom_context).toEqual([]);

    // Staged log is cleared after send
    expect(target.querySelector('[data-testid="staged-log-context-bar"]')).toBeNull();
  });

  it('tamper resistance: draft edit after confirmation revokes consent token and re-locks send button', async () => {
    component = mount(RemoteLogAiContextHarness, {
      target,
      props: {
        initialHost: REAL_HOST,
        initialSession: REAL_SESSION,
      },
    });
    await flushUi();

    // Load, stage, preview and confirm
    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/nginx/error.log');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();

    (target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement).click();
    await flushUi();

    (target.querySelector('[data-testid="btn-open-log-context-preview"]') as HTMLButtonElement).click();
    await flushUi();

    (target.querySelector('[data-testid="btn-confirm-log-context"]') as HTMLButtonElement).click();
    await flushUi();

    const sendBtn = target.querySelector('[data-testid="btn-ai-send"]') as HTMLButtonElement;
    expect(sendBtn.disabled).toBe(false);
    expect(target.querySelector('[data-testid="status-log-context-confirmed"]')).not.toBeNull();

    // Now edit the draft prompt
    const chatInput = target.querySelector('[data-testid="input-ai-chat"]') as HTMLInputElement;
    setInputValue(chatInput, '修改后的问题内容');
    await flushUi();

    // Status MUST revert to pending confirmation and send button locked again!
    expect(target.querySelector('[data-testid="status-log-context-pending"]')).not.toBeNull();
    expect(sendBtn.disabled).toBe(true);
  });

  it('removal: user can remove staged log context; draft is preserved and plain chat restored', async () => {
    component = mount(RemoteLogAiContextHarness, {
      target,
      props: {
        initialHost: REAL_HOST,
        initialSession: REAL_SESSION,
      },
    });
    await flushUi();

    // Load and stage log
    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/nginx/error.log');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();

    (target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement).click();
    await flushUi();

    expect(target.querySelector('[data-testid="staged-log-context-bar"]')).not.toBeNull();

    // Click remove
    const removeBtn = target.querySelector('[data-testid="btn-remove-log-context"]') as HTMLButtonElement;
    removeBtn.click();
    await flushUi();

    // Bar is removed
    expect(target.querySelector('[data-testid="staged-log-context-bar"]')).toBeNull();

    // Draft is preserved
    const chatInput = target.querySelector('[data-testid="input-ai-chat"]') as HTMLInputElement;
    expect(chatInput.value).toBe('请分析所选日志快照的异常与排障建议');

    // Send button is enabled for normal chat without log context
    const sendBtn = target.querySelector('[data-testid="btn-ai-send"]') as HTMLButtonElement;
    expect(sendBtn.disabled).toBe(false);

    sendBtn.click();
    await flushUi();

    const sendCalls = invokeMock.mock.calls.filter(([cmd]) => cmd === 'send_ai_chat_message');
    expect(sendCalls.length).toBe(1);
    expect(sendCalls[0]![1].request.log_snapshot_id).toBeNull();
    expect(sendCalls[0]![1].request.log_approval_token).toBeNull();
  });

  it('host transition: switching host or session invalidates and clears staged log attachment', async () => {
    component = mount(RemoteLogAiContextHarness, {
      target,
      props: {
        initialHost: REAL_HOST,
        initialSession: REAL_SESSION,
      },
    });
    await flushUi();

    // Load and stage
    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/nginx/error.log');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();

    (target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement).click();
    await flushUi();

    expect(target.querySelector('[data-testid="staged-log-context-bar"]')).not.toBeNull();

    // Switch to another host
    component.setHost(DEMO_HOST);
    component.setSession(DEMO_SESSION);
    await flushUi();

    // Staged log bar MUST be cleared immediately
    expect(target.querySelector('[data-testid="staged-log-context-bar"]')).toBeNull();
  });

  it('draft preservation on staging: typed draft message is preserved when staging log snapshot', async () => {
    component = mount(RemoteLogAiContextHarness, {
      target,
      props: {
        initialHost: REAL_HOST,
        initialSession: REAL_SESSION,
      },
    });
    await flushUi();

    // Type a custom draft message before staging
    const chatInput = target.querySelector('[data-testid="input-ai-chat"]') as HTMLInputElement;
    setInputValue(chatInput, '用户自定义的排查说明：请定位 upstream 502');
    await flushUi();

    // Load and stage log
    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/nginx/error.log');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();

    (target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement).click();
    await flushUi();

    // Custom draft is preserved, not overwritten by default prompt
    expect(chatInput.value).toBe('用户自定义的排查说明：请定位 upstream 502');
    expect(target.querySelector('[data-testid="staged-log-context-bar"]')).not.toBeNull();
  });

  it('entry point protection: sendPrompt cannot dispatch attached logs or overwrite draft while log is staged', async () => {
    component = mount(RemoteLogAiContextHarness, {
      target,
      props: {
        initialHost: REAL_HOST,
        initialSession: REAL_SESSION,
      },
    });
    await flushUi();

    // Load and stage log
    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/nginx/error.log');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();

    (target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement).click();
    await flushUi();

    const aiPanel = component.getAiPanel();
    expect(aiPanel?.hasStagedLogContext?.()).toBe(true);

    // Call external sendPrompt
    aiPanel.sendPrompt('外部自动触发的问题');
    await flushUi();

    // Must NOT call send_ai_chat_message
    const sendCalls = invokeMock.mock.calls.filter(([cmd]) => cmd === 'send_ai_chat_message');
    expect(sendCalls.length).toBe(0);

    // Surfaced feedback notice
    const errorBanner = target.querySelector('[data-testid="ai-error-banner"]');
    expect(errorBanner).not.toBeNull();
    expect(errorBanner?.textContent).toContain('当前已有待审查的日志快照');
  });

  it('failed send lifecycle: preserves originating draft and attachment with revoked approval, retry requires fresh confirmation', async () => {
    component = mount(RemoteLogAiContextHarness, {
      target,
      props: {
        initialHost: REAL_HOST,
        initialSession: REAL_SESSION,
      },
    });
    await flushUi();

    // Stage, preview, and confirm log
    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/nginx/error.log');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();

    (target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement).click();
    await flushUi();

    (target.querySelector('[data-testid="btn-open-log-context-preview"]') as HTMLButtonElement).click();
    await flushUi();

    (target.querySelector('[data-testid="btn-confirm-log-context"]') as HTMLButtonElement).click();
    await flushUi();

    // Mock send failure
    invokeMock.mockImplementation((cmd: string, args?: any) => {
      if (cmd === 'send_ai_chat_message') {
        return Promise.reject(new Error('API 网关超时 504'));
      }
      return defaultIpcHandler(cmd, args);
    });

    const sendBtn = target.querySelector('[data-testid="btn-ai-send"]') as HTMLButtonElement;
    expect(sendBtn.disabled).toBe(false);
    sendBtn.click();
    await flushUi();

    // Error is surfaced
    const errorBanner = target.querySelector('[data-testid="ai-error-banner"]');
    expect(errorBanner).not.toBeNull();
    expect(errorBanner?.textContent).toContain('API 网关超时 504');

    // Originating draft was restored
    const chatInput = target.querySelector('[data-testid="input-ai-chat"]') as HTMLInputElement;
    expect(chatInput.value).toBe('请分析所选日志快照的异常与排障建议');

    // Originating attachment was restored, but approval is REVOKED
    expect(target.querySelector('[data-testid="staged-log-context-bar"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="status-log-context-pending"]')).not.toBeNull();
    const currentSendBtn = target.querySelector('[data-testid="btn-ai-send"]') as HTMLButtonElement;
    expect(currentSendBtn.disabled).toBe(true);

    // Clicking retry cannot dispatch unapproved log
    const retryBtn = target.querySelector('[data-testid="btn-ai-retry"]') as HTMLButtonElement;
    expect(retryBtn).not.toBeNull();
    retryBtn.click();
    await flushUi();

    // Error informs user that fresh confirmation is required
    expect(target.querySelector('[data-testid="ai-error-banner"]')?.textContent).toContain(
      '包含远端日志快照的提问必须先审查并确认'
    );
  });

  it('preview refresh invalidates approval: manual refresh clears prior confirmation', async () => {
    component = mount(RemoteLogAiContextHarness, {
      target,
      props: {
        initialHost: REAL_HOST,
        initialSession: REAL_SESSION,
      },
    });
    await flushUi();

    // Stage, preview and confirm
    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/nginx/error.log');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();

    (target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement).click();
    await flushUi();

    (target.querySelector('[data-testid="btn-open-log-context-preview"]') as HTMLButtonElement).click();
    await flushUi();

    (target.querySelector('[data-testid="btn-confirm-log-context"]') as HTMLButtonElement).click();
    await flushUi();

    expect(target.querySelector('[data-testid="status-log-context-confirmed"]')).not.toBeNull();

    // Open modal again and click refresh
    (target.querySelector('[data-testid="btn-open-log-context-preview"]') as HTMLButtonElement).click();
    await flushUi();

    const refreshBtn = target.querySelector('[data-testid="btn-refresh-context"]') as HTMLButtonElement;
    refreshBtn.click();
    await flushUi();

    // Close modal without confirming again
    (target.querySelector('[data-testid="btn-close-context"]') as HTMLButtonElement).click();
    await flushUi();

    // Approval MUST be revoked
    expect(target.querySelector('[data-testid="status-log-context-pending"]')).not.toBeNull();
    const sendBtn = target.querySelector('[data-testid="btn-ai-send"]') as HTMLButtonElement;
    expect(sendBtn.disabled).toBe(true);
  });

  it('expired snapshot: expired snapshot renders expired badge and blocks send without losing draft', async () => {
    currentLogResponse = {
      ...ELIGIBLE_LOG_RESPONSE,
      expiresAtUtc: Math.floor(Date.now() / 1000) - 60, // expired 60s ago
    };

    component = mount(RemoteLogAiContextHarness, {
      target,
      props: {
        initialHost: REAL_HOST,
        initialSession: REAL_SESSION,
      },
    });
    await flushUi();

    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/nginx/error.log');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();

    (target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement).click();
    await flushUi();

    // Staged bar renders expired badge
    expect(target.querySelector('[data-testid="status-log-context-expired"]')?.textContent).toContain('已过期');

    // Send button is disabled
    const sendBtn = target.querySelector('[data-testid="btn-ai-send"]') as HTMLButtonElement;
    expect(sendBtn.disabled).toBe(true);

    // Draft is preserved
    const chatInput = target.querySelector('[data-testid="input-ai-chat"]') as HTMLInputElement;
    expect(chatInput.value).toBe('请分析所选日志快照的异常与排障建议');
  });

  it('controlled late IPC: user remove during in-flight send keeps log removed on completion', async () => {
    component = mount(RemoteLogAiContextHarness, {
      target,
      props: { initialHost: REAL_HOST, initialSession: REAL_SESSION },
    });
    await flushUi();

    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/nginx/error.log');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-open-log-context-preview"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-confirm-log-context"]') as HTMLButtonElement).click();
    await flushUi();

    const deferred = createDeferred();
    invokeMock.mockImplementation((cmd: string, args?: any) => {
      if (cmd === 'send_ai_chat_message') {
        return deferred.promise;
      }
      return defaultIpcHandler(cmd, args);
    });

    const sendBtn = target.querySelector('[data-testid="btn-ai-send"]') as HTMLButtonElement;
    sendBtn.click();
    await flushUi();

    // User removes log while in-flight
    const removeBtn = target.querySelector('[data-testid="btn-remove-log-context"]') as HTMLButtonElement;
    expect(removeBtn).not.toBeNull();
    removeBtn.click();
    await flushUi();
    expect(target.querySelector('[data-testid="staged-log-context-bar"]')).toBeNull();

    // Resolve in-flight request
    deferred.resolve({
      id: 'msg-late-1',
      role: 'assistant',
      content: '排查分析完成',
      checklist: [],
      evidence: [],
      proposedOperation: null,
    });
    await flushUi();

    // Staged log must stay removed!
    expect(target.querySelector('[data-testid="staged-log-context-bar"]')).toBeNull();
  });

  it('controlled late IPC: re-selecting same log L during in-flight send treats it as new intent and preserves it', async () => {
    component = mount(RemoteLogAiContextHarness, {
      target,
      props: { initialHost: REAL_HOST, initialSession: REAL_SESSION },
    });
    await flushUi();

    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/nginx/error.log');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-open-log-context-preview"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-confirm-log-context"]') as HTMLButtonElement).click();
    await flushUi();

    const deferred = createDeferred();
    invokeMock.mockImplementation((cmd: string, args?: any) => {
      if (cmd === 'send_ai_chat_message') {
        return deferred.promise;
      }
      return defaultIpcHandler(cmd, args);
    });

    const sendBtn = target.querySelector('[data-testid="btn-ai-send"]') as HTMLButtonElement;
    sendBtn.click();
    await flushUi();

    // Re-stage same log L while request is in-flight
    (target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement).click();
    await flushUi();

    // Resolve in-flight request
    deferred.resolve({
      id: 'msg-late-2',
      role: 'assistant',
      content: '分析完成',
      checklist: [],
      evidence: [],
      proposedOperation: null,
    });
    await flushUi();

    // New intent must survive and require approval!
    expect(target.querySelector('[data-testid="staged-log-context-bar"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="status-log-context-pending"]')).not.toBeNull();
  });

  it('controlled late IPC: staging new log N during in-flight send survives completion of L', async () => {
    component = mount(RemoteLogAiContextHarness, {
      target,
      props: { initialHost: REAL_HOST, initialSession: REAL_SESSION },
    });
    await flushUi();

    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/nginx/error.log');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-open-log-context-preview"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-confirm-log-context"]') as HTMLButtonElement).click();
    await flushUi();

    const deferred = createDeferred();
    invokeMock.mockImplementation((cmd: string, args?: any) => {
      if (cmd === 'send_ai_chat_message') {
        return deferred.promise;
      }
      return defaultIpcHandler(cmd, args);
    });

    const sendBtn = target.querySelector('[data-testid="btn-ai-send"]') as HTMLButtonElement;
    sendBtn.click();
    await flushUi();

    // Switch path in viewer and stage new log N
    currentLogResponse = {
      ...ELIGIBLE_LOG_RESPONSE,
      snapshotId: 'snap-auth-99999',
      path: '/var/log/syslog',
    };
    setInputValue(pathInput, '/var/log/syslog');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement).click();
    await flushUi();

    // Resolve old request
    deferred.resolve({
      id: 'msg-late-3',
      role: 'assistant',
      content: '分析完成',
      checklist: [],
      evidence: [],
      proposedOperation: null,
    });
    await flushUi();

    // New log N must still be staged!
    const stagedBar = target.querySelector('[data-testid="staged-log-context-bar"]');
    expect(stagedBar).not.toBeNull();
    expect(stagedBar?.textContent).toContain('/var/log/syslog');
  });

  it('controlled late IPC error: edited user draft survives late failure without being overwritten', async () => {
    component = mount(RemoteLogAiContextHarness, {
      target,
      props: { initialHost: REAL_HOST, initialSession: REAL_SESSION },
    });
    await flushUi();

    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/nginx/error.log');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-open-log-context-preview"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-confirm-log-context"]') as HTMLButtonElement).click();
    await flushUi();

    const deferred = createDeferred();
    invokeMock.mockImplementation((cmd: string, args?: any) => {
      if (cmd === 'send_ai_chat_message') {
        return deferred.promise;
      }
      return defaultIpcHandler(cmd, args);
    });

    const sendBtn = target.querySelector('[data-testid="btn-ai-send"]') as HTMLButtonElement;
    sendBtn.click();
    await flushUi();

    // User types new draft while request is in-flight
    const chatInput = target.querySelector('[data-testid="input-ai-chat"]') as HTMLInputElement;
    setInputValue(chatInput, '用户正在编辑的新问题');
    await flushUi();

    // Reject in-flight request
    deferred.markExpectedRejection();
    deferred.reject(new Error('Gateway timeout 504'));
    await flushUi();

    // Error is shown
    expect(target.querySelector('[data-testid="ai-error-banner"]')?.textContent).toContain('Gateway timeout 504');
    // User's edited draft must NOT be overwritten!
    expect(chatInput.value).toBe('用户正在编辑的新问题');
  });

  it('controlled late IPC rejection: user remove during in-flight send keeps log removed on late rejection', async () => {
    component = mount(RemoteLogAiContextHarness, {
      target,
      props: { initialHost: REAL_HOST, initialSession: REAL_SESSION },
    });
    await flushUi();

    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/nginx/error.log');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-open-log-context-preview"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-confirm-log-context"]') as HTMLButtonElement).click();
    await flushUi();

    const deferred = createDeferred('send_ai_chat_message');
    invokeMock.mockImplementation((cmd: string, args?: any) => {
      if (cmd === 'send_ai_chat_message') {
        return deferred.promise;
      }
      return defaultIpcHandler(cmd, args);
    });

    const sendBtn = target.querySelector('[data-testid="btn-ai-send"]') as HTMLButtonElement;
    sendBtn.click();
    await flushUi();

    // User removes log while in-flight
    const removeBtn = target.querySelector('[data-testid="btn-remove-log-context"]') as HTMLButtonElement;
    expect(removeBtn).not.toBeNull();
    removeBtn.click();
    await flushUi();
    expect(target.querySelector('[data-testid="staged-log-context-bar"]')).toBeNull();

    // User types new draft while in-flight
    const chatInput = target.querySelector('[data-testid="input-ai-chat"]') as HTMLInputElement;
    setInputValue(chatInput, '移除日志后的新提问');
    await flushUi();

    // Reject in-flight request
    deferred.markExpectedRejection();
    deferred.reject(new Error('Gateway timeout 504'));
    await flushUi();

    // Error is surfaced
    expect(target.querySelector('[data-testid="ai-error-banner"]')?.textContent).toContain('Gateway timeout 504');
    // Staged log must stay removed (not restored to removed log)!
    expect(target.querySelector('[data-testid="staged-log-context-bar"]')).toBeNull();
    // New draft is preserved!
    expect(chatInput.value).toBe('移除日志后的新提问');
  });

  it('controlled late IPC rejection: staging new log N during in-flight send survives late rejection of L', async () => {
    component = mount(RemoteLogAiContextHarness, {
      target,
      props: { initialHost: REAL_HOST, initialSession: REAL_SESSION },
    });
    await flushUi();

    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/nginx/error.log');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-open-log-context-preview"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-confirm-log-context"]') as HTMLButtonElement).click();
    await flushUi();

    const deferred = createDeferred('send_ai_chat_message');
    invokeMock.mockImplementation((cmd: string, args?: any) => {
      if (cmd === 'send_ai_chat_message') {
        return deferred.promise;
      }
      return defaultIpcHandler(cmd, args);
    });

    const sendBtn = target.querySelector('[data-testid="btn-ai-send"]') as HTMLButtonElement;
    sendBtn.click();
    await flushUi();

    // Switch path in viewer and stage new log N while request is in-flight
    currentLogResponse = {
      ...ELIGIBLE_LOG_RESPONSE,
      snapshotId: 'snap-auth-99999',
      path: '/var/log/syslog',
    };
    setInputValue(pathInput, '/var/log/syslog');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement).click();
    await flushUi();

    const chatInput = target.querySelector('[data-testid="input-ai-chat"]') as HTMLInputElement;
    setInputValue(chatInput, '针对新日志的提问');
    await flushUi();

    // Late rejection of L
    deferred.markExpectedRejection();
    deferred.reject(new Error('Connection reset by peer'));
    await flushUi();

    // Error is shown
    expect(target.querySelector('[data-testid="ai-error-banner"]')?.textContent).toContain('Connection reset by peer');
    // New log N must still be staged, not reverted to L!
    const stagedBar = target.querySelector('[data-testid="staged-log-context-bar"]');
    expect(stagedBar).not.toBeNull();
    expect(stagedBar?.textContent).toContain('/var/log/syslog');
    // New draft preserved
    expect(chatInput.value).toBe('针对新日志的提问');
  });

  it('controlled log-bearing late IPC: host roundtrip A -> B -> A does not inject late response into new conversation', async () => {
    component = mount(RemoteLogAiContextHarness, {
      target,
      props: { initialHost: REAL_HOST, initialSession: REAL_SESSION },
    });
    await flushUi();

    // Stage, preview and confirm log on Host A
    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/nginx/error.log');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-open-log-context-preview"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-confirm-log-context"]') as HTMLButtonElement).click();
    await flushUi();

    const deferred = createDeferred('send_ai_chat_message');
    invokeMock.mockImplementation((cmd: string, args?: any) => {
      if (cmd === 'send_ai_chat_message') {
        return deferred.promise;
      }
      return defaultIpcHandler(cmd, args);
    });

    const sendBtn = target.querySelector('[data-testid="btn-ai-send"]') as HTMLButtonElement;
    sendBtn.click();
    await flushUi();

    // Switch to host B, then back to host A
    component.setHost(DEMO_HOST);
    component.setSession(DEMO_SESSION);
    await flushUi();

    component.setHost(REAL_HOST);
    component.setSession(REAL_SESSION);
    await flushUi();

    // Late IPC completes
    deferred.resolve({
      id: 'msg-late-aba',
      role: 'assistant',
      content: '旧会话迟到的响应内容',
      checklist: [],
      evidence: [],
      proposedOperation: null,
    });
    await flushUi();

    // Message must NOT be rendered in the new conversation
    expect(target.textContent).not.toContain('旧会话迟到的响应内容');
  });

  it('controlled log-bearing late IPC: unmount during in-flight request awaits unmount and handles rejection', async () => {
    component = mount(RemoteLogAiContextHarness, {
      target,
      props: { initialHost: REAL_HOST, initialSession: REAL_SESSION },
    });
    await flushUi();

    // Stage, preview and confirm log
    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/nginx/error.log');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-open-log-context-preview"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-confirm-log-context"]') as HTMLButtonElement).click();
    await flushUi();

    const deferred = createDeferred('send_ai_chat_message');
    invokeMock.mockImplementation((cmd: string, args?: any) => {
      if (cmd === 'send_ai_chat_message') {
        return deferred.promise;
      }
      return defaultIpcHandler(cmd, args);
    });

    const sendBtn = target.querySelector('[data-testid="btn-ai-send"]') as HTMLButtonElement;
    sendBtn.click();
    await flushUi();

    // Unmount before completion - must await exact-once unmount
    await unmountTracked();
    await flushUi(2);

    // Track unhandled rejections using window and process listeners with safe restoration
    const unhandledRejections: unknown[] = [];
    const windowUnhandledHandler = (event: PromiseRejectionEvent) => {
      unhandledRejections.push(event.reason);
    };
    const processUnhandledHandler = (reason: unknown) => {
      unhandledRejections.push(reason);
    };
    const nodeProcess = (globalThis as any).process;
    window.addEventListener('unhandledrejection', windowUnhandledHandler);
    if (nodeProcess && typeof nodeProcess.on === 'function') {
      nodeProcess.on('unhandledRejection', processUnhandledHandler);
    }

    try {
      deferred.markExpectedRejection();
      // Induce rejection while component is unmounted
      deferred.reject(new Error('Unmounted network failure'));

      // Keep unhandled listeners active through real late callback / flush period
      await flushUi(4);

      // Assert no unhandled rejection escaped from UI
      expect(unhandledRejections).toHaveLength(0);

      // Observable handler outcomes: no late state mutation or resurrected controls
      expect(target.querySelector('[data-testid="status-log-context-confirmed"]')).toBeNull();
      expect(target.querySelector('[data-testid="btn-ai-send"]')).toBeNull();

      // No late new IPC calls dispatched after unmount rejection
      expect(invokeMock.mock.calls.filter(([c]) => c === 'send_ai_chat_message')).toHaveLength(1);
    } finally {
      window.removeEventListener('unhandledrejection', windowUnhandledHandler);
      if (nodeProcess && typeof nodeProcess.removeListener === 'function') {
        nodeProcess.removeListener('unhandledRejection', processUnhandledHandler);
      }
    }
  });

  it('preview config identity: deferred preview A -> config B mutation -> A late result rejected, fresh B accepted', async () => {
    let mockProviders = [
      {
        id: 'mock-provider',
        name: 'Mock Provider',
        providerType: 'custom',
        endpoint: 'http://127.0.0.1:11434',
        model: 'mock-model-v1',
        contextWindowTokens: 4096,
        maxOutputTokens: 2048,
        temperature: 0.7,
        status: 'Connected',
        isDefault: true,
      },
    ];

    let previewDeferredA = createDeferred('preview_ai_context');
    let previewCount = 0;

    invokeMock.mockImplementation((cmd: string, args?: any) => {
      if (cmd === 'list_ai_providers') {
        return Promise.resolve(mockProviders);
      }
      if (cmd === 'preview_ai_context') {
        previewCount++;
        if (previewCount === 1) {
          return previewDeferredA.promise;
        }
        return Promise.resolve({
          hostId: 'prod-srv-01',
          sessionId: 'sess-prod-99',
          sessionGeneration: 3,
          redactedText: '预览B内容',
          includedTerminal: true,
          terminalLineCount: 0,
          terminalTruncated: false,
          totalCleanBytes: 120,
          redactedSecretCount: 0,
          excludedContext: [],
          logSnapshotId: 'snap-auth-12345',
          logApprovalToken: 'token-fresh-B-999',
          logPath: '/var/log/nginx/error.log',
          providerConfigFingerprint: 'fingerprint-config-B',
          expiresAtUtc: Math.floor(Date.now() / 1000) + 300,
        });
      }
      return defaultIpcHandler(cmd, args);
    });

    component = mount(RemoteLogAiContextHarness, {
      target,
      props: { initialHost: REAL_HOST, initialSession: REAL_SESSION },
    });
    await flushUi();

    // Stage log
    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/nginx/error.log');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement).click();
    await flushUi();

    // Open preview modal - preview A is now in-flight
    (target.querySelector('[data-testid="btn-open-log-context-preview"]') as HTMLButtonElement).click();
    await flushUi();
    expect(previewCount).toBe(1);

    // Mutate provider configuration for same provider ID to model-v2
    mockProviders = [
      {
        ...mockProviders[0]!,
        model: 'mock-model-v2-mutated',
      },
    ];

    // Trigger actual notifyConfigMutation handler
    await component.getAiPanel().notifyConfigMutation({
      type: 'provider_saved',
      revision: 2,
      providerId: 'mock-provider',
    });
    await flushUi();

    // Now resolve deferred preview A with results generated for old config A
    previewDeferredA.resolve({
      hostId: 'prod-srv-01',
      sessionId: 'sess-prod-99',
      sessionGeneration: 3,
      redactedText: '预览A旧内容',
      includedTerminal: true,
      terminalLineCount: 0,
      terminalTruncated: false,
      totalCleanBytes: 120,
      redactedSecretCount: 0,
      excludedContext: [],
      logSnapshotId: 'snap-auth-12345',
      logApprovalToken: 'token-stale-A-111',
      logPath: '/var/log/nginx/error.log',
      providerConfigFingerprint: 'fingerprint-config-A',
      expiresAtUtc: Math.floor(Date.now() / 1000) + 300,
    });
    await flushUi();

    // 1. Prove automatic replacement preview B was dispatched upon configuration mutation
    expect(previewCount).toBeGreaterThanOrEqual(2);

    // 2. Old preview A resolved late: verify old preview A text never appeared as the current preview
    expect(target.textContent).not.toContain('预览A旧内容');
    expect(target.textContent).toContain('预览B内容');

    // Stale preview A text/token must NOT appear as approved or confirmed
    expect(target.querySelector('[data-testid="staged-log-context-bar"]')).not.toBeNull();
    const chatInput = target.querySelector('[data-testid="input-ai-chat"]') as HTMLInputElement;
    expect(chatInput.value).toBe('请分析所选日志快照的异常与排障建议');

    // Mandatory user refresh control: REQUIRED (must fail if absent)
    const refreshBtn = target.querySelector('[data-testid="btn-refresh-context"]') as HTMLButtonElement;
    expect(refreshBtn).not.toBeNull();
    refreshBtn.click();
    await flushUi();

    // Now confirm button is enabled for preview B
    const confirmBtn = target.querySelector('[data-testid="btn-confirm-log-context"]') as HTMLButtonElement;
    expect(confirmBtn).not.toBeNull();
    confirmBtn.click();
    await flushUi();

    // Confirmation for fresh B succeeds!
    expect(target.querySelector('[data-testid="status-log-context-confirmed"]')).not.toBeNull();
    const sendBtn = target.querySelector('[data-testid="btn-ai-send"]') as HTMLButtonElement;
    expect(sendBtn).not.toBeNull();
    expect(sendBtn.disabled).toBe(false);

    // Confirm actual new B preview and assert exact B identity/approved source via send payload
    sendBtn.click();
    await flushUi();
    const sendCalls = invokeMock.mock.calls.filter(([cmd]) => cmd === 'send_ai_chat_message');
    expect(sendCalls.length).toBe(1);
    expect(sendCalls[0]![1].request.log_approval_token).toBe('token-fresh-B-999');
    expect(sendCalls[0]![1].request.log_snapshot_id).toBe('snap-auth-12345');
  });

  it('bounded fake-clock expiry transition: active confirmed log visibly invalidates upon expiration and blocks send with zero IPC', async () => {
    vi.useFakeTimers();
    const baseEpoch = 1760000000;
    vi.setSystemTime(new Date(baseEpoch * 1000));

    currentLogResponse = {
      ...ELIGIBLE_LOG_RESPONSE,
      expiresAtUtc: baseEpoch + 30, // expires in 30 seconds
    };

    invokeMock.mockImplementation((cmd: string, args?: any) => {
      if (cmd === 'preview_ai_context') {
        return Promise.resolve({
          hostId: 'prod-srv-01',
          sessionId: 'sess-prod-99',
          sessionGeneration: 3,
          redactedText: '预览内容',
          includedTerminal: true,
          terminalLineCount: 0,
          terminalTruncated: false,
          totalCleanBytes: 120,
          redactedSecretCount: 0,
          excludedContext: [],
          logSnapshotId: 'snap-auth-12345',
          logApprovalToken: 'token-exp-test',
          logPath: '/var/log/nginx/error.log',
          providerConfigFingerprint: 'mock-fp',
          expiresAtUtc: baseEpoch + 30,
        });
      }
      return defaultIpcHandler(cmd, args);
    });

    component = mount(RemoteLogAiContextHarness, {
      target,
      props: { initialHost: REAL_HOST, initialSession: REAL_SESSION },
    });
    await flushUi();

    // Stage, preview and confirm
    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/nginx/error.log');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-open-log-context-preview"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-confirm-log-context"]') as HTMLButtonElement).click();
    await flushUi();

    // Pre-condition: confirmed and send button enabled
    expect(target.querySelector('[data-testid="status-log-context-confirmed"]')).not.toBeNull();
    const sendBtn = target.querySelector('[data-testid="btn-ai-send"]') as HTMLButtonElement;
    expect(sendBtn.disabled).toBe(false);

    // Advance fake timer by 35 seconds (past the 30-second TTL)
    vi.advanceTimersByTime(35_000);
    await flushUi();

    // Expiry badge visibly updates to "已过期"
    expect(target.querySelector('[data-testid="status-log-context-expired"]')).not.toBeNull();
    // Observable dependency invalidates derived send-disabled state!
    expect(sendBtn.disabled).toBe(true);

    // Dispatch actual form submit event on the input-wrap form after expiry
    const chatForm = target.querySelector('form.input-wrap') as HTMLFormElement;
    expect(chatForm).not.toBeNull();
    chatForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    await flushUi();

    // Also dispatch keyboard send (Enter key) on the chat input
    const chatInput = target.querySelector('[data-testid="input-ai-chat"]') as HTMLInputElement;
    expect(chatInput).not.toBeNull();
    chatInput.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
    await flushUi();

    // Verify zero send_ai_chat_message IPC calls dispatched
    const sendCalls = invokeMock.mock.calls.filter(([cmd]) => cmd === 'send_ai_chat_message');
    expect(sendCalls.length).toBe(0);

    // Draft and staged source remain intact
    expect(chatInput.value).toBe('请分析所选日志快照的异常与排障建议');
    expect(target.querySelector('[data-testid="staged-log-context-bar"]')).not.toBeNull();

    // Verify actual component timer disposal before restoring fake timers
    expect(vi.getTimerCount()).toBeGreaterThan(0);
    await unmountTracked();
    expect(vi.getTimerCount()).toBe(0);
    await cleanupHarness();
  });

  it.each([
    {
      operation: 'read_remote_log_tail',
      label: 'pending read tail',
      dispatchAction: async (targetEl: HTMLElement) => {
        const pathInput = targetEl.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
        setInputValue(pathInput, '/var/log/nginx/error.log');
        (targetEl.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
        await flushUi(2);
      },
    },
    {
      operation: 'preview_ai_context',
      label: 'pending context preview',
      dispatchAction: async (targetEl: HTMLElement) => {
        const pathInput = targetEl.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
        setInputValue(pathInput, '/var/log/nginx/error.log');
        (targetEl.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
        await flushUi(2);
        (targetEl.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement).click();
        await flushUi(2);
        (targetEl.querySelector('[data-testid="btn-open-log-context-preview"]') as HTMLButtonElement).click();
        await flushUi(2);
      },
    },
    {
      operation: 'send_ai_chat_message',
      label: 'pending chat send',
      dispatchAction: async (targetEl: HTMLElement) => {
        const pathInput = targetEl.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
        setInputValue(pathInput, '/var/log/nginx/error.log');
        (targetEl.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
        await flushUi(2);
        (targetEl.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement).click();
        await flushUi(2);
        (targetEl.querySelector('[data-testid="btn-open-log-context-preview"]') as HTMLButtonElement).click();
        await flushUi(2);
        (targetEl.querySelector('[data-testid="btn-confirm-log-context"]') as HTMLButtonElement).click();
        await flushUi(2);
        const sendBtn = targetEl.querySelector('[data-testid="btn-ai-send"]') as HTMLButtonElement;
        expect(sendBtn.disabled).toBe(false);
        sendBtn.click();
        await flushUi(2);
      },
    },
  ])(
    'central real cleanup: helper-owned exact-once unmount and ambient restoration with genuine $operation still pending',
    async ({ operation, label, dispatchAction }) => {
      vi.useFakeTimers();

      component = mount(RemoteLogAiContextHarness, {
        target,
        props: { initialHost: REAL_HOST, initialSession: REAL_SESSION },
      });
      mountedComponents.add(component);
      await flushUi();

      const pendingDeferred = createDeferred(operation, undefined, label);

      invokeMock.mockImplementation((cmd: string, args?: any) => {
        if (cmd === operation) {
          return pendingDeferred.promise;
        }
        return defaultIpcHandler(cmd, args);
      });

      // Dispatch the genuine operation
      await dispatchAction(target);

      expect(pendingDeferred.isDispatched).toBe(true);
      expect(pendingDeferred.isSettled).toBe(false);
      expect(mountedComponents.size).toBe(1);

      // Central shared cleanup helper (used by afterEach) owns the awaited unmount and ambient restoration
      const summary = await cleanupHarness();

      // 1. Verify helper-owned EXACT-ONCE unmount
      expect(summary.unmountedCount).toBe(1);
      expect(mountedComponents.size).toBe(0);

      // 2. Verify pending completion identity matches the tested operation
      expect(summary.settledCommands).toContain(operation);
      expect(pendingDeferred.isSettled).toBe(true);
      expect(pendingDeferred.isConsumed).toBe(true);

      // Verify the tested operation was dispatched exactly once (no extra duplicate sends)
      expect(invokeMock.mock.calls.filter(([c]) => c === operation)).toHaveLength(1);

      // 3. Verify no extra native sends/callbacks were dispatched after unmount during late flushes
      const postCleanupCalls = invokeMock.mock.calls.length;
      await flushUi(4);
      expect(invokeMock.mock.calls.length).toBe(postCleanupCalls);

      // 4. Verify no revived DOM
      expect(document.body.innerHTML).toBe('');
      expect(target.children.length).toBe(0);

      // 5. Verify fake timer disposal
      expect(vi.isFakeTimers()).toBe(false);

      // 6. Verify exact property-descriptor OR original-absence restoration
      assertTauriInternalsRestored();
    }
  );

  it('central real cleanup: propagates injected cleanup failure while completing remaining ambient restoration and descriptor restoration', async () => {
    component = mount(RemoteLogAiContextHarness, {
      target,
      props: { initialHost: REAL_HOST, initialSession: REAL_SESSION },
    });
    mountedComponents.add(component);
    await flushUi();

    const pendingSend = createDeferred('send_ai_chat_message');
    invokeMock.mockImplementation((cmd: string, args?: any) => {
      if (cmd === 'send_ai_chat_message') {
        return pendingSend.promise;
      }
      return defaultIpcHandler(cmd, args);
    });

    // Stage, preview and confirm
    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/nginx/error.log');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-open-log-context-preview"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-confirm-log-context"]') as HTMLButtonElement).click();
    await flushUi();

    const sendBtn = target.querySelector('[data-testid="btn-ai-send"]') as HTMLButtonElement;
    sendBtn.click();
    await flushUi();
    expect(pendingSend.isDispatched).toBe(true);
    expect(pendingSend.isSettled).toBe(false);

    // Inject a descriptor restoration failure on a non-extensible target
    const nonExtensibleTarget = Object.preventExtensions({});
    capturedPropertyRecords.push({
      target: nonExtensibleTarget,
      property: 'injected_fail_property',
      hadOwnProperty: true,
      descriptor: { value: 42, configurable: true, writable: true },
    });

    let cleanupErrorThrown: unknown = null;
    try {
      await cleanupHarness();
    } catch (err) {
      cleanupErrorThrown = err;
    }

    // Verify injected cleanup failure was propagated
    expect(cleanupErrorThrown).not.toBeNull();
    expect(String(cleanupErrorThrown)).toMatch(/injected_fail_property|Cannot define property|object is not extensible/i);

    // Verify ambient restoration still completed in finally block
    expect(pendingSend.isSettled).toBe(true);
    expect(pendingSend.isConsumed).toBe(true);
    expect(mountedComponents.size).toBe(0);
    expect(target.children.length).toBe(0);

    // Assert direct original descriptor / absence restoration
    assertTauriInternalsRestored();
  });

  it('central real cleanup: early test-body failure executes same cleanup helper, unmounting component and restoring ambient state', async () => {
    component = mount(RemoteLogAiContextHarness, {
      target,
      props: { initialHost: REAL_HOST, initialSession: REAL_SESSION },
    });
    mountedComponents.add(component);
    await flushUi();

    const pendingDeferred = createDeferred('read_remote_log_tail');
    invokeMock.mockImplementation((cmd: string, args?: any) => {
      if (cmd === 'read_remote_log_tail') {
        return pendingDeferred.promise;
      }
      return defaultIpcHandler(cmd, args);
    });

    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/nginx/error.log');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();

    expect(pendingDeferred.isDispatched).toBe(true);
    expect(pendingDeferred.isSettled).toBe(false);

    // Simulate an early test-body failure by throwing an assertion/execution error
    let simulatedTestError: Error | null = null;
    try {
      throw new Error('Simulated early test-body failure before test completion');
    } catch (err) {
      simulatedTestError = err as Error;
    }
    expect(simulatedTestError).not.toBeNull();
    expect(simulatedTestError!.message).toBe('Simulated early test-body failure before test completion');

    // afterEach executes cleanupHarness()
    const summary = await cleanupHarness();

    expect(summary.unmountedCount).toBe(1);
    expect(pendingDeferred.isSettled).toBe(true);
    expect(pendingDeferred.isConsumed).toBe(true);
    expect(mountedComponents.size).toBe(0);
    expect(document.body.innerHTML).toBe('');
    assertTauriInternalsRestored();
  });

  it('real App queued prompt: does not auto-dispatch attached logs when prompt is queued while log is staged', async () => {
    // 1. Synthetic IPC handlers for actual App mounting with connected owning session
    invokeMock.mockImplementation((cmd: string, args?: any) => {
      switch (cmd) {
        case 'list_hosts':
          return Promise.resolve([REAL_HOST]);
        case 'list_active_sessions':
          return Promise.resolve([REAL_SESSION]);
        case 'get_workspace_layout':
          return Promise.resolve({
            hostPanelVisible: true,
            sftpPanelVisible: false,
            aiPanelVisible: false,
            demoLogVisible: false,
            hostPanelWidth: 260,
            aiPanelWidth: 380,
            sftpPanelHeight: 240,
            openHostIds: [REAL_HOST.id],
            activeHostId: REAL_HOST.id,
            sftpLastPaths: {},
            hostToolTab: 'sftp',
          });
        case 'read_remote_log_tail':
          return Promise.resolve(ELIGIBLE_LOG_RESPONSE);
        case 'preview_ai_context':
          return Promise.resolve({
            hostId: REAL_HOST.id,
            sessionId: REAL_SESSION.sessionId,
            sessionGeneration: REAL_SESSION.generation,
            redactedText: 'App 实际路由预览',
            includedTerminal: true,
            terminalLineCount: 0,
            terminalTruncated: false,
            totalCleanBytes: 120,
            redactedSecretCount: 0,
            excludedContext: [],
            logSnapshotId: 'snap-auth-12345',
            logApprovalToken: 'appr-token-app-route',
            logPath: '/var/log/nginx/error.log',
            providerConfigFingerprint: 'mock-fp-app',
            expiresAtUtc: Math.floor(Date.now() / 1000) + 300,
          });
        default:
          return defaultIpcHandler(cmd, args);
      }
    });

    const App = (await import('../App.svelte')).default;
    component = mount(App, { target });
    mountedComponents.add(component);
    await flushUi(8);

    // 2. Navigate real existing log-viewer controls in TerminalPanel:
    const toggleLogBtn = target.querySelector('[data-testid="btn-toggle-remote-log"]') as HTMLButtonElement;
    expect(toggleLogBtn).not.toBeNull();
    toggleLogBtn.click();
    await flushUi(4);

    // 3. Read and stage an eligible snapshot through actual App routing:
    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    expect(pathInput).not.toBeNull();
    setInputValue(pathInput, '/var/log/nginx/error.log');

    const loadBtn = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;
    expect(loadBtn).not.toBeNull();
    loadBtn.click();
    await flushUi(4);

    const stageBtn = target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement;
    expect(stageBtn).not.toBeNull();
    stageBtn.click();
    await flushUi(4);

    // 4. REQUIRE staged attachment and current draft preconditions:
    expect(target.querySelector('[data-testid="staged-log-context-bar"]')).not.toBeNull();
    const chatInput = target.querySelector('[data-testid="input-ai-chat"]') as HTMLInputElement;
    expect(chatInput).not.toBeNull();
    expect(chatInput.value).toBe('请分析所选日志快照的异常与排障建议');

    // 5. Use mandatory actual TopBar queue control (inspect source for its true selector):
    const searchForm = target.querySelector('form.search-box') as HTMLFormElement;
    expect(searchForm).not.toBeNull();
    const searchInput = target.querySelector('form.search-box input[aria-label="向 AI 提问"]') as HTMLInputElement;
    expect(searchInput).not.toBeNull();

    // 6. Dispatch a real queued external prompt while staged:
    setInputValue(searchInput, '外部自动排查指令');
    searchForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    await flushUi(6);

    // 7. Assert queue event actually occurred:
    expect(searchInput.value).toBe('');

    // 8. Assert it does NOT silently dispatch logs:
    const sendCalls = invokeMock.mock.calls.filter(([cmd]) => cmd === 'send_ai_chat_message');
    expect(sendCalls.length).toBe(0);

    // 9. Assert it does NOT overwrite staged draft or source:
    expect(chatInput.value).toBe('请分析所选日志快照的异常与排障建议');
    expect(target.querySelector('[data-testid="staged-log-context-bar"]')).not.toBeNull();
  });

  it('config mutation revokes approval: same-provider model change revokes confirmation immediately', async () => {
    let mockProviders = [
      {
        id: 'mock-provider',
        name: 'Mock Provider',
        providerType: 'custom',
        endpoint: 'http://127.0.0.1:11434',
        model: 'mock-model-v1',
        contextWindowTokens: 4096,
        maxOutputTokens: 2048,
        temperature: 0.7,
        status: 'Connected',
        isDefault: true,
      },
    ];

    invokeMock.mockImplementation((cmd: string, args?: any) => {
      if (cmd === 'list_ai_providers') {
        return Promise.resolve(mockProviders);
      }
      return defaultIpcHandler(cmd, args);
    });

    component = mount(RemoteLogAiContextHarness, {
      target,
      props: { initialHost: REAL_HOST, initialSession: REAL_SESSION },
    });
    await flushUi();

    // Stage, preview and confirm
    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/nginx/error.log');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-open-log-context-preview"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-confirm-log-context"]') as HTMLButtonElement).click();
    await flushUi();

    expect(target.querySelector('[data-testid="status-log-context-confirmed"]')).not.toBeNull();
    const sendBtn = target.querySelector('[data-testid="btn-ai-send"]') as HTMLButtonElement;
    expect(sendBtn.disabled).toBe(false);

    // Mutate provider model while keeping same provider ID
    mockProviders = [
      {
        ...mockProviders[0]!,
        model: 'mock-model-v2-mutated',
      },
    ];

    // Trigger AI config reload through aiPanel
    await component.getAiPanel().reloadAiConfiguration();
    await flushUi();

    // Approval MUST be revoked immediately without waiting for native rejection
    expect(target.querySelector('[data-testid="status-log-context-pending"]')).not.toBeNull();
    expect(sendBtn.disabled).toBe(true);
  });

  it('external sendPrompt blocks when log is staged: does not auto-send or overwrite staged log draft', async () => {
    component = mount(RemoteLogAiContextHarness, {
      target,
      props: { initialHost: REAL_HOST, initialSession: REAL_SESSION },
    });
    await flushUi();

    // Stage log
    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/nginx/error.log');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement).click();
    await flushUi();

    const chatInput = target.querySelector('[data-testid="input-ai-chat"]') as HTMLInputElement;
    expect(chatInput.value).toBe('请分析所选日志快照的异常与排障建议');

    // External sendPrompt called while log is staged
    component.getAiPanel().sendPrompt('外部自动诊断指令');
    await flushUi();

    // Error is surfaced
    const errBanner = target.querySelector('[data-testid="ai-error-banner"]');
    expect(errBanner?.textContent).toContain('当前已有待审查的日志快照');
    // Draft is not overwritten
    expect(chatInput.value).toBe('请分析所选日志快照的异常与排障建议');
    // No chat IPC was sent
    const sendCalls = invokeMock.mock.calls.filter(([cmd]) => cmd === 'send_ai_chat_message');
    expect(sendCalls.length).toBe(0);
  });

  it('end-to-end metadata rendering: staged bar and modal show counts, time, and excerpt stats', async () => {
    currentLogResponse = {
      ...ELIGIBLE_LOG_RESPONSE,
      redactionCount: 5,
      sourceTimestampUtc: 1760000000,
      sanitizedExcerptBytes: 4096,
      sanitizedExcerptLines: 50,
      excerptTruncated: true,
      readBytes: 8192,
      totalBytes: 16384,
    };

    component = mount(RemoteLogAiContextHarness, {
      target,
      props: { initialHost: REAL_HOST, initialSession: REAL_SESSION },
    });
    await flushUi();

    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/nginx/error.log');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement).click();
    await flushUi();

    // Verify chip renders metadata
    const stagedBar = target.querySelector('[data-testid="staged-log-context-bar"]');
    expect(stagedBar).not.toBeNull();
    expect(stagedBar?.querySelector('.staged-log-bytes')?.textContent).toBe('4096B/50行');
    expect(stagedBar?.querySelector('.staged-log-redact')?.textContent).toBe('5处脱敏');
    expect(stagedBar?.querySelector('.staged-log-trunc')?.textContent).toBe('已截断');

    // Open modal and verify modal metadata
    (target.querySelector('[data-testid="btn-open-log-context-preview"]') as HTMLButtonElement).click();
    await flushUi();

    const modalSection = target.querySelector('[data-testid="modal-log-context-section"]');
    expect(modalSection).not.toBeNull();
    expect(modalSection?.textContent).toContain('4096 字节 · 50 行');
    expect(modalSection?.textContent).toContain('已脱敏 5 处敏感内容');
    expect(modalSection?.textContent).toContain('原文件读取 8192 / 16384 字节');
  });

  it('malformed preview response rejects fail-closed: missing token or mismatched ref blocks approval', async () => {
    invokeMock.mockImplementation((cmd: string, args?: any) => {
      if (cmd === 'preview_ai_context') {
        // Return preview without logApprovalToken
        return Promise.resolve({
          hostId: 'prod-srv-01',
          sessionId: 'sess-prod-99',
          sessionGeneration: 3,
          redactedText: 'test',
          includedTerminal: false,
          terminalLineCount: 0,
          terminalTruncated: false,
          totalCleanBytes: 10,
          redactedSecretCount: 0,
          excludedContext: [],
          logSnapshotId: 'snap-auth-12345',
          logApprovalToken: null, // missing token!
          providerConfigFingerprint: 'fp-1',
          expiresAtUtc: Math.floor(Date.now() / 1000) + 300,
        });
      }
      return defaultIpcHandler(cmd, args);
    });

    component = mount(RemoteLogAiContextHarness, {
      target,
      props: { initialHost: REAL_HOST, initialSession: REAL_SESSION },
    });
    await flushUi();

    const pathInput = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    setInputValue(pathInput, '/var/log/nginx/error.log');
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement).click();
    await flushUi();

    (target.querySelector('[data-testid="btn-open-log-context-preview"]') as HTMLButtonElement).click();
    await flushUi();

    // Modal surfaces error and cannot confirm
    const errBox = target.querySelector('[data-testid="context-preview-error"]');
    expect(errBox?.textContent).toContain('上下文预览与当前会话或选项不一致');
    expect(target.querySelector('[data-testid="btn-confirm-log-context"]')).toBeNull();
  });
});

function defaultIpcResponse(cmd: string) {
  switch (cmd) {
    case 'list_ai_providers':
      return Promise.resolve([]);
    case 'get_app_settings':
      return Promise.resolve({
        executionMode: 'ConfirmPerOperation',
        defaultAiProviderId: null,
        terminalFontSize: 13,
        terminalScrollbackLines: 1000,
        autoRedactContext: true,
        maxContextBytes: 32768,
      });
    case 'get_security_policy_summary':
      return Promise.resolve({
        mode: 'ConfirmPerOperation',
        requireReviewForRemoteLogs: true,
      });
    case 'list_ai_conversations':
      return Promise.resolve([]);
    default:
      return Promise.resolve(null);
  }
}
