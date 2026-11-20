import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick, flushSync } from 'svelte';
import SnippetPanelHarness from './fixtures/SnippetPanelHarness.svelte';
import * as tauriClient from '../services/tauriClient';
import type { SessionStatus } from '../types/workspace';
import type { DemoEvaluationResult } from '../types/security';

async function flushUi(rounds = 6) {
  for (let i = 0; i < rounds; i++) {
    flushSync();
    await new Promise((resolve) => setTimeout(resolve, 10));
    await tick();
  }
}

type TrackedDeferred<T = any> = {
  promise: Promise<T>;
  resolve: (value: T) => void;
  reject: (reason?: any) => void;
  isSettled: () => boolean;
  expectRejection: () => void;
  isExpectedRejection: () => boolean;
};

const trackedDeferreds: Array<TrackedDeferred<any>> = [];
const cleanupDeferreds: Array<() => void> = [];

function defer<T = any>(options?: { expectRejection?: boolean; defaultResolve?: T }): TrackedDeferred<T> {
  let resolve!: (value: T) => void;
  let reject!: (reason?: any) => void;
  let settled = false;
  let expectedRejection = options?.expectRejection ?? false;
  const promise = new Promise<T>((res, rej) => {
    resolve = (val) => {
      if (!settled) {
        settled = true;
        res(val);
      }
    };
    reject = (err) => {
      if (!settled) {
        settled = true;
        rej(err);
      }
    };
  });
  // Prevent unhandled promise rejection warnings in test runner while preserving tracked propagation
  promise.catch(() => {});

  const entry: TrackedDeferred<T> = {
    promise,
    resolve,
    reject,
    isSettled: () => settled,
    expectRejection: () => {
      expectedRejection = true;
    },
    isExpectedRejection: () => expectedRejection,
  };
  trackedDeferreds.push(entry);
  cleanupDeferreds.push(() => {
    if (!settled) {
      if (expectedRejection) {
        entry.reject(new Error('Teardown expected rejection'));
      } else if (options?.defaultResolve !== undefined) {
        entry.resolve(options.defaultResolve);
      } else {
        entry.resolve({} as any);
      }
    }
  });
  return entry;
}

function makeDemoEvaluation(overrides: Partial<DemoEvaluationResult> = {}): DemoEvaluationResult {
  const now = Math.floor(Date.now() / 1000);
  return {
    proposalId: 'prop-op-test-1',
    digest: 'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890',
    hostId: 'web-prod-01',
    sessionId: 'sess-prod-01',
    capability: 'service:control',
    command: '/bin/systemctl restart app.service',
    riskLevel: 'high',
    permitted: false,
    reason: 'Native test evaluation',
    policyMode: 'SuggestOnly',
    expiresAtUtc: now + 300,
    previewOnly: false,
    nativeBrokerVerified: true,
    ...overrides,
  };
}

function getDispatchedPayload(spy: any, callIndex = 0): any {
  return (spy.mock.calls as any)[callIndex]?.[0];
}

describe('Command Snippet Review Context & Originating Ownership Suite', () => {
  let target: HTMLElement;
  const mountedInstances: Array<any> = [];

  async function ownedUnmount(instance: any): Promise<void> {
    const idx = mountedInstances.indexOf(instance);
    if (idx !== -1) {
      mountedInstances.splice(idx, 1);
    }
    await unmount(instance);
  }

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
    trackedDeferreds.length = 0;
    cleanupDeferreds.length = 0;
  });

  afterEach(async () => {
    const teardownErrors: unknown[] = [];

    // 1. Centrally owned async unmount cleanup exactly once
    while (mountedInstances.length > 0) {
      const inst = mountedInstances[mountedInstances.length - 1];
      try {
        await ownedUnmount(inst);
      } catch (err) {
        teardownErrors.push(err);
      }
    }

    // 2. Settle controlled deferred mocks
    while (cleanupDeferreds.length > 0) {
      const fn = cleanupDeferreds.shift()!;
      try {
        fn();
      } catch (err) {
        teardownErrors.push(err);
      }
    }

    // 3. Explicitly settle/await consumed deferred promises and Svelte ticks
    const activeDeferreds = [...trackedDeferreds];
    trackedDeferreds.length = 0;
    try {
      const settlements = await Promise.allSettled(activeDeferreds.map((d) => d.promise));
      for (let i = 0; i < settlements.length; i++) {
        const settlement = settlements[i];
        const entry = activeDeferreds[i];
        if (settlement && entry && settlement.status === 'rejected') {
          if (!entry.isExpectedRejection()) {
            const reason = settlement.reason;
            teardownErrors.push(
              new Error(
                `Unexpected unhandled deferred rejection in teardown: ${
                  reason instanceof Error ? reason.stack || reason.message : String(reason)
                }`
              )
            );
          }
        }
      }
      await tick();
      await flushUi(4);
    } catch (err) {
      teardownErrors.push(err);
    } finally {
      cleanupDeferreds.length = 0;
      trackedDeferreds.length = 0;
      // 4. Restore DOM & environment
      vi.restoreAllMocks();
      target.remove();
      document.body.innerHTML = '';
      if (teardownErrors.length === 1) {
        throw teardownErrors[0];
      } else if (teardownErrors.length > 1) {
        throw new AggregateError(teardownErrors, `Teardown encountered ${teardownErrors.length} unexpected errors`);
      }
    }
  });

  function mountHarness(props: {
    activeHostId?: string;
    activeSessionId?: string;
    activeSessionStatus?: SessionStatus;
    onPrefillCommand?: (cmd: string) => void;
    onReviewCommand?: (detail: any) => void;
  }) {
    const instance = mount(SnippetPanelHarness, {
      target,
      props,
    });
    mountedInstances.push(instance);
    return instance;
  }

  function switchToSnippetsTab() {
    const snipTab = target.querySelector('[data-testid="tool-tab-snippets"]') as HTMLButtonElement;
    expect(snipTab).not.toBeNull();
    snipTab.click();
  }

  it('enforces readiness in both DOM and handler for missing IDs, undefined status and nonconnected states without IPC; ready click succeeds with exact typed payload', async () => {
    const onReviewCommand = vi.fn();
    const evalSpy = vi.spyOn(tauriClient, 'evaluateOperationProposal');

    // 1. Initial missing host ID
    const harness = mountHarness({
      activeHostId: undefined,
      activeSessionId: 'sess-prod-01',
      activeSessionStatus: 'connected',
      onReviewCommand,
    });
    await flushUi();
    switchToSnippetsTab();
    await flushUi();

    let errorBox = target.querySelector('[data-testid="snippet-error"]');
    expect(errorBox?.textContent).toContain('未选择活动主机，无法发起受控命令审查');
    let reviewBtn = target.querySelector('[data-testid="snippet-review-snip-3"]') as HTMLButtonElement;
    expect(reviewBtn.disabled).toBe(true);
    expect(reviewBtn.title).toContain('未选择活动主机');

    // Route bubbling click after deliberately setting disabled=false to exercise handler readiness guard
    reviewBtn.disabled = false;
    reviewBtn.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
    await flushUi();
    expect(evalSpy).not.toHaveBeenCalled();
    expect(onReviewCommand).not.toHaveBeenCalled();
    reviewBtn.disabled = true;

    // 2. Missing session ID
    harness.updateSession('web-prod-01', undefined, 'connected');
    await flushUi();
    errorBox = target.querySelector('[data-testid="snippet-error"]');
    expect(errorBox?.textContent).toContain('未选择活动会话，无法发起受控命令审查');
    reviewBtn = target.querySelector('[data-testid="snippet-review-snip-3"]') as HTMLButtonElement;
    expect(reviewBtn.disabled).toBe(true);
    reviewBtn.disabled = false;
    reviewBtn.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
    await flushUi();
    expect(evalSpy).not.toHaveBeenCalled();
    expect(onReviewCommand).not.toHaveBeenCalled();
    reviewBtn.disabled = true;

    // 3. Undefined session status
    harness.updateSession('web-prod-01', 'sess-prod-01', undefined);
    await flushUi();
    errorBox = target.querySelector('[data-testid="snippet-error"]');
    expect(errorBox?.textContent).toContain('会话尚未就绪（状态: 未知），无法发起受控命令审查');
    reviewBtn = target.querySelector('[data-testid="snippet-review-snip-3"]') as HTMLButtonElement;
    expect(reviewBtn.disabled).toBe(true);
    reviewBtn.disabled = false;
    reviewBtn.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
    await flushUi();
    expect(evalSpy).not.toHaveBeenCalled();
    expect(onReviewCommand).not.toHaveBeenCalled();
    reviewBtn.disabled = true;

    // 4. Nonconnected states: connecting, disconnected, error
    harness.setSessionStatus('connecting');
    await flushUi();
    errorBox = target.querySelector('[data-testid="snippet-error"]');
    expect(errorBox?.textContent).toContain('SSH 会话正在连接，无法发起受控命令审查');
    reviewBtn = target.querySelector('[data-testid="snippet-review-snip-3"]') as HTMLButtonElement;
    expect(reviewBtn.disabled).toBe(true);
    reviewBtn.disabled = false;
    reviewBtn.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
    await flushUi();
    expect(evalSpy).not.toHaveBeenCalled();
    expect(onReviewCommand).not.toHaveBeenCalled();
    reviewBtn.disabled = true;

    harness.setSessionStatus('disconnected');
    await flushUi();
    errorBox = target.querySelector('[data-testid="snippet-error"]');
    expect(errorBox?.textContent).toContain('SSH 会话未连接，无法发起受控命令审查');
    reviewBtn = target.querySelector('[data-testid="snippet-review-snip-3"]') as HTMLButtonElement;
    expect(reviewBtn.disabled).toBe(true);
    reviewBtn.disabled = false;
    reviewBtn.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
    await flushUi();
    expect(evalSpy).not.toHaveBeenCalled();
    expect(onReviewCommand).not.toHaveBeenCalled();
    reviewBtn.disabled = true;

    harness.setSessionStatus('error');
    await flushUi();
    errorBox = target.querySelector('[data-testid="snippet-error"]');
    expect(errorBox?.textContent).toContain('SSH 会话连接异常，无法发起受控命令审查');
    reviewBtn = target.querySelector('[data-testid="snippet-review-snip-3"]') as HTMLButtonElement;
    expect(reviewBtn.disabled).toBe(true);
    reviewBtn.disabled = false;
    reviewBtn.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
    await flushUi();
    expect(evalSpy).not.toHaveBeenCalled();
    expect(onReviewCommand).not.toHaveBeenCalled();
    reviewBtn.disabled = true;

    // 5. Normal ready state: status exactly connected (positive control proving the event route invokes handler)
    const mockEval = makeDemoEvaluation({
      hostId: 'web-prod-01',
      sessionId: 'sess-prod-01',
      proposalId: 'prop-snip-auth-1',
      digest: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      command: '/bin/systemctl restart app.service',
      capability: 'service:control',
      riskLevel: 'high',
    });
    evalSpy.mockResolvedValue(mockEval);

    harness.setSessionStatus('connected');
    await flushUi();
    errorBox = target.querySelector('[data-testid="snippet-error"]');
    expect(errorBox).toBeNull();
    reviewBtn = target.querySelector('[data-testid="snippet-review-snip-3"]') as HTMLButtonElement;
    expect(reviewBtn.disabled).toBe(false);
    expect(reviewBtn.textContent).toContain('🛡️ 安全审查执行');

    // Click to dispatch valid review
    reviewBtn.click();
    await flushUi();

    expect(evalSpy).toHaveBeenCalledTimes(1);
    expect(evalSpy).toHaveBeenCalledWith({
      hostId: 'web-prod-01',
      sessionId: 'sess-prod-01',
      capabilityType: 'service_control',
      target: 'app',
      action: 'restart',
      summary: '平滑重启主应用',
    });
    // Typed request contains capability target/action only, not a raw executable command
    expect(getDispatchedPayload(evalSpy)?.command).toBeUndefined();

    expect(onReviewCommand).toHaveBeenCalledTimes(1);
    expect(onReviewCommand).toHaveBeenCalledWith({
      hostId: 'web-prod-01',
      sessionId: 'sess-prod-01',
      proposalId: 'prop-snip-auth-1',
      digest: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      command: '/bin/systemctl restart app.service',
      summary: '平滑重启主应用',
      risk: 'high',
      capability: 'service:control',
    });

    await ownedUnmount(harness);
  });

  it('prevents same-row duplicate clicks while pending, including routed DOM events bypassing disabled; settles pending label to preparing proposal', async () => {
    const onReviewCommand = vi.fn();
    const evalDeferred = defer<DemoEvaluationResult>();
    const evalSpy = vi.spyOn(tauriClient, 'evaluateOperationProposal').mockImplementation(() => evalDeferred.promise);

    const harness = mountHarness({
      activeHostId: 'web-prod-01',
      activeSessionId: 'sess-prod-01',
      activeSessionStatus: 'connected',
      onReviewCommand,
    });
    await flushUi();
    switchToSnippetsTab();
    await flushUi();

    const reviewBtn = target.querySelector('[data-testid="snippet-review-snip-3"]') as HTMLButtonElement;
    expect(reviewBtn.disabled).toBe(false);
    expect(reviewBtn.textContent).toContain('🛡️ 安全审查执行');

    // First click: acquires operation lock
    reviewBtn.click();
    await flushUi();

    expect(evalSpy).toHaveBeenCalledTimes(1);
    expect(evalSpy).toHaveBeenCalledWith({
      hostId: 'web-prod-01',
      sessionId: 'sess-prod-01',
      capabilityType: 'service_control',
      target: 'app',
      action: 'restart',
      summary: '平滑重启主应用',
    });
    expect(getDispatchedPayload(evalSpy)?.command).toBeUndefined();

    // Button is now disabled with pending proposal label (meaning preparing proposal, not execution)
    expect(reviewBtn.disabled).toBe(true);
    expect(reviewBtn.textContent).toContain('正在准备提案...');
    expect(reviewBtn.title).toContain('正在准备操作提案...');

    // Second click: genuine routed DOM click event dispatched after deliberately bypassing disabled attribute
    reviewBtn.disabled = false;
    reviewBtn.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
    await flushUi();

    // Still single-flight: handler locked against duplicate click
    expect(evalSpy).toHaveBeenCalledTimes(1);
    reviewBtn.disabled = true;

    // Settle native evaluation
    const mockEval = makeDemoEvaluation({
      hostId: 'web-prod-01',
      sessionId: 'sess-prod-01',
      proposalId: 'prop-single-flight',
      command: '/bin/systemctl restart app.service',
    });
    evalDeferred.resolve(mockEval);
    await evalDeferred.promise;
    await flushUi();

    expect(onReviewCommand).toHaveBeenCalledTimes(1);
    expect(onReviewCommand).toHaveBeenCalledWith(
      expect.objectContaining({
        proposalId: 'prop-single-flight',
        command: '/bin/systemctl restart app.service',
      })
    );
    expect(reviewBtn.disabled).toBe(false);
    expect(reviewBtn.textContent).toContain('🛡️ 安全审查执行');

    await ownedUnmount(harness);
  });

  it('ensures independent session B works while A deferred, and old A settlement cannot unlock B or publish old UI', async () => {
    const onReviewCommand = vi.fn();

    const deferredA = defer<DemoEvaluationResult>();
    const deferredB = defer<DemoEvaluationResult>();

    let evalCallCount = 0;
    const evalSpy = vi.spyOn(tauriClient, 'evaluateOperationProposal').mockImplementation((req) => {
      evalCallCount += 1;
      if (req.hostId === 'host-A') {
        return deferredA.promise;
      }
      return deferredB.promise;
    });

    const harness = mountHarness({
      activeHostId: 'host-A',
      activeSessionId: 'sess-A',
      activeSessionStatus: 'connected',
      onReviewCommand,
    });
    await flushUi();
    switchToSnippetsTab();
    await flushUi();

    // Launch review for Host A
    let reviewBtn = target.querySelector('[data-testid="snippet-review-snip-3"]') as HTMLButtonElement;
    reviewBtn.click();
    await flushUi();

    expect(evalCallCount).toBe(1);
    expect(evalSpy).toHaveBeenCalledWith({
      hostId: 'host-A',
      sessionId: 'sess-A',
      capabilityType: 'service_control',
      target: 'app',
      action: 'restart',
      summary: '平滑重启主应用',
    });
    expect(getDispatchedPayload(evalSpy)?.command).toBeUndefined();
    expect(reviewBtn.disabled).toBe(true);
    expect(reviewBtn.textContent).toContain('正在准备提案...');

    // Switch context to Host B
    harness.updateSession('host-B', 'sess-B', 'connected');
    await flushUi();

    // Snippet review button for B must NOT be pending (B is independent)
    reviewBtn = target.querySelector('[data-testid="snippet-review-snip-3"]') as HTMLButtonElement;
    expect(reviewBtn.disabled).toBe(false);
    expect(reviewBtn.textContent).toContain('🛡️ 安全审查执行');

    // Launch review for Host B
    reviewBtn.click();
    await flushUi();

    expect(evalCallCount).toBe(2);
    expect(evalSpy).toHaveBeenCalledWith({
      hostId: 'host-B',
      sessionId: 'sess-B',
      capabilityType: 'service_control',
      target: 'app',
      action: 'restart',
      summary: '平滑重启主应用',
    });
    expect(getDispatchedPayload(evalSpy, 1)?.command).toBeUndefined();
    expect(reviewBtn.disabled).toBe(true);
    expect(reviewBtn.textContent).toContain('正在准备提案...');

    // Now settle old operation A
    deferredA.resolve(
      makeDemoEvaluation({
        hostId: 'host-A',
        sessionId: 'sess-A',
        proposalId: 'prop-stale-A',
        command: '/bin/systemctl restart app.service',
      })
    );
    await deferredA.promise;
    await flushUi();

    // Old A settlement must NOT publish UI callback in current B view
    expect(onReviewCommand).not.toHaveBeenCalled();
    // Old A finally block must NOT release B's lock: B remains pending!
    reviewBtn = target.querySelector('[data-testid="snippet-review-snip-3"]') as HTMLButtonElement;
    expect(reviewBtn.disabled).toBe(true);
    expect(reviewBtn.textContent).toContain('正在准备提案...');

    // Now settle operation B
    deferredB.resolve(
      makeDemoEvaluation({
        hostId: 'host-B',
        sessionId: 'sess-B',
        proposalId: 'prop-valid-B',
        command: '/bin/systemctl restart app.service',
      })
    );
    await deferredB.promise;
    await flushUi();

    expect(onReviewCommand).toHaveBeenCalledTimes(1);
    expect(onReviewCommand).toHaveBeenCalledWith(
      expect.objectContaining({
        hostId: 'host-B',
        sessionId: 'sess-B',
        proposalId: 'prop-valid-B',
        command: '/bin/systemctl restart app.service',
      })
    );
    expect(reviewBtn.disabled).toBe(false);
    expect(reviewBtn.textContent).toContain('🛡️ 安全审查执行');

    await ownedUnmount(harness);
  });

  it('exact A -> B -> A while A unresolved prevents duplicate and late A cannot reopen review; explicit new deliberate review succeeds', async () => {
    const onReviewCommand2 = vi.fn();
    const deferredA2 = defer<DemoEvaluationResult>();
    const evalSpy2 = vi.spyOn(tauriClient, 'evaluateOperationProposal').mockImplementation(() => deferredA2.promise);

    const harness2 = mountHarness({
      activeHostId: 'host-A',
      activeSessionId: 'sess-A',
      activeSessionStatus: 'connected',
      onReviewCommand: onReviewCommand2,
    });
    await flushUi();
    switchToSnippetsTab();
    await flushUi();

    let reviewBtn = target.querySelector('[data-testid="snippet-review-snip-3"]') as HTMLButtonElement;
    reviewBtn.click();
    await flushUi();
    expect(evalSpy2).toHaveBeenCalledTimes(1);
    expect(evalSpy2).toHaveBeenCalledWith({
      hostId: 'host-A',
      sessionId: 'sess-A',
      capabilityType: 'service_control',
      target: 'app',
      action: 'restart',
      summary: '平滑重启主应用',
    });
    expect(getDispatchedPayload(evalSpy2)?.command).toBeUndefined();

    // Navigate to B and back to A while A is still in-flight
    harness2.updateSession('host-B', 'sess-B', 'connected');
    await flushUi();
    harness2.updateSession('host-A', 'sess-A', 'connected');
    await flushUi();

    reviewBtn = target.querySelector('[data-testid="snippet-review-snip-3"]') as HTMLButtonElement;
    // Lock for host-A:sess-A:snip-3 is still held: button is disabled
    expect(reviewBtn.disabled).toBe(true);
    expect(reviewBtn.textContent).toContain('正在准备提案...');

    // Attempting duplicate click by bypassing disabled attribute
    reviewBtn.disabled = false;
    reviewBtn.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
    await flushUi();
    expect(evalSpy2).toHaveBeenCalledTimes(1); // No duplicate IPC
    reviewBtn.disabled = true;

    // Now late A finishes
    deferredA2.resolve(
      makeDemoEvaluation({
        hostId: 'host-A',
        sessionId: 'sess-A',
        proposalId: 'prop-late-A',
        command: '/bin/systemctl restart app.service',
      })
    );
    await deferredA2.promise;
    await flushUi();

    // Presentation ownership was invalidated when leaving A: late A cannot reopen review
    expect(onReviewCommand2).not.toHaveBeenCalled();

    // Lock is released in finally: button re-enabled for deliberate next review
    reviewBtn = target.querySelector('[data-testid="snippet-review-snip-3"]') as HTMLButtonElement;
    expect(reviewBtn.disabled).toBe(false);
    expect(reviewBtn.textContent).toContain('🛡️ 安全审查执行');

    // Fresh valid deliberate review
    evalSpy2.mockResolvedValueOnce(
      makeDemoEvaluation({
        hostId: 'host-A',
        sessionId: 'sess-A',
        proposalId: 'prop-fresh-A',
        command: '/bin/systemctl restart app.service',
      })
    );
    reviewBtn.click();
    await flushUi();

    expect(onReviewCommand2).toHaveBeenCalledTimes(1);
    expect(onReviewCommand2).toHaveBeenCalledWith(
      expect.objectContaining({
        proposalId: 'prop-fresh-A',
        command: '/bin/systemctl restart app.service',
      })
    );

    await ownedUnmount(harness2);
  });

  it('invalidates presentation and suppresses late rejection on same-ID disconnect/reconnect; allows deliberate fresh review', async () => {
    const onReviewCommand = vi.fn();
    const deferredDisc = defer<DemoEvaluationResult>({ expectRejection: true });
    const evalSpy = vi.spyOn(tauriClient, 'evaluateOperationProposal').mockImplementation(() => deferredDisc.promise);

    const harness = mountHarness({
      activeHostId: 'host-X',
      activeSessionId: 'sess-X',
      activeSessionStatus: 'connected',
      onReviewCommand,
    });
    await flushUi();
    switchToSnippetsTab();
    await flushUi();

    let reviewBtn = target.querySelector('[data-testid="snippet-review-snip-3"]') as HTMLButtonElement;
    expect(reviewBtn.disabled).toBe(false);
    reviewBtn.click();
    await flushUi();

    // Exact invocation count and captured origin/payload before transition
    expect(evalSpy).toHaveBeenCalledTimes(1);
    expect(evalSpy).toHaveBeenCalledWith({
      hostId: 'host-X',
      sessionId: 'sess-X',
      capabilityType: 'service_control',
      target: 'app',
      action: 'restart',
      summary: '平滑重启主应用',
    });
    expect(getDispatchedPayload(evalSpy)?.command).toBeUndefined();

    // Disconnect and reconnect with exact same IDs
    harness.setSessionStatus('disconnected');
    await flushUi();
    harness.setSessionStatus('connected');
    await flushUi();

    // Operation rejects late
    deferredDisc.reject(new Error('Connection dropped during evaluation'));
    await flushUi();

    // Old rejection must not publish error to new presentation
    const errorBox = target.querySelector('[data-testid="snippet-error"]');
    expect(errorBox).toBeNull();
    expect(onReviewCommand).not.toHaveBeenCalled();

    // Button lock released, allowing deliberate fresh review
    reviewBtn = target.querySelector('[data-testid="snippet-review-snip-3"]') as HTMLButtonElement;
    expect(reviewBtn.disabled).toBe(false);
    expect(reviewBtn.textContent).toContain('🛡️ 安全审查执行');

    evalSpy.mockResolvedValueOnce(
      makeDemoEvaluation({
        hostId: 'host-X',
        sessionId: 'sess-X',
        proposalId: 'prop-fresh-disc',
        command: '/bin/systemctl restart app.service',
      })
    );
    reviewBtn.click();
    await flushUi();

    expect(onReviewCommand).toHaveBeenCalledTimes(1);
    expect(onReviewCommand).toHaveBeenCalledWith(
      expect.objectContaining({
        proposalId: 'prop-fresh-disc',
        command: '/bin/systemctl restart app.service',
      })
    );

    await ownedUnmount(harness);
  });

  it('invalidates presentation and suppresses late resolution on tool tab departure (snippets -> processes -> snippets); allows deliberate fresh review', async () => {
    const onReviewCommand = vi.fn();
    const deferredTab = defer<DemoEvaluationResult>();
    const evalSpy = vi.spyOn(tauriClient, 'evaluateOperationProposal').mockImplementation(() => deferredTab.promise);

    const harness = mountHarness({
      activeHostId: 'host-X',
      activeSessionId: 'sess-X',
      activeSessionStatus: 'connected',
      onReviewCommand,
    });
    await flushUi();
    switchToSnippetsTab();
    await flushUi();

    let reviewBtn = target.querySelector('[data-testid="snippet-review-snip-3"]') as HTMLButtonElement;
    expect(reviewBtn.disabled).toBe(false);
    reviewBtn.click();
    await flushUi();

    // Exact invocation count and captured origin/payload before transition
    expect(evalSpy).toHaveBeenCalledTimes(1);
    expect(evalSpy).toHaveBeenCalledWith({
      hostId: 'host-X',
      sessionId: 'sess-X',
      capabilityType: 'service_control',
      target: 'app',
      action: 'restart',
      summary: '平滑重启主应用',
    });
    expect(getDispatchedPayload(evalSpy)?.command).toBeUndefined();

    // Switch to processes tab
    const procTab = target.querySelector('[data-testid="tool-tab-processes"]') as HTMLButtonElement;
    expect(procTab).not.toBeNull();
    procTab.click();
    await flushUi();

    // Switch back to snippets tab
    switchToSnippetsTab();
    await flushUi();

    // Settle old deferred with late success
    deferredTab.resolve(
      makeDemoEvaluation({
        hostId: 'host-X',
        sessionId: 'sess-X',
        proposalId: 'prop-tab-switch',
        command: '/bin/systemctl restart app.service',
      })
    );
    await deferredTab.promise;
    await flushUi();

    // Old success cannot open review in replacement view
    expect(onReviewCommand).not.toHaveBeenCalled();

    // Lock is released in replacement view, allowing deliberate fresh review
    reviewBtn = target.querySelector('[data-testid="snippet-review-snip-3"]') as HTMLButtonElement;
    expect(reviewBtn.disabled).toBe(false);
    expect(reviewBtn.textContent).toContain('🛡️ 安全审查执行');

    evalSpy.mockResolvedValueOnce(
      makeDemoEvaluation({
        hostId: 'host-X',
        sessionId: 'sess-X',
        proposalId: 'prop-fresh-tab',
        command: '/bin/systemctl restart app.service',
      })
    );
    reviewBtn.click();
    await flushUi();

    expect(onReviewCommand).toHaveBeenCalledTimes(1);
    expect(onReviewCommand).toHaveBeenCalledWith(
      expect.objectContaining({
        proposalId: 'prop-fresh-tab',
        command: '/bin/systemctl restart app.service',
      })
    );

    await ownedUnmount(harness);
  });

  it('invalidates presentation and suppresses late settlement on awaited unmount without leaking callback or DOM mutations', async () => {
    const onReviewCommand = vi.fn();
    const deferredUnmount = defer<DemoEvaluationResult>();
    const evalSpy = vi.spyOn(tauriClient, 'evaluateOperationProposal').mockImplementation(() => deferredUnmount.promise);

    const harness = mountHarness({
      activeHostId: 'host-X',
      activeSessionId: 'sess-X',
      activeSessionStatus: 'connected',
      onReviewCommand,
    });
    await flushUi();
    switchToSnippetsTab();
    await flushUi();

    const reviewBtn = target.querySelector('[data-testid="snippet-review-snip-3"]') as HTMLButtonElement;
    expect(reviewBtn.disabled).toBe(false);
    reviewBtn.click();
    await flushUi();

    // Exact invocation count and captured origin/payload before unmount
    expect(evalSpy).toHaveBeenCalledTimes(1);
    expect(evalSpy).toHaveBeenCalledWith({
      hostId: 'host-X',
      sessionId: 'sess-X',
      capabilityType: 'service_control',
      target: 'app',
      action: 'restart',
      summary: '平滑重启主应用',
    });
    expect(getDispatchedPayload(evalSpy)?.command).toBeUndefined();

    // Centrally awaited unmount
    await ownedUnmount(harness);

    // Settle promise AFTER unmount
    deferredUnmount.resolve(
      makeDemoEvaluation({
        hostId: 'host-X',
        sessionId: 'sess-X',
        proposalId: 'prop-after-unmount',
        command: '/bin/systemctl restart app.service',
      })
    );
    await deferredUnmount.promise;
    await flushUi();

    // Settling after unmount must not call review callback or create new DOM elements
    expect(onReviewCommand).not.toHaveBeenCalled();
    expect(target.children.length).toBe(0);
  });

  it.each([
    {
      desc: 'foreign host with matching session',
      returnedHost: 'mismatched-foreign-host',
      returnedSession: 'sess-origin',
    },
    {
      desc: 'matching host with foreign session',
      returnedHost: 'host-origin',
      returnedSession: 'mismatched-foreign-session',
    },
  ])(
    'rejects mismatched native metadata ($desc) after real evaluation dispatch, displaying truthful error without review callback and releasing pending state',
    async ({ returnedHost, returnedSession }) => {
      const onReviewCommand = vi.fn();
      const evalSpy = vi.spyOn(tauriClient, 'evaluateOperationProposal').mockResolvedValue(
        makeDemoEvaluation({
          hostId: returnedHost,
          sessionId: returnedSession,
          proposalId: 'prop-mismatch',
          command: '/bin/systemctl restart app.service',
        })
      );

      const harness = mountHarness({
        activeHostId: 'host-origin',
        activeSessionId: 'sess-origin',
        activeSessionStatus: 'connected',
        onReviewCommand,
      });
      await flushUi();
      switchToSnippetsTab();
      await flushUi();

      const reviewBtn = target.querySelector('[data-testid="snippet-review-snip-3"]') as HTMLButtonElement;
      expect(reviewBtn.disabled).toBe(false);
      reviewBtn.click();
      await flushUi();

      // Assert evaluation actually dispatched with typed capability only (no raw executable command)
      expect(evalSpy).toHaveBeenCalledTimes(1);
      expect(evalSpy).toHaveBeenCalledWith({
        hostId: 'host-origin',
        sessionId: 'sess-origin',
        capabilityType: 'service_control',
        target: 'app',
        action: 'restart',
        summary: '平滑重启主应用',
      });
      expect(getDispatchedPayload(evalSpy)?.command).toBeUndefined();

      // Mismatched metadata must NOT deliver review callback
      expect(onReviewCommand).not.toHaveBeenCalled();

      // Truthful error notice rendered in DOM with exact request and returned metadata
      const errorBox = target.querySelector('[data-testid="snippet-error"]');
      expect(errorBox).not.toBeNull();
      expect(errorBox?.textContent).toContain('原生评估返回的主机或会话元数据不匹配');
      expect(errorBox?.textContent).toContain('请求: host-origin/sess-origin');
      expect(errorBox?.textContent).toContain(`返回: ${returnedHost}/${returnedSession}`);

      // Button pending state is released for subsequent retry
      expect(reviewBtn.disabled).toBe(false);
      expect(reviewBtn.textContent).toContain('🛡️ 安全审查执行');

      await ownedUnmount(harness);
    }
  );

  it('ordinary snippets without capability only trigger prefill callback and never invoke proposal IPC or terminal execution', async () => {
    const onPrefillCommand = vi.fn();
    const onReviewCommand = vi.fn();
    const evalSpy = vi.spyOn(tauriClient, 'evaluateOperationProposal');
    const sendTerminalSpy = vi.spyOn(tauriClient, 'sendTerminalInput');

    const harness = mountHarness({
      activeHostId: 'host-1',
      activeSessionId: 'sess-1',
      activeSessionStatus: 'connected',
      onPrefillCommand,
      onReviewCommand,
    });
    await flushUi();
    switchToSnippetsTab();
    await flushUi();

    // Find ordinary snippet button: '填入终端' (snip-1, checking Nginx)
    const prefillBtns = target.querySelectorAll('.btn-snip-action.execute');
    expect(prefillBtns.length).toBeGreaterThan(0);
    const nginxPrefillBtn = prefillBtns[0] as HTMLButtonElement;
    expect(nginxPrefillBtn.textContent).toContain('填入终端');

    nginxPrefillBtn.click();
    await flushUi();

    // Only onPrefillCommand is called with the display text
    expect(onPrefillCommand).toHaveBeenCalledTimes(1);
    expect(onPrefillCommand).toHaveBeenCalledWith('sudo systemctl status nginx');

    // Never invokes evaluateOperationProposal, review callback, or direct PTY execution
    expect(evalSpy).not.toHaveBeenCalled();
    expect(onReviewCommand).not.toHaveBeenCalled();
    expect(sendTerminalSpy).not.toHaveBeenCalled();

    await ownedUnmount(harness);
  });
});
