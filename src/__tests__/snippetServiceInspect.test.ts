import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { tick, flushSync } from 'svelte';
import SnippetPanelHarness from './fixtures/SnippetPanelHarness.svelte';
import * as tauriClient from '../services/tauriClient';
import type { DemoEvaluationResult } from '../types/security';
import {
  TestCleanupTracker,
  executeLifecycleTeardown,
  safeMountHelper,
} from './fixtures/trialCleanupHelper';

async function flushUi(rounds = 6): Promise<void> {
  for (let i = 0; i < rounds; i++) {
    flushSync();
    await new Promise((resolve) => setTimeout(resolve, 10));
    await tick();
  }
}

function makeDemoEvaluation(overrides: Partial<DemoEvaluationResult> = {}): DemoEvaluationResult {
  const now = Math.floor(Date.now() / 1000);
  return {
    proposalId: 'prop-snippet-service-inspect-test-1',
    digest: '223344556677889900aabbccddeeff11223344556677889900aabbccddeeff11',
    hostId: 'web-prod-01',
    sessionId: 'sess-prod-01',
    capability: 'service:inspect',
    command: 'systemctl is-active nginx',
    riskLevel: 'low',
    permitted: false,
    reason: 'Native test evaluation',
    policyMode: 'SuggestOnly',
    expiresAtUtc: now + 300,
    previewOnly: false,
    nativeBrokerVerified: true,
    ...overrides,
  };
}

describe('Snippet Service Inspect UI & Interaction Regressions', () => {
  let target: HTMLElement;
  let tracker: TestCleanupTracker;
  let preexistingTauriInternalsDesc: PropertyDescriptor | undefined;

  function safeMount<T extends Record<string, any>>(
    component: any,
    options: { target: HTMLElement; props?: T }
  ) {
    return safeMountHelper(tracker, component, options);
  }

  beforeEach(() => {
    preexistingTauriInternalsDesc = Object.getOwnPropertyDescriptor(window, '__TAURI_INTERNALS__');
    tracker = new TestCleanupTracker();
    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(async () => {
    await executeLifecycleTeardown({
      tracker,
      target,
      preexistingDescriptor: preexistingTauriInternalsDesc,
      restoreMocks: () => vi.restoreAllMocks(),
      flush: () => flushUi(2),
    });
  });

  function switchToSnippetsTab() {
    const snipTab = target.querySelector('[data-testid="tool-tab-snippets"]') as HTMLButtonElement | null;
    expect(snipTab).not.toBeNull();
    if (!snipTab) throw new Error('Expected tool-tab-snippets button');
    snipTab.click();
  }

  it('preserves first six catalog entries unchanged and appends seventh service_inspect snippet; isolates with query and preserves manual Nginx prefill', async () => {
    const onPrefillCommand = vi.fn();
    const onReviewCommand = vi.fn();
    const evalSpy = vi.spyOn(tauriClient, 'evaluateOperationProposal');

    safeMount(SnippetPanelHarness, {
      target,
      props: {
        activeHostId: 'web-prod-01',
        activeSessionId: 'sess-prod-01',
        activeSessionStatus: 'connected',
        onPrefillCommand,
        onReviewCommand,
      },
    });

    await flushUi();
    switchToSnippetsTab();
    await flushUi();

    // Verify initial count is 7 / 7
    const countBadge = target.querySelector('[data-testid="snippet-search-count"]') as HTMLElement | null;
    expect(countBadge).not.toBeNull();
    if (!countBadge) throw new Error('Expected count badge');
    expect(countBadge.textContent?.trim()).toBe('7 / 7');

    const cards = target.querySelectorAll('.snippet-card');
    expect(cards.length).toBe(7);

    // Exact catalog check: original 6 pairs unchanged and in order, followed by seventh
    const expectedCatalog = [
      { id: 'snip-1', title: '检查 Nginx 状态', command: 'sudo systemctl status nginx', category: '服务管理' },
      { id: 'snip-2', title: '查看近期错误日志', command: 'sudo journalctl -u app.service -n 50 --no-pager', category: '日志排障' },
      { id: 'snip-3', title: '平滑重启主应用', command: 'sudo systemctl restart app', category: '服务控制' },
      { id: 'snip-4', title: '检查端口监听', command: 'sudo netstat -tlpn | grep :80', category: '网络排查' },
      { id: 'snip-5', title: '内存使用分析', command: 'free -h && vmstat 1 3', category: '系统诊断' },
      { id: 'snip-6', title: '磁盘剩余空间', command: 'df -h && du -sh /var/log/*', category: '系统诊断' },
      { id: 'snip-7', title: '检查 Nginx 是否运行', command: 'systemctl is-active nginx', category: '服务检查' },
    ];

    for (let i = 0; i < expectedCatalog.length; i++) {
      const card = cards.item(i);
      expect(card).not.toBeNull();
      if (!card) throw new Error(`Expected card at index ${i}`);
      const exp = expectedCatalog[i];
      if (!exp) throw new Error(`Expected catalog definition at index ${i}`);
      expect(card.querySelector('.snip-title')?.textContent).toBe(exp.title);
      expect(card.querySelector('.snippet-code')?.textContent).toBe(exp.command);
      expect(card.querySelector('.badge-type')?.textContent).toBe(exp.category);
    }

    // Seventh card has the review action button, not prefill
    const card7 = cards.item(6);
    expect(card7).not.toBeNull();
    if (!card7) throw new Error('Expected card at index 6');
    const reviewBtn7 = card7.querySelector('[data-testid="snippet-review-snip-7"]') as HTMLButtonElement | null;
    expect(reviewBtn7).not.toBeNull();
    if (!reviewBtn7) throw new Error('Expected review button for snip-7');
    expect(reviewBtn7.textContent).toContain('🛡️ 安全审查执行');
    expect(card7.querySelector('.btn-snip-action.execute')).toBeNull();

    // Query 'is-active' isolates new card with truthful 1 / 7 count
    const searchInput = target.querySelector('[data-testid="snippet-search-input"]') as HTMLInputElement | null;
    expect(searchInput).not.toBeNull();
    if (!searchInput) throw new Error('Expected search input');

    searchInput.value = 'is-active';
    searchInput.dispatchEvent(new Event('input', { bubbles: true }));
    await flushUi();

    expect(countBadge.textContent?.trim()).toBe('1 / 7');
    let filteredCards = target.querySelectorAll('.snippet-card');
    expect(filteredCards.length).toBe(1);
    const isolatedCard = filteredCards.item(0);
    expect(isolatedCard).not.toBeNull();
    if (!isolatedCard) throw new Error('Expected isolated snippet card');
    expect(isolatedCard.querySelector('.snip-title')?.textContent).toBe('检查 Nginx 是否运行');
    expect(isolatedCard.querySelector('.snippet-code')?.textContent).toBe('systemctl is-active nginx');
    expect(isolatedCard.querySelector('[data-testid="snippet-review-snip-7"]')).not.toBeNull();

    // Search 'Nginx': reveals both snip-1 (manual) and snip-7 (service_inspect)
    searchInput.value = 'Nginx';
    searchInput.dispatchEvent(new Event('input', { bubbles: true }));
    await flushUi();

    expect(countBadge.textContent?.trim()).toBe('2 / 7');
    filteredCards = target.querySelectorAll('.snippet-card');
    expect(filteredCards.length).toBe(2);

    // Old manual Nginx still prefills its original full status command, no evaluation for that prefill
    const manualCard = filteredCards.item(0);
    expect(manualCard).not.toBeNull();
    if (!manualCard) throw new Error('Expected manual card at index 0');
    expect(manualCard.querySelector('.snip-title')?.textContent).toBe('检查 Nginx 状态');

    const prefillBtn = manualCard.querySelector('.btn-snip-action.execute') as HTMLButtonElement | null;
    expect(prefillBtn).not.toBeNull();
    if (!prefillBtn) throw new Error('Expected manual prefill button');

    prefillBtn.click();
    await flushUi();

    expect(onPrefillCommand).toHaveBeenCalledTimes(1);
    expect(onPrefillCommand).toHaveBeenCalledWith('sudo systemctl status nginx');
    expect(evalSpy).not.toHaveBeenCalled();
    expect(onReviewCommand).not.toHaveBeenCalled();
  });

  it('dispatches exact typed evaluateOperationProposal payload on clicking review for snip-7, routes to onReviewCommand without approve or prefill', async () => {
    const onPrefillCommand = vi.fn();
    const onReviewCommand = vi.fn();
    const evalMock = makeDemoEvaluation({
      hostId: 'web-prod-01',
      sessionId: 'sess-prod-01',
      proposalId: 'prop-service-inspect-nginx-007',
      digest: '44556677889900aabbccddeeff11223344556677889900aabbccddeeff112233',
      capability: 'service:inspect',
      command: 'systemctl is-active nginx',
      riskLevel: 'low',
    });
    const evalSpy = vi.spyOn(tauriClient, 'evaluateOperationProposal').mockResolvedValue(evalMock);
    const approveSpy = vi.spyOn(tauriClient, 'approveOperationProposal');
    const approveDemoSpy = vi.spyOn(tauriClient, 'approveDemoProposal');
    const sendTerminalSpy = vi.spyOn(tauriClient, 'sendTerminalInput');

    safeMount(SnippetPanelHarness, {
      target,
      props: {
        activeHostId: 'web-prod-01',
        activeSessionId: 'sess-prod-01',
        activeSessionStatus: 'connected',
        onPrefillCommand,
        onReviewCommand,
      },
    });

    await flushUi();
    switchToSnippetsTab();
    await flushUi();

    const reviewBtn = target.querySelector('[data-testid="snippet-review-snip-7"]') as HTMLButtonElement | null;
    expect(reviewBtn).not.toBeNull();
    if (!reviewBtn) throw new Error('Expected review button for snip-7');
    expect(reviewBtn.disabled).toBe(false);

    // Click actual review button
    reviewBtn.click();
    await flushUi();

    // EXACT evaluateOperationProposal payload is hostId/sessionId/capabilityType:'service_inspect'/target:'nginx'/action:undefined/summary:'检查 Nginx 是否运行'
    expect(evalSpy).toHaveBeenCalledTimes(1);
    const dispatched = (evalSpy.mock.calls as any[])[0]?.[0];
    expect(dispatched).toEqual({
      hostId: 'web-prod-01',
      sessionId: 'sess-prod-01',
      capabilityType: 'service_inspect',
      target: 'nginx',
      action: undefined,
      summary: '检查 Nginx 是否运行',
    });
    // With NO raw command, sudo, or mutation action
    expect(dispatched.command).toBeUndefined();
    expect(dispatched.action).toBeUndefined();
    expect(JSON.stringify(dispatched)).not.toContain('sudo');

    // Callback uses native-returned proposal ID, digest, command, risk and service:inspect capability with correct ownership
    expect(onReviewCommand).toHaveBeenCalledTimes(1);
    expect(onReviewCommand).toHaveBeenCalledWith({
      hostId: 'web-prod-01',
      sessionId: 'sess-prod-01',
      proposalId: 'prop-service-inspect-nginx-007',
      digest: '44556677889900aabbccddeeff11223344556677889900aabbccddeeff112233',
      command: 'systemctl is-active nginx',
      summary: '检查 Nginx 是否运行',
      risk: 'low',
      capability: 'service:inspect',
    });

    // Only opens existing review; no approveOperationProposal or execution/send commands, and no automatic prefill
    expect(approveSpy).not.toHaveBeenCalled();
    expect(approveDemoSpy).not.toHaveBeenCalled();
    expect(sendTerminalSpy).not.toHaveBeenCalled();
    expect(onPrefillCommand).not.toHaveBeenCalled();
  });

  it('preserves single-flight lock across search filter away and back, and suppresses stale review on disconnect or origin change', async () => {
    const onReviewCommand = vi.fn();
    const deferredInspect = tracker.createDeferred<DemoEvaluationResult>(
      makeDemoEvaluation({
        hostId: 'web-prod-01',
        sessionId: 'sess-prod-01',
        proposalId: 'prop-deferred-inspect-01',
        capability: 'service:inspect',
        command: 'systemctl is-active nginx',
        riskLevel: 'low',
      })
    );
    const evalSpy = vi.spyOn(tauriClient, 'evaluateOperationProposal').mockImplementation(() => deferredInspect.promise);

    const harness = safeMount(SnippetPanelHarness, {
      target,
      props: {
        activeHostId: 'web-prod-01',
        activeSessionId: 'sess-prod-01',
        activeSessionStatus: 'connected',
        onReviewCommand,
      },
    }) as any;

    await flushUi();
    switchToSnippetsTab();
    await flushUi();

    const searchInput = target.querySelector('[data-testid="snippet-search-input"]') as HTMLInputElement | null;
    expect(searchInput).not.toBeNull();
    if (!searchInput) throw new Error('Expected search input');

    // 1. Filter to 'is-active' so snip-7 is visible
    searchInput.value = 'is-active';
    searchInput.dispatchEvent(new Event('input', { bubbles: true }));
    await flushUi();

    let reviewBtn = target.querySelector('[data-testid="snippet-review-snip-7"]') as HTMLButtonElement | null;
    expect(reviewBtn).not.toBeNull();
    if (!reviewBtn) throw new Error('Expected review button for snip-7');
    expect(reviewBtn.disabled).toBe(false);

    // 2. Dispatch proposal review -> enters pending state
    reviewBtn.click();
    await flushUi();

    expect(evalSpy).toHaveBeenCalledTimes(1);
    expect(reviewBtn.disabled).toBe(true);
    expect(reviewBtn.textContent).toContain('正在准备提案...');

    // 3. Filter row away by searching '内存' -> snip-7 unmounted from DOM
    searchInput.value = '内存';
    searchInput.dispatchEvent(new Event('input', { bubbles: true }));
    await flushUi();

    expect(target.querySelector('[data-testid="snippet-review-snip-7"]')).toBeNull();
    expect(evalSpy).toHaveBeenCalledTimes(1);

    // 4. Filter row back by searching 'is-active' -> snip-7 remounts and retains duplicate lock
    searchInput.value = 'is-active';
    searchInput.dispatchEvent(new Event('input', { bubbles: true }));
    await flushUi();

    reviewBtn = target.querySelector('[data-testid="snippet-review-snip-7"]') as HTMLButtonElement | null;
    expect(reviewBtn).not.toBeNull();
    if (!reviewBtn) throw new Error('Expected remounted review button');
    expect(reviewBtn.disabled).toBe(true);
    expect(reviewBtn.textContent).toContain('正在准备提案...');

    // Re-clicking while still in-flight must not dispatch another eval
    reviewBtn.click();
    await flushUi();
    expect(evalSpy).toHaveBeenCalledTimes(1);

    // 5. Disconnect before resolving -> invalidates presentation epoch
    harness.setSessionStatus('disconnected');
    await flushUi();

    // 6. Settle deferred after disconnect
    deferredInspect.resolve(
      makeDemoEvaluation({
        hostId: 'web-prod-01',
        sessionId: 'sess-prod-01',
        proposalId: 'prop-deferred-inspect-01',
        capability: 'service:inspect',
        command: 'systemctl is-active nginx',
        riskLevel: 'low',
      })
    );
    await flushUi();

    // Stale resolution must be suppressed
    expect(onReviewCommand).not.toHaveBeenCalled();

    // 7. Verify origin change also suppresses stale review:
    // Create another deferred for host-orig
    const deferredOrigin = tracker.createDeferred<DemoEvaluationResult>(
      makeDemoEvaluation({
        hostId: 'host-orig',
        sessionId: 'sess-orig',
        proposalId: 'prop-deferred-origin',
        capability: 'service:inspect',
        command: 'systemctl is-active nginx',
        riskLevel: 'low',
      })
    );
    evalSpy.mockImplementation(() => deferredOrigin.promise);

    // Reconnect as host-orig
    harness.updateSession('host-orig', 'sess-orig', 'connected');
    await flushUi();

    reviewBtn = target.querySelector('[data-testid="snippet-review-snip-7"]') as HTMLButtonElement | null;
    expect(reviewBtn).not.toBeNull();
    if (!reviewBtn) throw new Error('Expected review button for snip-7 under host-orig');
    expect(reviewBtn.disabled).toBe(false);

    // Launch evaluation under host-orig
    reviewBtn.click();
    await flushUi();
    expect(evalSpy).toHaveBeenCalledTimes(2);

    // Switch origin to host-other
    harness.updateSession('host-other', 'sess-other', 'connected');
    await flushUi();

    // Settle old host-orig deferred
    deferredOrigin.resolve(
      makeDemoEvaluation({
        hostId: 'host-orig',
        sessionId: 'sess-orig',
        proposalId: 'prop-deferred-origin',
        capability: 'service:inspect',
        command: 'systemctl is-active nginx',
        riskLevel: 'low',
      })
    );
    await flushUi();

    // Callback must NOT fire for the departed origin
    expect(onReviewCommand).not.toHaveBeenCalled();
  });

  it('rejects mismatched native metadata with visible feedback and no review callback; disables review control on missing or offline session', async () => {
    const onReviewCommand = vi.fn();
    const evalSpy = vi.spyOn(tauriClient, 'evaluateOperationProposal');

    // Sub-case A: Mismatched native host/session result
    const mismatchedEval = makeDemoEvaluation({
      hostId: 'mismatched-foreign-host',
      sessionId: 'sess-expected',
      proposalId: 'prop-mismatch-inspect',
      capability: 'service:inspect',
      command: 'systemctl is-active nginx',
      riskLevel: 'low',
    });
    evalSpy.mockResolvedValueOnce(mismatchedEval);

    const harness = safeMount(SnippetPanelHarness, {
      target,
      props: {
        activeHostId: 'host-expected',
        activeSessionId: 'sess-expected',
        activeSessionStatus: 'connected',
        onReviewCommand,
      },
    }) as any;

    await flushUi();
    switchToSnippetsTab();
    await flushUi();

    let reviewBtn = target.querySelector('[data-testid="snippet-review-snip-7"]') as HTMLButtonElement | null;
    expect(reviewBtn).not.toBeNull();
    if (!reviewBtn) throw new Error('Expected review button for snip-7');
    expect(reviewBtn.disabled).toBe(false);

    reviewBtn.click();
    await flushUi();

    expect(evalSpy).toHaveBeenCalledTimes(1);
    expect(onReviewCommand).not.toHaveBeenCalled();

    const errorBox = target.querySelector('[data-testid="snippet-error"]');
    expect(errorBox).not.toBeNull();
    expect(errorBox?.textContent).toContain('原生评估返回的主机或会话元数据不匹配');
    expect(errorBox?.textContent).toContain('请求: host-expected/sess-expected');
    expect(errorBox?.textContent).toContain('返回: mismatched-foreign-host/sess-expected');

    // Lock is released after error
    expect(reviewBtn.disabled).toBe(false);

    // Sub-case B: Missing host disables review control and issues no request
    harness.updateSession(undefined, 'sess-expected', 'connected');
    await flushUi();

    expect(reviewBtn.disabled).toBe(true);
    expect(reviewBtn.title).toContain('未选择活动主机');
    reviewBtn.click();
    await flushUi();
    expect(evalSpy).toHaveBeenCalledTimes(1); // No new request dispatched

    // Sub-case C: Missing session ID disables review control and issues no request
    harness.updateSession('host-expected', undefined, 'connected');
    await flushUi();

    expect(reviewBtn.disabled).toBe(true);
    expect(reviewBtn.title).toContain('未选择活动会话');
    reviewBtn.click();
    await flushUi();
    expect(evalSpy).toHaveBeenCalledTimes(1);

    // Sub-case D: Offline/disconnected session status disables review control and issues no request
    harness.updateSession('host-expected', 'sess-expected', 'disconnected');
    await flushUi();

    expect(reviewBtn.disabled).toBe(true);
    expect(reviewBtn.title).toContain('SSH 会话未连接');
    reviewBtn.click();
    await flushUi();
    expect(evalSpy).toHaveBeenCalledTimes(1);

    // Sub-case E: Connecting session status disables review control and issues no request
    harness.setSessionStatus('connecting');
    await flushUi();

    expect(reviewBtn.disabled).toBe(true);
    expect(reviewBtn.title).toContain('SSH 会话正在连接');
    reviewBtn.click();
    await flushUi();
    expect(evalSpy).toHaveBeenCalledTimes(1);

    // Sub-case F: Error session status disables review control and issues no request
    harness.setSessionStatus('error');
    await flushUi();

    expect(reviewBtn.disabled).toBe(true);
    expect(reviewBtn.title).toContain('SSH 会话连接异常');
    reviewBtn.click();
    await flushUi();
    expect(evalSpy).toHaveBeenCalledTimes(1);
  });
});
