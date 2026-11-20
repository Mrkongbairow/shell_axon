import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, tick, flushSync } from 'svelte';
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
    proposalId: 'prop-snippet-search-test-1',
    digest: '11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff',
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

describe('Command Snippet Search UI & Interactive Regressions', () => {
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
    const snipTab = target.querySelector('[data-testid="tool-tab-snippets"]') as HTMLButtonElement;
    expect(snipTab).not.toBeNull();
    snipTab.click();
  }

  it('matches Chinese title, uppercase command, multi-match category, trims whitespace, shows truthful counts, empty status, and restores full list with focused input on clear', async () => {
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

    // 1. Initial 7 snippets present with truthful 7 / 7 count and controls
    const searchInput = target.querySelector('[data-testid="snippet-search-input"]') as HTMLInputElement;
    expect(searchInput).not.toBeNull();
    expect(searchInput.type).toBe('search');
    expect(searchInput.getAttribute('aria-label')).toBe('搜索命令片段');

    const searchLabel = target.querySelector('label[for="snippet-search-input"]');
    expect(searchLabel).not.toBeNull();
    expect(searchLabel?.textContent).toContain('搜索命令片段');

    const clearBtn = target.querySelector('[data-testid="snippet-search-clear"]') as HTMLButtonElement;
    expect(clearBtn).not.toBeNull();
    expect(clearBtn.getAttribute('aria-label')).toBe('清空命令片段搜索');
    expect(clearBtn.getAttribute('title')).toBe('清空命令片段搜索');

    const countBadge = target.querySelector('[data-testid="snippet-search-count"]') as HTMLElement;
    expect(countBadge).not.toBeNull();
    expect(countBadge.getAttribute('aria-live')).toBe('polite');
    expect(countBadge.getAttribute('aria-atomic')).toBe('true');
    expect(countBadge.textContent?.trim()).toBe('7 / 7');

    let cards = target.querySelectorAll('.snippet-card');
    expect(cards.length).toBe(7);
    expect(target.querySelector('[data-testid="snippet-empty-status"]')).toBeNull();

    // 2. Chinese title query: '内存' -> 1 match (snip-5: '内存使用分析')
    searchInput.value = '内存';
    searchInput.dispatchEvent(new Event('input', { bubbles: true }));
    await flushUi();

    expect(countBadge.textContent?.trim()).toBe('1 / 7');
    cards = target.querySelectorAll('.snippet-card');
    expect(cards.length).toBe(1);
    const cardMemory = cards.item(0);
    expect(cardMemory).not.toBeNull();
    if (!cardMemory) throw new Error('Expected snippet card at index 0');
    expect(cardMemory.querySelector('.snip-title')?.textContent).toBe('内存使用分析');
    expect(target.querySelector('[data-testid="snippet-empty-status"]')).toBeNull();

    // 3. Uppercase command query: '  JOURNALCTL  ' -> 1 match (snip-2: '查看近期错误日志')
    searchInput.value = '  JOURNALCTL  ';
    searchInput.dispatchEvent(new Event('input', { bubbles: true }));
    await flushUi();

    expect(countBadge.textContent?.trim()).toBe('1 / 7');
    cards = target.querySelectorAll('.snippet-card');
    expect(cards.length).toBe(1);
    const cardJournal = cards.item(0);
    expect(cardJournal).not.toBeNull();
    if (!cardJournal) throw new Error('Expected snippet card at index 0');
    expect(cardJournal.querySelector('.snip-title')?.textContent).toBe('查看近期错误日志');
    expect(cardJournal.querySelector('.snippet-code')?.textContent).toContain('journalctl');

    // 4. Category query returning 2 items: '系统诊断' -> snip-5 and snip-6
    searchInput.value = '系统诊断';
    searchInput.dispatchEvent(new Event('input', { bubbles: true }));
    await flushUi();

    expect(countBadge.textContent?.trim()).toBe('2 / 7');
    cards = target.querySelectorAll('.snippet-card');
    expect(cards.length).toBe(2);
    const matchedTitles = Array.from(cards).map((c) => c.querySelector('.snip-title')?.textContent);
    expect(matchedTitles).toEqual(['内存使用分析', '磁盘剩余空间']);

    // 5. Whitespace query: '   ' -> trims to empty, restores all 7
    searchInput.value = '   ';
    searchInput.dispatchEvent(new Event('input', { bubbles: true }));
    await flushUi();

    expect(countBadge.textContent?.trim()).toBe('7 / 7');
    cards = target.querySelectorAll('.snippet-card');
    expect(cards.length).toBe(7);

    // 6. Explicit no-match query -> 0 / 7 and explicit friendly empty status
    searchInput.value = 'nomatch_query_token_404';
    searchInput.dispatchEvent(new Event('input', { bubbles: true }));
    await flushUi();

    expect(countBadge.textContent?.trim()).toBe('0 / 7');
    cards = target.querySelectorAll('.snippet-card');
    expect(cards.length).toBe(0);
    const emptyStatus = target.querySelector('[data-testid="snippet-empty-status"]') as HTMLElement;
    expect(emptyStatus).not.toBeNull();
    expect(emptyStatus.getAttribute('role')).toBe('status');
    expect(emptyStatus.textContent).toContain('未找到匹配的命令片段');

    // 7. Clear interaction -> restores all 7, removes empty status, returns focus to search input
    clearBtn.click();
    await flushUi();

    expect(searchInput.value).toBe('');
    expect(countBadge.textContent?.trim()).toBe('7 / 7');
    cards = target.querySelectorAll('.snippet-card');
    expect(cards.length).toBe(7);
    expect(target.querySelector('[data-testid="snippet-empty-status"]')).toBeNull();
    expect(document.activeElement).toBe(searchInput);

    // 8. Query/clear interactions never triggered prefill, review or evaluation
    expect(onPrefillCommand).not.toHaveBeenCalled();
    expect(onReviewCommand).not.toHaveBeenCalled();
    expect(evalSpy).not.toHaveBeenCalled();
  });

  it('filtered manual snippet prefills the exact original command; filtered controlled snippet dispatches typed capability and native proposal, disabled when disconnected', async () => {
    const onPrefillCommand = vi.fn();
    const onReviewCommand = vi.fn();
    const nativeCommand = '/bin/systemctl restart app.service';
    const evalMock = makeDemoEvaluation({
      hostId: 'web-prod-01',
      sessionId: 'sess-prod-01',
      command: nativeCommand,
    });
    const evalSpy = vi.spyOn(tauriClient, 'evaluateOperationProposal').mockResolvedValue(evalMock);

    const harness = safeMount(SnippetPanelHarness, {
      target,
      props: {
        activeHostId: 'web-prod-01',
        activeSessionId: 'sess-prod-01',
        activeSessionStatus: 'connected',
        onPrefillCommand,
        onReviewCommand,
      },
    }) as any;

    await flushUi();
    switchToSnippetsTab();
    await flushUi();

    const searchInput = target.querySelector('[data-testid="snippet-search-input"]') as HTMLInputElement;
    expect(searchInput).not.toBeNull();

    // Sub-case A: Filter for Nginx manual snippet and trigger prefill
    searchInput.value = 'Nginx';
    searchInput.dispatchEvent(new Event('input', { bubbles: true }));
    await flushUi();

    const prefillBtn = target.querySelector('.btn-snip-action.execute') as HTMLButtonElement;
    expect(prefillBtn).not.toBeNull();
    prefillBtn.click();
    await flushUi();

    expect(onPrefillCommand).toHaveBeenCalledTimes(1);
    expect(onPrefillCommand).toHaveBeenCalledWith('sudo systemctl status nginx');
    expect(evalSpy).not.toHaveBeenCalled();
    expect(onReviewCommand).not.toHaveBeenCalled();

    // Sub-case B: Filter for restart controlled snippet and trigger controlled review
    searchInput.value = '重启';
    searchInput.dispatchEvent(new Event('input', { bubbles: true }));
    await flushUi();

    const reviewBtn = target.querySelector('[data-testid="snippet-review-snip-3"]') as HTMLButtonElement;
    expect(reviewBtn).not.toBeNull();
    expect(reviewBtn.disabled).toBe(false);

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

    expect(onReviewCommand).toHaveBeenCalledTimes(1);
    expect(onReviewCommand).toHaveBeenCalledWith(
      expect.objectContaining({
        hostId: 'web-prod-01',
        sessionId: 'sess-prod-01',
        proposalId: evalMock.proposalId,
        digest: evalMock.digest,
        command: nativeCommand,
        summary: '平滑重启主应用',
        capability: 'service:control',
      })
    );

    // Sub-case C: Disconnected session status leaves filtered controlled action disabled
    harness.setSessionStatus('disconnected');
    await flushUi();

    const disconnectedReviewBtn = target.querySelector('[data-testid="snippet-review-snip-3"]') as HTMLButtonElement;
    expect(disconnectedReviewBtn).not.toBeNull();
    expect(disconnectedReviewBtn.disabled).toBe(true);

    disconnectedReviewBtn.click();
    await flushUi();
    expect(evalSpy).toHaveBeenCalledTimes(1); // No new evaluation dispatched
  });

  it('preserves in-flight proposal single-flight lock across filtering row away and restoring it', async () => {
    const onReviewCommand = vi.fn();
    const nativeCommand = '/bin/systemctl restart app.service';
    const evalDeferred = tracker.createDeferred<DemoEvaluationResult>(
      makeDemoEvaluation({
        hostId: 'web-prod-01',
        sessionId: 'sess-prod-01',
        command: nativeCommand,
      })
    );
    const evalSpy = vi.spyOn(tauriClient, 'evaluateOperationProposal').mockImplementation(() => evalDeferred.promise);

    safeMount(SnippetPanelHarness, {
      target,
      props: {
        activeHostId: 'web-prod-01',
        activeSessionId: 'sess-prod-01',
        activeSessionStatus: 'connected',
        onReviewCommand,
      },
    });

    await flushUi();
    switchToSnippetsTab();
    await flushUi();

    const searchInput = target.querySelector('[data-testid="snippet-search-input"]') as HTMLInputElement;
    expect(searchInput).not.toBeNull();

    // 1. Filter to '重启' so snip-3 is visible
    searchInput.value = '重启';
    searchInput.dispatchEvent(new Event('input', { bubbles: true }));
    await flushUi();

    const reviewBtn = target.querySelector('[data-testid="snippet-review-snip-3"]') as HTMLButtonElement;
    expect(reviewBtn).not.toBeNull();
    expect(reviewBtn.disabled).toBe(false);

    // 2. Dispatch proposal review -> enters pending state
    reviewBtn.click();
    await flushUi();

    expect(evalSpy).toHaveBeenCalledTimes(1);
    expect(reviewBtn.disabled).toBe(true);
    expect(reviewBtn.textContent).toContain('正在准备提案...');

    // 3. Filter row away by searching '磁盘' -> snip-3 unmounted from DOM
    searchInput.value = '磁盘';
    searchInput.dispatchEvent(new Event('input', { bubbles: true }));
    await flushUi();

    expect(target.querySelector('[data-testid="snippet-review-snip-3"]')).toBeNull();
    expect(evalSpy).toHaveBeenCalledTimes(1);

    // 4. Filter row back by searching '重启' -> snip-3 remounts and retains single-flight lock
    searchInput.value = '重启';
    searchInput.dispatchEvent(new Event('input', { bubbles: true }));
    await flushUi();

    const restoredReviewBtn = target.querySelector('[data-testid="snippet-review-snip-3"]') as HTMLButtonElement;
    expect(restoredReviewBtn).not.toBeNull();
    expect(restoredReviewBtn.disabled).toBe(true);
    expect(restoredReviewBtn.textContent).toContain('正在准备提案...');

    // Re-clicking while still in-flight must not dispatch another eval
    restoredReviewBtn.click();
    await flushUi();
    expect(evalSpy).toHaveBeenCalledTimes(1);

    // 5. Settle the in-flight proposal -> handler ownership fires and button restores to idle
    evalDeferred.resolve(
      makeDemoEvaluation({
        hostId: 'web-prod-01',
        sessionId: 'sess-prod-01',
        command: nativeCommand,
      })
    );
    await flushUi();

    expect(onReviewCommand).toHaveBeenCalledTimes(1);
    expect(onReviewCommand).toHaveBeenCalledWith(
      expect.objectContaining({
        hostId: 'web-prod-01',
        sessionId: 'sess-prod-01',
        command: nativeCommand,
      })
    );

    expect(restoredReviewBtn.disabled).toBe(false);
    expect(restoredReviewBtn.textContent).toContain('🛡️ 安全审查执行');
  });
});
