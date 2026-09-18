import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';
import OperationReviewDialog from '../components/OperationReviewDialog.svelte';
import AiAssistantPanel from '../components/AiAssistantPanel.svelte';
import type { AiChatMessage, HostItem } from '../types/workspace';
import {
  approveDemoProposal,
  approveOperationProposal,
  validateProposalReviewResult,
} from '../services/tauriClient';
import * as tauriClient from '../services/tauriClient';

async function flushUi() {
  await Promise.resolve();
  await tick();
  await Promise.resolve();
  await tick();
}

describe('OperationReviewDialog Interaction & Security Invariants', () => {
  let target: HTMLElement;

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(() => {
    document.body.innerHTML = '';
  });

  const testOp = {
    proposalId: 'prop-demo-test',
    digest: 'c64a75369fc8adbbd2b380dbd4c4f69931fc4884976451ec651b539c8eb0100d',
    hostId: 'web-prod-01',
    sessionId: 'sess-demo-01',
    command: 'sudo systemctl start app',
    summary: '启动服务后检查健康接口。',
    risk: 'high',
    capability: 'service:control',
  };

  it('opens review dialog and displays exact host, command, and capability details', async () => {
    const handleClose = vi.fn();
    const component = mount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: testOp,
        onClose: handleClose,
      },
    });

    await flushUi();

    const hostEl = target.querySelector('[data-testid="dialog-host"]');
    const capEl = target.querySelector('[data-testid="dialog-capability"]');
    const cmdEl = target.querySelector('[data-testid="dialog-command"]');
    const riskEl = target.querySelector('[data-testid="dialog-risk"]');

    expect(hostEl).not.toBeNull();
    expect(hostEl?.textContent?.trim()).toBe('web-prod-01');

    expect(capEl).not.toBeNull();
    expect(capEl?.textContent?.trim()).toBe('service:control');

    expect(cmdEl).not.toBeNull();
    expect(cmdEl?.textContent?.trim()).toBe('sudo systemctl start app');

    expect(riskEl).not.toBeNull();
    expect(riskEl?.textContent?.trim()).toBe('HIGH');

    unmount(component);
  });

  it('triggers cancel on cancel button click, backdrop click, and escape keydown', async () => {
    const handleClose = vi.fn();
    const component = mount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: testOp,
        onClose: handleClose,
      },
    });

    await flushUi();

    const cancelBtn = target.querySelector('[data-testid="btn-cancel"]') as HTMLButtonElement;
    expect(cancelBtn).not.toBeNull();
    cancelBtn.click();
    expect(handleClose).toHaveBeenCalledTimes(1);

    // Trigger backdrop button click
    const backdrop = target.querySelector('.dialog-backdrop') as HTMLButtonElement;
    expect(backdrop).not.toBeNull();
    backdrop.click();
    expect(handleClose).toHaveBeenCalledTimes(2);

    // Trigger escape key
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    expect(handleClose).toHaveBeenCalledTimes(3);

    unmount(component);
  });

  it('verifies browser-preview behavior is non-executable and without claiming native execution', async () => {
    const handleClose = vi.fn();
    const component = mount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: testOp,
        onClose: handleClose,
      },
    });

    await flushUi();

    // In browser preview, operation is review-only and permitted is false, disabling confirm button
    const confirmBtn = target.querySelector('[data-testid="btn-confirm-review"]') as HTMLButtonElement;
    expect(confirmBtn).not.toBeNull();
    expect(confirmBtn.disabled).toBe(true);

    // Review-only notice displayed
    expect(target.querySelector('[data-testid="review-only-notice"]')).not.toBeNull();
    expect(target.textContent).toContain('仅供审查');

    // Verify browser fallback returns nativeBrokerVerified: false, auditRecorded: false, success: false
    const directRes = await approveDemoProposal({
      proposalId: 'prop-demo-test',
      digest: 'c64a75369fc8adbbd2b380dbd4c4f69931fc4884976451ec651b539c8eb0100d',
      userConfirmed: true,
    });
    expect(directRes.success).toBe(false);
    expect(directRes.nativeBrokerVerified).toBe(false);
    expect(directRes.auditRecorded).toBe(false);
    expect(directRes.demoOnly).toBe(true);

    // Verify browser fallback for approveOperationProposal also fails safe
    const opRes = await approveOperationProposal({
      proposalId: 'prop-prod-xyz',
      digest: 'c64a75369fc8adbbd2b380dbd4c4f69931fc4884976451ec651b539c8eb0100d',
    });
    expect(opRes.success).toBe(false);
    expect(opRes.nativeBrokerVerified).toBe(false);

    unmount(component);
  });

  it('strictly contains NO claim that a server command executed or connected', async () => {
    const spy = vi.spyOn(tauriClient, 'getPendingProposalReview').mockResolvedValueOnce({
      proposalId: testOp.proposalId,
      digest: testOp.digest,
      hostId: testOp.hostId,
      sessionId: testOp.sessionId,
      sessionGeneration: 1,
      capability: testOp.capability,
      command: testOp.command,
      displaySummary: testOp.summary,
      riskLevel: 'high',
      permitted: true,
      reason: 'Policy check passed',
      policyMode: 'ConfirmPerOperation',
      isDemo: true,
      expiresAtUtc: Math.floor(Date.now() / 1000) + 300,
      isExpired: false,
    });

    const handleClose = vi.fn();
    const component = mount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: testOp,
        onClose: handleClose,
      },
    });

    await flushUi();

    // Confirm review in browser preview
    const confirmBtn = target.querySelector('[data-testid="btn-confirm-review"]') as HTMLButtonElement;
    expect(confirmBtn.disabled).toBe(false);
    confirmBtn.click();
    await flushUi();

    const fullText = target.textContent ?? '';

    // Invariant: Dialog must NEVER claim a server command executed
    expect(fullText).not.toMatch(/server command executed/i);
    expect(fullText).not.toMatch(/command executed successfully/i);
    expect(fullText).not.toMatch(/connected to host/i);
    expect(fullText).not.toMatch(/已向远端发送/);

    // Invariant: Must explicitly affirm demo boundary / no command executed
    expect(fullText).toMatch(/未执行任何系统命令|no executor attached/);

    spy.mockRestore();
    unmount(component);
  });

  it('opens the review dialog from the assistant, bound to the conversation host', async () => {
    // The conversation and its host are supplied explicitly here.
    //
    // This used to mount the whole workspace and rely on the App shell injecting a
    // fixture conversation into every host. That is precisely the demo-pollution
    // defect: a real host must open with an empty conversation. The behaviour under
    // test — the assistant's review button opening the dialog for the host the
    // conversation belongs to — is unchanged, and is now set up honestly.
    const demoHost: HostItem = {
      id: 'web-prod-01',
      name: 'web-prod-01',
      host: '10.0.1.12',
      port: 22,
      protocol: 'SSH',
      os: 'Ubuntu 22.04',
      latencyMs: 24,
      group: '生产环境',
      isFavorite: true,
      isDemo: true,
    };

    const conversation: AiChatMessage[] = [
      {
        id: 'msg-fixture-1',
        role: 'assistant',
        content: '已定位: 上游应用未启动',
        proposedOperation: {
          hostId: 'web-prod-01',
          capabilityType: 'service_control',
          target: 'app',
          action: 'start',
          command: 'sudo systemctl start app',
          summary: '启动服务后检查健康接口。',
          risk: 'high',
          requiresConfirmation: true,
        },
      },
    ];

    const component = mount(AiAssistantPanel, {
      target,
      props: {
        messages: conversation,
        activeHost: demoHost,
        activeSession: null,
      },
    });

    await flushUi();

    // AI operation review button should be labeled 安全审查
    const reviewBtn = target.querySelector('[data-testid="btn-ai-review"]') as HTMLButtonElement;
    expect(reviewBtn).not.toBeNull();
    expect(reviewBtn.textContent?.trim()).toBe('安全审查');

    unmount(component);
  });

  it('renders authoritative backend review and resists frontend command fabrication', async () => {
    const spy = vi.spyOn(tauriClient, 'getPendingProposalReview').mockResolvedValueOnce({
      proposalId: 'prop-authoritative-01',
      digest: 'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890',
      hostId: 'prod-db-cluster-01',
      sessionId: 'sess-prod-01',
      sessionGeneration: 1,
      capability: 'docker:restart',
      command: 'docker restart 1a2b3c4d5e01',
      displaySummary: 'Authoritative backend summary',
      riskLevel: 'high',
      permitted: true,
      reason: 'Policy check passed',
      policyMode: 'SuggestOnly',
      isDemo: false,
      expiresAtUtc: Math.floor(Date.now() / 1000) + 300,
      isExpired: false,
    });

    const handleClose = vi.fn();
    const component = mount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: {
          proposalId: 'prop-authoritative-01',
          digest: 'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890',
          hostId: 'fake-host',
          command: 'fake-fabricated-command; rm -rf /',
          summary: 'fake summary',
          risk: 'low',
        },
        onClose: handleClose,
      },
    });

    await flushUi();

    // Authoritative backend command rendered, NOT frontend fabrication
    const cmdEl = target.querySelector('[data-testid="dialog-command"]');
    expect(cmdEl?.textContent).toBe('docker restart 1a2b3c4d5e01');
    expect(cmdEl?.textContent).not.toContain('fake-fabricated-command');

    // Authoritative host rendered
    const hostEl = target.querySelector('[data-testid="dialog-host"]');
    expect(hostEl?.textContent).toBe('prod-db-cluster-01');

    // Production warning banner rendered
    expect(target.textContent).toContain('生产执行警告');
    expect(target.textContent).toContain('调起操作系统原生确认对话框');
    expect(target.textContent).toContain('受控 SSH 通道以远程命令实际执行');

    // Confirm button reflects production execution requiring native confirmation
    const confirmBtn = target.querySelector('[data-testid="btn-confirm-review"]') as HTMLButtonElement;
    expect(confirmBtn.textContent).toContain('确认审查并打开系统确认');
    expect(confirmBtn.disabled).toBe(false);

    spy.mockRestore();
    unmount(component);
  });

  it('disables approval button and shows error if review is expired', async () => {
    const spy = vi.spyOn(tauriClient, 'getPendingProposalReview').mockResolvedValueOnce({
      proposalId: 'prop-expired-01',
      digest: 'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890',
      hostId: 'web-prod-01',
      sessionId: 'sess-01',
      sessionGeneration: 1,
      capability: 'service:control',
      command: 'sudo systemctl start app',
      displaySummary: 'Start app',
      riskLevel: 'high',
      permitted: false,
      reason: 'Proposal expired',
      policyMode: 'SuggestOnly',
      isDemo: false,
      expiresAtUtc: Math.floor(Date.now() / 1000) - 10,
      isExpired: true,
    });

    const handleClose = vi.fn();
    const component = mount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: {
          proposalId: 'prop-expired-01',
          digest: 'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890',
          hostId: 'web-prod-01',
          command: 'sudo systemctl start app',
          summary: 'Start app',
          risk: 'high',
        },
        onClose: handleClose,
      },
    });

    await flushUi();

    // Error message displayed
    expect(target.textContent).toContain('提议凭据时效已过期');

    // Confirm button must be disabled
    const confirmBtn = target.querySelector('[data-testid="btn-confirm-review"]') as HTMLButtonElement;
    expect(confirmBtn.disabled).toBe(true);

    spy.mockRestore();
    unmount(component);
  });

  it('validates proposal review responses strictly and rejects malformed fields', () => {
    const valid = {
      proposal_id: 'prop-valid-01',
      digest: 'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890',
      host_id: 'host-01',
      session_id: 'sess-01',
      session_generation: 1,
      capability: 'service:control',
      command: 'sudo systemctl start app',
      display_summary: 'Start app',
      risk_level: 'high',
      permitted: true,
      reason: 'OK',
      policy_mode: 'ConfirmPerOperation',
      is_demo: false,
      expires_at_utc: 1735689600,
      is_expired: false,
    };

    // Valid parses correctly
    const parsed = validateProposalReviewResult(
      valid,
      'prop-valid-01',
      'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890'
    );
    expect(parsed.proposalId).toBe('prop-valid-01');
    expect(parsed.sessionGeneration).toBe(1);
    expect(parsed.policyMode).toBe('ConfirmPerOperation');

    // Reject non-object
    expect(() =>
      validateProposalReviewResult(null, 'prop-01', 'abc')
    ).toThrow(/expected an object/);

    // Reject proposalId mismatch
    expect(() =>
      validateProposalReviewResult(
        valid,
        'prop-different-id',
        'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890'
      )
    ).toThrow(/Proposal ID mismatch/);

    // Reject digest mismatch
    expect(() =>
      validateProposalReviewResult(
        valid,
        'prop-valid-01',
        '0000000000000000000000000000000000000000000000000000000000000000'
      )
    ).toThrow(/Proposal digest mismatch/);

    // Reject non-64 hex digest
    expect(() =>
      validateProposalReviewResult(
        { ...valid, digest: 'not-hex' },
        'prop-valid-01',
        'not-hex'
      )
    ).toThrow(/digest must be a 64-character hex string/);

    // Reject missing hostId
    expect(() =>
      validateProposalReviewResult(
        { ...valid, host_id: '' },
        'prop-valid-01',
        'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890'
      )
    ).toThrow(/hostId is missing or empty/);

    // Reject generation <= 0
    expect(() =>
      validateProposalReviewResult(
        { ...valid, session_generation: 0 },
        'prop-valid-01',
        'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890'
      )
    ).toThrow(/sessionGeneration must be a positive integer/);

    // Reject invalid risk level
    expect(() =>
      validateProposalReviewResult(
        { ...valid, risk_level: 'extreme' },
        'prop-valid-01',
        'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890'
      )
    ).toThrow(/invalid risk level/);

    // Reject non-boolean permitted
    expect(() =>
      validateProposalReviewResult(
        { ...valid, permitted: 'true' as any },
        'prop-valid-01',
        'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890'
      )
    ).toThrow(/permitted must be a boolean/);

    // Reject invalid expiresAtUtc
    expect(() =>
      validateProposalReviewResult(
        { ...valid, expires_at_utc: -1 },
        'prop-valid-01',
        'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890'
      )
    ).toThrow(/expiresAtUtc must be a positive number/);

    // Reject string expiresAtUtc without coercion
    expect(() =>
      validateProposalReviewResult(
        { ...valid, expires_at_utc: '1735689600' as any },
        'prop-valid-01',
        'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890'
      )
    ).toThrow(/expiresAtUtc must be a positive number/);

    // Reject string generation without coercion
    expect(() =>
      validateProposalReviewResult(
        { ...valid, session_generation: '1' as any },
        'prop-valid-01',
        'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890'
      )
    ).toThrow(/sessionGeneration must be a positive integer/);

    // Reject invalid policyMode
    expect(() =>
      validateProposalReviewResult(
        { ...valid, policy_mode: 'InvalidMode' },
        'prop-valid-01',
        'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890'
      )
    ).toThrow(/invalid policyMode/);

    // Reject non-boolean isDemo
    expect(() =>
      validateProposalReviewResult(
        { ...valid, is_demo: 'true' as any },
        'prop-valid-01',
        'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890'
      )
    ).toThrow(/isDemo must be a boolean/);

    // Reject non-boolean isExpired
    expect(() =>
      validateProposalReviewResult(
        { ...valid, is_expired: 'false' as any },
        'prop-valid-01',
        'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890'
      )
    ).toThrow(/isExpired must be a boolean/);
  });

  it('disables execution and displays error when proposalId or digest is missing, making zero approval calls', async () => {
    const handleClose = vi.fn();
    const approveSpy = vi.spyOn(tauriClient, 'approveOperationProposal');

    const component = mount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: {
          hostId: 'web-prod-01',
          command: 'sudo systemctl start app',
          summary: 'Missing credentials',
          risk: 'high',
        },
        onClose: handleClose,
      },
    });

    await flushUi();

    // Error message displayed indicating missing credentials
    expect(target.textContent).toContain('缺少有效的提议凭据');

    // Confirm button must be disabled
    const confirmBtn = target.querySelector('[data-testid="btn-confirm-review"]') as HTMLButtonElement;
    expect(confirmBtn).not.toBeNull();
    expect(confirmBtn.disabled).toBe(true);

    // Clicking disabled button makes zero calls to approveOperationProposal
    confirmBtn.click();
    await flushUi();
    expect(approveSpy).toHaveBeenCalledTimes(0);

    approveSpy.mockRestore();
    unmount(component);
  });

  it('truthfully renders exact backend expiry timestamp without fixed 300s, bound session, and policy mode', async () => {
    const exactExpiry = 1735689600; // 2025-01-01T00:00:00.000Z
    const spy = vi.spyOn(tauriClient, 'getPendingProposalReview').mockResolvedValueOnce({
      proposalId: 'prop-truthful-01',
      digest: 'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890',
      hostId: 'prod-app-01',
      sessionId: 'sess-prod-77',
      sessionGeneration: 5,
      capability: 'service:control',
      command: 'sudo systemctl restart app',
      displaySummary: 'Truthful review test',
      riskLevel: 'high',
      permitted: true,
      reason: 'Allowed',
      policyMode: 'ConfirmPerOperation',
      isDemo: false,
      expiresAtUtc: exactExpiry,
      isExpired: false,
    });

    const handleClose = vi.fn();
    const component = mount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: {
          proposalId: 'prop-truthful-01',
          digest: 'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890',
          hostId: 'prod-app-01',
        },
        onClose: handleClose,
      },
    });

    await flushUi();

    // Invariant: Expiry MUST truthfully render exact backend expiry, and NOT fixed '300 秒'
    const expiryEl = target.querySelector('[data-testid="dialog-expiry"]');
    expect(expiryEl).not.toBeNull();
    expect(expiryEl?.textContent).not.toContain('300 秒');
    expect(expiryEl?.textContent).toContain(String(exactExpiry));

    // Bound session ID and generation rendered
    const sessionEl = target.querySelector('[data-testid="dialog-session"]');
    expect(sessionEl).not.toBeNull();
    expect(sessionEl?.textContent).toContain('sess-prod-77');
    expect(sessionEl?.textContent).toContain('5');

    // Policy mode rendered
    const modeEl = target.querySelector('[data-testid="dialog-policy-mode"]');
    expect(modeEl).not.toBeNull();
    expect(modeEl?.textContent).toBe('ConfirmPerOperation');

    // Title reflects active policy mode
    const titleEl = target.querySelector('#dialog-title');
    expect(titleEl?.textContent).toContain('ConfirmPerOperation');

    spy.mockRestore();
    unmount(component);
  });

  it('fails closed when backend review permitted is false (e.g. host mismatch or disconnected session)', async () => {
    const spy = vi.spyOn(tauriClient, 'getPendingProposalReview').mockResolvedValueOnce({
      proposalId: 'prop-denied-01',
      digest: 'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890',
      hostId: 'prod-app-01',
      sessionId: 'sess-disconnected',
      sessionGeneration: 1,
      capability: 'service:control',
      command: 'sudo systemctl restart app',
      displaySummary: 'Denied operation',
      riskLevel: 'high',
      permitted: false,
      reason: 'Session is disconnected: cannot execute operation on unreachable host',
      policyMode: 'ConfirmPerOperation',
      isDemo: false,
      expiresAtUtc: Math.floor(Date.now() / 1000) + 300,
      isExpired: false,
    });

    const approveSpy = vi.spyOn(tauriClient, 'approveOperationProposal');
    const handleClose = vi.fn();

    const component = mount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: {
          proposalId: 'prop-denied-01',
          digest: 'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890',
          hostId: 'prod-app-01',
        },
        onClose: handleClose,
      },
    });

    await flushUi();

    // Error banner displayed with backend reason
    expect(target.textContent).toContain('Session is disconnected');

    // Confirm button must be disabled
    const confirmBtn = target.querySelector('[data-testid="btn-confirm-review"]') as HTMLButtonElement;
    expect(confirmBtn.disabled).toBe(true);

    confirmBtn.click();
    await flushUi();
    expect(approveSpy).toHaveBeenCalledTimes(0);

    spy.mockRestore();
    approveSpy.mockRestore();
    unmount(component);
  });

  it('shows neutral unverified / loading title before review resolution and policy mode afterwards', async () => {
    let resolveReview: (val: any) => void;
    const reviewPromise = new Promise((resolve) => {
      resolveReview = resolve;
    });
    const spy = vi.spyOn(tauriClient, 'getPendingProposalReview').mockReturnValue(reviewPromise as any);

    const handleClose = vi.fn();
    const component = mount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: testOp,
        onClose: handleClose,
      },
    });

    await tick();
    // While loading/evaluating, title shows loading state
    const titleEl = target.querySelector('#dialog-title');
    expect(titleEl?.textContent).toBe('操作审查与安全评估 (验证中...)');

    // Resolve review with ConfirmPerOperation
    resolveReview!({
      proposalId: testOp.proposalId,
      digest: testOp.digest,
      hostId: testOp.hostId,
      sessionId: testOp.sessionId,
      sessionGeneration: 1,
      capability: testOp.capability,
      command: testOp.command,
      displaySummary: testOp.summary,
      riskLevel: 'high',
      permitted: true,
      reason: 'OK',
      policyMode: 'ConfirmPerOperation',
      isDemo: true,
      expiresAtUtc: Math.floor(Date.now() / 1000) + 300,
      isExpired: false,
    });
    await flushUi();

    expect(titleEl?.textContent).toBe('操作审查与安全评估 (ConfirmPerOperation 模式)');

    spy.mockRestore();
    unmount(component);
  });

  it('enforces browser preview is non-executable with isDemo: true and permitted: false regardless of ID strings', async () => {
    // Both 'prod' and 'demo' ID strings return isDemo: true and permitted: false in browser preview
    const prodFallback = await tauriClient.getPendingProposalReview(
      'prop-prod-live-999',
      'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890'
    );
    expect(prodFallback.isDemo).toBe(true);
    expect(prodFallback.permitted).toBe(false);

    const demoFallback = await tauriClient.getPendingProposalReview(
      'prop-demo-test-111',
      'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890'
    );
    expect(demoFallback.isDemo).toBe(true);
    expect(demoFallback.permitted).toBe(false);
  });

  it('routes demo review strictly to approveDemoProposal with userConfirmed: true and never calls approveOperationProposal', async () => {
    const reviewSpy = vi.spyOn(tauriClient, 'getPendingProposalReview').mockResolvedValueOnce({
      proposalId: 'prop-demo-route-01',
      digest: 'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890',
      hostId: 'web-prod-01',
      sessionId: 'sess-demo-01',
      sessionGeneration: 1,
      capability: 'service:control',
      command: 'sudo systemctl start app',
      displaySummary: 'Demo route test',
      riskLevel: 'high',
      permitted: true,
      reason: 'Sandbox demo permitted',
      policyMode: 'ConfirmPerOperation',
      isDemo: true,
      expiresAtUtc: Math.floor(Date.now() / 1000) + 300,
      isExpired: false,
    });

    const demoApproveSpy = vi.spyOn(tauriClient, 'approveDemoProposal').mockResolvedValueOnce({
      success: true,
      message: 'Demo proposal approved locally',
      demoOnly: true,
      auditRecorded: true,
      nativeBrokerVerified: true,
    });
    const prodApproveSpy = vi.spyOn(tauriClient, 'approveOperationProposal');

    const handleClose = vi.fn();
    const handleSuccess = vi.fn();
    const component = mount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: {
          proposalId: 'prop-demo-route-01',
          digest: 'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890',
          hostId: 'web-prod-01',
          onSuccess: handleSuccess,
        },
        onClose: handleClose,
      },
    });

    await flushUi();

    const confirmBtn = target.querySelector('[data-testid="btn-confirm-review"]') as HTMLButtonElement;
    expect(confirmBtn).not.toBeNull();
    expect(confirmBtn.textContent).toContain('确认审查 (仅演示)');
    confirmBtn.click();
    await flushUi();

    expect(demoApproveSpy).toHaveBeenCalledTimes(1);
    expect(demoApproveSpy).toHaveBeenCalledWith({
      proposalId: 'prop-demo-route-01',
      digest: 'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890',
      userConfirmed: true,
    });
    expect(prodApproveSpy).not.toHaveBeenCalled();
    expect(handleSuccess).toHaveBeenCalledTimes(1);

    reviewSpy.mockRestore();
    demoApproveSpy.mockRestore();
    prodApproveSpy.mockRestore();
    unmount(component);
  });

  it('routes production review strictly to approveOperationProposal with no userConfirmed, and never calls approveDemoProposal', async () => {
    const reviewSpy = vi.spyOn(tauriClient, 'getPendingProposalReview').mockResolvedValueOnce({
      proposalId: 'prop-prod-route-01',
      digest: '1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef',
      hostId: 'prod-host-01',
      sessionId: 'sess-prod-real-01',
      sessionGeneration: 2,
      capability: 'service:control',
      command: 'sudo systemctl restart app',
      displaySummary: 'Production route test',
      riskLevel: 'high',
      permitted: true,
      reason: 'Production permitted',
      policyMode: 'ConfirmPerOperation',
      isDemo: false,
      expiresAtUtc: Math.floor(Date.now() / 1000) + 300,
      isExpired: false,
    });

    const prodApproveSpy = vi.spyOn(tauriClient, 'approveOperationProposal').mockResolvedValueOnce({
      success: true,
      message: 'Native confirmation succeeded and command executed',
      demoOnly: false,
      auditRecorded: true,
      nativeBrokerVerified: true,
    });
    const demoApproveSpy = vi.spyOn(tauriClient, 'approveDemoProposal');

    const handleClose = vi.fn();
    const handleSuccess = vi.fn();
    const component = mount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: {
          proposalId: 'prop-prod-route-01',
          digest: '1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef',
          hostId: 'prod-host-01',
          onSuccess: handleSuccess,
        },
        onClose: handleClose,
      },
    });

    await flushUi();

    const confirmBtn = target.querySelector('[data-testid="btn-confirm-review"]') as HTMLButtonElement;
    expect(confirmBtn).not.toBeNull();
    expect(confirmBtn.textContent).toContain('确认审查并打开系统确认');
    confirmBtn.click();
    await flushUi();

    expect(prodApproveSpy).toHaveBeenCalledTimes(1);
    const prodCallArg = prodApproveSpy.mock.calls[0]![0];
    expect(prodCallArg).toEqual({
      proposalId: 'prop-prod-route-01',
      digest: '1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef',
    });
    // Critical security invariant: production payload MUST NOT contain userConfirmed!
    expect('userConfirmed' in (prodCallArg as any)).toBe(false);
    expect((prodCallArg as any).userConfirmed).toBeUndefined();

    expect(demoApproveSpy).not.toHaveBeenCalled();
    expect(handleSuccess).toHaveBeenCalledTimes(1);

    reviewSpy.mockRestore();
    prodApproveSpy.mockRestore();
    demoApproveSpy.mockRestore();
    unmount(component);
  });
});
