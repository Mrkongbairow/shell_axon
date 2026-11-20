/**
 * Focused tests for UI Redesign Phase 4: Operation Review Dialog.
 *
 * Verifies:
 * 1. Prototype visual hierarchy matching preview.html:
 *    - Authoritative target host, session, capability, risk, displaySummary, and complete literal command
 *      are visible immediately in the primary review grid and command preview box.
 *    - Technical metadata (SHA-256 Digest, Proposal ID, Policy Mode, Expiry Window) is grouped into a
 *      default-collapsed semantic <details> element with selectable and copyable content.
 * 2. Toggle interaction on <summary> properly expands and collapses the technical metadata details.
 * 3. Explicit confirmation path: opening dialog or toggling details makes ZERO approval calls; approval
 *    is strictly triggered upon explicit user click on the confirm button.
 * 4. Exact argument bindings: Live review calls approveOperationProposal with exact { proposalId, digest }
 *    and NEVER includes userConfirmed; Demo review calls approveDemoProposal with userConfirmed: true.
 * 5. Capability-specific factual effects:
 *    - file:read -> read-only factual notice, no claims of SFTP mutation or remote command execution;
 *    - sftp:upload / sftp:delete -> remote file operation warning via controlled SFTP channel;
 *    - service:control / shell:execute -> remote command execution warning via controlled SSH channel;
 *    - unknown capability -> neutral controlled operation warning without inventing transports.
 * 6. Fail-closed invariants:
 *    - Review-only / policy refusal -> visible refusal notice, disabled confirm button, 0 approval calls;
 *    - Expired review -> visible expiration notice, disabled confirm button, 0 approval calls;
 *    - Missing proposalId / digest -> visible failure notice, 0 approval calls.
 * 7. Error handling & cancellation:
 *    - Evaluation failure and approval failure render truthful error notices;
 *    - Cancel button, close icon button, backdrop click, and Escape key trigger onClose.
 * 8. Truthful native confirmation:
 *    - Explains Tauri native message dialog (tauri_plugin_dialog), NOT Windows UAC/Polkit or hardware elevation;
 *    - Strictly avoids claiming execution succeeded until actual returned result.
 * 9. Command preservation:
 *    - Complete literal canonical command/path is preserved without truncation or layout ellipsis.
 *
 * JSDOM Layout Boundary Declaration:
 * In JSDOM, CSS layout box calculations (e.g. getBoundingClientRect width/height) are synthetic.
 * The test suite asserts DOM hierarchy, class tokens, accessibility attributes, and semantic containers
 * rather than relying on browser rendering engine pixels.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';
import OperationReviewDialog from '../components/OperationReviewDialog.svelte';
import * as tauriClient from '../services/tauriClient';
import type { ProposalReviewResult } from '../types/security';

async function flushUi() {
  for (let i = 0; i < 6; i++) {
    await Promise.resolve();
    await tick();
  }
}

describe('UI Redesign Phase 4: OperationReviewDialog Presentation & Invariants', () => {
  let target: HTMLElement;
  const mountedInstances = new Set<Record<string, unknown>>();

  function safeMount<T extends Record<string, unknown>>(comp: any, options: any): T {
    const inst = mount(comp, options);
    mountedInstances.add(inst as Record<string, unknown>);
    return inst as T;
  }

  async function safeUnmount(inst: any) {
    if (mountedInstances.has(inst)) {
      mountedInstances.delete(inst);
      await unmount(inst);
    }
  }

  beforeEach(() => {
    mountedInstances.clear();
    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(async () => {
    const cleanupErrors: unknown[] = [];
    for (const inst of Array.from(mountedInstances)) {
      mountedInstances.delete(inst);
      try {
        await unmount(inst);
      } catch (err) {
        cleanupErrors.push(err);
      }
    }

    try {
      await flushUi();
      document.body.innerHTML = '';
      vi.restoreAllMocks();
    } catch (err) {
      cleanupErrors.push(err);
    }

    if (cleanupErrors.length > 0) {
      throw cleanupErrors[0];
    }
  });

  const liveReviewFixture: ProposalReviewResult = {
    proposalId: 'prop-live-001',
    digest: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    hostId: 'web-prod-01',
    sessionId: 'sess-18320',
    sessionGeneration: 1,
    capability: 'service:control',
    command: 'sudo systemctl start app',
    displaySummary: '上游应用停止监听 3000 端口，建议拉起 app.service 以恢复流量',
    riskLevel: 'high',
    permitted: true,
    reason: 'Policy check passed',
    policyMode: 'ConfirmPerOperation',
    isDemo: false,
    expiresAtUtc: 1735689600,
    isExpired: false,
  };

  it('displays authoritative target and literal command in primary grid while technical metadata is default-collapsed', async () => {
    const getReviewSpy = vi.spyOn(tauriClient, 'getPendingProposalReview').mockResolvedValueOnce(liveReviewFixture);
    const handleClose = vi.fn();

    const component = safeMount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: {
          proposalId: liveReviewFixture.proposalId,
          digest: liveReviewFixture.digest,
          hostId: 'unverified-frontend-host',
          command: 'unverified-frontend-command',
        },
        onClose: handleClose,
      },
    });

    try {
      await flushUi();

      // Heading is simple 操作审查
      const titleEl = target.querySelector('#dialog-title');
      expect(titleEl?.textContent?.trim()).toBe('操作审查');

      // Authoritative host, not unverified frontend hint; allows native text selection
      const hostEl = target.querySelector('[data-testid="dialog-host"]');
      expect(hostEl).not.toBeNull();
      expect(hostEl?.textContent?.trim()).toBe('web-prod-01');
      expect(hostEl?.classList.contains('selectable')).toBe(true);

      // Status tag reflects live native confirmation ready
      const statusEl = target.querySelector('[data-testid="dialog-review-status"]');
      expect(statusEl?.textContent).toContain('待系统原生确认');

      // Authoritative session and generation
      const sessionEl = target.querySelector('[data-testid="dialog-session"]');
      expect(sessionEl).not.toBeNull();
      expect(sessionEl?.textContent).toContain('sess-18320');
      expect(sessionEl?.textContent).toContain('1');

      // Authoritative capability & risk
      const capEl = target.querySelector('[data-testid="dialog-capability"]');
      expect(capEl?.textContent?.trim()).toBe('service:control');
      const riskEl = target.querySelector('[data-testid="dialog-risk"]');
      expect(riskEl?.textContent?.trim()).toBe('HIGH');

      // Authoritative reason / summary
      const reasonEl = target.querySelector('[data-testid="dialog-reason"]');
      expect(reasonEl?.textContent).toContain('上游应用停止监听 3000 端口');

      // Authoritative command is rendered in full without truncation, allows native text selection
      const cmdEl = target.querySelector('[data-testid="dialog-command"]');
      expect(cmdEl?.textContent?.trim()).toBe('sudo systemctl start app');
      expect(cmdEl?.classList.contains('selectable')).toBe(true);

      // Technical metadata <details> must exist and be default-collapsed
      const detailsEl = target.querySelector('[data-testid="technical-metadata-details"]') as HTMLDetailsElement;
      expect(detailsEl).not.toBeNull();
      expect(detailsEl.open).toBe(false);

      // Metadata elements exist inside the details subtree
      const digestEl = detailsEl.querySelector('[data-testid="dialog-digest"]');
      const proposalIdEl = detailsEl.querySelector('[data-testid="dialog-proposal-id"]');
      const modeEl = detailsEl.querySelector('[data-testid="dialog-policy-mode"]');
      const expiryEl = detailsEl.querySelector('[data-testid="dialog-expiry"]');

      expect(digestEl?.textContent?.trim()).toBe(liveReviewFixture.digest);
      expect(proposalIdEl?.textContent?.trim()).toBe(liveReviewFixture.proposalId);
      expect(modeEl?.textContent?.trim()).toBe('ConfirmPerOperation');
      expect(expiryEl?.textContent).toContain('1735689600');
    } finally {
      getReviewSpy.mockRestore();
      await safeUnmount(component);
    }
  });

  it('allows expanding and collapsing technical metadata details via summary click with selectable content', async () => {
    const getReviewSpy = vi.spyOn(tauriClient, 'getPendingProposalReview').mockResolvedValueOnce(liveReviewFixture);
    const handleClose = vi.fn();

    const component = safeMount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: {
          proposalId: liveReviewFixture.proposalId,
          digest: liveReviewFixture.digest,
          hostId: liveReviewFixture.hostId,
        },
        onClose: handleClose,
      },
    });

    try {
      await flushUi();

      const detailsEl = target.querySelector('[data-testid="technical-metadata-details"]') as HTMLDetailsElement;
      const toggleEl = target.querySelector('[data-testid="technical-metadata-toggle"]') as HTMLElement;
      expect(detailsEl).not.toBeNull();
      expect(toggleEl).not.toBeNull();
      expect(detailsEl.open).toBe(false);

      // First click: expands details
      toggleEl.click();
      await flushUi();
      expect(detailsEl.open).toBe(true);

      // Verify selectable classes on technical hashes for easy copying
      const digestEl = target.querySelector('[data-testid="dialog-digest"]');
      const propIdEl = target.querySelector('[data-testid="dialog-proposal-id"]');
      expect(digestEl?.classList.contains('selectable')).toBe(true);
      expect(propIdEl?.classList.contains('selectable')).toBe(true);

      // Second click: collapses details back
      toggleEl.click();
      await flushUi();
      expect(detailsEl.open).toBe(false);
    } finally {
      getReviewSpy.mockRestore();
      await safeUnmount(component);
    }
  });

  it('requires explicit click on confirm button; does not trigger approval on load or metadata toggle', async () => {
    const getReviewSpy = vi.spyOn(tauriClient, 'getPendingProposalReview').mockResolvedValueOnce(liveReviewFixture);
    const approveOpSpy = vi.spyOn(tauriClient, 'approveOperationProposal').mockResolvedValueOnce({
      success: true,
      message: 'Operation approved and executed',
      demoOnly: false,
      auditRecorded: true,
      nativeBrokerVerified: true,
    });
    const approveDemoSpy = vi.spyOn(tauriClient, 'approveDemoProposal');
    const handleSuccess = vi.fn();

    const component = safeMount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: {
          proposalId: liveReviewFixture.proposalId,
          digest: liveReviewFixture.digest,
          hostId: liveReviewFixture.hostId,
          onSuccess: handleSuccess,
        },
        onClose: vi.fn(),
      },
    });

    try {
      await flushUi();

      // Invariant: mounting must make 0 approval calls
      expect(approveOpSpy).not.toHaveBeenCalled();
      expect(approveDemoSpy).not.toHaveBeenCalled();

      // Toggling technical metadata makes 0 approval calls
      const toggleEl = target.querySelector('[data-testid="technical-metadata-toggle"]') as HTMLElement;
      toggleEl.click();
      await flushUi();
      toggleEl.click();
      await flushUi();
      expect(approveOpSpy).not.toHaveBeenCalled();
      expect(approveDemoSpy).not.toHaveBeenCalled();

      // Only explicit click on confirm button triggers approval
      const confirmBtn = target.querySelector('[data-testid="btn-confirm-review"]') as HTMLButtonElement;
      expect(confirmBtn).not.toBeNull();
      expect(confirmBtn.disabled).toBe(false);
      expect(confirmBtn.textContent).toContain('确认审查并打开系统确认');

      confirmBtn.click();
      await flushUi();

      expect(approveOpSpy).toHaveBeenCalledTimes(1);
      const approveArg = approveOpSpy.mock.calls[0]![0];
      expect(approveArg).toEqual({
        proposalId: liveReviewFixture.proposalId,
        digest: liveReviewFixture.digest,
      });
      // Absolute security requirement: live payload MUST NOT contain userConfirmed
      expect('userConfirmed' in (approveArg as any)).toBe(false);
      expect(approveDemoSpy).not.toHaveBeenCalled();
      expect(handleSuccess).toHaveBeenCalledTimes(1);

      // Shows approval result card
      const resultCard = target.querySelector('[data-testid="approval-result-card"]');
      expect(resultCard).not.toBeNull();
      expect(target.querySelector('[data-testid="approval-message"]')?.textContent).toBe('Operation approved and executed');

      // Completed state removes prospective warning banner, step explanation, and confirm button
      expect(target.querySelector('[data-testid="review-live-warning"]')).toBeNull();
      expect(target.querySelector('[data-testid="truthful-step-explanation"]')).toBeNull();
      expect(target.querySelector('[data-testid="btn-confirm-review"]')).toBeNull();
      expect(target.querySelector('[data-testid="btn-finish"]')?.textContent).toBe('完成并关闭');
    } finally {
      getReviewSpy.mockRestore();
      approveOpSpy.mockRestore();
      approveDemoSpy.mockRestore();
      await safeUnmount(component);
    }
  });

  it('routes demo proposal strictly to approveDemoProposal with userConfirmed: true and never calls approveOperationProposal', async () => {
    const demoFixture: ProposalReviewResult = {
      ...liveReviewFixture,
      proposalId: 'prop-demo-999',
      digest: 'a1b2c3d4e5f60718293a4b5c6d7e8f901a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d',
      isDemo: true,
    };

    const getReviewSpy = vi.spyOn(tauriClient, 'getPendingProposalReview').mockResolvedValueOnce(demoFixture);
    const approveDemoSpy = vi.spyOn(tauriClient, 'approveDemoProposal').mockResolvedValueOnce({
      success: true,
      message: 'Demo proposal validated',
      demoOnly: true,
      auditRecorded: true,
      nativeBrokerVerified: true,
    });
    const approveOpSpy = vi.spyOn(tauriClient, 'approveOperationProposal');
    const handleSuccess = vi.fn();

    const component = safeMount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: {
          proposalId: demoFixture.proposalId,
          digest: demoFixture.digest,
          hostId: demoFixture.hostId,
          onSuccess: handleSuccess,
        },
        onClose: vi.fn(),
      },
    });

    try {
      await flushUi();

      // Check demo button text and status tag
      const confirmBtn = target.querySelector('[data-testid="btn-confirm-review"]') as HTMLButtonElement;
      expect(confirmBtn.textContent).toContain('确认审查 (仅演示)');

      const statusTag = target.querySelector('[data-testid="dialog-review-status"]');
      expect(statusTag?.textContent).toContain('隔离演示待确认');

      // Click confirm button
      confirmBtn.click();
      await flushUi();

      expect(approveDemoSpy).toHaveBeenCalledTimes(1);
      expect(approveDemoSpy).toHaveBeenCalledWith({
        proposalId: demoFixture.proposalId,
        digest: demoFixture.digest,
        userConfirmed: true,
      });
      expect(approveOpSpy).not.toHaveBeenCalled();
      expect(handleSuccess).toHaveBeenCalledTimes(1);
    } finally {
      getReviewSpy.mockRestore();
      approveDemoSpy.mockRestore();
      approveOpSpy.mockRestore();
      await safeUnmount(component);
    }
  });

  it('truthfully formats read-only file effects, SFTP mutations, remote commands, and unknown capabilities', async () => {
    // 1. file:read
    const fileReadFixture: ProposalReviewResult = {
      ...liveReviewFixture,
      capability: 'file:read',
      command: 'head -n 20 /etc/hosts',
    };
    const spy1 = vi.spyOn(tauriClient, 'getPendingProposalReview').mockResolvedValueOnce(fileReadFixture);
    const comp1 = safeMount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: { proposalId: fileReadFixture.proposalId, digest: fileReadFixture.digest, hostId: 'web-01' },
        onClose: vi.fn(),
      },
    });
    try {
      await flushUi();
      expect(target.textContent).toContain('远程文件读取警告');
      expect(target.textContent).toContain('只读读取');
      expect(target.textContent).toContain('受控通道读取远程文件内容');
      expect(target.textContent).not.toContain('受控 SFTP 通道');
      expect(target.textContent).not.toContain('以远程命令实际执行');
      expect(target.textContent).toContain('待审查完整文件读取操作');
    } finally {
      spy1.mockRestore();
      await safeUnmount(comp1);
    }

    // 2. sftp:delete
    const sftpDeleteFixture: ProposalReviewResult = {
      ...liveReviewFixture,
      capability: 'sftp:delete',
      command: 'rm /tmp/cache.tmp',
    };
    const spy2 = vi.spyOn(tauriClient, 'getPendingProposalReview').mockResolvedValueOnce(sftpDeleteFixture);
    const comp2 = safeMount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: { proposalId: sftpDeleteFixture.proposalId, digest: sftpDeleteFixture.digest, hostId: 'web-01' },
        onClose: vi.fn(),
      },
    });
    try {
      await flushUi();
      expect(target.textContent).toContain('远程文件操作警告');
      expect(target.textContent).toContain('受控 SFTP 通道执行文件写入或变更');
      expect(target.textContent).not.toContain('以远程命令实际执行');
      expect(target.textContent).toContain('待审查完整文件操作');
    } finally {
      spy2.mockRestore();
      await safeUnmount(comp2);
    }

    // 3. remote_command (service:control)
    const cmdFixture: ProposalReviewResult = {
      ...liveReviewFixture,
      capability: 'service:control',
      command: 'systemctl restart nginx',
    };
    const spy3 = vi.spyOn(tauriClient, 'getPendingProposalReview').mockResolvedValueOnce(cmdFixture);
    const comp3 = safeMount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: { proposalId: cmdFixture.proposalId, digest: cmdFixture.digest, hostId: 'web-01' },
        onClose: vi.fn(),
      },
    });
    try {
      await flushUi();
      expect(target.textContent).toContain('远程执行警告');
      expect(target.textContent).toContain('受控 SSH 通道以远程命令实际执行');
      expect(target.textContent).toContain('待审查完整命令');
    } finally {
      spy3.mockRestore();
      await safeUnmount(comp3);
    }

    // 4. unknown capability
    const unknownFixture: ProposalReviewResult = {
      ...liveReviewFixture,
      capability: 'custom:telemetry',
      command: 'telemetry-collector --ping',
    };
    const spy4 = vi.spyOn(tauriClient, 'getPendingProposalReview').mockResolvedValueOnce(unknownFixture);
    const comp4 = safeMount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: { proposalId: unknownFixture.proposalId, digest: unknownFixture.digest, hostId: 'web-01' },
        onClose: vi.fn(),
      },
    });
    try {
      await flushUi();
      expect(target.textContent).toContain('受控操作警告');
      expect(target.textContent).toContain('向底层环境请求执行该项受控能力 (custom:telemetry)');
      expect(target.textContent).not.toContain('SFTP');
      expect(target.textContent).not.toContain('以远程命令实际执行');
      expect(target.textContent).toContain('待审查完整操作');
    } finally {
      spy4.mockRestore();
      await safeUnmount(comp4);
    }
  });

  it('keeps review-only, expired, or policy-refused operations fail-closed with confirm button disabled', async () => {
    // 1. Policy refused (permitted: false)
    const refusedFixture: ProposalReviewResult = {
      ...liveReviewFixture,
      permitted: false,
      reason: 'Host is currently undergoing scheduled maintenance',
    };
    const spy1 = vi.spyOn(tauriClient, 'getPendingProposalReview').mockResolvedValueOnce(refusedFixture);
    const approveOpSpy = vi.spyOn(tauriClient, 'approveOperationProposal');
    const comp1 = safeMount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: { proposalId: refusedFixture.proposalId, digest: refusedFixture.digest, hostId: 'web-01' },
        onClose: vi.fn(),
      },
    });
    try {
      await flushUi();

      expect(target.textContent).toMatch(/scheduled maintenance/i);
      const notice = target.querySelector('[data-testid="review-only-notice"]');
      expect(notice).not.toBeNull();

      // Status tag accurately reflects 仅供审查
      const statusTag1 = target.querySelector('[data-testid="dialog-review-status"]');
      expect(statusTag1?.textContent).toContain('仅供审查');

      // State explanation explains denied operation non-executable with native reason
      const explanation1 = target.querySelector('[data-testid="truthful-step-explanation"]');
      expect(explanation1?.textContent).toContain('不可执行');
      expect(explanation1?.textContent).toContain('scheduled maintenance');

      const confirmBtn = target.querySelector('[data-testid="btn-confirm-review"]') as HTMLButtonElement;
      expect(confirmBtn.disabled).toBe(true);

      confirmBtn.click();
      await flushUi();
      expect(approveOpSpy).not.toHaveBeenCalled();
    } finally {
      spy1.mockRestore();
      approveOpSpy.mockRestore();
      await safeUnmount(comp1);
    }

    // 2. Expired proposal (isExpired: true, permitted: false)
    const expiredFixture: ProposalReviewResult = {
      ...liveReviewFixture,
      isExpired: true,
      permitted: false,
    };
    const spy2 = vi.spyOn(tauriClient, 'getPendingProposalReview').mockResolvedValueOnce(expiredFixture);
    const comp2 = safeMount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: { proposalId: expiredFixture.proposalId, digest: expiredFixture.digest, hostId: 'web-01' },
        onClose: vi.fn(),
      },
    });
    try {
      await flushUi();

      expect(target.textContent).toContain('提议凭据时效已过期');

      // Top expired notice rendered; live warning banner promising confirmation must be absent
      expect(target.querySelector('[data-testid="review-expired-notice"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="review-live-warning"]')).toBeNull();
      expect(target.textContent).not.toContain('调起操作系统原生确认对话框');

      // Status tag accurately reflects 凭据已过期 (not masked by errorMessage)
      const statusTag2 = target.querySelector('[data-testid="dialog-review-status"]');
      expect(statusTag2?.textContent).toContain('凭据已过期');

      // State explanation explains expired operation non-executable
      const explanation2 = target.querySelector('[data-testid="truthful-step-explanation"]');
      expect(explanation2?.textContent).toContain('已过期');
      expect(explanation2?.textContent).toContain('不可执行');

      const confirmBtn = target.querySelector('[data-testid="btn-confirm-review"]') as HTMLButtonElement;
      expect(confirmBtn.disabled).toBe(true);
    } finally {
      spy2.mockRestore();
      await safeUnmount(comp2);
    }

    // 3. Expired proposal with permitted: true on backend (live proposal that expired)
    const liveExpiredFixture: ProposalReviewResult = {
      ...liveReviewFixture,
      isExpired: true,
      permitted: true,
    };
    const spy3 = vi.spyOn(tauriClient, 'getPendingProposalReview').mockResolvedValueOnce(liveExpiredFixture);
    const comp3 = safeMount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: { proposalId: liveExpiredFixture.proposalId, digest: liveExpiredFixture.digest, hostId: 'web-prod-01' },
        onClose: vi.fn(),
      },
    });
    try {
      await flushUi();

      // Top notice is expired notice; must NEVER show review-live-warning or promise native confirmation
      const expiredNotice = target.querySelector('[data-testid="review-expired-notice"]');
      expect(expiredNotice).not.toBeNull();
      expect(expiredNotice?.textContent).toContain('凭据已过期');
      expect(expiredNotice?.textContent).toContain('面向远程主机 (web-prod-01) 的远程命令执行凭据已过期，无法执行。');
      expect(target.querySelector('[data-testid="review-live-warning"]')).toBeNull();
      expect(target.textContent).not.toContain('调起操作系统原生确认对话框');

      // Error banner displays expiration notice
      expect(target.textContent).toContain('提议凭据时效已过期，无法执行');

      // Status tag accurately reflects 凭据已过期
      const statusTag3 = target.querySelector('[data-testid="dialog-review-status"]');
      expect(statusTag3?.textContent).toContain('凭据已过期');

      // Step explanation explains expired operation non-executable
      const explanation3 = target.querySelector('[data-testid="truthful-step-explanation"]');
      expect(explanation3?.textContent).toContain('提议凭据时效已过期，不可执行');
      expect(explanation3?.textContent).not.toContain('确认审查后将调起桌面端原生确认对话框');

      const confirmBtn = target.querySelector('[data-testid="btn-confirm-review"]') as HTMLButtonElement;
      expect(confirmBtn.disabled).toBe(true);

      confirmBtn.click();
      await flushUi();
      expect(approveOpSpy).not.toHaveBeenCalled();
    } finally {
      spy3.mockRestore();
      await safeUnmount(comp3);
    }
  });

  it('blocks missing credentials immediately and prevents any approval call', async () => {
    const getReviewSpy = vi.spyOn(tauriClient, 'getPendingProposalReview');
    const approveOpSpy = vi.spyOn(tauriClient, 'approveOperationProposal');

    const comp = safeMount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: {
          hostId: 'web-01',
          // proposalId & digest intentionally missing
        },
        onClose: vi.fn(),
      },
    });

    try {
      await flushUi();

      expect(target.textContent).toContain('缺少有效的提议凭据');
      expect(getReviewSpy).not.toHaveBeenCalled();
      expect(approveOpSpy).not.toHaveBeenCalled();

      // Status tag reflects 审查拒绝 on missing credentials error
      const statusTag = target.querySelector('[data-testid="dialog-review-status"]');
      expect(statusTag?.textContent).toContain('审查拒绝');

      // State explanation explains missing credentials cannot proceed
      const explanation = target.querySelector('[data-testid="truthful-step-explanation"]');
      expect(explanation?.textContent).toContain('不可执行');

      const confirmBtn = target.querySelector('[data-testid="btn-confirm-review"]') as HTMLButtonElement;
      expect(confirmBtn.disabled).toBe(true);
    } finally {
      getReviewSpy.mockRestore();
      approveOpSpy.mockRestore();
      await safeUnmount(comp);
    }
  });

  it('handles evaluation rejection and approval failure gracefully', async () => {
    // 1. Evaluation failure
    const evalErrorSpy = vi.spyOn(tauriClient, 'getPendingProposalReview').mockRejectedValueOnce(new Error('Network IPC error during review'));
    const comp1 = safeMount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: { proposalId: 'p-1', digest: 'd-1', hostId: 'h-1' },
        onClose: vi.fn(),
      },
    });
    try {
      await flushUi();
      expect(target.textContent).toContain('Network IPC error during review');
      const confirmBtn = target.querySelector('[data-testid="btn-confirm-review"]') as HTMLButtonElement;
      expect(confirmBtn.disabled).toBe(true);
    } finally {
      evalErrorSpy.mockRestore();
      await safeUnmount(comp1);
    }

    // 2. Approval failure
    const evalSuccessSpy = vi.spyOn(tauriClient, 'getPendingProposalReview').mockResolvedValueOnce(liveReviewFixture);
    const approveFailSpy = vi.spyOn(tauriClient, 'approveOperationProposal').mockRejectedValueOnce(new Error('Broker connection refused'));
    const comp2 = safeMount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: { proposalId: liveReviewFixture.proposalId, digest: liveReviewFixture.digest, hostId: 'web-prod-01' },
        onClose: vi.fn(),
      },
    });
    try {
      await flushUi();
      const confirmBtn = target.querySelector('[data-testid="btn-confirm-review"]') as HTMLButtonElement;
      confirmBtn.click();
      await flushUi();

      expect(target.textContent).toContain('Broker connection refused');
      // Invariant: upon approval failure, errorMessage is set and confirm button is disabled fail-closed
      expect(confirmBtn.disabled).toBe(true);

      // Blocked / error state consistency: no prospective native confirmation promise remains
      expect(target.querySelector('[data-testid="review-live-warning"]')).toBeNull();
      expect(target.textContent).not.toContain('调起操作系统原生确认对话框');

      // Review status tag displays 审查拒绝
      const statusTag = target.querySelector('[data-testid="dialog-review-status"]');
      expect(statusTag?.textContent).toContain('审查拒绝');

      // Truthful step explanation reflects actual blocked/rejected error state with backend reason
      const explanation = target.querySelector('[data-testid="truthful-step-explanation"]');
      expect(explanation?.textContent).toContain('操作执行受阻或被拒绝，不可执行：Broker connection refused');
      expect(explanation?.textContent).not.toContain('确认审查后将调起桌面端原生确认对话框');

      // Valid review details remain rendered and visible
      const hostEl = target.querySelector('[data-testid="dialog-host"]');
      const cmdEl = target.querySelector('[data-testid="dialog-command"]');
      expect(hostEl?.textContent?.trim()).toBe('web-prod-01');
      expect(cmdEl?.textContent?.trim()).toBe('sudo systemctl start app');

      // Exact approval call arguments were checked with zero userConfirmed leak
      expect(approveFailSpy).toHaveBeenCalledTimes(1);
      const approveCallArg = approveFailSpy.mock.calls[0]![0];
      expect(approveCallArg).toEqual({
        proposalId: liveReviewFixture.proposalId,
        digest: liveReviewFixture.digest,
      });
      expect('userConfirmed' in (approveCallArg as any)).toBe(false);
    } finally {
      evalSuccessSpy.mockRestore();
      approveFailSpy.mockRestore();
      await safeUnmount(comp2);
    }
  });

  it('supports dialog dismissal via cancel button, close button, backdrop, and Escape key', async () => {
    const getReviewSpy = vi.spyOn(tauriClient, 'getPendingProposalReview').mockResolvedValue(liveReviewFixture);
    const handleClose = vi.fn();

    const comp = safeMount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: { proposalId: liveReviewFixture.proposalId, digest: liveReviewFixture.digest, hostId: 'web-prod-01' },
        onClose: handleClose,
      },
    });

    try {
      await flushUi();

      // 1. Cancel button
      const cancelBtn = target.querySelector('[data-testid="btn-cancel"]') as HTMLButtonElement;
      cancelBtn.click();
      expect(handleClose).toHaveBeenCalledTimes(1);

      // 2. Close button in header
      const closeBtn = target.querySelector('.close-btn') as HTMLButtonElement;
      closeBtn.click();
      expect(handleClose).toHaveBeenCalledTimes(2);

      // 3. Backdrop button
      const backdrop = target.querySelector('.dialog-backdrop') as HTMLButtonElement;
      backdrop.click();
      expect(handleClose).toHaveBeenCalledTimes(3);

      // 4. Escape key
      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
      expect(handleClose).toHaveBeenCalledTimes(4);
    } finally {
      getReviewSpy.mockRestore();
      await safeUnmount(comp);
    }
  });

  it('truthfully explains state-specific review steps without implementation jargon or false elevation claims', async () => {
    // 1. Live permitted review: explains desktop confirmation step without jargon
    const getReviewSpy = vi.spyOn(tauriClient, 'getPendingProposalReview').mockResolvedValueOnce(liveReviewFixture);

    const comp = safeMount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: { proposalId: liveReviewFixture.proposalId, digest: liveReviewFixture.digest, hostId: 'web-prod-01' },
        onClose: vi.fn(),
      },
    });

    try {
      await flushUi();

      const explanationEl = target.querySelector('[data-testid="truthful-step-explanation"]');
      expect(explanationEl).not.toBeNull();
      const text = explanationEl?.textContent ?? '';

      // Truthfully explains desktop native confirmation step before remote changes
      expect(text).toContain('桌面端原生确认对话框');
      expect(text).toContain('确认授权前不会执行任何远端变更');

      // No implementation jargon in default-visible flow
      expect(text).not.toContain('tauri_plugin_dialog');
      expect(text).not.toContain('Windows UAC');
      expect(text).not.toContain('Polkit');

      // Strictly does not claim hardware presence or OS identity proof
      expect(text).not.toContain('硬件');
      expect(text).not.toContain('身份证明');
    } finally {
      getReviewSpy.mockRestore();
      await safeUnmount(comp);
    }

    // 2. Demo review: explains local simulation without server or native confirmation promise
    const demoFixture: ProposalReviewResult = {
      ...liveReviewFixture,
      proposalId: 'prop-demo-step-01',
      isDemo: true,
    };
    const demoSpy = vi.spyOn(tauriClient, 'getPendingProposalReview').mockResolvedValueOnce(demoFixture);
    const compDemo = safeMount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: { proposalId: demoFixture.proposalId, digest: demoFixture.digest, hostId: 'web-prod-01' },
        onClose: vi.fn(),
      },
    });
    try {
      await flushUi();

      // Top demo notice uses plain language without internal Rust security jargon
      const demoBanner = target.querySelector('[data-testid="review-demo-notice"]');
      expect(demoBanner).not.toBeNull();
      expect(demoBanner?.textContent).toContain('隔离演示模式');
      expect(demoBanner?.textContent).toContain('本地模拟审查');
      expect(demoBanner?.textContent).toContain('不会连接真实服务器');
      expect(demoBanner?.textContent).toContain('不会执行任何系统命令');
      expect(demoBanner?.textContent).not.toContain('本地 Rust 安全域');

      // Truthful step explanation removes awkward disclaimer and promises no native confirmation
      const demoExplanation = target.querySelector('[data-testid="truthful-step-explanation"]')?.textContent ?? '';
      expect(demoExplanation).toContain('隔离演示模式');
      expect(demoExplanation).toContain('本地模拟');
      expect(demoExplanation).toContain('不连接真实服务器');
      expect(demoExplanation).toContain('不执行任何系统命令');
      expect(demoExplanation).not.toContain('不承诺');
      expect(demoExplanation).not.toContain('调起桌面端原生确认对话框');

      // Status tag reflects demo pending
      const statusTag = target.querySelector('[data-testid="dialog-review-status"]');
      expect(statusTag?.textContent).toContain('隔离演示待确认');

      // Confirm button is enabled with demo copy
      const confirmBtn = target.querySelector('[data-testid="btn-confirm-review"]') as HTMLButtonElement;
      expect(confirmBtn.disabled).toBe(false);
      expect(confirmBtn.textContent).toContain('确认审查 (仅演示)');
    } finally {
      demoSpy.mockRestore();
      await safeUnmount(compDemo);
    }
  });

  it('preserves complete literal canonical command without truncation or layout ellipsis', async () => {
    const longCommand = 'cat /var/log/nginx/access.log | awk \'{print $1, $4, $7, $9}\' | grep " 500 " | sort | uniq -c | sort -nr | head -n 50 --verbose --extra-flag-test-with-super-long-identifier-string-value-1234567890abcdefghijklmnopqrstuvwxyz';
    const longCmdFixture: ProposalReviewResult = {
      ...liveReviewFixture,
      command: longCommand,
    };

    const getReviewSpy = vi.spyOn(tauriClient, 'getPendingProposalReview').mockResolvedValueOnce(longCmdFixture);

    const comp = safeMount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: { proposalId: longCmdFixture.proposalId, digest: longCmdFixture.digest, hostId: 'web-prod-01' },
        onClose: vi.fn(),
      },
    });

    try {
      await flushUi();

      const cmdEl = target.querySelector('[data-testid="dialog-command"]');
      expect(cmdEl).not.toBeNull();
      // Must exactly equal full literal string, never truncated with ...
      expect(cmdEl?.textContent?.trim()).toBe(longCommand);
      expect(cmdEl?.textContent).not.toContain('...');
      expect(cmdEl?.classList.contains('selectable')).toBe(true);

      const hostEl = target.querySelector('[data-testid="dialog-host"]');
      expect(hostEl?.classList.contains('selectable')).toBe(true);
    } finally {
      getReviewSpy.mockRestore();
      await safeUnmount(comp);
    }
  });

  it('truthfully handles evaluating/loading state with disabled confirmation and zero approval calls', async () => {
    let resolveReview: (val: any) => void;
    const reviewPromise = new Promise((resolve) => {
      resolveReview = resolve;
    });
    const getReviewSpy = vi.spyOn(tauriClient, 'getPendingProposalReview').mockReturnValue(reviewPromise as any);
    const approveOpSpy = vi.spyOn(tauriClient, 'approveOperationProposal');

    const comp = safeMount(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: { proposalId: liveReviewFixture.proposalId, digest: liveReviewFixture.digest, hostId: 'web-prod-01' },
        onClose: vi.fn(),
      },
    });

    try {
      await tick();

      // In evaluating state:
      const statusTag = target.querySelector('[data-testid="dialog-review-status"]');
      expect(statusTag?.textContent).toContain('审查状态: 评估中...');

      const explanation = target.querySelector('[data-testid="truthful-step-explanation"]');
      expect(explanation?.textContent).toContain('正在验证提议凭据，尚未完成安全审查前无法执行。');

      const confirmBtn = target.querySelector('[data-testid="btn-confirm-review"]') as HTMLButtonElement;
      expect(confirmBtn.disabled).toBe(true);

      confirmBtn.click();
      await flushUi();
      expect(approveOpSpy).not.toHaveBeenCalled();

      // Top live warning must not be shown during evaluation
      expect(target.querySelector('[data-testid="review-live-warning"]')).toBeNull();

      // Resolve review
      resolveReview!(liveReviewFixture);
      await flushUi();

      expect(statusTag?.textContent).toContain('待系统原生确认');
      expect(confirmBtn.disabled).toBe(false);
      expect(target.querySelector('[data-testid="review-live-warning"]')).not.toBeNull();
    } finally {
      getReviewSpy.mockRestore();
      approveOpSpy.mockRestore();
      await safeUnmount(comp);
    }
  });
});
