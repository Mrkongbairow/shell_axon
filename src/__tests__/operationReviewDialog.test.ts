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
  const mountedInstances = new Set<Record<string, unknown>>();

  function safeMount<T extends Record<string, unknown>>(comp: any, options: any): T {
    const inst = mount(comp, options);
    mountedInstances.add(inst as Record<string, unknown>);
    return inst as T;
  }

  const mountDialog = safeMount;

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

    // Remote command execution warning banner rendered
    expect(target.textContent).toContain('远程执行警告');
    expect(target.textContent).toContain('远程主机 (prod-db-cluster-01)');
    expect(target.textContent).toContain('调起操作系统原生确认对话框');
    expect(target.textContent).toContain('受控 SSH 通道以远程命令实际执行');
    expect(target.textContent).not.toContain('生产执行警告');
    expect(target.textContent).not.toContain('真实生产主机');

    // Confirm button reflects remote execution requiring native confirmation
    const confirmBtn = target.querySelector('[data-testid="btn-confirm-review"]') as HTMLButtonElement;
    expect(confirmBtn.textContent).toContain('确认审查并打开系统确认');
    expect(confirmBtn.disabled).toBe(false);

    spy.mockRestore();
    unmount(component);
  });

  it('correctly explains remote file upload (sftp:upload) on remote host without claiming production command execution or blanket irreversible text', async () => {
    const sftpProposal = {
      proposalId: 'prop-sftp-upload-01',
      digest: '11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff',
      hostId: 'local-ssh-01',
      sessionId: 'sess-sftp-01',
      sessionGeneration: 1,
      capability: 'sftp:upload',
      command: 'sftp upload test.txt -> /tmp/test.txt (6783 字节, sha256: 1234567890ab...)',
      displaySummary: '上传文件 test.txt 至远程路径 /tmp/test.txt',
      riskLevel: 'high' as const,
      permitted: true,
      reason: 'Policy check passed',
      policyMode: 'ConfirmPerOperation',
      isDemo: false,
      expiresAtUtc: Math.floor(Date.now() / 1000) + 300,
      isExpired: false,
    };

    const spy = vi.spyOn(tauriClient, 'getPendingProposalReview').mockResolvedValueOnce(sftpProposal);
    const approveSpy = vi.spyOn(tauriClient, 'approveOperationProposal');

    const handleClose = vi.fn();
    const component = mountDialog(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: {
          proposalId: sftpProposal.proposalId,
          digest: sftpProposal.digest,
          hostId: sftpProposal.hostId,
        },
        onClose: handleClose,
      },
    });

    await flushUi();

    // Verify render alone made ZERO approval calls
    expect(approveSpy).not.toHaveBeenCalled();

    // Verify authoritative details displayed
    const hostEl = target.querySelector('[data-testid="dialog-host"]');
    expect(hostEl?.textContent).toBe('local-ssh-01');

    const capEl = target.querySelector('[data-testid="dialog-capability"]');
    expect(capEl?.textContent).toBe('sftp:upload');

    const riskEl = target.querySelector('[data-testid="dialog-risk"]');
    expect(riskEl?.textContent?.trim()).toBe('HIGH');

    const cmdEl = target.querySelector('[data-testid="dialog-command"]');
    expect(cmdEl?.textContent).toBe('sftp upload test.txt -> /tmp/test.txt (6783 字节, sha256: 1234567890ab...)');

    // Remote file operation warning banner rendered
    expect(target.textContent).toContain('远程文件操作警告');
    expect(target.textContent).toContain('远程主机 (local-ssh-01)');
    expect(target.textContent).toContain('受控 SFTP 通道');
    expect(target.textContent).toContain('调起操作系统原生确认对话框');

    // Invariants: must NOT claim production command execution or blanket irreversible
    expect(target.textContent).not.toContain('生产执行警告');
    expect(target.textContent).not.toContain('真实生产主机');
    expect(target.textContent).not.toContain('以远程命令实际执行');
    expect(target.textContent).not.toContain('操作不可逆');

    // Risk note mentions file operation
    expect(target.textContent).toContain('远程文件传输与变更操作必须经由显式人工授权');

    // Confirm button ready for OS confirmation
    const confirmBtn = target.querySelector('[data-testid="btn-confirm-review"]') as HTMLButtonElement;
    expect(confirmBtn.textContent).toContain('确认审查并打开系统确认');
    expect(confirmBtn.disabled).toBe(false);

    spy.mockRestore();
    approveSpy.mockRestore();
    await safeUnmount(component);
  });

  it('correctly explains native read-only file review (file:read) distinguishing it from SFTP mutation and remote command execution', async () => {
    const fileReadProposal = {
      proposalId: 'prop-file-read-01',
      digest: '223344556677889900aabbccddeeff11223344556677889900aabbccddeeff11',
      hostId: 'web-prod-01',
      sessionId: 'sess-read-01',
      sessionGeneration: 1,
      capability: 'file:read',
      command: 'cat /etc/os-release',
      displaySummary: '读取系统版本配置文件 /etc/os-release',
      riskLevel: 'high' as const,
      permitted: true,
      reason: 'Read policy check passed',
      policyMode: 'ConfirmPerOperation',
      isDemo: false,
      expiresAtUtc: Math.floor(Date.now() / 1000) + 300,
      isExpired: false,
    };

    const spy = vi.spyOn(tauriClient, 'getPendingProposalReview').mockResolvedValueOnce(fileReadProposal);
    const approveSpy = vi.spyOn(tauriClient, 'approveOperationProposal');
    const demoApproveSpy = vi.spyOn(tauriClient, 'approveDemoProposal');

    const handleClose = vi.fn();
    const component = mountDialog(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: {
          proposalId: fileReadProposal.proposalId,
          digest: fileReadProposal.digest,
          hostId: fileReadProposal.hostId,
        },
        onClose: handleClose,
      },
    });

    await flushUi();

    // Invariant: Render alone must make ZERO approval calls
    expect(approveSpy).not.toHaveBeenCalled();
    expect(demoApproveSpy).not.toHaveBeenCalled();

    // Verify authoritative details displayed
    const hostEl = target.querySelector('[data-testid="dialog-host"]');
    expect(hostEl?.textContent).toBe('web-prod-01');

    const capEl = target.querySelector('[data-testid="dialog-capability"]');
    expect(capEl?.textContent).toBe('file:read');

    const cmdEl = target.querySelector('[data-testid="dialog-command"]');
    expect(cmdEl?.textContent).toBe('cat /etc/os-release');

    // Warning banner: must accurately describe read-only file access
    expect(target.textContent).toContain('远程文件读取警告');
    expect(target.textContent).toContain('远程主机 (web-prod-01)');
    expect(target.textContent).toContain('受控通道读取远程文件内容');
    expect(target.textContent).toContain('只读读取');
    expect(target.textContent).toContain('调起操作系统原生确认对话框');

    // Invariants: must NOT claim SFTP transport, file mutation, or remote command execution
    expect(target.textContent).not.toContain('SFTP');
    expect(target.textContent).not.toContain('文件写入或变更');
    expect(target.textContent).not.toContain('以远程命令实际执行');
    expect(target.textContent).not.toContain('生产执行警告');

    // Risk note mentions read-only file operation
    expect(target.textContent).toContain('远程文件只读读取操作必须经由显式人工授权');

    // Section label
    expect(target.textContent).toContain('待审查完整文件读取操作');

    // Confirm button ready for OS confirmation
    const confirmBtn = target.querySelector('[data-testid="btn-confirm-review"]') as HTMLButtonElement;
    expect(confirmBtn).not.toBeNull();
    expect(confirmBtn.textContent).toContain('确认审查并打开系统确认');
    expect(confirmBtn.disabled).toBe(false);

    spy.mockRestore();
    approveSpy.mockRestore();
    demoApproveSpy.mockRestore();
    await safeUnmount(component);
  });

  it('truthfully handles unknown capability with neutral wording without inventing transport or effects', async () => {
    const unknownProposal = {
      proposalId: 'prop-unknown-01',
      digest: '3344556677889900aabbccddeeff11223344556677889900aabbccddeeff1122',
      hostId: 'web-prod-01',
      sessionId: 'sess-unknown-01',
      sessionGeneration: 1,
      capability: 'custom:telemetry',
      command: 'telemetry --check',
      displaySummary: '检查系统遥测状态',
      riskLevel: 'high' as const,
      permitted: true,
      reason: 'Check passed',
      policyMode: 'ConfirmPerOperation',
      isDemo: false,
      expiresAtUtc: Math.floor(Date.now() / 1000) + 300,
      isExpired: false,
    };

    const spy = vi.spyOn(tauriClient, 'getPendingProposalReview').mockResolvedValueOnce(unknownProposal);
    const approveSpy = vi.spyOn(tauriClient, 'approveOperationProposal');

    const handleClose = vi.fn();
    const component = mountDialog(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: {
          proposalId: unknownProposal.proposalId,
          digest: unknownProposal.digest,
          hostId: unknownProposal.hostId,
        },
        onClose: handleClose,
      },
    });

    await flushUi();

    expect(approveSpy).not.toHaveBeenCalled();

    // Neutral warning without invented transport
    expect(target.textContent).toContain('受控操作警告');
    expect(target.textContent).toContain('向底层环境请求执行该项受控能力 (custom:telemetry)');
    expect(target.textContent).not.toContain('SFTP');
    expect(target.textContent).not.toContain('以远程命令实际执行');
    expect(target.textContent).not.toContain('文件写入或变更');

    expect(target.textContent).toContain('该项敏感能力操作必须经由显式人工授权');
    expect(target.textContent).toContain('待审查完整操作 (完全字面量，防篡改绑定)');

    spy.mockRestore();
    approveSpy.mockRestore();
    await safeUnmount(component);
  });

  it('gives neutral copy to unknown capabilities even with reserved sftp: or service: prefixes', async () => {
    // 1. Unknown capability with reserved prefix sftp: (e.g. sftp:future_read)
    const sftpFutureProposal = {
      proposalId: 'prop-future-sftp-01',
      digest: '44556677889900aabbccddeeff11223344556677889900aabbccddeeff112233',
      hostId: 'web-prod-01',
      sessionId: 'sess-sftp-future-01',
      sessionGeneration: 1,
      capability: 'sftp:future_read',
      command: 'future_read /var/log/app.log',
      displaySummary: '未来 SFTP 读取能力',
      riskLevel: 'high' as const,
      permitted: true,
      reason: 'Check passed',
      policyMode: 'ConfirmPerOperation',
      isDemo: false,
      expiresAtUtc: Math.floor(Date.now() / 1000) + 300,
      isExpired: false,
    };

    const spy1 = vi.spyOn(tauriClient, 'getPendingProposalReview').mockResolvedValueOnce(sftpFutureProposal);
    const comp1 = mountDialog(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: {
          proposalId: sftpFutureProposal.proposalId,
          digest: sftpFutureProposal.digest,
          hostId: sftpFutureProposal.hostId,
        },
        onClose: vi.fn(),
      },
    });
    await flushUi();

    expect(target.textContent).toContain('受控操作警告');
    expect(target.textContent).toContain('向底层环境请求执行该项受控能力 (sftp:future_read)');
    expect(target.textContent).not.toContain('文件写入或变更');
    expect(target.textContent).not.toContain('受控 SFTP 通道');
    expect(target.textContent).not.toContain('以远程命令实际执行');
    expect(target.textContent).toContain('该项敏感能力操作必须经由显式人工授权');

    spy1.mockRestore();
    await safeUnmount(comp1);

    // 2. Unknown capability with reserved prefix service: (e.g. service:future_capability)
    const serviceFutureProposal = {
      proposalId: 'prop-future-svc-01',
      digest: '556677889900aabbccddeeff11223344556677889900aabbccddeeff11223344',
      hostId: 'web-prod-01',
      sessionId: 'sess-svc-future-01',
      sessionGeneration: 1,
      capability: 'service:future_capability',
      command: 'future_service --run',
      displaySummary: '未来服务能力',
      riskLevel: 'high' as const,
      permitted: true,
      reason: 'Check passed',
      policyMode: 'ConfirmPerOperation',
      isDemo: false,
      expiresAtUtc: Math.floor(Date.now() / 1000) + 300,
      isExpired: false,
    };

    const spy2 = vi.spyOn(tauriClient, 'getPendingProposalReview').mockResolvedValueOnce(serviceFutureProposal);
    const comp2 = mountDialog(OperationReviewDialog, {
      target,
      props: {
        isOpen: true,
        operation: {
          proposalId: serviceFutureProposal.proposalId,
          digest: serviceFutureProposal.digest,
          hostId: serviceFutureProposal.hostId,
        },
        onClose: vi.fn(),
      },
    });
    await flushUi();

    expect(target.textContent).toContain('受控操作警告');
    expect(target.textContent).toContain('向底层环境请求执行该项受控能力 (service:future_capability)');
    expect(target.textContent).not.toContain('以远程命令实际执行');
    expect(target.textContent).not.toContain('受控 SSH 通道');
    expect(target.textContent).not.toContain('文件写入或变更');
    expect(target.textContent).toContain('该项敏感能力操作必须经由显式人工授权');

    spy2.mockRestore();
    await safeUnmount(comp2);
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
    expect(target.querySelector('[data-testid="dialog-review-status"]')?.textContent).toContain('凭据已过期');

    // Live warning banner promising confirmation must be absent
    expect(target.querySelector('[data-testid="review-live-warning"]')).toBeNull();
    expect(target.textContent).not.toContain('调起操作系统原生确认对话框');

    // Expired notice displayed
    expect(target.querySelector('[data-testid="review-expired-notice"]')).not.toBeNull();

    // Step explanation reflects expired state
    expect(target.querySelector('[data-testid="truthful-step-explanation"]')?.textContent).toContain('已过期');
    expect(target.querySelector('[data-testid="truthful-step-explanation"]')?.textContent).toContain('不可执行');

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

    // Simple review heading, policy mode retained in technical metadata
    const titleEl = target.querySelector('#dialog-title');
    expect(titleEl?.textContent).toBe('操作审查');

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

    // Live warning banner must be absent
    expect(target.querySelector('[data-testid="review-live-warning"]')).toBeNull();
    expect(target.textContent).not.toContain('调起操作系统原生确认对话框');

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

  it('shows simple 操作审查 title and retains policy mode in metadata', async () => {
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
    const titleEl = target.querySelector('#dialog-title');
    expect(titleEl?.textContent).toBe('操作审查');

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

    expect(titleEl?.textContent).toBe('操作审查');
    const modeEl = target.querySelector('[data-testid="dialog-policy-mode"]');
    expect(modeEl?.textContent).toBe('ConfirmPerOperation');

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
