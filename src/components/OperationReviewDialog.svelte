<script lang="ts">
  import { onDestroy } from 'svelte';
  import { dialogFocus } from '../services/dialogFocus';
  import {
    getPendingProposalReview,
    approveOperationProposal,
    approveDemoProposal,
  } from '../services/tauriClient';
  import type { ProposalReviewResult, DemoApprovalResult } from '../types/security';

  interface Props {
    isOpen: boolean;
    operation: {
      proposalId?: string;
      digest?: string;
      hostId: string;
      sessionId?: string;
      command?: string;
      summary?: string;
      risk?: string;
      capability?: string;
      reason?: string;
      expirySeconds?: number;
      onSuccess?: () => void;
      onApprovalStarted?: () => void;
      onResult?: (result: DemoApprovalResult) => void;
      onApprovalError?: (message: string) => void;
    } | null;
    onClose: () => void;
  }

  let { isOpen, operation, onClose }: Props = $props();

  let isEvaluating = $state(false);
  let isApproving = $state(false);
  let review = $state<ProposalReviewResult | null>(null);
  let approvalResult = $state<DemoApprovalResult | null>(null);
  let errorMessage = $state<string | null>(null);
  let evaluationEpoch = 0;
  let destroyed = false;
  onDestroy(() => { destroyed = true; ++evaluationEpoch; });

  $effect(() => {
    if (isOpen && operation) {
      loadEvaluation();
    } else {
      resetState();
    }
  });

  function resetState() {
    ++evaluationEpoch;
    isEvaluating = false;
    isApproving = false;
    review = null;
    approvalResult = null;
    errorMessage = null;
  }

  async function loadEvaluation() {
    if (!operation) return;
    const origin = operation;
    const epoch = ++evaluationEpoch;
    isEvaluating = true;
    errorMessage = null;
    approvalResult = null;
    review = null;

    if (!operation.proposalId || !operation.digest) {
      errorMessage = '缺少有效的提议凭据 (proposalId 或 digest 缺失)，无法执行安全审查';
      review = null;
      isEvaluating = false;
      return;
    }

    try {
      const loaded = await getPendingProposalReview(origin.proposalId!, origin.digest!);
      if (destroyed || epoch !== evaluationEpoch || !isOpen || operation !== origin) return;
      review = loaded;

      if (!review) {
        errorMessage = '无法获取提议审查信息';
      } else if (review.isExpired) {
        errorMessage = '提议凭据时效已过期，无法执行';
      } else if (!review.permitted) {
        errorMessage = review.reason || '安全策略拒绝执行此提议';
      }
    } catch (err) {
      if (destroyed || epoch !== evaluationEpoch || !isOpen || operation !== origin) return;
      errorMessage = err instanceof Error ? err.message : String(err);
      review = null;
    } finally {
      if (!destroyed && epoch === evaluationEpoch && operation === origin) isEvaluating = false;
    }
  }

  async function handleConfirmReview() {
    if (!operation || !review || isApproving || approvalResult || errorMessage || !review.permitted || review.isExpired) return;
    const origin = operation;
    const reviewed = review;
    const epoch = evaluationEpoch;
    isApproving = true;
    errorMessage = null;
    origin.onApprovalStarted?.();

    try {
      const result = reviewed.isDemo
        ? await approveDemoProposal({
            proposalId: reviewed.proposalId,
            digest: reviewed.digest,
            userConfirmed: true,
          })
        : await approveOperationProposal({
            proposalId: reviewed.proposalId,
            digest: reviewed.digest,
          });

      if (!destroyed) {
        // Completion belongs to the captured operation even if its dialog was
        // dismissed. Its editor owns callback lifecycle guards and pending state.
        origin.onResult?.(result);
        if (result.success) origin.onSuccess?.();
      }
      if (!destroyed && epoch === evaluationEpoch && operation === origin && isOpen) approvalResult = result;
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      if (!destroyed) origin.onApprovalError?.(message);
      if (!destroyed && epoch === evaluationEpoch && operation === origin && isOpen) errorMessage = message;
    } finally {
      if (!destroyed && epoch === evaluationEpoch && operation === origin) isApproving = false;
    }
  }

  function handleKeydown(event: KeyboardEvent) {
    if (event.key === 'Escape') {
      onClose();
    }
  }

  type CapabilityCategory = 'file_read' | 'sftp_mutation' | 'remote_command' | 'unknown';

  const SFTP_MUTATION_CAPABILITIES = new Set([
    'sftp:create_file',
    'sftp:create_dir',
    'sftp:rename',
    'sftp:delete',
    'sftp:write_text',
    'sftp:upload',
  ]);

  const REMOTE_COMMAND_CAPABILITIES = new Set([
    'service:inspect',
    'service:control',
    'process:terminate',
    'docker:restart',
    'shell:execute',
  ]);

  function getCapabilityCategory(cap: string | undefined): CapabilityCategory {
    if (!cap) return 'unknown';
    if (cap === 'file:read') return 'file_read';
    if (SFTP_MUTATION_CAPABILITIES.has(cap)) return 'sftp_mutation';
    if (REMOTE_COMMAND_CAPABILITIES.has(cap)) return 'remote_command';
    return 'unknown';
  }
</script>

<svelte:window onkeydown={handleKeydown} />

{#if isOpen && operation}
  <div class="dialog-overlay" role="presentation">
    <button
      type="button"
      class="dialog-backdrop"
      onclick={onClose}
      aria-label="关闭审查对话框"
      tabindex="-1"
    ></button>
    <div
      class="dialog-container"
      use:dialogFocus
      role="dialog"
      aria-modal="true"
      aria-labelledby="dialog-title"
      tabindex="-1"
    >
      <header class="dialog-header">
        <div class="header-left">
          <svg class="shield-icon" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
          </svg>
          <h2 id="dialog-title" class="dialog-title">操作审查</h2>
        </div>
        <button type="button" class="close-btn" onclick={onClose} aria-label="关闭审查对话框">
          <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2">
            <line x1="18" y1="6" x2="6" y2="18" />
            <line x1="6" y1="6" x2="18" y2="18" />
          </svg>
        </button>
      </header>

      <div class="dialog-body">
        {#if approvalResult}
          <div class="approval-result-card" class:failure={!approvalResult.success} data-testid="approval-result-card">
            <div class="result-status">
              {#if approvalResult.success}
                <svg class="success-icon" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2">
                  <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" />
                  <polyline points="22 4 12 14.01 9 11.01" />
                </svg>
              {:else}
                <svg class="error-icon" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2">
                  <circle cx="12" cy="12" r="10" />
                  <line x1="15" y1="9" x2="9" y2="15" />
                  <line x1="9" y1="9" x2="15" y2="15" />
                </svg>
              {/if}
              <span class="result-headline" data-testid="approval-message">{approvalResult.message}</span>
            </div>
            <p class="result-detail">
              {#if !approvalResult.nativeBrokerVerified}
                当前为浏览器端纯视觉预览模式 (nativeBrokerVerified: false)，未生成或消费任何审批凭据，未调用原生安全 Broker。
                <br />
                <strong>严格执行边界：纯本地视觉预览，绝对未执行任何系统命令。</strong>
              {:else if approvalResult.demoOnly}
                本地 Rust 安全 Broker 校验通过，单次凭据已消费，防篡改审计链已完成记录（本地哈希链检测中间篡改与重排序；防止尾部截断或整链替换需依赖未来外部检查点）。
                <br />
                <strong>严格执行边界：未连接任何真实执行器 (no executor attached)，未向远端发送任何数据，未执行任何系统命令。</strong>
              {:else if approvalResult.success}
                {getCapabilityCategory(review?.capability) === 'file_read'
                  ? '原生受控执行完成：单次凭据经安全 Broker 验证并消费，已通过安全受控通道完成远程文件只读读取。读取结果已记录至防篡改审计日志。'
                  : getCapabilityCategory(review?.capability) === 'sftp_mutation'
                    ? '原生受控执行完成：单次凭据经安全 Broker 验证并消费，已通过安全受控 SFTP 通道在远端目标主机完成文件操作。操作结果已写入防篡改审计日志。'
                    : getCapabilityCategory(review?.capability) === 'remote_command'
                      ? '原生受控执行完成：单次凭据经安全 Broker 验证并消费，已通过安全受控 SSH 通道在远端目标主机执行完成。操作结果与状态码已写入防篡改审计日志。'
                      : '原生受控执行完成：单次凭据经安全 Broker 验证并消费，受控操作已向底层请求执行。操作结果已写入防篡改审计日志。'}
              {:else}
                {getCapabilityCategory(review?.capability) === 'file_read'
                  ? '远端文件读取未成功：单次凭据已消费（防重放锁定），远端返回失败或读取异常。故障详情已记录至审计日志。'
                  : getCapabilityCategory(review?.capability) === 'sftp_mutation'
                    ? '远端文件操作未成功：单次凭据已消费（防重放锁定），远端返回失败或传输异常。故障详情已记录至审计日志。'
                    : getCapabilityCategory(review?.capability) === 'remote_command'
                      ? '远端执行未成功：单次凭据已消费（防重放锁定），远端返回非零状态码或传输异常。故障详情已记录至审计日志。'
                      : '受控操作未成功：单次凭据已消费（防重放锁定），返回失败或异常。故障详情已记录至审计日志。'}
              {/if}
            </p>
          </div>
        {:else}
          {#if review && review.isExpired}
            <div class="phase1-notice review-only-banner" role="alert" data-testid="review-expired-notice">
              <span class="notice-badge review-only-badge">凭据已过期</span>
              {#if getCapabilityCategory(review.capability) === 'file_read'}
                <p>面向<strong>远程主机 ({review.hostId})</strong> 的远程文件读取操作凭据已过期，无法执行。</p>
              {:else if getCapabilityCategory(review.capability) === 'sftp_mutation'}
                <p>面向<strong>远程主机 ({review.hostId})</strong> 的受控 SFTP 文件操作凭据已过期，无法执行。</p>
              {:else if getCapabilityCategory(review.capability) === 'remote_command'}
                <p>面向<strong>远程主机 ({review.hostId})</strong> 的远程命令执行凭据已过期，无法执行。</p>
              {:else}
                <p>面向<strong>远程主机 ({review.hostId})</strong> 的受控操作凭据已过期，无法执行。</p>
              {/if}
            </div>
          {:else if review && !review.permitted}
            <div class="phase1-notice review-only-banner" role="alert" data-testid="review-only-notice">
              <span class="notice-badge review-only-badge">仅供审查</span>
              <p><strong>{review.reason || '当前操作仅供审查，暂不支持远程执行。'}</strong></p>
            </div>
          {:else if review && !review.isDemo && !errorMessage}
            <div class="phase1-notice warning-banner" role="alert" data-testid="review-live-warning">
              {#if getCapabilityCategory(review.capability) === 'file_read'}
                <span class="notice-badge danger-badge">远程文件读取警告</span>
                <p>当前操作面向<strong>远程主机 ({review.hostId})</strong>。点击将<strong>调起操作系统原生确认对话框</strong>，仅在系统确认授权后才会通过<strong>受控通道读取远程文件内容</strong>（只读读取）。</p>
              {:else if getCapabilityCategory(review.capability) === 'sftp_mutation'}
                <span class="notice-badge danger-badge">远程文件操作警告</span>
                <p>当前操作面向<strong>远程主机 ({review.hostId})</strong>。点击将<strong>调起操作系统原生确认对话框</strong>，仅在系统确认授权后才会通过<strong>受控 SFTP 通道</strong>执行文件写入或变更。</p>
              {:else if getCapabilityCategory(review.capability) === 'remote_command'}
                <span class="notice-badge danger-badge">远程执行警告</span>
                <p>当前操作面向<strong>远程主机 ({review.hostId})</strong>。点击将<strong>调起操作系统原生确认对话框</strong>，仅在系统确认授权后才会通过<strong>受控 SSH 通道以远程命令实际执行</strong>。</p>
              {:else}
                <span class="notice-badge danger-badge">受控操作警告</span>
                <p>当前操作面向<strong>远程主机 ({review.hostId})</strong>。点击将<strong>调起操作系统原生确认对话框</strong>，仅在系统确认授权后才会<strong>向底层环境请求执行该项受控能力 ({review.capability})</strong>。</p>
              {/if}
            </div>
          {:else if review && review.isDemo && !errorMessage}
            <div class="phase1-notice demo-banner" role="alert" data-testid="review-demo-notice">
              <span class="notice-badge demo-badge">安全沙箱</span>
              <p>当前处于隔离演示模式，仅完成本地模拟审查，<strong>不会连接真实服务器、不会发起远程会话，亦不会执行任何系统命令。</strong></p>
            </div>
          {/if}

          {#if errorMessage}
            <div class="error-banner" role="alert" data-testid="review-error-banner">
              <span class="error-badge">{review?.isExpired ? '凭据过期' : '审查拒绝'}</span>
              <p>{errorMessage}</p>
            </div>
          {/if}

          <div class="review-badge-strip">
            <span class="target-endpoint">
              <strong>目标主机：</strong>
              <span class="host-val selectable" data-testid="dialog-host">{review ? review.hostId : ''}</span>
            </span>
            <span
              class="review-status-tag"
              class:status-warn={!review?.isExpired && (review?.permitted || (!errorMessage && !review))}
              class:status-danger={Boolean(errorMessage) || Boolean(review && (!review.permitted || review.isExpired))}
              data-testid="dialog-review-status"
            >
              {#if isEvaluating}
                审查状态: 评估中...
              {:else if review && review.isExpired}
                审查状态: 凭据已过期
              {:else if review && !review.permitted}
                审查状态: 仅供审查
              {:else if errorMessage}
                审查状态: 审查拒绝
              {:else if review && review.isDemo}
                审查状态: 隔离演示待确认
              {:else if review}
                审查状态: 待系统原生确认
              {:else}
                审查状态: 待评估
              {/if}
            </span>
          </div>

          <div class="review-spec-grid">
            <span class="label">绑定会话:</span>
            <span class="val session-val" data-testid="dialog-session">
              {review ? `${review.sessionId} (代次: ${review.sessionGeneration})` : ''}
            </span>

            <span class="label">所需能力:</span>
            <span class="val cap-val" data-testid="dialog-capability">{review ? review.capability : ''}</span>

            <span class="label">风险评级:</span>
            <div class="val risk-wrap">
              <span
                class="risk-badge"
                class:risk-high={review ? (review.riskLevel.toLowerCase() === 'high' || review.riskLevel.toLowerCase() === 'critical') : false}
                data-testid="dialog-risk"
              >
                {review ? review.riskLevel.toUpperCase() : ''}
              </span>
              <span class="risk-note">
                {getCapabilityCategory(review?.capability) === 'file_read'
                  ? '远程文件只读读取操作必须经由显式人工授权'
                  : getCapabilityCategory(review?.capability) === 'sftp_mutation'
                    ? '远程文件传输与变更操作必须经由显式人工授权'
                    : getCapabilityCategory(review?.capability) === 'remote_command'
                      ? '通用命令/服务生命周期控制必须经由显式人工授权'
                      : '该项敏感能力操作必须经由显式人工授权'}
              </span>
            </div>

            <span class="label">提议依据:</span>
            <span class="val reason-val" data-testid="dialog-reason">
              {review ? review.displaySummary : ''}
            </span>
          </div>

          <div class="command-section command-preview-box">
            <div class="section-label">
              {getCapabilityCategory(review?.capability) === 'file_read'
                ? '待审查完整文件读取操作 (完全字面量，防篡改绑定)'
                : getCapabilityCategory(review?.capability) === 'sftp_mutation'
                  ? '待审查完整文件操作 (完全字面量，防篡改绑定)'
                  : getCapabilityCategory(review?.capability) === 'remote_command'
                    ? '待审查完整命令 (完全字面量，防篡改绑定)'
                    : '待审查完整操作 (完全字面量，防篡改绑定)'}
            </div>
            <pre class="command-display selectable" data-testid="dialog-command"><code>{review ? review.command : ''}</code></pre>
          </div>

          <details class="technical-metadata-details" data-testid="technical-metadata-details">
            <summary class="collapsible-digest-toggle" data-testid="technical-metadata-toggle">
              <span class="toggle-indicator">▶</span>
              <span>安全校验元数据与技术策略明细 (SHA-256 Digest & 单次凭据)</span>
            </summary>
            <div class="digest-drawer-content" data-testid="technical-metadata-content">
              <div class="meta-row">
                <span class="meta-label">规范哈希摘要 (Digest):</span>
                <code class="meta-value digest-val selectable" data-testid="dialog-digest">{review ? review.digest : ''}</code>
              </div>
              <div class="meta-row">
                <span class="meta-label">提议唯一标识 (Proposal ID):</span>
                <code class="meta-value proposal-id-val selectable" data-testid="dialog-proposal-id">{review ? review.proposalId : ''}</code>
              </div>
              <div class="meta-row">
                <span class="meta-label">安全策略模式:</span>
                <span class="meta-value mode-val" data-testid="dialog-policy-mode">{review ? review.policyMode : ''}</span>
              </div>
              <div class="meta-row">
                <span class="meta-label">凭据时效窗口:</span>
                <span class="meta-value expiry-val" data-testid="dialog-expiry">
                  {review ? (review.isExpired ? '已过期 (单次有效)' : `截止: ${new Date(review.expiresAtUtc * 1000).toISOString()} (时间戳: ${review.expiresAtUtc})`) : ''}
                </span>
              </div>
            </div>
          </details>

          <p class="truthful-step-explanation" data-testid="truthful-step-explanation">
            {#if isEvaluating}
              正在验证提议凭据，尚未完成安全审查前无法执行。
            {:else if !review && errorMessage}
              提议未通过验证或凭据缺失，操作不可执行。
            {:else if !review}
              提议未通过验证，无法执行。
            {:else if review.isExpired}
              提议凭据时效已过期，不可执行{review.reason ? `：${review.reason}` : ''}。
            {:else if !review.permitted}
              安全策略拒绝或仅供审查，不可执行{review.reason ? `：${review.reason}` : ''}。
            {:else if errorMessage}
              操作执行受阻或被拒绝，不可执行：{errorMessage}。
            {:else if review.isDemo}
              当前为隔离演示模式，仅在本地模拟审查流程，不连接真实服务器，不执行任何系统命令。
            {:else}
              确认审查后将调起桌面端原生确认对话框；在确认授权前不会执行任何远端变更。
            {/if}
          </p>
        {/if}
      </div>

      <footer class="dialog-footer">
        {#if approvalResult}
          <button type="button" class="btn-primary" onclick={onClose} data-testid="btn-finish">完成并关闭</button>
        {:else}
          <button type="button" class="btn-cancel" onclick={onClose} data-testid="btn-cancel">取消并关闭</button>
          <button
            type="button"
            class="btn-confirm"
            onclick={handleConfirmReview}
            disabled={isEvaluating || isApproving || !review || !review.permitted || review.isExpired || Boolean(errorMessage)}
            data-testid="btn-confirm-review"
          >
            {#if isApproving}
              <span>验证安全策略中...</span>
            {:else if review?.isDemo}
              <span>确认审查 (仅演示)</span>
            {:else}
              <span>确认审查并打开系统确认</span>
            {/if}
          </button>
        {/if}
      </footer>
    </div>
  </div>
{/if}

<style>
  .dialog-overlay {
    position: fixed;
    top: 0;
    left: 0;
    width: 100vw;
    height: 100vh;
    background: rgba(0, 0, 0, 0.7);
    backdrop-filter: blur(2px);
    display: flex;
    align-items: center;
    justify-content: center;
    z-index: 2500;
  }

  .dialog-backdrop {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    background: transparent;
    border: none;
    cursor: default;
    padding: 0;
    margin: 0;
  }

  .dialog-container {
    position: relative;
    z-index: 1;
    width: 600px;
    max-width: calc(100vw - 32px);
    max-height: calc(100vh - 48px);
    background: var(--bg-surface);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-xl, 12px);
    box-shadow: 0 20px 40px rgba(0, 0, 0, 0.5);
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .dialog-header {
    height: 48px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 16px;
    border-bottom: 1px solid var(--border-subtle);
    background: var(--bg-panel);
    flex-shrink: 0;
  }

  .header-left {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }

  .shield-icon {
    color: var(--status-warn, #f59e0b);
    flex-shrink: 0;
  }

  .dialog-title {
    font-size: 14px;
    font-weight: 600;
    color: var(--text-primary);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .close-btn {
    width: 28px;
    height: 28px;
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--text-muted);
    border-radius: var(--radius-sm);
    flex-shrink: 0;
    border: none;
    background: transparent;
    cursor: pointer;
  }

  .close-btn:hover {
    background: var(--bg-surface-hover);
    color: var(--text-primary);
  }

  .dialog-body {
    padding: 16px 18px;
    display: flex;
    flex-direction: column;
    gap: 12px;
    overflow-y: auto;
    flex: 1 1 auto;
    min-height: 0;
    max-height: calc(100vh - 160px);
  }

  .review-badge-strip {
    display: flex;
    align-items: center;
    justify-content: space-between;
    background: rgba(245, 158, 11, 0.08);
    border: 1px solid rgba(245, 158, 11, 0.22);
    padding: 8px 12px;
    border-radius: var(--radius-sm);
    font-size: 12px;
    gap: 8px;
  }

  .target-endpoint {
    color: var(--text-secondary);
    min-width: 0;
    word-break: break-all;
    user-select: text;
    -webkit-user-select: text;
  }

  .host-val {
    font-family: var(--font-mono);
    font-weight: 600;
    color: var(--accent-teal, #14b8a6);
    user-select: text;
    -webkit-user-select: text;
  }

  .review-status-tag {
    font-size: 11px;
    font-weight: 600;
    white-space: nowrap;
    flex-shrink: 0;
  }

  .review-status-tag.status-warn {
    color: var(--status-warn, #f59e0b);
  }

  .review-status-tag.status-danger {
    color: var(--status-red, #ef4444);
  }

  .phase1-notice {
    background: rgba(139, 92, 246, 0.08);
    border: 1px solid rgba(139, 92, 246, 0.25);
    border-radius: var(--radius-md);
    padding: 10px 12px;
    font-size: 12px;
    line-height: 1.5;
    color: #cbd5e1;
    display: flex;
    align-items: flex-start;
    gap: 8px;
  }

  .notice-badge {
    background: var(--accent-purple, #8b5cf6);
    color: #fff;
    font-size: 10px;
    font-weight: 600;
    padding: 1px 6px;
    border-radius: var(--radius-sm);
    white-space: nowrap;
    margin-top: 1px;
    flex-shrink: 0;
  }

  .warning-banner {
    background: rgba(239, 68, 68, 0.08);
    border: 1px solid rgba(239, 68, 68, 0.3);
  }

  .danger-badge {
    background: var(--status-red, #ef4444);
  }

  .review-only-banner {
    background: rgba(245, 158, 11, 0.1);
    border: 1px solid rgba(245, 158, 11, 0.35);
  }

  .review-only-badge {
    background: var(--status-yellow, #eab308);
    color: #1e293b;
  }

  .demo-banner {
    background: rgba(59, 130, 246, 0.08);
    border: 1px solid rgba(59, 130, 246, 0.25);
  }

  .demo-badge {
    background: var(--accent-indigo, #6366f1);
  }

  .review-spec-grid {
    display: grid;
    grid-template-columns: 80px 1fr;
    gap: 8px;
    font-size: 12px;
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    padding: 10px 12px;
    align-items: baseline;
  }

  .review-spec-grid .label {
    color: var(--text-muted);
  }

  .review-spec-grid .val {
    color: var(--text-primary);
    min-width: 0;
  }

  .session-val {
    font-family: var(--font-mono);
    color: var(--text-secondary);
  }

  .cap-val {
    font-family: var(--font-mono);
    background: var(--bg-surface-elevated, rgba(255, 255, 255, 0.06));
    padding: 1px 6px;
    border-radius: var(--radius-sm);
    font-size: 11px;
    display: inline-block;
  }

  .risk-wrap {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .risk-badge {
    font-size: 10px;
    font-weight: 700;
    padding: 2px 6px;
    border-radius: var(--radius-sm);
    background: var(--status-amber, #f59e0b);
    color: #000;
  }

  .risk-badge.risk-high {
    background: var(--status-red, #ef4444);
    color: #fff;
  }

  .risk-note {
    font-size: 11px;
    color: var(--text-muted);
  }

  .reason-val {
    color: var(--text-secondary);
    line-height: 1.4;
  }

  .command-section {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .command-preview-box {
    background: #080b10;
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-md);
    padding: 10px;
  }

  .section-label {
    font-size: 11px;
    color: var(--text-muted);
  }

  .command-display {
    background: transparent;
    border: none;
    padding: 4px 0 0 0;
    margin: 0;
    font-family: var(--font-mono);
    font-size: 12px;
    color: #86efac;
    white-space: pre-wrap;
    word-break: break-all;
    max-height: 180px;
    overflow-y: auto;
    user-select: text;
    -webkit-user-select: text;
  }

  .command-display code {
    font-family: inherit;
    color: inherit;
    user-select: text;
    -webkit-user-select: text;
  }

  .technical-metadata-details {
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    background: var(--bg-input);
    padding: 6px 10px;
  }

  .collapsible-digest-toggle {
    font-size: 11px;
    color: var(--text-muted);
    cursor: pointer;
    display: flex;
    align-items: center;
    gap: 6px;
    user-select: none;
    list-style: none;
  }

  .collapsible-digest-toggle::-webkit-details-marker {
    display: none;
  }

  .collapsible-digest-toggle:hover {
    color: var(--text-secondary);
  }

  .toggle-indicator {
    font-size: 9px;
    transition: transform 0.15s ease;
    display: inline-block;
  }

  .technical-metadata-details[open] .toggle-indicator {
    transform: rotate(90deg);
  }

  .digest-drawer-content {
    margin-top: 8px;
    padding-top: 8px;
    border-top: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 6px;
    font-size: 11px;
  }

  .meta-row {
    display: grid;
    grid-template-columns: 140px 1fr;
    gap: 8px;
    align-items: baseline;
  }

  .meta-label {
    color: var(--text-muted);
    font-size: 10px;
  }

  .meta-value {
    color: var(--text-secondary);
    font-family: var(--font-mono);
    font-size: 10px;
    word-break: break-all;
  }

  .selectable {
    user-select: text;
    -webkit-user-select: text;
    cursor: text;
  }

  .truthful-step-explanation {
    font-size: 11px;
    color: var(--text-muted);
    line-height: 1.4;
    border-left: 2px solid var(--status-warn, #f59e0b);
    padding-left: 8px;
    margin: 0;
  }

  .approval-result-card {
    background: rgba(16, 185, 129, 0.08);
    border: 1px solid rgba(16, 185, 129, 0.3);
    border-radius: var(--radius-md);
    padding: 16px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .approval-result-card.failure {
    background: rgba(239, 68, 68, 0.08);
    border: 1px solid rgba(239, 68, 68, 0.3);
  }

  .result-status {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .success-icon {
    color: var(--status-green);
  }

  .error-icon {
    color: var(--status-red);
  }

  .result-headline {
    font-size: 13px;
    font-weight: 600;
    font-family: var(--font-mono);
    color: var(--accent-teal);
  }

  .approval-result-card.failure .result-headline {
    color: #f87171;
  }

  .result-detail {
    font-size: 12px;
    color: #cbd5e1;
    line-height: 1.5;
  }

  .error-banner {
    background: rgba(239, 68, 68, 0.1);
    border: 1px solid rgba(239, 68, 68, 0.3);
    border-radius: var(--radius-md);
    padding: 10px 12px;
    font-size: 12px;
    color: var(--status-red);
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .error-badge {
    background: var(--status-red);
    color: #fff;
    font-size: 10px;
    font-weight: 600;
    padding: 1px 6px;
    border-radius: var(--radius-sm);
  }

  .dialog-footer {
    height: 52px;
    background: var(--bg-panel);
    border-top: 1px solid var(--border-subtle);
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: 10px;
    padding: 0 16px;
    flex-shrink: 0;
  }

  .btn-cancel {
    padding: 6px 14px;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    color: var(--text-secondary);
    font-size: 12px;
    cursor: pointer;
  }

  .btn-cancel:hover {
    background: var(--bg-surface-hover);
    color: var(--text-primary);
  }

  .btn-confirm {
    padding: 6px 16px;
    background: var(--status-warn, #f59e0b);
    border: none;
    border-radius: var(--radius-md);
    color: #05070a;
    font-size: 12px;
    font-weight: 700;
    cursor: pointer;
  }

  .btn-confirm:hover:not(:disabled) {
    background: #d97706;
  }

  .btn-confirm:disabled {
    opacity: 0.6;
    cursor: not-allowed;
  }

  .btn-primary {
    padding: 6px 16px;
    background: var(--accent-teal);
    border: none;
    border-radius: var(--radius-md);
    color: var(--text-inverse);
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
  }

  .btn-primary:hover {
    background: var(--accent-teal-hover);
  }
</style>
