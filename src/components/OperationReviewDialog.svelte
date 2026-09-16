<script lang="ts">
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
    } | null;
    onClose: () => void;
  }

  let { isOpen, operation, onClose }: Props = $props();

  let isEvaluating = $state(false);
  let isApproving = $state(false);
  let review = $state<ProposalReviewResult | null>(null);
  let approvalResult = $state<DemoApprovalResult | null>(null);
  let errorMessage = $state<string | null>(null);

  $effect(() => {
    if (isOpen && operation) {
      loadEvaluation();
    } else {
      resetState();
    }
  });

  function resetState() {
    isEvaluating = false;
    isApproving = false;
    review = null;
    approvalResult = null;
    errorMessage = null;
  }

  async function loadEvaluation() {
    if (!operation) return;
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
      review = await getPendingProposalReview(operation.proposalId, operation.digest);

      if (!review) {
        errorMessage = '无法获取提议审查信息';
      } else if (review.isExpired) {
        errorMessage = '提议凭据时效已过期，无法执行';
      } else if (!review.permitted) {
        errorMessage = review.reason || '安全策略拒绝执行此提议';
      }
    } catch (err) {
      errorMessage = err instanceof Error ? err.message : String(err);
      review = null;
    } finally {
      isEvaluating = false;
    }
  }

  async function handleConfirmReview() {
    if (!operation || !review || isApproving || !review.permitted || review.isExpired) return;
    isApproving = true;
    errorMessage = null;

    try {
      const result = review.isDemo
        ? await approveDemoProposal({
            proposalId: review.proposalId,
            digest: review.digest,
            userConfirmed: true,
          })
        : await approveOperationProposal({
            proposalId: review.proposalId,
            digest: review.digest,
          });

      approvalResult = result;
      if (result.success && operation.onSuccess) {
        operation.onSuccess();
      }
    } catch (err) {
      errorMessage = err instanceof Error ? err.message : String(err);
    } finally {
      isApproving = false;
    }
  }

  function handleKeydown(event: KeyboardEvent) {
    if (event.key === 'Escape') {
      onClose();
    }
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
          <h2 id="dialog-title">{isEvaluating ? '操作审查与安全评估 (验证中...)' : review ? `操作审查与安全评估 (${review.policyMode} 模式)` : '操作审查与安全评估 (待验证)'}</h2>
        </div>
        <button class="close-btn" onclick={onClose} aria-label="关闭审查对话框">
          <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2">
            <line x1="18" y1="6" x2="6" y2="18" />
            <line x1="6" y1="6" x2="18" y2="18" />
          </svg>
        </button>
      </header>

      <div class="dialog-body">
        {#if review && !review.permitted}
          <div class="phase1-notice review-only-banner" role="alert" data-testid="review-only-notice">
            <span class="notice-badge review-only-badge">仅供审查</span>
            <p><strong>{review.reason || '当前操作仅供审查，暂不支持远程执行。'}</strong></p>
          </div>
        {:else if review && !review.isDemo}
          <div class="phase1-notice warning-banner" role="alert">
            <span class="notice-badge danger-badge">生产执行警告</span>
            <p>当前操作面向<strong>真实生产主机 ({review.hostId})</strong>。点击将<strong>调起操作系统原生确认对话框</strong>，仅在系统确认授权后才会通过<strong>受控 SSH 通道以远程命令实际执行</strong>。操作不可逆，请务必核对目标主机与待执行命令！</p>
          </div>
        {:else if review && review.isDemo}
          <div class="phase1-notice" role="alert">
            <span class="notice-badge">安全沙箱</span>
            <p>当前处于隔离保护模式。确认审查仅触发本地 Rust 安全域的策略与单次凭证校验，<strong>不会连接真实网络、不会发起 SSH 会话，亦绝对不会执行任何系统命令。</strong></p>
          </div>
        {/if}

        {#if errorMessage}
          <div class="error-banner">
            <span class="error-badge">审查拒绝</span>
            <p>{errorMessage}</p>
          </div>
        {/if}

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
                原生受控执行完成：单次凭据经安全 Broker 验证并消费，已通过安全受控 SSH 通道在远端目标主机执行完成。操作结果与状态码已写入防篡改审计日志。
              {:else}
                远端执行未成功：单次凭据已消费（防重放锁定），远端返回非零状态码或传输异常。故障详情已记录至审计日志。
              {/if}
            </p>
          </div>
        {:else}
          <div class="details-grid">
            <div class="detail-row">
              <span class="detail-label">目标主机</span>
              <span class="detail-value host-val" data-testid="dialog-host">{review ? review.hostId : ''}</span>
            </div>

            <div class="detail-row">
              <span class="detail-label">绑定会话</span>
              <span class="detail-value session-val" data-testid="dialog-session">
                {review ? `${review.sessionId} (代次: ${review.sessionGeneration})` : ''}
              </span>
            </div>

            <div class="detail-row">
              <span class="detail-label">安全策略模式</span>
              <span class="detail-value mode-val" data-testid="dialog-policy-mode">{review ? review.policyMode : ''}</span>
            </div>

            <div class="detail-row">
              <span class="detail-label">所需权限能力</span>
              <span class="detail-value cap-val" data-testid="dialog-capability">{review ? review.capability : ''}</span>
            </div>

            <div class="detail-row">
              <span class="detail-label">风险评级</span>
              <div class="detail-value risk-wrap">
                <span class="risk-badge" class:risk-high={review ? (review.riskLevel.toLowerCase() === 'high' || review.riskLevel.toLowerCase() === 'critical') : false} data-testid="dialog-risk">
                  {review ? review.riskLevel.toUpperCase() : ''}
                </span>
                <span class="risk-note">通用命令/服务生命周期控制必须经由显式人工授权</span>
              </div>
            </div>

            <div class="detail-row">
              <span class="detail-label">提议依据 / 原因</span>
              <span class="detail-value reason-val" data-testid="dialog-reason">
                {review ? review.displaySummary : ''}
              </span>
            </div>

            <div class="detail-row">
              <span class="detail-label">凭据时效窗口</span>
              <span class="detail-value expiry-val" data-testid="dialog-expiry">
                {review ? (review.isExpired ? '已过期 (单次有效)' : `截止: ${new Date(review.expiresAtUtc * 1000).toISOString()} (时间戳: ${review.expiresAtUtc})`) : ''}
              </span>
            </div>

            {#if review}
              <div class="detail-row">
                <span class="detail-label">规范哈希摘要</span>
                <code class="detail-value digest-val" data-testid="dialog-digest">{review.digest}</code>
              </div>
            {/if}
          </div>

          <div class="command-section">
            <span class="section-label">待审查完整命令 (完全字面量，防篡改绑定)</span>
            <pre class="command-display" data-testid="dialog-command"><code>{review ? review.command : ''}</code></pre>
          </div>
        {/if}
      </div>

      <footer class="dialog-footer">
        {#if approvalResult}
          <button class="btn-primary" onclick={onClose} data-testid="btn-finish">完成并关闭</button>
        {:else}
          <button class="btn-cancel" onclick={onClose} data-testid="btn-cancel">取消并关闭</button>
          <button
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
    width: 620px;
    max-width: 95vw;
    background: var(--bg-surface);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-xl);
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
  }

  .header-left {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .shield-icon {
    color: var(--accent-purple);
  }

  h2 {
    font-size: 14px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .close-btn {
    width: 28px;
    height: 28px;
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--text-muted);
    border-radius: var(--radius-sm);
  }

  .close-btn:hover {
    background: var(--bg-surface-hover);
    color: var(--text-primary);
  }

  .dialog-body {
    padding: 16px;
    display: flex;
    flex-direction: column;
    gap: 14px;
    max-height: 70vh;
    overflow-y: auto;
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
    background: var(--accent-purple);
    color: #fff;
    font-size: 10px;
    font-weight: 600;
    padding: 1px 6px;
    border-radius: var(--radius-sm);
    white-space: nowrap;
    margin-top: 1px;
  }

  .warning-banner {
    background: rgba(239, 68, 68, 0.1);
    border: 1px solid rgba(239, 68, 68, 0.35);
  }

  .danger-badge {
    background: var(--status-red);
  }

  .review-only-banner {
    background: rgba(245, 158, 11, 0.1);
    border: 1px solid rgba(245, 158, 11, 0.35);
  }

  .review-only-badge {
    background: var(--status-yellow, #eab308);
    color: #1e293b;
  }

  .details-grid {
    display: flex;
    flex-direction: column;
    gap: 8px;
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    padding: 12px;
  }

  .detail-row {
    display: flex;
    align-items: center;
    font-size: 12px;
  }

  .detail-label {
    width: 120px;
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .detail-value {
    color: var(--text-primary);
  }

  .host-val {
    font-family: var(--font-mono);
    font-weight: 600;
    color: var(--accent-teal);
  }

  .cap-val {
    font-family: var(--font-mono);
    background: var(--bg-surface-elevated);
    padding: 1px 6px;
    border-radius: var(--radius-sm);
    font-size: 11px;
  }

  .risk-wrap {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .risk-badge {
    font-size: 10px;
    font-weight: 700;
    padding: 2px 6px;
    border-radius: var(--radius-sm);
    background: var(--status-amber);
    color: #000;
  }

  .risk-badge.risk-high {
    background: var(--status-red);
    color: #fff;
  }

  .risk-note {
    font-size: 11px;
    color: var(--text-muted);
  }

  .digest-val {
    font-family: var(--font-mono);
    font-size: 10px;
    color: var(--text-secondary);
    word-break: break-all;
  }

  .command-section {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .section-label {
    font-size: 11px;
    color: var(--text-muted);
  }

  .command-display {
    background: #090d13;
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-md);
    padding: 12px;
    font-family: var(--font-mono);
    font-size: 13px;
    color: var(--accent-teal);
    overflow-x: auto;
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
  }

  .btn-cancel {
    padding: 6px 14px;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    color: var(--text-secondary);
    font-size: 12px;
  }

  .btn-cancel:hover {
    background: var(--bg-surface-hover);
    color: var(--text-primary);
  }

  .btn-confirm {
    padding: 6px 16px;
    background: var(--accent-purple);
    border: none;
    border-radius: var(--radius-md);
    color: #fff;
    font-size: 12px;
    font-weight: 600;
  }

  .btn-confirm:hover:not(:disabled) {
    background: var(--accent-purple-hover);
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
  }

  .btn-primary:hover {
    background: var(--accent-teal-hover);
  }
</style>
