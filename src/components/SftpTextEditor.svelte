<script lang="ts">
  import { onMount, onDestroy } from 'svelte';
  import {
    readSftpEditorText, releaseSftpEditorRevision, prepareSftpWriteText,
    type SftpEditorDocument,
    validateSftpTextSaveResult,
  } from '../services/tauriClient';
  import type { DemoApprovalResult } from '../types/security';

  interface Props {
    hostId: string;
    sessionId: string;
    path: string;
    hostLabel?: string;
    ownerActive?: boolean;
    currentGeneration?: number;
    onClose: () => void;
    onSaved: (document: SftpEditorDocument) => void;
    onReleaseError: (document: SftpEditorDocument) => void;
    onReview?: (op: {
      hostId: string; sessionId?: string; command: string; summary: string; risk: string;
      capability?: string; proposalId?: string; digest?: string;
      onSuccess?: () => void; onDismiss?: () => void;
      onApprovalStarted?: () => void;
      onResult?: (result: DemoApprovalResult) => void;
      onApprovalError?: (message: string) => void;
    }) => void;
  }
  let { hostId, sessionId, path, hostLabel = hostId, ownerActive = true, currentGeneration,
    onClose, onSaved, onReleaseError, onReview }: Props = $props();
  let document = $state<SftpEditorDocument | null>(null);
  let draft = $state('');
  let loading = $state(true);
  let pending = $state(false);
  let executing = $state(false);
  let refreshRequired = $state(false);
  let reconnectRequired = $state(false);
  let notice = $state<string | null>(null);
  let showServerVersion = $state(false);
  let draftUsesCrlf = $state(false);
  let error = $state<string | null>(null);
  let confirmDiscard = $state(false);
  let destroyed = false;
  let request = 0;
  let panel: HTMLDivElement;
  const bytes = $derived(new TextEncoder().encode(draft).length);
  const changed = $derived(document !== null && draft !== document.content);
  const connectionChanged = $derived(Boolean(document && (sessionId !== document.sessionId
    || (currentGeneration !== undefined && currentGeneration !== document.generation))));
  const canReload = $derived(ownerActive && !pending && !loading && (!reconnectRequired || connectionChanged));
  const canSave = $derived(Boolean(document?.saveSupported && (document.isDemo || document.revisionToken)
    && ownerActive && !connectionChanged && !refreshRequired && !reconnectRequired && !loading && !pending && onReview));
  const unsupportedNewlines = $derived(Boolean(document?.content.replaceAll('\r\n', '').includes('\r'))
    || Boolean(document?.content.includes('\r\n') && document.content.replaceAll('\r\n', '').includes('\n')));

  function release(doc: SftpEditorDocument | null) {
    if (doc) void releaseSftpEditorRevision(doc).catch(() => onReleaseError(doc));
  }

  $effect(() => {
    if (!ownerActive || connectionChanged) refreshRequired = true;
  });

  async function load(preserveDraft = false) {
    if (pending || destroyed || !ownerActive || (reconnectRequired && !connectionChanged)) {
      if (!document) loading = false;
      return;
    }
    const oldDocument = document;
    const retainedDraft = draft;
    const keepDraft = preserveDraft && changed;
    const requestedSession = sessionId;
    const id = ++request;
    loading = true;
    error = null;
    try {
      const doc = await readSftpEditorText(requestedSession, path);
      if (destroyed || id !== request) { release(doc); return; }
      if (doc.hostId !== hostId || doc.sessionId !== requestedSession || doc.path !== path) {
        release(doc);
        throw new Error('文件所属主机或目录已变化，请重新打开');
      }
      if (!ownerActive || sessionId !== requestedSession || (currentGeneration !== undefined && doc.generation !== currentGeneration)) {
        release(doc);
        throw new Error('文件所属会话已变化，草稿已保留；请重新连接后读取');
      }
      release(oldDocument);
      document = doc;
      draft = keepDraft ? retainedDraft : doc.content;
      if (!keepDraft) draftUsesCrlf = doc.content.includes('\r\n') && !doc.content.replaceAll('\r\n', '').includes('\n');
      refreshRequired = false;
      reconnectRequired = false;
      notice = keepDraft ? (oldDocument?.content !== doc.content
        ? '服务器文件已变化，草稿已保留。请对照服务器版本后再审查保存。'
        : '已重新读取服务器版本，草稿已保留。') : null;
      showServerVersion = keepDraft && oldDocument?.content !== doc.content;
    } catch (e) {
      if (!destroyed && id === request) error = e instanceof Error ? e.message : String(e);
    } finally {
      if (!destroyed && id === request) loading = false;
    }
  }

  function close() {
    if (changed && !confirmDiscard) { confirmDiscard = true; return; }
    onClose();
  }

  async function save() {
    if (destroyed || !canSave || !document || unsupportedNewlines || !changed || !onReview) return;
    if (bytes > 512 * 1024 || draft.includes('\0')) {
      error = '只支持不含空字符、大小不超过 512 KiB 的文本';
      return;
    }
    const id = request;
    const originDocument = document;
    const content = draft;
    let outcomeHandled = false;
    pending = true;
    error = null;
    try {
      const proposal = await prepareSftpWriteText(originDocument.sessionId, path, content, originDocument.revisionToken ?? undefined);
      if (destroyed || id !== request) return;
      if (proposal.hostId !== hostId || proposal.sessionId !== originDocument.sessionId) throw new Error('保存提案的主机或会话不匹配');
      if (!ownerActive || connectionChanged) throw new Error('文件所属会话已变化，草稿已保留');
      const alive = () => !destroyed && id === request;
      const unknownResult = (message: string) => {
        if (!alive() || outcomeHandled) return;
        outcomeHandled = true; pending = false; executing = false;
        refreshRequired = !originDocument.isDemo;
        error = message;
        notice = originDocument.isDemo ? null : '草稿已保留。请重新读取核对；如会话状态不确定，请先重新连接。';
      };
      onReview({
        hostId, sessionId: originDocument.sessionId, command: proposal.command, summary: `保存文本：${path}`,
        risk: proposal.riskLevel, capability: proposal.capability,
        proposalId: proposal.proposalId, digest: proposal.digest,
        onApprovalStarted: () => { if (alive()) { executing = true; pending = true; notice = '正在确认或保存，请等待结果。'; } },
        onResult: (result) => {
          if (!alive() || outcomeHandled) return;
          if (originDocument.isDemo) {
            outcomeHandled = true; pending = false; executing = false;
            if (result.success && result.demoOnly) { onSaved(originDocument); onClose(); }
            else error = result.message;
            return;
          }
          try {
            const saved = validateSftpTextSaveResult(result.sftpSaveResult);
            if (result.demoOnly || !result.nativeBrokerVerified || saved.hostId !== hostId || saved.sessionId !== originDocument.sessionId
              || saved.generation !== originDocument.generation || saved.path !== path
              || result.success !== (saved.status === 'confirmed')) throw new Error('保存结果的主机、会话或文件归属不一致');
            outcomeHandled = true; pending = false; executing = false;
            refreshRequired = saved.rereadRequired; reconnectRequired = saved.reconnectRequired;
            if (saved.status === 'confirmed') {
              release(originDocument);
              document = { ...originDocument, content, revisionToken: null };
              notice = '保存已确认。继续保存前请重新读取服务器版本。';
              error = null;
              onSaved(document);
            } else {
              error = result.message;
              notice = saved.reconnectRequired
                ? '草稿已保留。请重新连接原主机，再重新读取核对；不要直接重试保存。'
                : '草稿已保留。请重新读取服务器版本并核对后再审查保存。';
            }
          } catch (e) { unknownResult(e instanceof Error ? e.message : String(e)); }
        },
        onApprovalError: unknownResult,
        onSuccess: () => {
          if (alive() && !outcomeHandled && originDocument.isDemo) {
            outcomeHandled = true; pending = false; executing = false; onSaved(originDocument); onClose();
          }
        },
        onDismiss: () => { if (alive() && !executing) pending = false; },
      });
    } catch (e) {
      if (!destroyed && id === request) {
        error = e instanceof Error ? e.message : String(e);
        pending = false;
      }
    }
  }

  onMount(() => { panel.focus(); void load(); });
  onDestroy(() => { destroyed = true; ++request; release(document); document = null; });
</script>

<div class="text-overlay">
  <button class="text-backdrop" tabindex="-1" aria-label="关闭文本窗口" onclick={close}></button>
  <div class="text-panel" role="dialog" aria-modal="true" aria-label="文件文本" tabindex="-1"
    bind:this={panel} onkeydown={(event) => {
      // Escape belongs to the review dialog while it is above this drawer.
      if (event.key === 'Escape' && !event.defaultPrevented && !pending) { event.preventDefault(); close(); }
    }}>
    <header>
      <div><h2>文件文本</h2><p title={`${hostLabel} · ${path}`}>{hostLabel} · {path}</p></div>
      <button type="button" aria-label="关闭文本" onclick={close}>×</button>
    </header>
    {#if loading}
      <p class="message" role="status">正在读取完整文本…</p>
    {:else if document}
      <div class="text-meta">
        <span>{document.isDemo ? '演示文件' : document.saveSupported ? '真实文件 · 保存需审查' : '完整文本 · 只读'}</span>
        <span>{bytes.toLocaleString()} / 524,288 字节</span>
      </div>
      {#if !document.saveSupported}
        <p class="message">已校验原始文件版本。真实文件的覆盖保存尚未开放，当前可查看完整内容。</p>
      {/if}
      {#if unsupportedNewlines}<p class="message">该文件含混合或特殊换行符，当前仅支持查看。</p>{/if}
      {#if !ownerActive || connectionChanged}<p class="message" role="status">原主机会话当前不可用或已重连，草稿已保留；请回到原主机并重新读取后再保存。</p>{/if}
      <textarea aria-label="文件内容" value={draft} readonly={!document.saveSupported || unsupportedNewlines || pending || !ownerActive || connectionChanged}
        spellcheck="false" oninput={(event) => {
          draft = draftUsesCrlf ? event.currentTarget.value.replaceAll('\n', '\r\n') : event.currentTarget.value;
          confirmDiscard = false;
        }}></textarea>
      {#if showServerVersion}<label class="server-label" for="server-original">服务器版本（用于对照）</label>
        <textarea id="server-original" aria-label="服务器版本" value={document.content} readonly spellcheck="false"></textarea>{/if}
    {/if}
    {#if error}<p class="message error" role="alert">{error}</p>{/if}
    {#if notice}<p class="message" role="status">{notice}</p>{/if}
    <footer>
      {#if confirmDiscard}
        <span>放弃未保存的修改？</span>
        <button onclick={() => confirmDiscard = false}>继续编辑</button>
        <button onclick={onClose}>放弃修改</button>
      {:else}
        {#if !loading}<button onclick={() => void load(true)} disabled={!canReload}>重新读取</button>{/if}
        {#if document && !loading}<button onclick={() => showServerVersion = !showServerVersion}>{showServerVersion ? '收起服务器版本' : '对照服务器版本'}</button>{/if}
        <button onclick={close}>关闭</button>
        {#if document?.saveSupported}
          <button class="primary" onclick={() => void save()} disabled={!changed || !canSave || unsupportedNewlines || bytes > 512 * 1024}>
            {pending ? '等待审查完成…' : '审查并保存'}
          </button>
        {/if}
      {/if}
    </footer>
  </div>
</div>

<style>
  .text-overlay { position: fixed; inset: 0; z-index: 1400; display: flex; justify-content: flex-end; }
  .text-backdrop { position: absolute; inset: 0; border: 0; background: #0008; }
  .text-panel { position: relative; display: flex; flex-direction: column; width: min(820px, 90vw); height: 100%; background: var(--bg-panel); border-left: 1px solid var(--border-strong); box-shadow: -12px 0 40px #0005; }
  header, footer { display: flex; align-items: center; gap: 12px; padding: 16px 20px; flex-shrink: 0; }
  header { justify-content: space-between; border-bottom: 1px solid var(--border-subtle); }
  header div { min-width: 0; }
  h2 { margin: 0 0 6px; font-size: 16px; }
  header p { margin: 0; color: var(--text-secondary); overflow-wrap: anywhere; font-family: var(--font-mono); font-size: 12px; }
  .text-meta { display: flex; justify-content: space-between; gap: 12px; padding: 12px 20px; color: var(--text-secondary); font-size: 12px; flex-wrap: wrap; }
  textarea { flex: 1; min-height: 80px; resize: none; margin: 0 20px; padding: 14px; border: 1px solid var(--border-subtle); border-radius: 6px; color: var(--text-primary); background: var(--bg-primary); font-family: var(--font-mono); font-size: 13px; line-height: 1.65; white-space: pre; tab-size: 4; }
  .message { margin: 8px 20px 16px; font-size: 12px; line-height: 1.6; color: var(--text-secondary); }
  .error { color: var(--status-red, #ef4444); }
  .server-label { margin: 10px 20px 4px; color: var(--text-secondary); font-size: 12px; }
  footer { justify-content: flex-end; flex-wrap: wrap; }
  footer span { margin-right: auto; font-size: 12px; }
  button { border: 1px solid var(--border-subtle); border-radius: 6px; background: var(--bg-surface); color: var(--text-primary); padding: 7px 12px; cursor: pointer; }
  button:disabled { opacity: .5; cursor: default; }
  .primary { background: var(--accent, #10b981); color: #07130f; }
  @media (max-width: 600px) { .text-panel { width: 100vw; } header, footer { padding: 12px; } textarea { margin: 0 12px; } }
</style>
