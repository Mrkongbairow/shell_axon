<script lang="ts">
  import { onMount, onDestroy } from 'svelte';
  import type {
    SessionStatus,
    SavedPortForwardOwner,
    SavedPortForwardDefinition,
    SavedPortForwardRuleItem,
    SavedPortForwardsSnapshot,
    StartSavedPortForwardRequest,
  } from '../types/workspace';
  import {
    listSavedPortForwards,
    reloadSavedPortForwards,
    savePortForwardDefinition,
    startSavedPortForward,
    stopSavedPortForward,
    deleteSavedPortForward,
  } from '../services/portForwardPersistenceClient';
  import { StartCancelTokens } from '../services/startCancelTokens';

  interface Props {
    activeHostId?: string;
    activeHostName?: string;
    activeSessionId?: string;
    activeSessionStatus?: SessionStatus;
    activeSessionGeneration?: number;
    onConfirmedSavedIds?: (ids: string[]) => void;
    onMutationSettled?: () => void;
  }

  let {
    activeHostId,
    activeHostName,
    activeSessionId,
    activeSessionStatus,
    activeSessionGeneration,
    onConfirmedSavedIds,
    onMutationSettled,
  }: Props = $props();

  let snapshot = $state<SavedPortForwardsSnapshot | null>(null);
  let snapshotConfirmed = $state(false);
  let loading = $state(false);
  let actionError = $state<string | null>(null);
  let syncError = $state<string | null>(null);
  let rowLocks = $state<Record<string, number>>({});
  /** Rules with a start request owned by this panel, keyed to that start's token. */
  let startingIds = $state<Record<string, number>>({});
  /** Rules whose in-flight start is being cancelled from the same row. */
  let cancelingStartIds = $state<Record<string, boolean>>({});
  /**
   * Cancellation/expected-failure markers are tied to one start token, never to
   * the rule id alone, so an old start cannot hide or stop a later one.
   */
  const startCancelTokens = new StartCancelTokens();
  let startTokenSequence = 0;
  let showCreateForm = $state(false);

  let editingRuleId = $state<string | null>(null);
  let editingOwner = $state<SavedPortForwardOwner | null>(null);
  let editingHostName = $state<string | null>(null);

  let draftForwardType = $state<'local' | 'dynamic' | 'remote'>('local');
  let draftLocalPort = $state(8081);
  let draftRemoteTarget = $state('127.0.0.1:3000');
  let draftDesc = $state('API 后端服务代理');
  let draftOwnerKind = $state<'host' | 'reservation' | ''>('');
  let draftOwnerHostId = $state<string | undefined>(undefined);
  let draftVersion = $state(0);
  let isSaving = $state(false);

  let contextEpoch = 0;
  let requestId = 0;
  let mutationRevision = 0;
  let confirmedMutationRevision = 0;
  let isDestroyed = false;

  let prevHostId: string | undefined = undefined;
  let prevSessionId: string | undefined = undefined;
  let prevStatus: SessionStatus | undefined = undefined;
  let prevGeneration: number | undefined = undefined;
  let isInitialMountDone = false;

  $effect(() => {
    const curHost = activeHostId;
    const curSession = activeSessionId;
    const curStatus = activeSessionStatus;
    const curGen = activeSessionGeneration;

    if (!isInitialMountDone) {
      isInitialMountDone = true;
      prevHostId = curHost;
      prevSessionId = curSession;
      prevStatus = curStatus;
      prevGeneration = curGen;
      return;
    }

    if (
      curHost !== prevHostId ||
      curSession !== prevSessionId ||
      curStatus !== prevStatus ||
      curGen !== prevGeneration
    ) {
      prevHostId = curHost;
      prevSessionId = curSession;
      prevStatus = curStatus;
      prevGeneration = curGen;

      contextEpoch++;
      actionError = null;
      syncError = null;

      if (editingRuleId !== null) {
        editingRuleId = null;
        editingOwner = null;
        editingHostName = null;
        draftVersion++;
        draftForwardType = 'local';
        draftLocalPort = 8081;
        draftRemoteTarget = '127.0.0.1:3000';
        draftDesc = 'API 后端服务代理';
        draftOwnerKind = '';
        draftOwnerHostId = undefined;
      } else if (draftOwnerKind === 'host') {
        if (!curHost || curHost !== draftOwnerHostId) {
          draftOwnerKind = '';
          draftOwnerHostId = undefined;
          draftVersion++;
        }
      }

      if (!isDestroyed) {
        loadSnapshot();
      }
    }
  });

  function toggleCreateForm() {
    if (editingRuleId !== null) {
      cancelEdit();
      showCreateForm = true;
      draftForwardType = 'local';
      draftLocalPort = 8081;
      draftRemoteTarget = '127.0.0.1:3000';
      draftDesc = 'API 后端服务代理';
      if (activeHostId) {
        draftOwnerKind = 'host';
        draftOwnerHostId = activeHostId;
      } else {
        draftOwnerKind = '';
        draftOwnerHostId = undefined;
      }
      return;
    }

    showCreateForm = !showCreateForm;
    draftVersion++;
    if (showCreateForm) {
      if (!draftOwnerKind && activeHostId) {
        draftOwnerKind = 'host';
        draftOwnerHostId = activeHostId;
      }
    }
  }

  function startEditing(row: SavedPortForwardRuleItem) {
    if (isDestroyed || loading) return;
    const reason = getEditDisabledReason(row);
    if (reason) {
      actionError = reason;
      return;
    }
    if (!snapshotConfirmed || !snapshot || !snapshot.isReady) {
      actionError = '配置存储状态未就绪或未确认，无法编辑规则';
      return;
    }
    if (Boolean(rowLocks[row.definition.id])) {
      actionError = '操作进行中，无法编辑规则';
      return;
    }
    if (row.runtime !== null) {
      actionError = '规则正在运行，先停止再编辑';
      return;
    }
    if (row.definition.owner.kind === 'host') {
      if (!row.ownerAvailable) {
        actionError = '所属主机不可用或不是有效 SSH 主机，无法编辑';
        return;
      }
      if (!activeHostId || activeHostId !== row.definition.owner.hostId) {
        actionError = `仅可在所属主机编辑 (所属: ${row.hostName ?? row.definition.owner.hostId})`;
        return;
      }
    }

    showCreateForm = false;
    editingRuleId = row.definition.id;
    editingOwner = { ...row.definition.owner };
    editingHostName = row.hostName ?? null;

    draftLocalPort = row.definition.localPort;
    draftForwardType = row.definition.forwardType;
    draftRemoteTarget = row.definition.remoteTarget;
    draftDesc = row.definition.description;

    draftOwnerKind = row.definition.owner.kind;
    draftOwnerHostId = row.definition.owner.kind === 'host' ? row.definition.owner.hostId : undefined;

    draftVersion++;
    actionError = null;
  }

  function cancelEdit() {
    editingRuleId = null;
    editingOwner = null;
    editingHostName = null;
    draftForwardType = 'local';
    draftLocalPort = 8081;
    draftRemoteTarget = '127.0.0.1:3000';
    draftDesc = 'API 后端服务代理';
    draftOwnerKind = '';
    draftOwnerHostId = undefined;
    draftVersion++;
    actionError = null;
  }

  function selectOwnerKind(kind: 'host' | 'reservation') {
    if (draftForwardType !== 'local' && kind === 'reservation') {
      return;
    }
    draftOwnerKind = kind;
    draftOwnerHostId = kind === 'host' ? activeHostId : undefined;
    draftVersion++;
  }

  function selectForwardType(kind: 'local' | 'dynamic' | 'remote') {
    if (kind !== 'local' && editingOwner?.kind === 'reservation') {
      return;
    }
    draftForwardType = kind;
    if (kind !== 'local' && draftOwnerKind !== 'host' && activeHostId) {
      draftOwnerKind = 'host';
      draftOwnerHostId = activeHostId;
    }
    draftVersion++;
  }

  async function loadSnapshot(isRetry = false) {
    if (isDestroyed) return;
    const thisReqId = ++requestId;
    const thisFetchRev = mutationRevision;
    const thisEpoch = contextEpoch;
    loading = true;
    if (isRetry) {
      syncError = null;
    }

    try {
      const snap = await listSavedPortForwards();
      if (isDestroyed || thisReqId !== requestId || thisEpoch !== contextEpoch) return;
      if (thisFetchRev < confirmedMutationRevision) return;

      snapshot = snap;
      snapshotConfirmed = true;
      syncError = null;
      try {
        onConfirmedSavedIds?.(snap.rules.map((r) => r.definition.id));
      } catch {}
    } catch (err) {
      if (isDestroyed || thisReqId !== requestId || thisEpoch !== contextEpoch) return;
      const msg = err instanceof Error ? err.message : String(err);
      snapshotConfirmed = false;
      syncError = '同步已保存配置失败: ' + msg;
    } finally {
      if (!isDestroyed && thisReqId === requestId) {
        loading = false;
      }
    }
  }

  async function reloadFromDisk() {
    const capturedParentSettled = onMutationSettled;
    if (isDestroyed) {
      try {
        capturedParentSettled?.();
      } catch {}
      return;
    }
    const thisReqId = ++requestId;
    const thisFetchRev = ++mutationRevision;
    const thisEpoch = contextEpoch;
    loading = true;
    syncError = null;
    actionError = null;

    try {
      const snap = await reloadSavedPortForwards();
      confirmedMutationRevision = Math.max(confirmedMutationRevision, thisFetchRev);
      if (isDestroyed || thisReqId !== requestId || thisEpoch !== contextEpoch) return;
      snapshot = snap;
      snapshotConfirmed = true;
      try {
        onConfirmedSavedIds?.(snap.rules.map((r) => r.definition.id));
      } catch {}
    } catch (err) {
      confirmedMutationRevision = Math.max(confirmedMutationRevision, thisFetchRev);
      if (isDestroyed || thisReqId !== requestId || thisEpoch !== contextEpoch) return;
      const msg = err instanceof Error ? err.message : String(err);
      snapshotConfirmed = false;
      syncError = '从磁盘重载失败: ' + msg;
      actionError = msg;
    } finally {
      try {
        capturedParentSettled?.();
      } catch {}
      if (!isDestroyed && thisReqId === requestId) {
        loading = false;
      }
    }
  }

  async function handleSave(e?: Event) {
    if (e) e.preventDefault();
    if (isDestroyed || isSaving || loading) return;

    const isEditing = editingRuleId !== null;

    if (!snapshotConfirmed || !snapshot || !snapshot.isReady) {
      actionError = isEditing
        ? '配置存储状态未就绪或未确认，无法保存修改'
        : '配置存储状态未就绪或未确认，无法保存新规则';
      return;
    }

    let targetRuleId = '';
    let owner: SavedPortForwardOwner;

    if (isEditing) {
      targetRuleId = editingRuleId!;
      const currentRule = snapshot.rules.find((r) => r.definition.id === targetRuleId);
      if (!currentRule) {
        actionError = '待编辑的配置规则已不存在或已被移除';
        return;
      }
      if (!editingOwner) {
        actionError = '编辑配置的所有者信息缺失';
        return;
      }
      if (currentRule.definition.owner.kind !== editingOwner.kind) {
        actionError = '配置所有者已被更改，无法保存修改';
        return;
      }
      if (
        editingOwner.kind === 'host' &&
        (currentRule.definition.owner as { hostId: string }).hostId !== editingOwner.hostId
      ) {
        actionError = '配置所属主机已被更改，无法保存修改';
        return;
      }
      if (currentRule.runtime !== null) {
        actionError = '该规则当前存在运行态，先停止再保存修改';
        return;
      }
      if (Boolean(rowLocks[targetRuleId])) {
        actionError = '该规则正在执行其他操作，无法保存修改';
        return;
      }
      if (editingOwner.kind === 'host') {
        if (!currentRule.ownerAvailable) {
          actionError = '所属主机不可用或不是有效 SSH 主机，无法保存修改';
          return;
        }
        if (!activeHostId || activeHostId !== editingOwner.hostId) {
          actionError = `仅可在所属主机保存修改 (所属: ${currentRule.hostName ?? editingOwner.hostId})`;
          return;
        }
      }

      owner = editingOwner.kind === 'host'
        ? { kind: 'host', hostId: editingOwner.hostId }
        : { kind: 'reservation' };
    } else {
      if (!draftOwnerKind) {
        actionError = '请明确选择所有者类型';
        return;
      }

      if (draftOwnerKind === 'host') {
        if (!activeHostId || activeHostId !== draftOwnerHostId) {
          actionError = '主机环境已发生变更，请重新确认所有者';
          return;
        }
        owner = { kind: 'host', hostId: activeHostId };
      } else if (draftOwnerKind === 'reservation') {
        owner = { kind: 'reservation' };
      } else {
        actionError = '无效的所有者选项';
        return;
      }
    }

    if (draftForwardType !== 'local' && owner.kind !== 'host') {
      actionError = '动态/远程转发必须绑定 SSH 主机';
      return;
    }

    isSaving = true;
    actionError = null;
    const thisMutationRev = ++mutationRevision;
    if (isEditing) {
      rowLocks = { ...rowLocks, [targetRuleId]: thisMutationRev };
    }
    const capturedEpoch = contextEpoch;
    const capturedDraftVersion = draftVersion;
    const capturedEditingId = isEditing ? targetRuleId : null;
    const capturedParentSettled = onMutationSettled;

    const def: SavedPortForwardDefinition = {
      id: isEditing ? targetRuleId : '',
      owner,
      forwardType: draftForwardType,
      localPort: draftLocalPort,
      remoteTarget: draftForwardType === 'dynamic' ? '' : draftRemoteTarget.trim(),
      description: draftDesc.trim(),
    };

    let saveFailed = false;
    let saveErrorMessage = '';

    try {
      await savePortForwardDefinition(def);
      confirmedMutationRevision = Math.max(confirmedMutationRevision, thisMutationRev);
    } catch (err) {
      confirmedMutationRevision = Math.max(confirmedMutationRevision, thisMutationRev);
      saveFailed = true;
      saveErrorMessage = err instanceof Error ? err.message : String(err);
    } finally {
      try {
        capturedParentSettled?.();
      } catch {}

      if (!isDestroyed) {
        if (isEditing) {
          const nextLocks = { ...rowLocks };
          delete nextLocks[targetRuleId];
          rowLocks = nextLocks;
        }
        isSaving = false;

        if (saveFailed) {
          if (contextEpoch === capturedEpoch) {
            if (isEditing) {
              if (editingRuleId === capturedEditingId && draftVersion === capturedDraftVersion) {
                actionError = '保存修改失败: ' + saveErrorMessage;
              }
            } else {
              if (showCreateForm && draftVersion === capturedDraftVersion) {
                actionError = '保存配置失败: ' + saveErrorMessage;
              }
            }
          }
        } else {
          if (contextEpoch === capturedEpoch && draftVersion === capturedDraftVersion) {
            if (isEditing) {
              if (editingRuleId === capturedEditingId) {
                editingRuleId = null;
                editingOwner = null;
                editingHostName = null;
                draftForwardType = 'local';
                draftLocalPort = 8081;
                draftRemoteTarget = '127.0.0.1:3000';
                draftDesc = 'API 后端服务代理';
                draftOwnerKind = '';
                draftOwnerHostId = undefined;
              }
            } else {
              if (showCreateForm) {
                showCreateForm = false;
                draftForwardType = 'local';
                draftLocalPort = 8081;
                draftRemoteTarget = '127.0.0.1:3000';
                draftDesc = 'API 后端服务代理';
                draftOwnerKind = '';
                draftOwnerHostId = undefined;
              }
            }
          }
        }
        await loadSnapshot();
      }
    }
  }

  async function handleStart(row: SavedPortForwardRuleItem) {
    const ruleId = row.definition.id;
    if (editingRuleId === ruleId) {
      actionError = '正在编辑此配置，无法启动';
      return;
    }
    if (isDestroyed || Boolean(rowLocks[ruleId]) || loading) return;
    if (!snapshotConfirmed || !snapshot || !snapshot.isReady) {
      actionError = '配置存储状态未就绪或未确认，无法启动规则';
      return;
    }

    let req: StartSavedPortForwardRequest;
    if (row.definition.owner.kind === 'reservation') {
      req = { ruleId, sessionId: null, sessionGeneration: null };
    } else {
      if (!row.ownerAvailable) {
        actionError = '所属主机不可用或不是有效 SSH 主机，无法启动';
        return;
      }
      if (!activeHostId || activeHostId !== row.definition.owner.hostId) {
        actionError = `仅可在所属主机激活 (所属主机 ID: ${row.definition.owner.hostId})`;
        return;
      }
      if (!activeSessionId || activeSessionStatus !== 'connected') {
        actionError = '当前主机未连接活动 SSH 会话，无法建立隧道';
        return;
      }
      if (
        typeof activeSessionGeneration !== 'number' ||
        !Number.isSafeInteger(activeSessionGeneration) ||
        activeSessionGeneration <= 0
      ) {
        actionError = '会话代次无效，无法建立隧道';
        return;
      }
      req = {
        ruleId,
        sessionId: activeSessionId,
        sessionGeneration: activeSessionGeneration,
      };
    }

    rowLocks = { ...rowLocks, [ruleId]: Date.now() };
    const startToken = ++startTokenSequence;
    startingIds = { ...startingIds, [ruleId]: startToken };
    actionError = null;
    const thisMutationRev = ++mutationRevision;
    const capturedEpoch = contextEpoch;
    const capturedParentSettled = onMutationSettled;

    let startFailed = false;
    let startErrorMessage = '';
    let cancelFailed = false;
    let cancelErrorMessage = '';

    try {
      await startSavedPortForward(req, row.definition);
      confirmedMutationRevision = Math.max(confirmedMutationRevision, thisMutationRev);

      // The stop clicked while this start was still in flight can arrive
      // before the native rule is registered (stop then returns false). Once
      // the start resolves the rule exists, so fulfil the cancellation now.
      // Only this start's own marker may trigger the follow-up stop.
      if (startCancelTokens.takeCancellation(ruleId, startToken)) {
        const cancelRev = ++mutationRevision;
        try {
          await stopSavedPortForward(ruleId);
          confirmedMutationRevision = Math.max(confirmedMutationRevision, cancelRev);
        } catch (err) {
          cancelFailed = true;
          cancelErrorMessage = err instanceof Error ? err.message : String(err);
        }
      }
    } catch (err) {
      confirmedMutationRevision = Math.max(confirmedMutationRevision, thisMutationRev);
      startFailed = true;
      startErrorMessage = err instanceof Error ? err.message : String(err);
    } finally {
      try {
        capturedParentSettled?.();
      } catch {}

      if (!isDestroyed) {
        const settled = startCancelTokens.settle(ruleId, startToken);
        const wasCanceled = settled.canceled;
        const wasCanceledFulfilled = settled.fulfilled;
        const nextStarting = { ...startingIds };
        if (nextStarting[ruleId] === startToken) delete nextStarting[ruleId];
        startingIds = nextStarting;
        const nextCanceling = { ...cancelingStartIds };
        delete nextCanceling[ruleId];
        cancelingStartIds = nextCanceling;
        const nextLocks = { ...rowLocks };
        delete nextLocks[ruleId];
        rowLocks = nextLocks;

        if (startFailed && !wasCanceled && !wasCanceledFulfilled) {
          if (contextEpoch === capturedEpoch) {
            actionError = `启动规则 '${row.definition.description || ruleId}' 失败: ${startErrorMessage}`;
          }
        } else if (cancelFailed) {
          if (contextEpoch === capturedEpoch) {
            actionError = `取消规则 '${row.definition.description || ruleId}' 失败: ${cancelErrorMessage}`;
          }
        }
        await loadSnapshot();
      }
    }
  }

  async function handleStop(row: SavedPortForwardRuleItem) {
    const ruleId = row.definition.id;
    const isStarting =
      row.runtime?.status === 'starting' || Boolean(startingIds[ruleId]);
    if (editingRuleId === ruleId) {
      actionError = '正在编辑此配置，无法停止';
      return;
    }
    if (isDestroyed || loading) return;
    if (!isStarting && Boolean(rowLocks[ruleId])) return;
    if (!snapshotConfirmed) {
      actionError = '配置状态未确认，无法执行停止操作';
      return;
    }
    let cancelStartToken: number | undefined;
    if (isStarting) {
      if (cancelingStartIds[ruleId]) return;
      // An orphan `starting` runtime has no panel start token; 0 never matches
      // a future panel start, so its marker cannot hide that start's failure.
      cancelStartToken = startingIds[ruleId];
      startCancelTokens.request(ruleId, cancelStartToken ?? 0);
      cancelingStartIds = { ...cancelingStartIds, [ruleId]: true };
    } else {
      rowLocks = { ...rowLocks, [ruleId]: Date.now() };
    }
    actionError = null;
    const thisMutationRev = ++mutationRevision;
    const capturedEpoch = contextEpoch;
    const capturedParentSettled = onMutationSettled;

    let stopFailed = false;
    let stopErrorMessage = '';
    let stopped = false;

    try {
      stopped = await stopSavedPortForward(ruleId);
      if (stopped && isStarting) {
        // The cancellation has been fulfilled. Remember it for this exact start
        // token only (so its expected failure is not reported) but drop the
        // pending cancel marker so no later start of this rule is stopped.
        const activeStartToken = cancelStartToken;
        if (activeStartToken !== undefined) {
          startCancelTokens.fulfill(ruleId, activeStartToken);
        }
      }
      confirmedMutationRevision = Math.max(confirmedMutationRevision, thisMutationRev);
    } catch (err) {
      confirmedMutationRevision = Math.max(confirmedMutationRevision, thisMutationRev);
      stopFailed = true;
      stopErrorMessage = err instanceof Error ? err.message : String(err);
    } finally {
      try {
        capturedParentSettled?.();
      } catch {}

      if (!isDestroyed) {
        if (isStarting) {
          // Before native registers the rule, stop returns false. If this
          // panel owns the start, keep the cancelling state and let the start
          // path stop the published rule; otherwise surface the uncertainty.
          if (stopFailed || stopped || !startingIds[ruleId]) {
            const nextCanceling = { ...cancelingStartIds };
            delete nextCanceling[ruleId];
            cancelingStartIds = nextCanceling;
          }
        } else {
          const nextLocks = { ...rowLocks };
          delete nextLocks[ruleId];
          rowLocks = nextLocks;
        }

        if (stopFailed) {
          if (contextEpoch === capturedEpoch) {
            actionError = `停止规则 '${row.definition.description || ruleId}' 失败: ${stopErrorMessage}`;
          }
        } else if (!stopped && isStarting && !startingIds[ruleId]) {
          if (contextEpoch === capturedEpoch) {
            actionError = '规则仍在启动，取消尚未生效，请稍后重试';
          }
        }
        await loadSnapshot();
      }
    }
  }

  async function handleDelete(row: SavedPortForwardRuleItem) {
    const ruleId = row.definition.id;
    if (editingRuleId === ruleId) {
      actionError = '正在编辑此配置，无法删除';
      return;
    }
    if (isDestroyed || Boolean(rowLocks[ruleId]) || loading) return;
    if (!snapshotConfirmed || !snapshot || !snapshot.isReady) {
      actionError = '配置存储状态未就绪或未确认，无法删除规则';
      return;
    }

    rowLocks = { ...rowLocks, [ruleId]: Date.now() };
    actionError = null;
    const thisMutationRev = ++mutationRevision;
    const capturedEpoch = contextEpoch;
    const capturedParentSettled = onMutationSettled;

    let deleteFailed = false;
    let deleteErrorMessage = '';

    try {
      await deleteSavedPortForward(ruleId);
      confirmedMutationRevision = Math.max(confirmedMutationRevision, thisMutationRev);
    } catch (err) {
      confirmedMutationRevision = Math.max(confirmedMutationRevision, thisMutationRev);
      deleteFailed = true;
      deleteErrorMessage = err instanceof Error ? err.message : String(err);
    } finally {
      try {
        capturedParentSettled?.();
      } catch {}

      if (!isDestroyed) {
        const nextLocks = { ...rowLocks };
        delete nextLocks[ruleId];
        rowLocks = nextLocks;

        if (deleteFailed) {
          if (contextEpoch === capturedEpoch) {
            actionError = `删除规则 '${row.definition.description || ruleId}' 失败: ${deleteErrorMessage}`;
          }
        }
        await loadSnapshot();
      }
    }
  }

  function getStartDisabledReason(row: SavedPortForwardRuleItem): string | undefined {
    if (editingRuleId === row.definition.id) return '正在编辑此配置，无法启动';
    if (rowLocks[row.definition.id]) return '操作进行中...';
    if (loading) return '正在加载...';
    if (!snapshotConfirmed) return '配置状态未确认';
    if (!snapshot || !snapshot.isReady) return '配置存储处于未就绪或错误状态';
    if (row.definition.owner.kind === 'reservation') {
      if (row.definition.forwardType !== 'local') {
        return '动态/远程转发必须绑定 SSH 主机';
      }
      return undefined;
    }
    if (!row.ownerAvailable) {
      return '所属主机不可用或不是有效 SSH 主机';
    }
    if (!activeHostId || activeHostId !== row.definition.owner.hostId) {
      return `仅可在所属主机启动 (所属: ${row.hostName ?? row.definition.owner.hostId})`;
    }
    if (!activeSessionId || activeSessionStatus !== 'connected') {
      return '当前主机未建立有效 SSH 连接';
    }
    if (
      typeof activeSessionGeneration !== 'number' ||
      !Number.isSafeInteger(activeSessionGeneration) ||
      activeSessionGeneration <= 0
    ) {
      return '会话代次无效';
    }
    return undefined;
  }

  function getEditDisabledReason(row: SavedPortForwardRuleItem): string | undefined {
    if (Boolean(rowLocks[row.definition.id])) return '操作进行中...';
    if (loading) return '正在加载...';
    if (!snapshotConfirmed) return '配置状态未确认';
    if (!snapshot || !snapshot.isReady) return '配置存储处于未就绪或错误状态';
    if (row.runtime !== null) return '先停止再编辑';
    if (row.definition.owner.kind === 'reservation') {
      return undefined;
    }
    if (!row.ownerAvailable) {
      return '所属主机不可用或不是有效 SSH 主机';
    }
    if (!activeHostId || activeHostId !== row.definition.owner.hostId) {
      return `仅可在所属主机编辑 (所属: ${row.hostName ?? row.definition.owner.hostId})`;
    }
    return undefined;
  }

  onMount(() => {
    isDestroyed = false;
    loadSnapshot();
  });

  onDestroy(() => {
    isDestroyed = true;
  });
</script>

<div class="saved-pf-section" data-testid="saved-pf-section">
  {#if snapshot?.loadError}
    <div class="saved-status-box warning" role="alert">
      配置存储异常: {snapshot.loadError}
      <button class="btn-saved-retry" onclick={reloadFromDisk} style="margin-left: 8px;">重试从磁盘读取</button>
    </div>
  {/if}
  {#if syncError}
    <div class="saved-status-box warning" role="alert">
      已保存配置状态未确认（最后已知状态）：{syncError}
      <button class="btn-saved-retry" onclick={() => loadSnapshot(true)} style="margin-left: 8px;">重试刷新</button>
    </div>
  {/if}
  {#if actionError}
    <div class="saved-status-box error" role="alert">
      操作失败：{actionError}
    </div>
  {/if}
  {#if loading}
    <div class="saved-status-box loading">正在同步已保存配置...</div>
  {/if}

  <div class="saved-subhead">
    <div class="saved-title-group">
      <span class="title">已保存的配置</span>
      <span class="subhead-meta font-xs" style="margin-left: 8px; opacity: 0.85;">配置会保留，重启或重连后需手动启动。</span>
    </div>
    <div class="subhead-actions">
      <button
        class="btn-saved-refresh"
        onclick={() => loadSnapshot()}
        disabled={loading}
        title="刷新已保存配置"
        aria-label="刷新已保存配置"
      >
        刷新
      </button>
      <button
        class="btn-add-saved"
        onclick={toggleCreateForm}
        disabled={loading || !snapshotConfirmed || (snapshot ? !snapshot.isReady : true)}
      >
        {showCreateForm ? '取消' : '+ 保存转发配置'}
      </button>
    </div>
  </div>

  {#if showCreateForm || editingRuleId !== null}
    <form class="saved-add-form" onsubmit={handleSave} data-testid="saved-config-form">
      {#if editingRuleId !== null}
        <div class="saved-edit-form-header">
          <span class="font-bold font-xs" style="color: var(--accent-teal, #14b8a6);" data-testid="saved-edit-title">
            编辑转发配置
          </span>
        </div>
      {/if}
      <div class="saved-form-row">
        <label>
          转发类型:
          <select
            value={draftForwardType}
            onchange={(e) => selectForwardType((e.target as HTMLSelectElement).value as 'local' | 'dynamic' | 'remote')}
            data-testid="saved-form-type"
          >
            <option value="local">Local (L) — 固定远端目标</option>
            <option
              value="dynamic"
              disabled={!activeHostId || editingOwner?.kind === 'reservation'}
            >
              Dynamic (D) — 本地 SOCKS5 代理
            </option>
            <option
              value="remote"
              disabled={!activeHostId || editingOwner?.kind === 'reservation'}
            >
              Remote (R) — 服务端监听回连本地
            </option>
          </select>
        </label>
        {#if draftForwardType === 'dynamic'}
          <span class="font-xs" style="color: var(--text-muted, #9ca3af);">
            仅绑定当前 SSH 主机；目标由 SOCKS5 客户端逐连接指定。
          </span>
        {:else if draftForwardType === 'remote'}
          <span class="font-xs" style="color: #fcd34d;" data-testid="saved-form-remote-warning">
            仅请求服务端监听 127.0.0.1；本地目标仅允许 127.0.0.1。远端主机上的本地用户可访问该端口。
          </span>
        {/if}
      </div>
      <div class="saved-form-row">
        <label>
          {draftForwardType === 'remote' ? '远端监听端口:' : '本地端口:'}
          <input
            type="number"
            bind:value={draftLocalPort}
            min="1024"
            max="65535"
            required
            oninput={() => { draftVersion++; }}
            data-testid="saved-form-port"
          />
        </label>
        {#if draftForwardType === 'local'}
          <label>
            远端目标:
            <input
              type="text"
              bind:value={draftRemoteTarget}
              placeholder="127.0.0.1:3000"
              required
              oninput={() => { draftVersion++; }}
              data-testid="saved-form-target"
            />
          </label>
        {:else if draftForwardType === 'dynamic'}
          <div class="saved-form-static-field">
            远端目标:
            <span class="mono font-xs" data-testid="saved-form-target-dynamic">由 SOCKS5 客户端指定</span>
          </div>
        {:else}
          <label>
            本地目标:
            <input
              type="text"
              bind:value={draftRemoteTarget}
              placeholder="127.0.0.1:3000"
              required
              oninput={() => { draftVersion++; }}
              data-testid="saved-form-remote-target"
            />
          </label>
        {/if}
        <label>
          描述:
          <input
            type="text"
            bind:value={draftDesc}
            placeholder="例如：API 后端服务代理"
            oninput={() => { draftVersion++; }}
            data-testid="saved-form-desc"
          />
        </label>
      </div>
      <div class="saved-form-row owner-select-row" style="margin-top: 6px; align-items: center; gap: 16px;">
        {#if editingRuleId !== null && editingOwner}
          <span class="owner-label font-xs font-bold">所有者:</span>
          <span class="font-xs mono" data-testid="saved-edit-owner-readonly">
            {#if editingOwner.kind === 'reservation'}
              本地预留
            {:else}
              主机: {editingHostName ?? editingOwner.hostId}
            {/if}
          </span>
          <span class="font-xs" style="color: var(--text-muted, #9ca3af);">(已固定，不可修改)</span>
          <div style="flex: 1;"></div>
          <button
            type="button"
            class="btn-saved-cancel-edit"
            onclick={cancelEdit}
            data-testid="saved-edit-cancel"
            style="margin-right: 8px;"
          >
            取消
          </button>
          <button
            type="submit"
            class="btn-submit-saved"
            disabled={isSaving || loading || !snapshotConfirmed || (snapshot ? !snapshot.isReady : true)}
            data-testid="saved-edit-submit"
          >
            {isSaving ? '正在保存...' : '保存修改'}
          </button>
        {:else}
          <span class="owner-label font-xs font-bold">所有者类型:</span>
          <label class="radio-label font-xs" style="display: inline-flex; align-items: center; gap: 4px;">
            <input
              type="radio"
              name="savedOwnerKind"
              value="host"
              disabled={!activeHostId}
              checked={draftOwnerKind === 'host'}
              onchange={() => selectOwnerKind('host')}
            />
            当前主机 SSH 隧道
            {#if activeHostName || activeHostId}
              <span class="mono">({activeHostName ?? activeHostId})</span>
            {:else}
              <span class="font-xs" style="color: #888;">(无活动主机)</span>
            {/if}
          </label>
          <label class="radio-label font-xs" style="display: inline-flex; align-items: center; gap: 4px;">
            <input
              type="radio"
              name="savedOwnerKind"
              value="reservation"
              disabled={draftForwardType !== 'local'}
              checked={draftOwnerKind === 'reservation'}
              onchange={() => selectOwnerKind('reservation')}
            />
            仅保留本地端口
            {#if draftForwardType !== 'local'}
              <span class="font-xs" style="color: #888;">(动态/远程转发不支持)</span>
            {/if}
          </label>
          <div style="flex: 1;"></div>
          <button
            type="submit"
            class="btn-submit-saved"
            disabled={isSaving || loading || !snapshotConfirmed || (snapshot ? !snapshot.isReady : true) || !draftOwnerKind}
          >
            {isSaving ? '正在保存...' : '保存配置'}
          </button>
        {/if}
      </div>
    </form>
  {/if}

  <div class="saved-table-scroll-wrap">
    <table class="saved-data-table">
      <thead>
        <tr>
          <th>模式</th>
          <th>监听端口</th>
          <th>目标地址</th>
          <th>描述 & 所有者</th>
          <th>状态</th>
          <th>连接 / 流量</th>
          <th>操作</th>
        </tr>
      </thead>
      <tbody>
        {#if !snapshotConfirmed && snapshot === null}
          <tr>
            <td colspan="7" class="saved-empty-cell saved-unconfirmed-notice" style="text-align: center; color: #888; padding: 12px;">
              配置状态未确认，无法执行配置操作
            </td>
          </tr>
        {:else if (snapshot?.rules ?? []).length === 0}
          <tr>
            <td colspan="7" class="saved-empty-cell" style="text-align: center; color: #888; padding: 12px;">
              暂无已保存的端口转发配置
            </td>
          </tr>
        {:else}
          {#each snapshot?.rules ?? [] as row (row.definition.id)}
            <tr>
              <td>
                <span class="saved-badge-type" data-testid={`saved-pf-type-${row.definition.id}`}>
                  {row.definition.forwardType === 'dynamic'
                    ? 'Dynamic (D)'
                    : row.definition.forwardType === 'remote'
                      ? 'Remote (R)'
                      : 'Local (L)'}
                </span>
              </td>
              <td class="mono font-bold">{row.definition.localPort}</td>
              <td class="mono target-cell">
                {row.definition.forwardType === 'dynamic'
                  ? 'SOCKS5 客户端动态指定'
                  : row.definition.forwardType === 'remote'
                    ? `本地目标 ${row.definition.remoteTarget}`
                    : row.definition.remoteTarget}
              </td>
              <td>
                <div class="rule-desc">{row.definition.description || '未命名'}</div>
                <div class="pf-owner-meta font-xs mono">
                  {#if row.definition.owner.kind === 'reservation'}
                    <span class="saved-badge-owner badge-owner reservation">本地预留</span>
                  {:else}
                    <span
                      class="saved-badge-owner badge-owner session"
                      class:orphan={!row.ownerAvailable}
                      class:current={row.definition.owner.hostId === activeHostId}
                    >
                      {row.hostName ?? row.definition.owner.hostId}
                      {#if !row.ownerAvailable}
                        <span class="orphan-label font-xs"> (不可用)</span>
                      {/if}
                    </span>
                  {/if}
                </div>
              </td>
              <td>
                {#if row.runtime}
                  {#if row.runtime.status === 'active' && row.runtime.isTunnel}
                    <span class="saved-status-tag active" data-testid={`saved-pf-state-${row.definition.id}`}>
                      隧道转发中
                    </span>
                  {:else if row.runtime.status === 'active'}
                    <span class="saved-status-tag" data-testid={`saved-pf-state-${row.definition.id}`}>
                      端口已预留（未转发）
                    </span>
                  {:else if row.runtime.status === 'starting'}
                    <span class="saved-status-tag" data-testid={`saved-pf-state-${row.definition.id}`}>正在启动</span>
                  {:else if row.runtime.status === 'paused'}
                    <span class="saved-status-tag" data-testid={`saved-pf-state-${row.definition.id}`}>已暂停</span>
                  {:else if row.runtime.status === 'error' || row.runtime.errorMessage}
                    <span class="saved-status-tag error" data-testid={`saved-pf-state-${row.definition.id}`}>
                      规则异常{row.runtime.errorMessage ? `: ${row.runtime.errorMessage}` : ''}
                    </span>
                  {:else}
                    <span class="saved-status-tag" data-testid={`saved-pf-state-${row.definition.id}`}>{row.runtime.status}</span>
                  {/if}
                {:else}
                  <span class="saved-status-tag" style="opacity: 0.7;" data-testid={`saved-pf-state-${row.definition.id}`}>
                    未启动 (已保存)
                  </span>
                {/if}
              </td>
              <td class="mono font-xs">
                {#if row.runtime?.isTunnel}
                  {row.runtime.activeConnections ?? 0} 活动 · {row.runtime.totalConnections ?? 0} 累计
                  · ↑{row.runtime.bytesSent ?? 0}B ↓{row.runtime.bytesReceived ?? 0}B
                {:else}
                  —
                {/if}
              </td>
              <td>
                <div class="row-actions">
                  {#if row.runtime || startingIds[row.definition.id]}
                    {@const starting =
                      row.runtime?.status === 'starting' || Boolean(startingIds[row.definition.id])}
                    {@const canceling = Boolean(cancelingStartIds[row.definition.id])}
                    <button
                      class="saved-action-btn saved-action-stop"
                      onclick={() => handleStop(row)}
                      disabled={(starting ? canceling : Boolean(rowLocks[row.definition.id])) || loading || !snapshotConfirmed || editingRuleId === row.definition.id}
                      title={editingRuleId === row.definition.id
                        ? '正在编辑此配置，无法停止'
                        : (!snapshotConfirmed ? '配置状态未确认' : (starting ? '取消本次启动' : '停止正在运行的转发或预留'))}
                      data-testid={starting ? `saved-pf-cancel-start-${row.definition.id}` : undefined}
                    >
                      {starting
                        ? (canceling ? '正在取消...' : '取消启动')
                        : (rowLocks[row.definition.id] ? '正在停止...' : '停止')}
                    </button>
                  {:else}
                    <button
                      class="saved-action-btn saved-action-start"
                      onclick={() => handleStart(row)}
                      disabled={Boolean(getStartDisabledReason(row))}
                      title={getStartDisabledReason(row)}
                    >
                      {rowLocks[row.definition.id] ? '正在启动...' : '启动'}
                    </button>
                  {/if}
                  <button
                    class="saved-action-btn saved-action-edit"
                    onclick={() => startEditing(row)}
                    disabled={Boolean(getEditDisabledReason(row))}
                    title={getEditDisabledReason(row) ?? '编辑此转发配置'}
                    data-testid={`saved-action-edit-${row.definition.id}`}
                  >
                    编辑
                  </button>
                  <button
                    class="saved-action-btn danger saved-action-delete"
                    onclick={() => handleDelete(row)}
                    disabled={Boolean(rowLocks[row.definition.id]) || loading || !snapshotConfirmed || (snapshot ? !snapshot.isReady : true) || editingRuleId === row.definition.id}
                    title={editingRuleId === row.definition.id
                      ? '正在编辑此配置，无法删除'
                      : (!snapshotConfirmed || (snapshot && !snapshot.isReady) ? '配置状态未就绪或未确认' : '删除此已保存配置')}
                  >
                    {rowLocks[row.definition.id] ? '正在删除...' : '删除'}
                  </button>
                </div>
              </td>
            </tr>
          {/each}
        {/if}
      </tbody>
    </table>
  </div>
</div>

<style>
  .saved-pf-section {
    margin-bottom: 20px;
    padding-bottom: 16px;
    border-bottom: 1px dashed var(--border-subtle, rgba(255, 255, 255, 0.1));
  }

  .saved-status-box {
    padding: 8px 12px;
    margin-bottom: 10px;
    border-radius: var(--radius-sm, 4px);
    font-size: 11px;
    line-height: 1.4;
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
  }

  .saved-status-box.error {
    background: rgba(239, 68, 68, 0.1);
    border: 1px solid rgba(239, 68, 68, 0.3);
    color: #fca5a5;
  }

  .saved-status-box.warning {
    background: rgba(245, 158, 11, 0.1);
    border: 1px solid rgba(245, 158, 11, 0.3);
    color: #fcd34d;
  }

  .saved-status-box.loading {
    background: rgba(59, 130, 246, 0.1);
    border: 1px solid rgba(59, 130, 246, 0.25);
    color: #93c5fd;
  }

  .saved-subhead {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 8px;
    gap: 8px;
    flex-wrap: wrap;
  }

  .saved-title-group {
    display: flex;
    align-items: baseline;
    gap: 8px;
    flex-wrap: wrap;
  }

  .saved-title-group .title {
    font-size: 12px;
    font-weight: 600;
    color: var(--text-primary, #f3f4f6);
  }

  .subhead-meta {
    font-size: 11px;
    color: var(--text-muted, #9ca3af);
  }

  .subhead-actions {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .btn-saved-refresh,
  .btn-saved-retry {
    font-size: 11px;
    padding: 2px 8px;
    background: var(--bg-surface, rgba(255, 255, 255, 0.05));
    border: 1px solid var(--border-subtle, rgba(255, 255, 255, 0.15));
    border-radius: var(--radius-sm, 4px);
    color: var(--text-secondary, #d1d5db);
    cursor: pointer;
  }

  .btn-saved-refresh:hover:not(:disabled),
  .btn-saved-retry:hover:not(:disabled) {
    background: var(--bg-surface-hover, rgba(255, 255, 255, 0.1));
    color: var(--text-primary, #fff);
  }

  .btn-saved-refresh:disabled,
  .btn-saved-retry:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .btn-saved-cancel-edit {
    font-size: 11px;
    padding: 2px 8px;
    background: var(--bg-surface, rgba(255, 255, 255, 0.05));
    border: 1px solid var(--border-subtle, rgba(255, 255, 255, 0.15));
    border-radius: var(--radius-sm, 4px);
    color: var(--text-secondary, #d1d5db);
    cursor: pointer;
  }

  .btn-saved-cancel-edit:hover:not(:disabled) {
    background: var(--bg-surface-hover, rgba(255, 255, 255, 0.1));
    color: var(--text-primary, #fff);
  }

  .btn-saved-cancel-edit:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .saved-edit-form-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 8px;
    padding-bottom: 6px;
    border-bottom: 1px solid var(--border-subtle, rgba(255, 255, 255, 0.08));
  }

  .btn-add-saved {
    font-size: 11px;
    padding: 3px 8px;
    background: var(--accent-teal-soft, rgba(20, 184, 166, 0.15));
    color: var(--accent-teal, #14b8a6);
    border: 1px solid rgba(20, 184, 166, 0.3);
    border-radius: var(--radius-sm, 4px);
    cursor: pointer;
    font-weight: 500;
  }

  .btn-add-saved:hover:not(:disabled) {
    background: rgba(20, 184, 166, 0.25);
  }

  .btn-add-saved:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .saved-add-form {
    background: var(--bg-surface, rgba(0, 0, 0, 0.2));
    border: 1px solid var(--border-subtle, rgba(255, 255, 255, 0.1));
    padding: 10px;
    border-radius: var(--radius-sm, 4px);
    margin-bottom: 12px;
  }

  .saved-form-row {
    display: flex;
    align-items: center;
    gap: 10px;
    font-size: 11px;
    flex-wrap: wrap;
  }

  .saved-form-row label {
    display: flex;
    align-items: center;
    gap: 6px;
    color: var(--text-secondary, #d1d5db);
  }

  .saved-form-row input[type='number'],
  .saved-form-row input[type='text'] {
    padding: 3px 6px;
    background: var(--bg-input, rgba(0, 0, 0, 0.3));
    border: 1px solid var(--border-subtle, rgba(255, 255, 255, 0.15));
    border-radius: var(--radius-sm, 4px);
    color: var(--text-primary, #fff);
    font-size: 11px;
  }

  .saved-form-row input:focus {
    outline: none;
    border-color: var(--accent-teal, #14b8a6);
  }

  .owner-select-row {
    margin-top: 8px;
  }

  .owner-label {
    font-size: 11px;
    font-weight: 600;
    color: var(--text-secondary, #d1d5db);
  }

  .radio-label {
    cursor: pointer;
    user-select: none;
    font-size: 11px;
    display: inline-flex;
    align-items: center;
    gap: 4px;
    color: var(--text-secondary, #d1d5db);
  }

  .radio-label input[type='radio'] {
    cursor: pointer;
  }

  .btn-submit-saved {
    padding: 3px 12px;
    background: var(--accent-teal, #14b8a6);
    color: #fff;
    border: none;
    border-radius: var(--radius-sm, 4px);
    font-size: 11px;
    font-weight: 500;
    cursor: pointer;
  }

  .btn-submit-saved:hover:not(:disabled) {
    background: #0d9488;
  }

  .btn-submit-saved:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .saved-table-scroll-wrap {
    flex: 1;
    overflow-x: auto;
    overflow-y: auto;
    border: 1px solid var(--border-subtle, rgba(255, 255, 255, 0.1));
    border-radius: var(--radius-sm, 4px);
  }

  .saved-data-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 11px;
  }

  .saved-data-table th {
    text-align: left;
    padding: 6px 10px;
    background: var(--bg-surface, rgba(255, 255, 255, 0.04));
    color: var(--text-muted, #9ca3af);
    font-weight: 500;
    border-bottom: 1px solid var(--border-subtle, rgba(255, 255, 255, 0.1));
    white-space: nowrap;
  }

  .saved-data-table td {
    padding: 6px 10px;
    border-bottom: 1px solid rgba(255, 255, 255, 0.03);
    color: var(--text-secondary, #d1d5db);
    vertical-align: middle;
  }

  .saved-data-table tr:hover {
    background: var(--bg-surface-hover, rgba(255, 255, 255, 0.03));
  }

  .saved-badge-type {
    font-size: 10px;
    padding: 1px 5px;
    background: var(--bg-surface-elevated, rgba(255, 255, 255, 0.08));
    border: 1px solid var(--border-subtle, rgba(255, 255, 255, 0.12));
    border-radius: var(--radius-sm, 3px);
    color: var(--text-muted, #9ca3af);
    white-space: nowrap;
  }

  .saved-badge-owner {
    font-size: 10px;
    padding: 1px 5px;
    border-radius: var(--radius-sm, 3px);
    white-space: nowrap;
  }

  .saved-badge-owner.reservation {
    background: rgba(107, 114, 128, 0.15);
    color: #9ca3af;
  }

  .saved-badge-owner.session {
    background: rgba(20, 184, 166, 0.12);
    color: #2dd4bf;
  }

  .saved-badge-owner.orphan {
    background: rgba(239, 68, 68, 0.15);
    color: #f87171;
  }

  .saved-status-tag {
    font-size: 10px;
    padding: 1px 6px;
    border-radius: 10px;
    background: rgba(107, 114, 128, 0.2);
    color: #9ca3af;
    white-space: nowrap;
    display: inline-block;
  }

  .saved-status-tag.active {
    background: rgba(16, 185, 129, 0.15);
    color: #34d399;
  }

  .saved-status-tag.error {
    background: rgba(239, 68, 68, 0.15);
    color: #f87171;
  }

  .saved-action-btn {
    font-size: 11px;
    color: var(--accent-teal, #14b8a6);
    background: none;
    border: none;
    cursor: pointer;
    padding: 0;
    margin-right: 8px;
  }

  .saved-action-btn:hover:not(:disabled) {
    text-decoration: underline;
  }

  .saved-action-btn:disabled {
    opacity: 0.4;
    cursor: not-allowed;
  }

  .saved-action-btn.danger {
    color: #ef4444;
  }

  .target-cell {
    max-width: 180px;
    word-break: break-all;
    user-select: text;
  }

  .mono {
    font-family: var(--font-mono, monospace);
  }

  .font-bold {
    font-weight: 600;
  }

  .font-xs {
    font-size: 11px;
  }

  .saved-empty-cell {
    text-align: center;
    color: var(--text-muted, #888);
    padding: 14px;
  }
</style>
