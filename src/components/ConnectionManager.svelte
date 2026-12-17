<script lang="ts">
  import { onMount, onDestroy } from 'svelte';
  import type {
    HostItem,
    HostProtocol,
    AuthMethod,
    HostCredentialStatus,
    SessionInfo,
    HostRecencyEntry,
    HostLifecycleSummary,
    RuntimeProfileStatus,
  } from '../types/workspace';
  import {
    getHostCredentialStatus,
    passwordEndpoint,
    setHostCredentials,
    listHostGroups,
    listRecentHosts,
    getJumpLinks,
    setJumpLink,
    createHostGroup,
    renameHostGroup,
    deleteHostGroup,
    reorderHostGroups,
    type HostGroup,
  } from '../services/tauriClient';
  import { getAgentBlock, getConnectionBlock, getHostDisplayState } from '../services/connectionPresentation';

  interface Props {
    hosts: HostItem[];
    /**
     * True while the initial native host read is in flight. Lets the panel show
     * an honest loading state instead of "no hosts", which would be wrong.
     */
    isLoadingHosts?: boolean;
    selectedHostId?: string;
    recentEntries?: HostRecencyEntry[];
    isLoadingRecent?: boolean;
    recentLoadError?: string | null;
    onRetryRecentHistory?: () => Promise<void> | void;
    onSelectHost?: (host: HostItem) => void;
    onSaveHost?: (host: Partial<HostItem> & { name: string; host: string }) => Promise<HostItem | void> | void;
    onConnectHost?: (host: HostItem) => Promise<SessionInfo | void> | void;
    onDeleteHost?: (hostId: string) => Promise<void> | void;
    onToggleFavorite?: (hostId: string) => Promise<void> | void;
    /**
     * Called after a group rename/delete. The native side has already re-pointed the
     * member hosts, so the caller must refresh its host list to match.
     */
    onGroupsChanged?: () => Promise<void> | void;
    onCollapse?: () => void;
    width?: number;
    isIsolatedTrial?: boolean;
    memoryOnlyCredentials?: boolean;
    profileLoadError?: string | null;
    isLoadingRuntimeProfile?: boolean;
    sshAgentSupported?: boolean;
    onRetryRuntimeProfile?: () => Promise<void | RuntimeProfileStatus | null> | void;
    sessions?: Record<string, SessionInfo>;
    lifecycles?: Record<string, HostLifecycleSummary>;
    pendingHosts?: Record<string, 'connecting' | 'closing'>;
  }

  let {
    hosts,
    isLoadingHosts = false,
    // No default host id: a default would select a host that does not exist in a
    // real workspace, and would reference a fixture host by name.
    selectedHostId = '',
    recentEntries = undefined,
    isLoadingRecent = undefined,
    recentLoadError = undefined,
    onRetryRecentHistory,
    onSelectHost,
    onSaveHost,
    onConnectHost,
    onDeleteHost,
    onToggleFavorite,
    onGroupsChanged,
    onCollapse,
    width = undefined,
    isIsolatedTrial = false,
    memoryOnlyCredentials = false,
    profileLoadError = null,
    isLoadingRuntimeProfile = false,
    sshAgentSupported = false,
    onRetryRuntimeProfile = undefined,
    sessions = {},
    lifecycles = {},
    pendingHosts = {},
  }: Props = $props();

  let isRetryingProfile = $state(false);
  const connectionMode = $derived({
    isIsolatedTrial, memoryOnlyCredentials, sshAgentSupported, profileLoadError,
    isLoadingRuntimeProfile: isLoadingRuntimeProfile || isRetryingProfile,
  });
  const agentUnavailableReason = $derived(getAgentBlock(connectionMode));
  const isRealAgentSupported = $derived(agentUnavailableReason === null);

  async function handleRetryRuntimeProfile() {
    if (!onRetryRuntimeProfile || isLoadingRuntimeProfile || isRetryingProfile) return;
    isRetryingProfile = true;
    try {
      await onRetryRuntimeProfile();
    } finally {
      if (isMounted) {
        isRetryingProfile = false;
      }
    }
  }

  let searchQuery = $state('');
  let activeFilter = $state<'all' | 'fav' | 'recent'>('all');
  let expandedGroups = $state<Record<string, boolean>>({
    '生产环境': true,
    '开发环境': true,
    '跳板机': true,
  });

  // Host modal state
  let isModalOpen = $state(false);
  let modalMode = $state<'create' | 'edit'>('create');
  let editingHostId = $state<string | null>(null);

  // Form fields
  let formName = $state('');
  let formHost = $state('');
  let formPort = $state(22);
  let formProtocol = $state<HostProtocol>('SSH');
  const localConnectionBlock = $derived(getConnectionBlock({ protocol: formProtocol }, connectionMode));
  let formSerialBaudRate = $state(115200);
  const SERIAL_BAUD_RATES = [1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400];
  const SERIAL_DEVICE_PATTERN = /^(\\\\.\\COM([1-9]|[1-9]\d|1\d\d|2[0-4]\d|25[0-6])|COM([1-9]|[1-9]\d|1\d\d|2[0-4]\d|25[0-6])|\/dev\/(tty(S|USB|ACM|AMA)[A-Za-z0-9._-]+|serial\/by-(id|path)\/[A-Za-z0-9._:+-]+))$/i;
  const IS_WINDOWS_WEBVIEW =
    typeof navigator !== 'undefined' && /win/i.test(navigator.platform || navigator.userAgent);
  const TIL_SHELL_OPTIONS = IS_WINDOWS_WEBVIEW
    ? [
        { value: 'local', label: '默认 (Windows PowerShell)' },
        { value: 'powershell', label: 'Windows PowerShell' },
        { value: 'pwsh', label: 'PowerShell 7+ (pwsh)' },
        { value: 'cmd', label: 'cmd.exe' },
      ]
    : [
        { value: 'local', label: '默认 Shell' },
        { value: 'bash', label: 'bash' },
        { value: 'zsh', label: 'zsh' },
        { value: 'sh', label: 'sh' },
      ];
  const TIL_SHELL_VALUES = TIL_SHELL_OPTIONS.map((option) => option.value);

  function handleProtocolFieldChange(event: Event) {
    const next = (event.target as HTMLSelectElement).value as HostProtocol;
    if (next !== 'SSH') formIsDemo = false;
    if (next === 'TIL') {
      formPort = 0;
      if (!TIL_SHELL_VALUES.includes(formHost)) {
        formHost = 'local';
      }
    } else {
      if (TIL_SHELL_VALUES.includes(formHost)) {
        formHost = '';
      }
      if (next === 'Serial') {
        formPort = 0;
      } else if (formPort === 0) {
        formPort = next === 'RDP' ? 3389 : 22;
      }
      if (next === 'RDP') {
        if (formPort === 22) formPort = 3389;
        formAuthMethod = 'password';
      }
    }
  }
  let formUsername = $state('ops');
  let formAuthMethod = $state<AuthMethod>('key_file');
  let formGroup = $state('生产环境');
  let formJumpHostId = $state('');
  let jumpLinks = $state<Record<string, string>>({});
  let jumpLinksLoaded = $state(false);
  let jumpLinksLoadError = $state<string | null>(null);
  let isLoadingJumpLinks = $state(false);
  let jumpLinksReadRevision = 0;
  let confirmedJumpHosts = new Set<string>();
  let jumpLinkExplicitlyChanged = $state(false);
  let jumpLinkLoadedForModal = $state(false);
  let formNotes = $state('');
  let formIsDemo = $state(false);
  let formKeyPath = $state('');
  let formPassword = $state('');
  let formPrivateKey = $state('');
  let formPassphrase = $state('');
  let formClearPassword = $state(false);
  let formClearPrivateKey = $state(false);
  let formClearPassphrase = $state(false);
  let credentialStatus = $state<HostCredentialStatus | null>(null);
  let credentialEndpoint = $state<string | null>(null);
  const passwordEndpointChanged = $derived(Boolean(credentialStatus?.hasPassword) &&
    credentialEndpoint !== passwordEndpoint(formProtocol, formHost, formPort, formUsername.trim()));
  const hasMatchingPassword = $derived(Boolean(credentialStatus?.hasPassword) && !passwordEndpointChanged);
  let isLoadingCreds = $state(false);
  let formError = $state<string | null>(null);
  let isSubmitting = $state(false);
  let isAdvancedOpen = $state(false);
  let isKeyDetailsOpen = $state(false);
  /**
   * Persisted groups.
   *
   * These used to live only in component state, so an empty group vanished on
   * reload and could never be renamed or deleted.
   */
  let hostGroups = $state<HostGroup[]>([]);
  let groupLoadError = $state<string | null>(null);
  let groupListRefreshError = $state<string | null>(null);
  let groupParentRefreshError = $state<string | null>(null);
  let groupMutationError = $state<string | null>(null);
  let isLoadingGroups = $state(false);
  let groupActionPending = $state(false);
  let isRecoveryPending = $state(false);
  let isCreatingGroup = $state(false);
  let newGroupName = $state('');
  let inlineGroupError = $state<string | null>(null);

  // Standalone group creator (outside host modal)
  let isCreatingStandaloneGroup = $state(false);
  let standaloneGroupName = $state('');
  let standaloneGroupError = $state<string | null>(null);

  let activeOperationSeq = 0;
  let activeRecoverySeq = 0;
  let groupReadRevision = 0;
  let hostModalGeneration = 0;
  let inlineCreatorGeneration = 0;
  let standaloneCreatorGeneration = 0;
  let isMounted = true;

  const isGroupActionDisabled = $derived(
    groupActionPending ||
    isLoadingGroups ||
    isRecoveryPending ||
    Boolean(groupLoadError || groupListRefreshError || groupParentRefreshError)
  );

  onDestroy(() => {
    isMounted = false;
  });

  let internalRecentEntries = $state<HostRecencyEntry[]>([]);
  let internalIsLoadingRecent = $state(false);
  let internalRecentLoadError = $state<string | null>(null);
  let recentReadRevision = 0;

  const effectiveRecentEntries = $derived(recentEntries ?? internalRecentEntries);
  const effectiveIsLoadingRecent = $derived(isLoadingRecent ?? internalIsLoadingRecent);
  const effectiveRecentLoadError = $derived(recentLoadError ?? internalRecentLoadError);

  async function reloadRecentHistory() {
    if (onRetryRecentHistory) {
      await onRetryRecentHistory();
      return;
    }
    if (!isMounted) return;
    const currentSeq = ++recentReadRevision;
    internalIsLoadingRecent = true;
    try {
      const result = await listRecentHosts();
      if (!isMounted || currentSeq !== recentReadRevision) return;
      internalRecentEntries = result.entries ?? [];
      internalRecentLoadError = result.lastError ?? null;
    } catch (err) {
      if (!isMounted || currentSeq !== recentReadRevision) return;
      internalRecentEntries = [];
      internalRecentLoadError = err instanceof Error ? err.message : String(err);
    } finally {
      if (isMounted && currentSeq === recentReadRevision) {
        internalIsLoadingRecent = false;
      }
    }
  }

  function toggleGroup(group: string) {
    expandedGroups[group] = !expandedGroups[group];
  }

  const recentHostMap = $derived(() => {
    const map = new Map<string, HostItem>();
    for (const h of hosts) {
      map.set(h.id, h);
    }
    return map;
  });

  const recentHostIdSet = $derived.by(() => {
    const set = new Set<string>();
    const map = recentHostMap();
    for (const entry of effectiveRecentEntries) {
      if (map.has(entry.hostId)) {
        set.add(entry.hostId);
      }
    }
    return set;
  });

  const filteredRecentHosts = $derived.by(() => {
    const q = searchQuery.trim().toLowerCase();
    const map = recentHostMap();
    const result: (HostItem & { lastConnectedAtUtc: number; isRecencyDemo: boolean })[] = [];

    for (const entry of effectiveRecentEntries) {
      const host = map.get(entry.hostId);
      if (!host) continue;

      const matchesSearch =
        q === '' ||
        host.name.toLowerCase().includes(q) ||
        host.host.toLowerCase().includes(q) ||
        (host.group || '').toLowerCase().includes(q);

      if (matchesSearch) {
        result.push({
          ...host,
          lastConnectedAtUtc: entry.connectedAtUtc,
          isRecencyDemo: entry.isDemo,
        });
      }
    }

    return result;
  });

  const filteredHosts = $derived(
    hosts.filter((h) => {
      const q = searchQuery.trim().toLowerCase();
      const matchesSearch =
        q === '' ||
        h.name.toLowerCase().includes(q) ||
        h.host.toLowerCase().includes(q) ||
        (h.group || '').toLowerCase().includes(q);

      if (!matchesSearch) return false;
      if (activeFilter === 'fav') return h.isFavorite;
      if (activeFilter === 'recent') return recentHostIdSet.has(h.id);
      return true;
    })
  );

  const groups = $derived(() => {
    const set = new Set<string>(['未分组']);
    for (const group of hostGroups) set.add(group.name);
    // A host may still name a group that no longer exists. Showing it keeps that
    // host reachable instead of hiding it in a group the UI does not render.
    for (const h of hosts) {
      if (h.group) set.add(h.group);
    }
    return Array.from(set);
  });

  const visibleGroups = $derived.by(() => {
    if (activeFilter === 'recent') {
      return [];
    }
    if (activeFilter === 'fav') {
      const list: string[] = [];
      for (const name of groups()) {
        if (hostsByGroup(name).length > 0) {
          list.push(name);
        }
      }
      return list;
    }

    const q = searchQuery.trim().toLowerCase();
    const list: string[] = [];

    for (const name of groups()) {
      const matchingHosts = hostsByGroup(name);
      const isPersisted = hostGroups.some((g) => g.name === name);
      const totalMembers = hosts.filter((h) => (h.group || '未分组') === name).length;

      if (matchingHosts.length > 0) {
        list.push(name);
      } else if (isPersisted && totalMembers === 0) {
        if (q === '' || name.toLowerCase().includes(q)) {
          list.push(name);
        }
      }
    }

    return list;
  });

  async function reloadHostGroups() {
    if (!isMounted || isLoadingGroups || groupActionPending || isRecoveryPending) return;
    const currentSeq = ++groupReadRevision;
    isLoadingGroups = true;
    try {
      const result = await listHostGroups();
      if (!isMounted) return;
      if (currentSeq !== groupReadRevision) return;
      hostGroups = result;
      groupLoadError = null;
      groupListRefreshError = null;
    } catch (err) {
      if (!isMounted) return;
      if (currentSeq !== groupReadRevision) return;
      hostGroups = [];
      groupLoadError = err instanceof Error ? err.message : String(err);
    } finally {
      if (currentSeq === groupReadRevision) {
        isLoadingGroups = false;
      }
    }
  }

  async function retryFailedRefresh() {
    if (!isMounted || isLoadingGroups || groupActionPending || isRecoveryPending) return;

    const currentRecovery = ++activeRecoverySeq;
    isRecoveryPending = true;

    const shouldRecoverParent = Boolean(groupParentRefreshError);
    const shouldRecoverList = Boolean(groupLoadError || groupListRefreshError) || !shouldRecoverParent;

    try {
      const tasks: Promise<unknown>[] = [];

      let parentTaskIndex = -1;
      if (shouldRecoverParent) {
        if (onGroupsChanged) {
          parentTaskIndex = tasks.length;
          tasks.push(Promise.resolve().then(() => onGroupsChanged()));
        } else {
          groupParentRefreshError = null;
        }
      }

      let listTaskIndex = -1;
      let listSeq = 0;
      if (shouldRecoverList) {
        listTaskIndex = tasks.length;
        listSeq = ++groupReadRevision;
        isLoadingGroups = true;
        tasks.push(listHostGroups());
      }

      const results = await Promise.allSettled(tasks);

      if (!isMounted || currentRecovery !== activeRecoverySeq) return;

      if (parentTaskIndex !== -1) {
        const parentRes = results[parentTaskIndex];
        if (parentRes) {
          if (parentRes.status === 'fulfilled') {
            groupParentRefreshError = null;
          } else {
            if (!groupParentRefreshError) {
              const parentErr = parentRes.reason;
              groupParentRefreshError = parentErr instanceof Error ? parentErr.message : String(parentErr);
            }
          }
        }
      }

      if (listTaskIndex !== -1) {
        const listRes = results[listTaskIndex];
        if (listRes && listSeq === groupReadRevision) {
          if (listRes.status === 'fulfilled') {
            hostGroups = listRes.value as HostGroup[];
            groupLoadError = null;
            groupListRefreshError = null;
          } else {
            const listErr = listRes.reason;
            hostGroups = [];
            groupLoadError = listErr instanceof Error ? listErr.message : String(listErr);
          }
        }
      }
    } finally {
      if (currentRecovery === activeRecoverySeq) {
        isRecoveryPending = false;
        isLoadingGroups = false;
      }
    }
  }

  onMount(() => {
    void reloadHostGroups();
    void reloadJumpLinks();
    if (recentEntries === undefined) {
      void reloadRecentHistory();
    }
  });

  async function reloadJumpLinks() {
    const seq = ++jumpLinksReadRevision;
    isLoadingJumpLinks = true;
    try {
      const entries = await getJumpLinks();
      if (!isMounted || seq !== jumpLinksReadRevision) return;
      const next: Record<string, string> = {};
      for (const entry of entries) next[entry.hostId] = entry.jumpHostId;
      for (const hostId of confirmedJumpHosts) {
        if (jumpLinks[hostId] !== undefined) {
          next[hostId] = jumpLinks[hostId];
        } else {
          delete next[hostId];
        }
      }
      jumpLinks = next;
      jumpLinksLoaded = true;
      jumpLinksLoadError = null;
      if (isModalOpen && !jumpLinkExplicitlyChanged && editingHostId) {
        formJumpHostId = next[editingHostId] ?? '';
        jumpLinkLoadedForModal = true;
      }
    } catch (err) {
      if (!isMounted || seq !== jumpLinksReadRevision) return;
      jumpLinksLoadError = err instanceof Error ? err.message : String(err);
    } finally {
      if (isMounted && seq === jumpLinksReadRevision) {
        isLoadingJumpLinks = false;
      }
    }
  }

  function openStandaloneGroupCreator() {
    if (isGroupActionDisabled) return;
    standaloneCreatorGeneration++;
    standaloneGroupName = '';
    standaloneGroupError = null;
    isCreatingStandaloneGroup = true;
  }

  function closeStandaloneGroupCreator() {
    standaloneCreatorGeneration++;
    standaloneGroupName = '';
    standaloneGroupError = null;
    isCreatingStandaloneGroup = false;
  }

  async function createStandaloneGroup() {
    if (isGroupActionDisabled || !isMounted) return;
    const name = standaloneGroupName.trim().replace(/\s+/g, ' ');
    standaloneGroupError = null;
    groupMutationError = null;
    groupListRefreshError = null;

    if (!name) {
      standaloneGroupError = '请输入分组名称';
      return;
    }

    const currentOp = ++activeOperationSeq;
    const originStandaloneGen = standaloneCreatorGeneration;
    groupActionPending = true;

    let created: HostGroup | null = null;
    try {
      created = await createHostGroup(name);
    } catch (err) {
      if (isMounted && currentOp === activeOperationSeq) {
        if (isCreatingStandaloneGroup && standaloneCreatorGeneration === originStandaloneGen) {
          standaloneGroupError = err instanceof Error ? err.message : String(err);
        }
        groupActionPending = false;
      }
      return;
    }

    if (!isMounted) return;
    if (currentOp !== activeOperationSeq) return;

    expandedGroups[created.name] = true;
    if (!hostGroups.some((g) => g.id === created!.id)) {
      hostGroups = [...hostGroups, created!];
    }
    if (isCreatingStandaloneGroup && standaloneCreatorGeneration === originStandaloneGen) {
      closeStandaloneGroupCreator();
    }

    const readSeq = ++groupReadRevision;
    try {
      const list = await listHostGroups();
      if (isMounted && readSeq === groupReadRevision) {
        hostGroups = list;
        groupLoadError = null;
        groupListRefreshError = null;
      }
    } catch (reloadErr) {
      if (isMounted && readSeq === groupReadRevision) {
        groupLoadError = reloadErr instanceof Error ? reloadErr.message : String(reloadErr);
        groupListRefreshError = '分组已创建，但刷新分组列表失败';
        if (!hostGroups.some((g) => g.id === created!.id)) {
          hostGroups = [...hostGroups, created!];
        }
      }
    } finally {
      if (isMounted && currentOp === activeOperationSeq) {
        groupActionPending = false;
      }
    }
  }

  function openGroupCreator() {
    if (isGroupActionDisabled) return;
    inlineCreatorGeneration++;
    newGroupName = '';
    inlineGroupError = null;
    isCreatingGroup = true;
  }

  function closeGroupCreator() {
    inlineCreatorGeneration++;
    newGroupName = '';
    inlineGroupError = null;
    isCreatingGroup = false;
  }

  /**
   * Creates a group through the native store.
   *
   * Rust is the authority for normalisation and uniqueness, so the same name cannot
   * be accepted here and rejected there (or vice versa).
   */
  async function createGroup() {
    if (isGroupActionDisabled || !isMounted) return;
    const name = newGroupName.trim().replace(/\s+/g, ' ');
    inlineGroupError = null;
    groupMutationError = null;
    groupListRefreshError = null;

    if (!name) {
      inlineGroupError = '请输入分组名称';
      return;
    }

    const currentOp = ++activeOperationSeq;
    const originModalGen = hostModalGeneration;
    const originCreatorGen = inlineCreatorGeneration;
    const originSelectedGroup = formGroup;
    groupActionPending = true;

    let created: HostGroup | null = null;
    try {
      created = await createHostGroup(name);
    } catch (err) {
      if (isMounted && currentOp === activeOperationSeq) {
        if (
          isModalOpen &&
          hostModalGeneration === originModalGen &&
          isCreatingGroup &&
          inlineCreatorGeneration === originCreatorGen
        ) {
          inlineGroupError = err instanceof Error ? err.message : String(err);
        }
        groupActionPending = false;
      }
      return;
    }

    if (!isMounted) return;
    if (currentOp !== activeOperationSeq) return;

    expandedGroups[created.name] = true;
    if (!hostGroups.some((g) => g.id === created!.id)) {
      hostGroups = [...hostGroups, created!];
    }
    if (
      isModalOpen &&
      hostModalGeneration === originModalGen &&
      isCreatingGroup &&
      inlineCreatorGeneration === originCreatorGen
    ) {
      if (formGroup === originSelectedGroup) {
        formGroup = created.name;
      }
      closeGroupCreator();
    }

    const readSeq = ++groupReadRevision;
    try {
      const list = await listHostGroups();
      if (isMounted && readSeq === groupReadRevision) {
        hostGroups = list;
        groupLoadError = null;
        groupListRefreshError = null;
      }
    } catch (reloadErr) {
      if (isMounted && readSeq === groupReadRevision) {
        groupLoadError = reloadErr instanceof Error ? reloadErr.message : String(reloadErr);
        groupListRefreshError = '分组已创建，但刷新分组列表失败';
        if (!hostGroups.some((g) => g.id === created!.id)) {
          hostGroups = [...hostGroups, created!];
        }
      }
    } finally {
      if (isMounted && currentOp === activeOperationSeq) {
        groupActionPending = false;
      }
    }
  }

  /**
   * Renames a group. The native side also re-points its member hosts, so the group
   * does not silently empty itself.
   */
  async function renameGroup(groupName: string) {
    if (isGroupActionDisabled || !isMounted) return;
    const target = hostGroups.find((g) => g.name === groupName);
    if (!target) return;

    const next = prompt('重命名分组', groupName);
    if (next === null) return;
    const trimmedNext = next.trim().replace(/\s+/g, ' ');
    if (!trimmedNext) {
      groupMutationError = '分组名称不能为空';
      return;
    }

    const currentOp = ++activeOperationSeq;
    groupActionPending = true;
    groupMutationError = null;
    groupListRefreshError = null;
    groupParentRefreshError = null;

    // HG01: Capture owning callback before IPC
    const notifyParent = onGroupsChanged;

    // HG02: Capture originating presentation tokens
    const originModalGen = isModalOpen ? hostModalGeneration : null;
    const originSelectedGroup = formGroup;

    let renamed: HostGroup | null = null;
    try {
      renamed = await renameHostGroup(target.id, trimmedNext);
    } catch (err) {
      if (isMounted && currentOp === activeOperationSeq) {
        groupMutationError = err instanceof Error ? err.message : String(err);
        groupActionPending = false;
      }
      return;
    }

    // Committed successfully.
    // Apply native ack to known state promptly as needed
    if (isMounted) {
      hostGroups = hostGroups.map((g) => (g.id === target.id ? renamed! : g));
      if (expandedGroups[groupName] !== undefined) {
        expandedGroups[renamed!.name] = expandedGroups[groupName];
        delete expandedGroups[groupName];
      }
    }

    // HG01: Promptly trigger parent refresh without waiting for child list reread
    let parentError: unknown = null;
    const parentPromise = (async () => {
      if (notifyParent) {
        try {
          await notifyParent();
        } catch (pErr) {
          parentError = pErr;
        }
      }
    })();

    let childReadError: unknown = null;
    let authoritativeList: HostGroup[] | null = null;
    const readSeq = ++groupReadRevision;
    const childReadPromise = (async () => {
      if (!isMounted) return;
      try {
        const list = await listHostGroups();
        if (isMounted && readSeq === groupReadRevision) {
          authoritativeList = list;
        }
      } catch (rErr) {
        if (isMounted && readSeq === groupReadRevision) {
          childReadError = rErr;
        }
      }
    })();

    // Preserve single-flight lock until both settle
    await childReadPromise;
    await parentPromise;

    if (!isMounted) {
      return;
    }

    if (currentOp !== activeOperationSeq) {
      return;
    }

    // HG03: Fresh authoritative list from native store
    if (authoritativeList !== null) {
      hostGroups = authoritativeList;
      groupLoadError = null;
      groupListRefreshError = null;
    } else if (childReadError !== null) {
      groupLoadError = childReadError instanceof Error ? childReadError.message : String(childReadError);
      groupListRefreshError = '分组已重命名，但刷新分组列表失败';
      hostGroups = hostGroups.map((g) => (g.id === target.id ? renamed! : g));
    }

    if (parentError !== null) {
      groupParentRefreshError = '分组已重命名，但刷新关联状态失败';
    }

    // HG02: Update originating draft only if still current
    if (
      isModalOpen &&
      originModalGen !== null &&
      hostModalGeneration === originModalGen &&
      formGroup === originSelectedGroup &&
      formGroup === groupName
    ) {
      formGroup = renamed.name;
    }

    if (expandedGroups[groupName] !== undefined) {
      expandedGroups[renamed.name] = expandedGroups[groupName];
      delete expandedGroups[groupName];
    }

    groupActionPending = false;
  }

  /**
   * Deletes a group.
   *
   * A group that still holds hosts asks where they should go; it never deletes or
   * silently orphans them.
   */
  async function deleteGroup(groupName: string) {
    if (isGroupActionDisabled || !isMounted) return;
    const target = hostGroups.find((g) => g.name === groupName);
    if (!target) return;

    const memberCount = hosts.filter((h) => (h.group || '未分组') === groupName).length;
    let moveHostsTo: string | undefined;

    if (memberCount > 0) {
      const answer = prompt(
        `分组「${groupName}」下仍有 ${memberCount} 台主机。\n请输入要移动到哪个分组（留空表示移入「未分组」，取消则不删除）：`,
        ''
      );
      if (answer === null) return;
      moveHostsTo = answer.trim();
    } else if (!confirm(`确定删除空分组「${groupName}」吗？此操作不可恢复。`)) {
      return;
    }

    const currentOp = ++activeOperationSeq;
    groupActionPending = true;
    groupMutationError = null;
    groupListRefreshError = null;
    groupParentRefreshError = null;

    // HG01: Capture owning callback before IPC
    const notifyParent = onGroupsChanged;

    // HG02: Capture originating presentation tokens
    const originModalGen = isModalOpen ? hostModalGeneration : null;
    const originSelectedGroup = formGroup;

    let success = false;
    try {
      success = await deleteHostGroup(target.id, moveHostsTo);
    } catch (err) {
      if (isMounted && currentOp === activeOperationSeq) {
        groupMutationError = err instanceof Error ? err.message : String(err);
        groupActionPending = false;
      }
      return;
    }

    if (!success) {
      if (isMounted && currentOp === activeOperationSeq) {
        groupMutationError = `删除分组「${groupName}」失败，原生存储未确认该操作`;
        groupActionPending = false;
      }
      return;
    }

    // Committed successfully.
    // Apply native ack to known state promptly as needed
    if (isMounted) {
      hostGroups = hostGroups.filter((g) => g.id !== target.id);
      delete expandedGroups[groupName];
    }

    // HG01: Promptly trigger parent refresh without waiting for child list reread
    let parentError: unknown = null;
    const parentPromise = (async () => {
      if (notifyParent) {
        try {
          await notifyParent();
        } catch (pErr) {
          parentError = pErr;
        }
      }
    })();

    let childReadError: unknown = null;
    let authoritativeList: HostGroup[] | null = null;
    const readSeq = ++groupReadRevision;
    const childReadPromise = (async () => {
      if (!isMounted) return;
      try {
        const list = await listHostGroups();
        if (isMounted && readSeq === groupReadRevision) {
          authoritativeList = list;
        }
      } catch (rErr) {
        if (isMounted && readSeq === groupReadRevision) {
          childReadError = rErr;
        }
      }
    })();

    // Preserve single-flight lock until both settle
    await childReadPromise;
    await parentPromise;

    if (!isMounted) {
      return;
    }

    if (currentOp !== activeOperationSeq) {
      return;
    }

    // HG03: Fresh authoritative list from native store
    if (authoritativeList !== null) {
      hostGroups = authoritativeList;
      groupLoadError = null;
      groupListRefreshError = null;
    } else if (childReadError !== null) {
      groupLoadError = childReadError instanceof Error ? childReadError.message : String(childReadError);
      groupListRefreshError = '分组已删除，但刷新分组列表失败';
      hostGroups = hostGroups.filter((g) => g.id !== target.id);
    }

    if (parentError !== null) {
      groupParentRefreshError = '分组已删除，但刷新关联状态失败';
    }

    // HG02: Update originating draft only if still current
    if (
      isModalOpen &&
      originModalGen !== null &&
      hostModalGeneration === originModalGen &&
      formGroup === originSelectedGroup &&
      formGroup === groupName
    ) {
      formGroup = moveHostsTo || '未分组';
    }
    delete expandedGroups[groupName];

    groupActionPending = false;
  }

  /**
   * Reorders persisted groups by moving a group up or down.
   */
  async function moveGroup(groupName: string, direction: 'up' | 'down') {
    if (isGroupActionDisabled || !isMounted) return;
    const fromIndex = hostGroups.findIndex((g) => g.name === groupName);
    if (fromIndex === -1) return;
    const toIndex = direction === 'up' ? fromIndex - 1 : fromIndex + 1;
    if (toIndex < 0 || toIndex >= hostGroups.length) return;

    const currentOp = ++activeOperationSeq;
    groupActionPending = true;
    groupMutationError = null;
    groupListRefreshError = null;

    // Swapped COMPLETE persisted-ID order
    const reorderedGroups = [...hostGroups];
    const [moved] = reorderedGroups.splice(fromIndex, 1);
    if (!moved) {
      if (currentOp === activeOperationSeq) groupActionPending = false;
      return;
    }
    reorderedGroups.splice(toIndex, 0, moved);
    const orderedIds = reorderedGroups.map((g) => g.id);

    try {
      const updated = await reorderHostGroups(orderedIds);
      if (!isMounted) return;
      if (currentOp !== activeOperationSeq) return;
      hostGroups = updated;
      groupReadRevision++;
      isLoadingGroups = false;
    } catch (err) {
      if (!isMounted) return;
      if (currentOp !== activeOperationSeq) return;
      groupMutationError = err instanceof Error ? err.message : String(err);
    } finally {
      if (isMounted && currentOp === activeOperationSeq) {
        groupActionPending = false;
      }
    }
  }

  function hostsByGroup(group: string) {
    return filteredHosts.filter((h) => h.group === group);
  }

  function resetCredentialDrafts() {
    formPassword = '';
    formPrivateKey = '';
    formPassphrase = '';
    formClearPassword = false;
    formClearPrivateKey = false;
    formClearPassphrase = false;
    credentialStatus = null;
    credentialEndpoint = null;
    isLoadingCreds = false;
  }

  function openCreateModal() {
    hostModalGeneration++;
    isSubmitting = false;
    modalMode = 'create';
    editingHostId = null;
    formName = '';
    formHost = '';
    formPort = 22;
    formProtocol = 'SSH';
    formSerialBaudRate = 115200;
    formUsername = 'ops';
    formAuthMethod = 'key_file';
    formGroup = groups().find((group) => group !== '未分组') ?? '未分组';
    jumpLinkExplicitlyChanged = false;
    jumpLinkLoadedForModal = jumpLinksLoaded;
    formJumpHostId = '';
    formNotes = '';
    formIsDemo = false;
    formKeyPath = '';
    resetCredentialDrafts();
    formError = null;
    isAdvancedOpen = false;
    isKeyDetailsOpen = false;
    closeGroupCreator();
    isModalOpen = true;
  }

  function openEditModal(host: HostItem, event: MouseEvent) {
    event.stopPropagation();
    hostModalGeneration++;
    isSubmitting = false;
    modalMode = 'edit';
    editingHostId = host.id;
    formName = host.name;
    formHost = host.host;
    formPort = host.port;
    formProtocol = host.protocol;
    formSerialBaudRate = host.serialBaudRate ?? 115200;
    formUsername = host.username ?? 'ops';
    formAuthMethod = host.protocol === 'RDP' ? 'password' : (host.authMethod ?? 'key_file');
    formIsDemo = host.protocol === 'SSH' && Boolean(host.isDemo);
    formGroup = host.group;
    jumpLinkExplicitlyChanged = false;
    jumpLinkLoadedForModal = jumpLinksLoaded || confirmedJumpHosts.has(host.id);
    formJumpHostId = jumpLinkLoadedForModal ? (jumpLinks[host.id] ?? '') : '';
    formNotes = host.notes ?? '';
    formKeyPath = host.keyPath ?? '';
    resetCredentialDrafts();
    credentialEndpoint = passwordEndpoint(host.protocol, host.host, host.port, host.username ?? 'ops');
    isLoadingCreds = true;
    formError = null;
    isAdvancedOpen = false;
    isKeyDetailsOpen = false;
    closeGroupCreator();
    isModalOpen = true;

    const credentialGeneration = hostModalGeneration;
    const credentialHostId = host.id;
    getHostCredentialStatus(host.id)
      .then((st) => {
        // A response for a closed editor (or a previous host) must never fill
        // the form that is now open: the key path becomes part of this host's
        // saved configuration on submit.
        if (
          !isMounted ||
          !isModalOpen ||
          hostModalGeneration !== credentialGeneration ||
          editingHostId !== credentialHostId
        ) {
          return;
        }
        credentialStatus = st;
        if (st.keyPath && !formKeyPath) {
          formKeyPath = st.keyPath;
        }
      })
      .catch(() => {})
      .finally(() => {
        if (
          isMounted &&
          isModalOpen &&
          hostModalGeneration === credentialGeneration &&
          editingHostId === credentialHostId
        ) {
          isLoadingCreds = false;
        }
      });
  }

  function closeModal() {
    hostModalGeneration++;
    resetCredentialDrafts();
    isSubmitting = false;
    isModalOpen = false;
    formError = null;
    isAdvancedOpen = false;
    isKeyDetailsOpen = false;
    closeGroupCreator();
  }

  async function handleFormSubmit(e: Event) {
    e.preventDefault();
    // Submitting by Enter must use the same guard as the save-and-connect button.
    if (isSubmitting || localConnectionBlock) return;
    formError = null;

    const name = formName.trim();
    if (!name) {
      formError = '主机名称不能为空';
      return;
    }

    const host = formHost.trim();
    if (!host) {
      formError = '主机地址不能为空';
      return;
    }

    if (formProtocol === 'TIL') {
      if (!TIL_SHELL_VALUES.includes(host)) {
        formError = '请选择受支持的本地 Shell';
        return;
      }
    } else if (formProtocol === 'Serial') {
      if (!SERIAL_DEVICE_PATTERN.test(host)) {
        formError = '串口设备必须为 COM1..COM256 或 /dev/tty* / /dev/serial/* 下的设备';
        return;
      }
      if (!SERIAL_BAUD_RATES.includes(formSerialBaudRate)) {
        formError = '请选择受支持的串口波特率';
        return;
      }
    } else if (formPort < 1 || formPort > 65535) {
      formError = '端口号必须在 1~65535 之间';
      return;
    }

    const username = formUsername.trim();
    if (
      (formProtocol === 'RDP' || (formProtocol === 'SSH' && !formIsDemo && formAuthMethod === 'password')) &&
      passwordEndpointChanged && !formPassword
    ) {
      formError = '连接信息已更改，请为当前连接重新输入密码';
      return;
    }
    if (formProtocol === 'SSH' && !username) {
      formError = 'SSH 用户名不能为空';
      return;
    }

    if (formProtocol === 'RDP') {
      if (!username) {
        formError = 'RDP 用户名不能为空';
        return;
      }
      if (formIsDemo) {
        formError = 'RDP 不支持演示模拟模式';
        return;
      }
      if (!formPassword && !hasMatchingPassword) {
        formError = '请输入 RDP 登录密码';
        return;
      }
    }

    if (formProtocol === 'SSH' && !formIsDemo && formAuthMethod === 'agent') {
      if (!isRealAgentSupported) {
        formError = agentUnavailableReason;
        return;
      }
    }

    if (
      formProtocol === 'SSH' &&
      !formIsDemo &&
      formAuthMethod === 'password' &&
      !formPassword &&
      !hasMatchingPassword
    ) {
      formError = '请输入主机登录密码';
      return;
    }

    if (
      formProtocol === 'SSH' &&
      !formIsDemo &&
      formAuthMethod === 'key_file' &&
      !formKeyPath.trim() &&
      !formPrivateKey.trim() &&
      !credentialStatus?.hasPrivateKey
    ) {
      formError = '请选择私钥文件，或录入私钥内容';
      return;
    }

    isSubmitting = true;
    const submissionModalGen = hostModalGeneration;
    const initialMode = modalMode;
    const initialEditingHostId = editingHostId;

    // Synchronously capture complete snapshot of form fields before any async operations
    const snapName = name;
    const snapHost = host;
    const snapProtocol = formProtocol;
    const snapPort =
      snapProtocol === 'Serial' || snapProtocol === 'TIL' ? 0 : Number(formPort);
    const snapSerialBaudRate = formSerialBaudRate;
    const snapUsername = username;
    const snapAuthMethod = snapProtocol === 'RDP' ? 'password' : formAuthMethod;
    const snapIsDemo = snapProtocol === 'SSH' && formIsDemo;
    const writesSshPassword = !snapIsDemo && snapProtocol === 'SSH' && snapAuthMethod === 'password';
    const writesSshKeyMaterial = !snapIsDemo && snapProtocol === 'SSH' && snapAuthMethod === 'key_file';
    const writesPassword = writesSshPassword || snapProtocol === 'RDP';
    const snapKeyPath = writesSshKeyMaterial ? formKeyPath.trim() : '';
    const snapGroup = formGroup.trim() || '未分组';
    const snapNotes = formNotes.trim();

    const submittedJumpHostId = formJumpHostId;
    const wasJumpLinkExplicitlyChanged = jumpLinkExplicitlyChanged;
    const wasJumpLinksLoaded = jumpLinkLoadedForModal || jumpLinksLoaded;

    const snapPassword = writesPassword ? formPassword : '';
    const snapPrivateKey = writesSshKeyMaterial ? formPrivateKey : '';
    const snapPassphrase = writesSshKeyMaterial ? formPassphrase : '';
    const snapClearPassword = writesPassword && formClearPassword && !snapPassword && hasMatchingPassword;
    const snapClearPrivateKey = writesSshKeyMaterial && formClearPrivateKey;
    const snapClearPassphrase = writesSshKeyMaterial && formClearPassphrase;
    const snapKeyPathForCreds = writesSshKeyMaterial ? formKeyPath.trim() : '';

    try {
      const targetHostId = initialEditingHostId ?? `host-${Date.now()}`;
      let savedHost: HostItem | void = undefined;
      if (onSaveHost) {
        savedHost = await onSaveHost({
          id: targetHostId,
          name: snapName,
          host: snapHost,
          port: snapPort,
          protocol: snapProtocol,
          username: snapUsername,
          authMethod: snapAuthMethod,
          keyPath: snapKeyPath || undefined,
          serialBaudRate: snapSerialBaudRate,
          isDemo: snapIsDemo,
          group: snapGroup,
          notes: snapNotes,
        });
      }

      if (!isMounted || hostModalGeneration !== submissionModalGen) return;

      const savedHostId = savedHost?.id ?? targetHostId;
      editingHostId = savedHostId;
      modalMode = 'edit';

      // Save Jump Link routing if applicable
      if (snapProtocol === 'SSH' && !snapIsDemo) {
        const chosen = submittedJumpHostId.trim();
        let shouldUpdateJump = false;
        let targetJumpValue: string | null = null;

        if (initialMode === 'create') {
          if (chosen) {
            shouldUpdateJump = true;
            targetJumpValue = chosen;
          }
        } else {
          if (wasJumpLinkExplicitlyChanged) {
            shouldUpdateJump = true;
            targetJumpValue = chosen || null;
          } else if (wasJumpLinksLoaded) {
            const previousRoute = jumpLinks[savedHostId] ?? '';
            if (chosen !== previousRoute) {
              shouldUpdateJump = true;
              targetJumpValue = chosen || null;
            }
          }
        }

        if (shouldUpdateJump) {
          try {
            await setJumpLink(savedHostId, targetJumpValue);
          } catch (err) {
            if (!isMounted || hostModalGeneration !== submissionModalGen) return;
            formError = err instanceof Error ? err.message : '跳板机设置未能保存';
            return;
          }

          // Authoritative confirmed write invalidates older in-flight jump reads
          jumpLinksReadRevision++;
          isLoadingJumpLinks = false;
          const next = { ...jumpLinks };
          if (targetJumpValue) {
            next[savedHostId] = targetJumpValue;
          } else {
            delete next[savedHostId];
          }
          jumpLinks = next;
          confirmedJumpHosts.add(savedHostId);

          if (!isMounted || hostModalGeneration !== submissionModalGen) return;
        }
      }

      // Only submit credentials used by the selected transport and auth method.
      if (writesPassword || writesSshKeyMaterial) {
        const hasCredChanges = Boolean(
          snapPassword ||
          snapPrivateKey ||
          snapPassphrase ||
          snapClearPassword ||
          snapClearPrivateKey ||
          snapClearPassphrase ||
          snapKeyPathForCreds
        );

        if (hasCredChanges) {
          let updatedStatus: HostCredentialStatus | null = null;
          try {
            updatedStatus = await setHostCredentials({
              hostId: savedHostId,
              password: snapPassword || null,
              privateKey: snapPrivateKey || null,
              passphrase: snapPassphrase || null,
              keyPath: snapKeyPathForCreds || null,
              clearPassword: snapClearPassword,
              clearPrivateKey: snapClearPrivateKey,
              clearPassphrase: snapClearPassphrase,
            });
          } catch (err) {
            if (!isMounted || hostModalGeneration !== submissionModalGen) return;
            formError = err instanceof Error ? err.message : '主机凭据未能保存至系统钥匙串';
            return;
          }

          // Guard immediately after setHostCredentials before touching state or fields
          if (!isMounted || hostModalGeneration !== submissionModalGen) return;

          credentialStatus = updatedStatus;
          credentialEndpoint = passwordEndpoint(snapProtocol, snapHost, snapPort, snapUsername);

          // Clear draft fields ONLY if they still match the confirmed snapshot
          if (formPassword === snapPassword) formPassword = '';
          if (formPrivateKey === snapPrivateKey) formPrivateKey = '';
          if (formPassphrase === snapPassphrase) formPassphrase = '';
          if (formClearPassword === snapClearPassword) formClearPassword = false;
          if (formClearPrivateKey === snapClearPrivateKey) formClearPrivateKey = false;
          if (formClearPassphrase === snapClearPassphrase) formClearPassphrase = false;
        }
      }

      if (!isMounted || hostModalGeneration !== submissionModalGen) return;

      // Connect session if requested
      if (savedHost && onConnectHost) {
        let session: SessionInfo | null = null;
        try {
          const res = await onConnectHost(savedHost);
          session = res ?? null;
        } catch (err) {
          if (!isMounted || hostModalGeneration !== submissionModalGen) return;
          formError = err instanceof Error ? err.message : String(err || '无法建立会话');
          return;
        }

        if (!isMounted || hostModalGeneration !== submissionModalGen) return;
        if (session?.status === 'error' && !session.pendingHostKeyChallenge) {
          formError = `连接失败：${session.errorMessage || '无法建立会话'}`;
          return;
        }
        if (session?.status === 'connected') {
          reloadRecentHistory().catch(() => {});
        }
      }

      if (!isMounted || hostModalGeneration !== submissionModalGen) return;
      closeModal();
    } catch (err) {
      if (!isMounted || hostModalGeneration !== submissionModalGen) return;
      formError = err instanceof Error ? err.message : String(err);
    } finally {
      if (isMounted && hostModalGeneration === submissionModalGen) {
        isSubmitting = false;
      }
    }
  }

  async function handleDelete(hostId: string, hostName: string, event: MouseEvent) {
    event.stopPropagation();
    if (confirm(`确定要删除主机「${hostName}」吗？`)) {
      if (onDeleteHost) {
        await onDeleteHost(hostId);
      }
      if (!isMounted) return;
      internalRecentEntries = internalRecentEntries.filter((e) => e.hostId !== hostId);
    }
  }

  function handleFavoriteClick(hostId: string, event: MouseEvent) {
    event.stopPropagation();
    onToggleFavorite?.(hostId);
  }
</script>

<div
  class="connection-manager"
  id="connection-manager-panel"
  style={width !== undefined ? `width: ${width}px;` : undefined}
>
  <div class="header">
    <span class="title">连接管理</span>
    <div class="header-actions">
      <button
        class="header-btn"
        title="隐藏主机列表"
        aria-label="隐藏主机列表"
        onclick={onCollapse}
        data-testid="btn-collapse-hosts"
      >
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2">
          <polyline points="15 18 9 12 15 6" />
        </svg>
      </button>
      <button
        class="header-btn"
        title="新建主机分组"
        aria-label="新建主机分组"
        onclick={openStandaloneGroupCreator}
        disabled={isGroupActionDisabled}
        data-testid="btn-add-group"
      >
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2">
          <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" />
          <line x1="12" y1="11" x2="12" y2="17" />
          <line x1="9" y1="14" x2="15" y2="14" />
        </svg>
      </button>
      <button
        class="header-btn"
        title="新建主机连接"
        aria-label="新建主机连接"
        onclick={openCreateModal}
        data-testid="btn-add-host"
      >
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2">
          <line x1="12" y1="5" x2="12" y2="19" />
          <line x1="5" y1="12" x2="19" y2="12" />
        </svg>
      </button>
    </div>
  </div>

  {#if isCreatingStandaloneGroup}
    <div class="standalone-group-creator" data-testid="standalone-group-creator">
      <input
        type="text"
        bind:value={standaloneGroupName}
        maxlength="64"
        placeholder="输入新分组名称"
        aria-label="新分组名称"
        data-testid="input-new-group-standalone"
        onkeydown={(event) => {
          if (event.key === 'Enter') {
            event.preventDefault();
            createStandaloneGroup();
          } else if (event.key === 'Escape') {
            event.preventDefault();
            event.stopPropagation();
            closeStandaloneGroupCreator();
          }
        }}
      />
      <button
        type="button"
        class="btn-confirm-group"
        onclick={createStandaloneGroup}
        disabled={isGroupActionDisabled}
        data-testid="btn-confirm-group-standalone"
      >创建</button>
      <button
        type="button"
        class="btn-cancel-group"
        onclick={closeStandaloneGroupCreator}
        data-testid="btn-cancel-group-standalone"
      >取消</button>
    </div>
    {#if standaloneGroupError}
      <div class="group-error-banner" role="alert" data-testid="standalone-group-error">{standaloneGroupError}</div>
    {/if}
  {/if}

  <div class="search-wrap">
    <svg class="search-icon" viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2">
      <circle cx="11" cy="11" r="8" />
      <line x1="21" y1="21" x2="16.65" y2="16.65" />
    </svg>
    <input
      type="text"
      placeholder="搜索主机、IP 或分组..."
      bind:value={searchQuery}
      aria-label="搜索主机"
      data-testid="input-search-hosts"
    />
  </div>

  <div class="filter-pills" role="tablist">
    <button
      class="pill"
      class:active={activeFilter === 'all'}
      onclick={() => (activeFilter = 'all')}
      role="tab"
      aria-selected={activeFilter === 'all'}
      data-testid="tab-filter-all"
    >全部 ({hosts.length})</button>
    <button
      class="pill"
      class:active={activeFilter === 'fav'}
      onclick={() => (activeFilter = 'fav')}
      role="tab"
      aria-selected={activeFilter === 'fav'}
      data-testid="tab-filter-fav"
    >收藏</button>
    <button
      class="pill"
      class:active={activeFilter === 'recent'}
      onclick={() => (activeFilter = 'recent')}
      role="tab"
      aria-selected={activeFilter === 'recent'}
      data-testid="tab-filter-recent"
    >最近</button>
  </div>

  <div class="host-groups-container" role="region" aria-label="主机列表">
    {#if groupLoadError}
      <div class="group-error-banner" role="alert" data-testid="group-load-error">
        <span>{groupLoadError}</span>
        <button
          type="button"
          class="btn-retry-load-groups"
          onclick={retryFailedRefresh}
          disabled={isLoadingGroups || groupActionPending || isRecoveryPending}
          data-testid="btn-retry-load-groups"
        >重试</button>
      </div>
    {/if}
    {#if groupMutationError || groupListRefreshError || groupParentRefreshError}
      <div class="group-error-banner" role="alert" data-testid="group-mutation-error">
        <span>{groupMutationError ?? groupListRefreshError ?? groupParentRefreshError}</span>
        {#if !groupMutationError && (groupListRefreshError || groupParentRefreshError) && !groupLoadError}
          <button
            type="button"
            class="btn-retry-load-groups"
            onclick={retryFailedRefresh}
            disabled={isLoadingGroups || groupActionPending || isRecoveryPending}
            data-testid="btn-retry-load-groups"
          >重试</button>
        {/if}
      </div>
    {/if}

    {#if activeFilter === 'recent'}
      {#if effectiveRecentLoadError}
        <div class="group-error-banner" role="alert" data-testid="recent-load-error">
          <span>{effectiveRecentLoadError}</span>
          <button
            type="button"
            class="btn-retry-load-groups"
            onclick={reloadRecentHistory}
            disabled={effectiveIsLoadingRecent || isLoadingHosts}
            data-testid="btn-retry-recent-history"
          >重试</button>
        </div>
      {/if}

      {#if effectiveIsLoadingRecent || isLoadingHosts}
        <div class="empty-state" data-testid="recent-loading">
          <p class="empty-title">正在读取最近主机…</p>
          <p class="empty-desc">从配置存储加载最近连接的主机。</p>
        </div>
      {:else if filteredRecentHosts.length === 0}
        <div class="empty-state" data-testid="recent-empty-state">
          <p class="empty-title">未找到匹配的主机</p>
          <p class="empty-desc">
            {#if searchQuery}
              尝试调整搜索关键词或清除筛选条件
            {:else}
              暂无最近成功连接的主机记录。成功连接后将在此按时间顺序展示。
            {/if}
          </p>
          <div class="empty-state-actions">
            {#if searchQuery}
              <button
                class="btn-create-empty"
                onclick={() => (searchQuery = '')}
                data-testid="btn-clear-recent-search"
              >清除搜索</button>
            {/if}
            <button
              class="btn-create-empty"
              onclick={() => { activeFilter = 'all'; searchQuery = ''; }}
              data-testid="btn-clear-recent-filter"
            >查看全部主机</button>
          </div>
        </div>
      {:else}
        <div class="host-list recent-host-list" data-testid="recent-hosts-container">
          {#each filteredRecentHosts as host (host.id)}
            {@const display = getHostDisplayState(host.id, sessions, lifecycles, pendingHosts, host)}
            <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
            <div
              class="host-item"
              class:selected={selectedHostId === host.id}
              onclick={() => onSelectHost?.(host)}
              data-testid={`host-item-${host.id}`}
            >
              <span
                class="status-indicator {display.managerDotClass}"
                class:status-online={display.kind === 'connected'}
                title={display.managerDotTitle}
                data-testid={`host-status-${host.id}`}
              ></span>
              <div class="host-details">
                <span class="host-name">
                  {host.name}
                  {#if host.isDemo || host.isRecencyDemo}
                    <span class="demo-tag">[演示]</span>
                  {/if}
                </span>
                <span class="host-meta">
                  {host.group ? `${host.group} · ` : ''}{host.protocol} · {host.host}
                </span>
              </div>

              <div class="item-actions">
                <button
                  class="action-btn star-btn"
                  class:starred={host.isFavorite}
                  title={host.isFavorite ? '取消收藏' : '添加收藏'}
                  onclick={(e) => handleFavoriteClick(host.id, e)}
                  aria-label="收藏"
                >
                  <svg viewBox="0 0 24 24" width="12" height="12" fill={host.isFavorite ? 'currentColor' : 'none'} stroke="currentColor" stroke-width="2">
                    <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2" />
                  </svg>
                </button>

                <button
                  class="action-btn edit-btn"
                  title="编辑主机配置"
                  onclick={(e) => openEditModal(host, e)}
                  aria-label="编辑主机"
                  data-testid="btn-edit-host"
                >
                  <svg viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2">
                    <path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7" />
                    <path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z" />
                  </svg>
                </button>

                <button
                  class="action-btn delete-btn"
                  title="删除主机"
                  onclick={(e) => handleDelete(host.id, host.name, e)}
                  aria-label="删除主机"
                >
                  <svg viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2">
                    <line x1="18" y1="6" x2="6" y2="18" />
                    <line x1="6" y1="6" x2="18" y2="18" />
                  </svg>
                </button>
              </div>
            </div>
          {/each}
        </div>
      {/if}
    {:else if isLoadingHosts}
      <div class="empty-state" data-testid="hosts-loading">
        <p class="empty-title">正在读取主机列表…</p>
        <p class="empty-desc">从本机凭据与配置存储加载已保存的主机。</p>
      </div>
    {:else if visibleGroups.length === 0}
      <div class="empty-state">
        <p class="empty-title">未找到匹配的主机</p>
        <p class="empty-desc">
          {#if searchQuery}
            尝试调整搜索关键词
          {:else if hosts.length === 0}
            还没有保存任何主机。点击下方按钮添加第一台主机。
          {:else}
            点击右上角 + 按钮添加第一台主机
          {/if}
        </p>
        <div class="empty-state-actions">
          <button class="btn-create-empty" onclick={openCreateModal} data-testid="btn-create-empty">+ 新建连接</button>
          <button
            class="btn-create-group-empty"
            onclick={openStandaloneGroupCreator}
            disabled={groupActionPending || isLoadingGroups || Boolean(groupLoadError)}
            data-testid="btn-add-group-empty"
          >+ 新建分组</button>
        </div>
      </div>
    {:else}
      {#each visibleGroups as group (group)}
        {@const groupHosts = hostsByGroup(group)}
        {@const persistedGroup = hostGroups.find((g) => g.name === group)}
        {@const isPersisted = Boolean(persistedGroup)}
        {@const isGenuinelyEmpty = hosts.filter((h) => (h.group || '未分组') === group).length === 0}
        <div class="host-group" data-testid={`group-container-${group}`}>
          <div class="group-header-row">
            <button
              class="group-header"
              onclick={() => toggleGroup(group)}
              aria-expanded={expandedGroups[group] ?? true}
            >
              <svg
                class="chevron"
                class:collapsed={expandedGroups[group] === false}
                viewBox="0 0 24 24"
                width="12"
                height="12"
                fill="none"
                stroke="currentColor"
                stroke-width="2"
              >
                <polyline points="6 9 12 15 18 9" />
              </svg>
              <span class="group-name">{group}</span>
              <span class="group-count">{groupHosts.length}</span>
            </button>

            <!-- Rename, delete and reorder act on the persisted group entity, not on a
                 frontend list. Only real groups can be changed; the implicit
                 ungrouped bucket is not one. -->
            {#if isPersisted && persistedGroup}
              {@const groupIndex = hostGroups.findIndex((g) => g.id === persistedGroup.id)}
              {@const isFirst = groupIndex === 0}
              {@const isLast = groupIndex === hostGroups.length - 1}
              <div class="group-actions">
                <button
                  class="group-action"
                  title={`上移分组 ${group}`}
                  aria-label={`上移分组 ${group}`}
                  disabled={isFirst || isGroupActionDisabled}
                  onclick={(e) => { e.stopPropagation(); moveGroup(group, 'up'); }}
                  data-testid={`btn-move-up-group-${group}`}
                >↑</button>
                <button
                  class="group-action"
                  title={`下移分组 ${group}`}
                  aria-label={`下移分组 ${group}`}
                  disabled={isLast || isGroupActionDisabled}
                  onclick={(e) => { e.stopPropagation(); moveGroup(group, 'down'); }}
                  data-testid={`btn-move-down-group-${group}`}
                >↓</button>
                <button
                  class="group-action"
                  title="重命名分组"
                  aria-label={`重命名分组 ${group}`}
                  disabled={isGroupActionDisabled}
                  onclick={(e) => { e.stopPropagation(); renameGroup(group); }}
                  data-testid={`btn-rename-group-${group}`}
                >✎</button>
                <button
                  class="group-action danger"
                  title="删除分组"
                  aria-label={`删除分组 ${group}`}
                  disabled={isGroupActionDisabled}
                  onclick={(e) => { e.stopPropagation(); deleteGroup(group); }}
                  data-testid={`btn-delete-group-${group}`}
                >✕</button>
              </div>
            {/if}
          </div>

          {#if expandedGroups[group] !== false}
            {#if groupHosts.length > 0}
              <div class="host-list">
                {#each groupHosts as host (host.id)}
                  {@const display = getHostDisplayState(host.id, sessions, lifecycles, pendingHosts, host)}
                  <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
                  <div
                    class="host-item"
                    class:selected={selectedHostId === host.id}
                    onclick={() => onSelectHost?.(host)}
                    data-testid={`host-item-${host.id}`}
                  >
                    <span
                      class="status-indicator {display.managerDotClass}"
                      class:status-online={display.kind === 'connected'}
                      title={display.managerDotTitle}
                      data-testid={`host-status-${host.id}`}
                    ></span>
                    <div class="host-details">
                      <span class="host-name">
                        {host.name}
                        {#if host.isDemo}
                          <span class="demo-tag">[演示]</span>
                        {/if}
                      </span>
                      <span class="host-meta">{host.protocol} · {host.host}</span>
                    </div>

                    <div class="item-actions">
                      <button
                        class="action-btn star-btn"
                        class:starred={host.isFavorite}
                        title={host.isFavorite ? '取消收藏' : '添加收藏'}
                        onclick={(e) => handleFavoriteClick(host.id, e)}
                        aria-label="收藏"
                      >
                        <svg viewBox="0 0 24 24" width="12" height="12" fill={host.isFavorite ? 'currentColor' : 'none'} stroke="currentColor" stroke-width="2">
                          <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2" />
                        </svg>
                      </button>

                      <button
                        class="action-btn edit-btn"
                        title="编辑主机配置"
                        onclick={(e) => openEditModal(host, e)}
                        aria-label="编辑主机"
                        data-testid="btn-edit-host"
                      >
                        <svg viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2">
                          <path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7" />
                          <path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z" />
                        </svg>
                      </button>

                      <button
                        class="action-btn delete-btn"
                        title="删除主机"
                        onclick={(e) => handleDelete(host.id, host.name, e)}
                        aria-label="删除主机"
                      >
                        <svg viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2">
                          <line x1="18" y1="6" x2="6" y2="18" />
                          <line x1="6" y1="6" x2="18" y2="18" />
                        </svg>
                      </button>
                    </div>
                  </div>
                {/each}
              </div>
            {:else if isGenuinelyEmpty}
              <div class="group-empty-state" data-testid={`empty-group-${group}`}>
                <p class="group-empty-text">此分组暂无主机</p>
              </div>
            {/if}
          {/if}
        </div>
      {/each}
    {/if}
  </div>

  <div class="connection-config-card">
    <button
      type="button"
      class="btn-new-host-bottom card-link"
      onclick={openCreateModal}
      data-testid="btn-add-host-bottom"
    >
      <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2">
        <line x1="12" y1="5" x2="12" y2="19" />
        <line x1="5" y1="12" x2="19" y2="12" />
      </svg>
      <span>新建主机连接</span>
    </button>
  </div>
</div>

<!-- Modal for Creating/Editing Host -->
{#if isModalOpen}
  <div class="modal-overlay" role="presentation">
    <button
      type="button"
      class="modal-backdrop"
      onclick={closeModal}
      aria-label="关闭"
      tabindex="-1"
    ></button>
    <div
      class="modal-box host-modal-card"
      role="dialog"
      aria-modal="true"
      aria-labelledby="modal-title"
      tabindex="-1"
      onkeydown={(e) => {
        if (e.key === 'Escape') {
          if (isCreatingGroup) {
            e.stopPropagation();
            closeGroupCreator();
          } else {
            e.stopPropagation();
            closeModal();
          }
        }
      }}
    >
      <div class="modal-header">
        <h3 id="modal-title">{modalMode === 'create' ? '新建主机连接' : '编辑主机连接'}</h3>
        <button class="close-icon-btn" onclick={closeModal} aria-label="关闭对话框">
          <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2">
            <line x1="18" y1="6" x2="6" y2="18" />
            <line x1="6" y1="6" x2="18" y2="18" />
          </svg>
        </button>
      </div>

      <form onsubmit={handleFormSubmit} class="modal-form">
        <div class="modal-body">
          {#if formError}
            <div class="form-error" role="alert">{formError}</div>
          {/if}

          {#if formIsDemo}
            <div class="form-mode-banner" data-testid="form-mode-summary">
              <div class="mode-summary-item demo" data-testid="form-mode-demo-warning">
                <span class="mode-badge demo">演示模拟</span>
                <span class="mode-text">当前主机处于本地演示模拟模式，不会连接真实服务器。</span>
              </div>
            </div>
          {:else if formProtocol === 'TIL' || formProtocol === 'Serial'}
            <p class="group-note" role="status" data-testid="local-transport-notice">
              {#if localConnectionBlock}
                {localConnectionBlock}
                {#if !isIsolatedTrial && profileLoadError && onRetryRuntimeProfile}
                  <button type="button" class="btn-retry-profile" data-testid="btn-retry-runtime-profile"
                    disabled={isLoadingRuntimeProfile || isRetryingProfile} onclick={handleRetryRuntimeProfile}>
                    {isLoadingRuntimeProfile || isRetryingProfile ? '正在重试...' : '重试检测'}
                  </button>
                {/if}
              {:else if formProtocol === 'TIL'}
                系统确认后将在独立窗口打开本机 Shell。关闭该窗口会结束会话。
              {:else}
                连接后，终端输入会直接发送到本机串口设备。
              {/if}
            </p>
          {/if}

          <div class="form-row">
            <label for="f-name">主机显示名称 *</label>
            <input
              id="f-name"
              type="text"
              bind:value={formName}
              placeholder="例如: web-prod-01"
              required
              data-testid="input-host-name"
            />
          </div>

          <div class="form-grid-2">
            {#if formProtocol === 'TIL'}
              <div class="form-row">
                <label for="f-til-shell">本地 Shell *</label>
                <select id="f-til-shell" bind:value={formHost} data-testid="select-til-shell">
                  {#each TIL_SHELL_OPTIONS as option}
                    <option value={option.value}>{option.label}</option>
                  {/each}
                </select>
              </div>
            {:else}
              <div class="form-row">
                <label for="f-host">{formProtocol === 'Serial' ? '串口设备 *' : '主机地址 (IP 或域名) *'}</label>
                <input
                  id="f-host"
                  type="text"
                  bind:value={formHost}
                  placeholder={formProtocol === 'Serial' ? '例如: COM3 或 /dev/ttyUSB0' : '例如: 10.0.1.12'}
                  required
                  data-testid="input-host-address"
                />
              </div>

              {#if formProtocol === 'Serial'}
                <div class="form-row">
                  <label for="f-serial-baud">波特率 *</label>
                  <select id="f-serial-baud" bind:value={formSerialBaudRate} data-testid="select-serial-baud">
                    {#each SERIAL_BAUD_RATES as rate}
                      <option value={rate}>{rate} · 8N1 · 无流控</option>
                    {/each}
                  </select>
                </div>
              {:else}
                <div class="form-row">
                  <label for="f-port">端口 *</label>
                  <input
                    id="f-port"
                    type="number"
                    bind:value={formPort}
                    min="1"
                    max="65535"
                    required
                    data-testid="input-host-port"
                  />
                </div>
              {/if}
            {/if}
          </div>

          {#if formProtocol === 'SSH'}
          <div class="form-row">
            <label for="f-jump">SSH 跳板机</label>
            <select
              id="f-jump"
              bind:value={formJumpHostId}
              data-testid="select-jump-host"
              aria-describedby="f-jump-help"
              disabled={formProtocol !== 'SSH' || formIsDemo}
              onchange={() => { jumpLinkExplicitlyChanged = true; }}
            >
              {#if !jumpLinkLoadedForModal && !jumpLinkExplicitlyChanged}
                <option value="" disabled selected={formJumpHostId === ''}>（跳板机配置未加载）</option>
              {/if}
              <option value="">直接连接（不使用跳板机）</option>
              {#each hosts.filter((candidate) => candidate.protocol === 'SSH' && !candidate.isDemo && candidate.id !== editingHostId) as candidate (candidate.id)}
                <option value={candidate.id}>{candidate.name}（{candidate.host}:{candidate.port}）</option>
              {/each}
            </select>
            {#if jumpLinksLoadError}
              <div class="jump-load-error" role="alert" data-testid="jump-links-load-error">
                <span>跳板机配置读取失败（{jumpLinksLoadError}）</span>
                <button
                  type="button"
                  class="btn-retry-jump"
                  onclick={reloadJumpLinks}
                  disabled={isLoadingJumpLinks}
                  data-testid="btn-retry-jump-links"
                >
                  {isLoadingJumpLinks ? '重试中...' : '重试'}
                </button>
              </div>
            {:else if isLoadingJumpLinks}
              <p class="group-note" data-testid="jump-links-loading">正在读取跳板机配置...</p>
            {:else if !jumpLinkLoadedForModal}
              <div class="jump-load-error" role="alert" data-testid="jump-links-load-error">
                <span>跳板机配置尚未加载完成</span>
                <button
                  type="button"
                  class="btn-retry-jump"
                  onclick={reloadJumpLinks}
                  disabled={isLoadingJumpLinks}
                  data-testid="btn-retry-jump-links"
                >
                  {isLoadingJumpLinks ? '重试中...' : '重试'}
                </button>
              </div>
            {/if}
            <p class="group-note" id="f-jump-help" data-testid="jump-route-help">直连由本电脑直接访问；跳板机可继续设置上级跳板，形成最多 8 级 SSH 链。每一级都会独立校验主机密钥。首次使用请先单独连接每台跳板机并确认指纹。</p>
          </div>
          {/if}

          {#if formProtocol === 'SSH' || formProtocol === 'RDP'}
          <div class="form-row">
            <label for="f-user">登录用户名 *</label>
            <input
              id="f-user"
              type="text"
              bind:value={formUsername}
              placeholder={formProtocol === 'RDP' ? 'CORP\\alice 或 alice' : 'ops'}
              autocomplete="username"
              data-testid="input-host-username"
            />
          </div>

          {#if formProtocol === 'SSH'}
          <div class="form-row">
            <span class="field-label" id="auth-method-label">认证方式</span>
            <div class="auth-method-selector" role="radiogroup" aria-labelledby="auth-method-label" data-testid="auth-method-selector">
              <label class="auth-pill" class:active={formAuthMethod === 'key_file'}>
                <input
                  type="radio"
                  name="host-auth-method"
                  value="key_file"
                  bind:group={formAuthMethod}
                  data-testid="auth-radio-key_file"
                />
                <span>私钥文件</span>
              </label>
              <label class="auth-pill" class:active={formAuthMethod === 'password'}>
                <input
                  type="radio"
                  name="host-auth-method"
                  value="password"
                  bind:group={formAuthMethod}
                  data-testid="auth-radio-password"
                />
                <span>密码认证</span>
              </label>
              <label
                class="auth-pill"
                class:active={formAuthMethod === 'agent'}
                class:disabled={!formIsDemo && !isRealAgentSupported && formAuthMethod !== 'agent'}
                class:unsupported={formAuthMethod === 'agent' && !formIsDemo && !isRealAgentSupported}
              >
                <input
                  type="radio"
                  name="host-auth-method"
                  value="agent"
                  bind:group={formAuthMethod}
                  disabled={!formIsDemo && !isRealAgentSupported && formAuthMethod !== 'agent'}
                  data-testid="auth-radio-agent"
                />
                <span>SSH Agent{!formIsDemo && !isRealAgentSupported ? ' (不可用)' : ''}</span>
              </label>
            </div>
          </div>
          {/if}
          {/if}

          {#if formProtocol === 'RDP'}
            <div class="section-title">
              <span>RDP 远程桌面</span>
            </div>
            <p class="group-note" data-testid="rdp-auth-note">
              使用密码 + NLA (CredSSP) 认证。首次连接会显示服务器证书 SHA-256 指纹，确认后才发送密码；证书变更会失败关闭。
            </p>
          {/if}

          {#if (formProtocol === 'SSH' || formProtocol === 'RDP') && !formIsDemo}
            <div class="credential-section">
              {#if formAuthMethod === 'agent'}
                <div class="section-title">
                  <span>SSH Agent 本地认证</span>
                </div>
                {#if isRealAgentSupported}
                  <div class="agent-tip" data-testid="agent-tip">
                    使用本地已加载的 OpenSSH Agent 密钥进行认证。请确保本地 Agent 服务已运行且已预先载入所需私钥（本系统不代为启动服务或读取私钥文件）。
                  </div>
                {:else}
                  <div class="agent-tip warning" data-testid="agent-unsupported-tip">
                    <span>{agentUnavailableReason}</span>
                    {#if profileLoadError && onRetryRuntimeProfile}
                      <button
                        type="button"
                        class="btn-retry-profile"
                        data-testid="btn-retry-runtime-profile"
                        disabled={isLoadingRuntimeProfile || isRetryingProfile}
                        onclick={handleRetryRuntimeProfile}
                      >
                        {isLoadingRuntimeProfile || isRetryingProfile ? '正在重试...' : '重试检测'}
                      </button>
                    {/if}
                  </div>
                {/if}
              {:else}
                <div class="section-title">
                  {#if isIsolatedTrial || memoryOnlyCredentials}
                    <span>独立试验会话凭据 (内存隔离)</span>
                    <span class="vault-secure-pill trial" data-testid="trial-credential-pill">仅当前运行内存有效 (退出即销毁)</span>
                  {:else if isLoadingRuntimeProfile}
                    <span>凭据存储状态 (检测中)</span>
                    <span class="vault-secure-pill pending" data-testid="pending-credential-pill">检测中...</span>
                  {:else if profileLoadError}
                    <span>凭据存储状态 (未验证)</span>
                    <span class="vault-secure-pill warning" data-testid="error-credential-pill">状态未经验证</span>
                  {:else}
                    <span>系统钥匙串凭据 (OS Keyring)</span>
                    <span class="vault-secure-pill">已受保护</span>
                  {/if}
                </div>

                {#if profileLoadError}
                  <div class="profile-error-banner" data-testid="profile-error-banner">
                    <span>运行时环境状态读取失败（{profileLoadError}）</span>
                    {#if onRetryRuntimeProfile}
                      <button
                        type="button"
                        class="btn-retry-profile"
                        data-testid="btn-retry-runtime-profile"
                        disabled={isLoadingRuntimeProfile || isRetryingProfile}
                        onclick={handleRetryRuntimeProfile}
                      >
                        {isLoadingRuntimeProfile || isRetryingProfile ? '正在重试...' : '重试检测'}
                      </button>
                    {/if}
                  </div>
                {/if}

                {#if isLoadingCreds}
                  <div class="loading-creds">{isIsolatedTrial || memoryOnlyCredentials ? '正在读取凭据暂存状态...' : (isLoadingRuntimeProfile || profileLoadError ? '正在读取凭据状态...' : '正在读取安全钥匙串状态...')}</div>
                {:else}
                  {#if formAuthMethod === 'password'}
                    <div class="form-row">
                      <div class="cred-status-row">
                        <label for="f-password">主机登录密码 {isIsolatedTrial || memoryOnlyCredentials ? '(仅内存驻留)' : ''}</label>
                        <span class="cred-tag" class:active={hasMatchingPassword}>
                          {hasMatchingPassword ? (isIsolatedTrial || memoryOnlyCredentials ? '内存已暂存密码' : (isLoadingRuntimeProfile || profileLoadError ? '已配置密码' : '已配置安全密码')) : passwordEndpointChanged ? '需要新密码' : '未配置'}
                        </span>
                        {#if hasMatchingPassword && !formClearPassword}
                          <button
                            type="button"
                            class="btn-text-danger"
                            onclick={() => { formClearPassword = true; formPassword = ''; }}
                          >
                            {isIsolatedTrial || memoryOnlyCredentials ? '清除内存密码' : '清除密码'}
                          </button>
                        {/if}
                        {#if formClearPassword && hasMatchingPassword}
                          <span class="clearing-badge">将在保存时清除</span>
                        {/if}
                      </div>
                      <input
                        id="f-password"
                        type="password"
                        bind:value={formPassword}
                        oninput={(event) => { if (event.currentTarget.value) formClearPassword = false; }}
                        placeholder={hasMatchingPassword && !formClearPassword ? '留空保留现有密码，输入以替换' : (isIsolatedTrial || memoryOnlyCredentials ? '输入主机密码 (仅内存暂存，退出即销毁)' : '输入主机密码')}
                        autocomplete="new-password"
                        data-testid="input-host-password"
                      />
                      {#if passwordEndpointChanged}
                        <p class="group-note" role="status" data-testid="password-endpoint-changed">
                          原密码仅适用于原连接。修改协议、地址、端口或用户名后，请重新输入密码。
                        </p>
                      {/if}
                    </div>
                  {:else if formAuthMethod === 'key_file'}
                    <div class="form-row">
                      <label for="f-keypath">私钥文件绝对路径</label>
                      <input
                        id="f-keypath"
                        type="text"
                        bind:value={formKeyPath}
                        placeholder="例如: C:\Users\user\.ssh\id_ed25519 或 ~/.ssh/id_rsa"
                        data-testid="input-host-keypath"
                      />
                    </div>

                    <details
                      class="key-details-disclosure"
                      bind:open={isKeyDetailsOpen}
                      data-testid="key-details-disclosure"
                      ontoggle={(e) => { isKeyDetailsOpen = (e.currentTarget as HTMLDetailsElement).open; }}
                    >
                      <summary
                        class="disclosure-summary key-details-summary"
                        data-testid="key-details-summary"
                        onclick={(e) => {
                          e.preventDefault();
                          isKeyDetailsOpen = !isKeyDetailsOpen;
                        }}
                      >
                        <span class="adv-arrow">{isKeyDetailsOpen ? '▼' : '▶'}</span>
                        <span>私钥内容与密码短语 (可选)</span>
                      </summary>
                      <div class="disclosure-content">
                        <div class="form-row">
                          <div class="cred-status-row">
                            <label for="f-privkey">{isIsolatedTrial || memoryOnlyCredentials ? '私钥内容 (可选，仅当前会话内存有效，退出即失效)' : (isLoadingRuntimeProfile || profileLoadError ? '私钥内容 (可选)' : '私钥内容 (可选，安全存入系统钥匙串)')}</label>
                            <span class="cred-tag" class:active={credentialStatus?.hasPrivateKey}>
                              {credentialStatus?.hasPrivateKey ? (isIsolatedTrial || memoryOnlyCredentials ? '内存已暂存私钥' : (isLoadingRuntimeProfile || profileLoadError ? '已配置私钥' : '钥匙串已存私钥')) : '未存私钥'}
                            </span>
                            {#if credentialStatus?.hasPrivateKey && !formClearPrivateKey}
                              <button
                                type="button"
                                class="btn-text-danger"
                                onclick={() => { formClearPrivateKey = true; formPrivateKey = ''; }}
                              >
                                {isIsolatedTrial || memoryOnlyCredentials ? '清除内存私钥' : (isLoadingRuntimeProfile || profileLoadError ? '清除私钥' : '清除钥匙串私钥')}
                              </button>
                            {/if}
                            {#if formClearPrivateKey}
                              <span class="clearing-badge">将在保存时清除</span>
                            {/if}
                          </div>
                          <textarea
                            id="f-privkey"
                            rows="3"
                            bind:value={formPrivateKey}
                            placeholder={credentialStatus?.hasPrivateKey ? '留空保留现有私钥，输入以替换' : '-----BEGIN OPENSSH PRIVATE KEY----- ...'}
                            data-testid="input-host-privkey"
                          ></textarea>
                        </div>

                        <div class="form-row">
                          <div class="cred-status-row">
                            <label for="f-passphrase">私钥解密密码短语 {isIsolatedTrial || memoryOnlyCredentials ? '(仅内存驻留)' : '(可选)'}</label>
                            <span class="cred-tag" class:active={credentialStatus?.hasPassphrase}>
                              {credentialStatus?.hasPassphrase ? (isIsolatedTrial || memoryOnlyCredentials ? '内存已暂存短语' : '已配置短语') : '未配置'}
                            </span>
                            {#if credentialStatus?.hasPassphrase && !formClearPassphrase}
                              <button
                                type="button"
                                class="btn-text-danger"
                                onclick={() => { formClearPassphrase = true; formPassphrase = ''; }}
                              >
                                {isIsolatedTrial || memoryOnlyCredentials ? '清除内存短语' : '清除短语'}
                              </button>
                            {/if}
                            {#if formClearPassphrase}
                              <span class="clearing-badge">将在保存时清除</span>
                            {/if}
                          </div>
                          <input
                            id="f-passphrase"
                            type="password"
                            bind:value={formPassphrase}
                            placeholder={credentialStatus?.hasPassphrase ? '留空保留现有短语，输入以替换' : (isIsolatedTrial || memoryOnlyCredentials ? '若私钥有密码保护请输入 (仅内存暂存，退出即销毁)' : '若私钥有密码保护请输入')}
                            autocomplete="new-password"
                            data-testid="input-host-passphrase"
                          />
                        </div>
                      </div>
                    </details>
                  {/if}
                {/if}
              {/if}
            </div>
          {/if}

          <!-- Progressive disclosure for advanced settings: Group, Protocol, Notes, Demo -->
          <details
            class="advanced-settings-disclosure"
            bind:open={isAdvancedOpen}
            data-testid="advanced-settings-disclosure"
            ontoggle={(e) => {
              isAdvancedOpen = (e.currentTarget as HTMLDetailsElement).open;
              if (!isAdvancedOpen && isCreatingGroup) {
                closeGroupCreator();
              }
            }}
          >
            <summary
              class="disclosure-summary advanced-summary"
              data-testid="advanced-settings-summary"
              onclick={(e) => {
                e.preventDefault();
                if (isAdvancedOpen && isCreatingGroup) {
                  closeGroupCreator();
                }
                isAdvancedOpen = !isAdvancedOpen;
              }}
            >
              <span class="adv-arrow">{isAdvancedOpen ? '▼' : '▶'}</span>
              <span>进阶选项 (环境分组、协议、备注与演示模式)</span>
            </summary>

            <div class="disclosure-content advanced-content">
              <div class="form-row">
                <div class="group-label-row">
                  <label for="f-group">所属环境分组</label>
                  <span class="group-note">（分组仅用于整理主机，不改变连接路径）</span>
                </div>
                <div class="group-control">
                  <select id="f-group" bind:value={formGroup} data-testid="select-host-group">
                    {#each groups() as group}
                      <option value={group}>{group}</option>
                    {/each}
                  </select>
                  <button
                    type="button"
                    class="btn-create-group"
                    onclick={openGroupCreator}
                    disabled={isGroupActionDisabled}
                    data-testid="btn-create-group"
                  >
                    + 新建分组
                  </button>
                </div>
                {#if isCreatingGroup}
                  <div class="group-creator">
                    <input
                      type="text"
                      bind:value={newGroupName}
                      maxlength="64"
                      placeholder="输入新分组名称"
                      aria-label="新分组名称"
                      data-testid="input-new-group"
                      onkeydown={(event) => {
                        if (event.key === 'Enter') {
                          event.preventDefault();
                          createGroup();
                        } else if (event.key === 'Escape') {
                          event.preventDefault();
                          event.stopPropagation();
                          closeGroupCreator();
                        }
                      }}
                    />
                    <button
                      type="button"
                      class="btn-confirm-group"
                      onclick={createGroup}
                      disabled={isGroupActionDisabled}
                      data-testid="btn-confirm-group"
                    >创建</button>
                    <button
                      type="button"
                      class="btn-cancel-group"
                      onclick={closeGroupCreator}
                      data-testid="btn-cancel-group"
                    >取消</button>
                  </div>
                  {#if inlineGroupError}<div class="group-error" role="alert">{inlineGroupError}</div>{/if}
                {/if}
              </div>

              <div class="form-row">
                <label for="f-proto">连接协议</label>
                <!--
                  Only implemented protocols are offered. RDP uses a pinned
                  certificate plus NLA and is rendered as a desktop, not a
                  terminal; Serial and TIL are local transports.
                -->
                <select
                  id="f-proto"
                  bind:value={formProtocol}
                  onchange={handleProtocolFieldChange}
                  data-testid="select-host-protocol"
                >
                  <option value="SSH">SSH</option>
                  <option value="RDP">RDP（远程桌面）</option>
                  <option value="Serial">Serial（串口控制台）</option>
                  <option value="TIL">TIL（本地终端）</option>
                </select>
              </div>

              <div class="form-row">
                <label for="f-notes">备注说明</label>
                <input
                  id="f-notes"
                  type="text"
                  bind:value={formNotes}
                  placeholder="用途或说明 (可选)"
                  data-testid="input-host-notes"
                />
              </div>

              <div class="form-row checkbox-row">
                <label class="checkbox-label">
                  <input
                    type="checkbox"
                    bind:checked={formIsDemo}
                    disabled={formProtocol !== 'SSH'}
                    data-testid="checkbox-is-demo"
                  />
                  <span class="checkbox-text">
                    {formProtocol === 'SSH' ? '演示模拟模式 (Demo 隔离环境，不发起真实网络连接)' : '演示模拟模式仅支持 SSH'}
                  </span>
                </label>
              </div>
            </div>
          </details>
        </div>

        <div class="modal-footer">
          <span class="save-connect-hint">{localConnectionBlock ? '暂不可保存并连接' : '保存配置并建立连接'}</span>
          <div class="modal-footer-actions">
            <button type="button" class="btn-cancel" onclick={closeModal}>取消</button>
            <button
              type="submit"
              class="btn-save"
              disabled={isSubmitting || Boolean(localConnectionBlock)}
              data-testid="btn-connect-host"
              title={localConnectionBlock ?? '保存并连接'}
            >
              {isSubmitting ? '正在连接...' : '连接'}
            </button>
          </div>
        </div>
      </form>
    </div>
  </div>
{/if}

<style>
  .connection-manager {
    width: 230px;
    background: var(--bg-sidebar);
    border-right: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    flex-shrink: 0;
  }

  .header {
    height: 38px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 12px;
    border-bottom: 1px solid var(--border-subtle);
  }

  .title {
    font-size: 13px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .header-actions {
    display: flex;
    align-items: center;
    gap: 3px;
  }

  .header-btn {
    width: 22px;
    height: 22px;
    display: flex;
    align-items: center;
    justify-content: center;
    border-radius: var(--radius-sm);
    color: var(--text-secondary);
  }

  .header-btn:hover {
    background: var(--bg-surface-hover);
    color: var(--accent-teal);
  }

  .group-control {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    gap: 6px;
  }

  .btn-create-group,
  .btn-confirm-group,
  .btn-cancel-group {
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    color: var(--text-secondary);
    font-size: 11px;
    white-space: nowrap;
  }

  .btn-create-group {
    padding: 0 9px;
  }

  .btn-create-group:hover,
  .btn-confirm-group:hover {
    border-color: rgba(45, 212, 191, 0.55);
    color: var(--accent-teal);
  }

  .group-creator {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto auto;
    gap: 6px;
    margin-top: 6px;
  }

  .btn-confirm-group,
  .btn-cancel-group {
    padding: 0 9px;
  }

  .group-error {
    margin-top: 5px;
    color: var(--status-red);
    font-size: 11px;
  }

  .search-wrap {
    margin: 8px 10px 6px;
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 4px 8px;
    background: var(--bg-panel);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
  }

  .search-icon {
    color: var(--text-muted);
  }

  .search-wrap input {
    width: 100%;
    border: none;
    background: transparent;
    font-size: 11px;
    color: var(--text-primary);
  }

  .filter-pills {
    display: flex;
    gap: 4px;
    padding: 0 10px 8px;
  }

  .pill {
    flex: 1;
    padding: 2px 0;
    font-size: 11px;
    text-align: center;
    border-radius: var(--radius-sm);
    color: var(--text-secondary);
    background: var(--bg-panel);
    border: 1px solid var(--border-subtle);
  }

  .pill.active {
    background: var(--accent-teal-soft);
    color: var(--accent-teal);
    border-color: rgba(16, 185, 129, 0.4);
    font-weight: 500;
  }

  .host-groups-container {
    flex: 1;
    overflow-y: auto;
    padding: 4px 0;
  }

  .empty-state {
    padding: 24px 16px;
    text-align: center;
  }

  .empty-title {
    font-size: 12px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .empty-desc {
    font-size: 11px;
    color: var(--text-muted);
    margin: 4px 0 12px;
  }

  .btn-create-empty {
    padding: 4px 12px;
    background: var(--accent-teal);
    color: #000;
    font-size: 11px;
    font-weight: 600;
    border-radius: var(--radius-sm);
  }

  .group-header {
    width: 100%;
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 6px 12px;
    font-size: 11px;
    color: var(--text-muted);
    font-weight: 500;
  }

  .group-header:hover {
    color: var(--text-secondary);
  }

  .chevron {
    transition: transform 0.15s ease;
  }

  .chevron.collapsed {
    transform: rotate(-90deg);
  }

  .group-name {
    flex: 1;
    text-align: left;
  }

  .group-actions {
    display: flex;
    align-items: center;
    gap: 2px;
    margin-left: auto;
    padding-right: 6px;
  }

  .group-action {
    font-size: 11px;
    line-height: 1;
    padding: 2px 4px;
    background: transparent;
    border: none;
    color: var(--text-muted);
    cursor: pointer;
    border-radius: var(--radius-sm);
  }

  .group-action:hover {
    color: var(--text-primary);
    background: var(--bg-surface-hover);
  }

  .group-action.danger:hover {
    color: var(--status-red);
  }

  .group-count {
    font-size: 10px;
    background: var(--bg-surface);
    padding: 1px 5px;
    border-radius: var(--radius-pill);
  }

  .host-list {
    display: flex;
    flex-direction: column;
    gap: 1px;
  }

  .host-item {
    width: 100%;
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 6px 10px 6px 16px;
    text-align: left;
    transition: background 0.1s ease;
    position: relative;
    cursor: pointer;
    user-select: none;
  }

  .host-item:hover {
    background: var(--bg-surface-hover);
  }

  .host-item.selected {
    background: var(--accent-teal-soft);
    border-left: 2px solid var(--accent-teal);
  }

  .status-indicator {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--text-muted, #64748b);
    flex-shrink: 0;
  }

  .status-indicator.connected,
  .status-indicator.status-online {
    background: var(--status-green, #10b981);
  }

  .status-indicator.connecting {
    background: var(--status-amber, #f59e0b);
  }

  .status-indicator.clean-exit {
    background: var(--status-cyan, #06b6d4);
  }

  .status-indicator.nonzero-exit {
    background: var(--status-red, #ef4444);
  }

  .status-indicator.eof {
    background: var(--status-cyan, #06b6d4);
  }

  .status-indicator.abnormal-disconnect {
    background: var(--status-red, #ef4444);
  }

  .status-indicator.error {
    background: var(--status-red, #ef4444);
  }

  .status-indicator.idle {
    background: var(--text-muted, #64748b);
  }

  .host-details {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
  }

  .host-name {
    font-size: 12px;
    color: var(--text-primary);
    font-family: var(--font-mono);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .host-meta {
    font-size: 10px;
    color: var(--text-muted);
  }

  .item-actions {
    display: none;
    align-items: center;
    gap: 2px;
  }

  .host-item:hover .item-actions {
    display: flex;
  }

  .action-btn {
    width: 18px;
    height: 18px;
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--text-muted);
    border-radius: 2px;
  }

  .action-btn:hover {
    color: var(--text-primary);
    background: var(--bg-surface-elevated);
  }

  .star-btn.starred {
    color: var(--status-amber);
    display: flex;
  }

  .host-item:not(:hover) .star-btn.starred {
    display: flex;
  }

  .delete-btn:hover {
    color: var(--status-red);
  }

  .connection-config-card {
    margin: 8px 10px;
    padding: 0;
    display: flex;
  }

  .btn-new-host-bottom {
    width: 100%;
    height: 32px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    border-radius: var(--radius-sm, 4px);
    border: 1px dashed var(--border-default, #253347);
    background: transparent;
    color: var(--text-secondary, #94a3b8);
    font-size: 11.5px;
    cursor: pointer;
    transition: all 0.15s ease;
  }

  .btn-new-host-bottom:hover {
    border-color: var(--accent-teal, #10b981);
    color: var(--text-primary, #f8fafc);
    background: var(--bg-surface-hover, #1e2736);
  }

  /* Host Modal Styles */
  .modal-overlay {
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.75);
    backdrop-filter: blur(2px);
    display: flex;
    align-items: center;
    justify-content: center;
    z-index: 2000;
    padding: 16px;
    box-sizing: border-box;
  }

  .modal-backdrop {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    background: transparent;
    border: none;
  }

  .modal-box {
    position: relative;
    z-index: 1;
    width: 100%;
    max-width: 520px;
    max-height: calc(100vh - 32px);
    background: var(--bg-surface);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-lg);
    box-shadow: 0 20px 40px rgba(0, 0, 0, 0.6);
    overflow: hidden;
    display: flex;
    flex-direction: column;
  }

  .modal-header {
    height: 42px;
    flex-shrink: 0;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 16px;
    background: var(--bg-panel);
    border-bottom: 1px solid var(--border-subtle);
  }

  .modal-header h3 {
    font-size: 13px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .close-icon-btn {
    color: var(--text-muted);
    padding: 4px;
  }

  .close-icon-btn:hover {
    color: var(--text-primary);
  }

  .modal-form {
    display: flex;
    flex-direction: column;
    flex: 1 1 auto;
    min-height: 0;
    overflow: hidden;
    margin: 0;
  }

  .modal-body {
    flex: 1 1 auto;
    min-height: 0;
    overflow-y: auto;
    padding: 16px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .form-error {
    background: rgba(239, 68, 68, 0.1);
    border: 1px solid var(--status-red);
    color: var(--status-red);
    padding: 6px 10px;
    font-size: 11px;
    border-radius: var(--radius-sm);
  }

  .form-row {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .form-grid-2 {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 10px;
  }

  label, .field-label {
    font-size: 11px;
    color: var(--text-secondary);
  }

  input, select {
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    padding: 5px 8px;
    color: var(--text-primary);
    font-size: 12px;
    font-family: var(--font-mono);
  }

  input:focus, select:focus {
    outline: none;
    border-color: var(--accent-teal);
  }

  .auth-method-selector {
    display: flex;
    gap: 6px;
  }

  .auth-pill {
    flex: 1;
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    padding: 6px 8px;
    font-size: 11px;
    background: var(--bg-input, #10151f);
    border: 1px solid var(--border-default, #253347);
    border-radius: var(--radius-sm, 4px);
    color: var(--text-secondary, #94a3b8);
    cursor: pointer;
    user-select: none;
    transition: background 0.15s, border-color 0.15s, color 0.15s;
  }

  .auth-pill:hover {
    border-color: var(--border-strong, #33445d);
    color: var(--text-primary, #f8fafc);
  }

  .auth-pill.active {
    background: var(--accent-teal-soft, rgba(16, 185, 129, 0.14));
    border-color: var(--accent-teal, #10b981);
    color: var(--accent-teal, #10b981);
    font-weight: 600;
  }

  .auth-pill input[type="radio"] {
    margin: 0;
    accent-color: var(--accent-teal, #10b981);
    cursor: pointer;
  }

  .auth-pill.disabled {
    opacity: 0.5;
    cursor: not-allowed;
    border-color: var(--border-subtle, #1e293b);
  }

  .auth-pill.disabled input[type="radio"] {
    cursor: not-allowed;
  }

  .auth-pill.unsupported.active {
    border-color: var(--status-amber, #f59e0b);
    color: var(--status-amber, #f59e0b);
    background: rgba(245, 158, 11, 0.12);
  }

  .form-mode-banner {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: rgba(255, 255, 255, 0.03);
    border: 1px solid var(--border-subtle);
  }

  .mode-summary-item {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 11px;
    line-height: 1.4;
  }

  .mode-summary-item.demo {
    color: var(--status-amber, #f59e0b);
  }

  .mode-badge {
    font-size: 10px;
    font-weight: 600;
    padding: 1px 6px;
    border-radius: 9999px;
    white-space: nowrap;
  }

  .mode-badge.demo {
    background: rgba(245, 158, 11, 0.15);
    color: var(--status-amber, #f59e0b);
    border: 1px solid rgba(245, 158, 11, 0.4);
  }

  .mode-text {
    flex: 1;
  }

  details:not([open]) > :not(summary) {
    display: none !important;
  }

  .disclosure-summary {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 11px;
    color: var(--accent-indigo, #6366f1);
    cursor: pointer;
    user-select: none;
    padding: 4px 0;
    list-style: none;
  }

  .disclosure-summary::-webkit-details-marker {
    display: none;
  }

  .disclosure-summary:hover {
    color: var(--text-primary, #f8fafc);
  }

  .adv-arrow {
    font-size: 10px;
    display: inline-block;
    color: inherit;
  }

  .disclosure-content {
    display: flex;
    flex-direction: column;
    gap: 10px;
    margin-top: 8px;
    padding-top: 8px;
    border-top: 1px dashed var(--border-subtle, #1c2636);
  }

  .key-details-disclosure {
    margin-top: 4px;
  }

  .advanced-settings-disclosure {
    margin-top: 4px;
    padding-top: 4px;
    border-top: 1px solid var(--border-subtle, #1c2636);
  }

  .group-label-row {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .group-note {
    font-size: 10px;
    color: var(--text-muted, #64748b);
    line-height: 1.3;
  }

  .modal-footer {
    flex-shrink: 0;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 10px 16px;
    background: var(--bg-panel);
    border-top: 1px solid var(--border-subtle);
  }

  .save-connect-hint {
    font-size: 11px;
    color: var(--text-muted, #64748b);
  }

  .modal-footer-actions {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .btn-cancel {
    padding: 6px 12px;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    color: var(--text-secondary);
    font-size: 11px;
    cursor: pointer;
  }

  .btn-cancel:hover {
    background: var(--bg-surface-hover);
    color: var(--text-primary);
  }

  .btn-save {
    padding: 6px 16px;
    background: var(--accent-teal);
    color: #000;
    font-weight: 600;
    border: none;
    border-radius: var(--radius-sm);
    font-size: 11px;
    cursor: pointer;
  }

  .btn-save:hover:not(:disabled) {
    background: var(--accent-teal-hover);
  }

  .demo-tag {
    font-size: 10px;
    font-weight: normal;
    color: var(--status-amber, #f59e0b);
    margin-left: 4px;
    opacity: 0.9;
  }

  .checkbox-row {
    flex-direction: row;
    align-items: center;
  }

  .checkbox-label {
    display: flex;
    align-items: center;
    gap: 8px;
    cursor: pointer;
    font-size: 12px;
    color: var(--text-secondary);
  }

  .checkbox-label input[type="checkbox"] {
    cursor: pointer;
    accent-color: var(--accent-teal);
  }

  .credential-section {
    background: var(--bg-surface, rgba(255, 255, 255, 0.02));
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    padding: 12px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .section-title {
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 11px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .vault-secure-pill {
    font-size: 9px;
    padding: 2px 6px;
    background: rgba(16, 185, 129, 0.15);
    color: var(--status-green, #10b981);
    border-radius: 9999px;
    font-weight: 500;
  }

  .vault-secure-pill.trial {
    background: rgba(234, 179, 8, 0.15);
    color: #eab308;
    border: 1px solid rgba(234, 179, 8, 0.4);
  }

  .vault-secure-pill.warning {
    background: rgba(239, 68, 68, 0.15);
    color: #ef4444;
    border: 1px solid rgba(239, 68, 68, 0.4);
  }

  .vault-secure-pill.pending {
    background: rgba(148, 163, 184, 0.15);
    color: #94a3b8;
    border: 1px solid rgba(148, 163, 184, 0.4);
  }

  .cred-status-row {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .cred-tag {
    font-size: 10px;
    padding: 1px 6px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface-hover);
    color: var(--text-muted, #888);
  }

  .cred-tag.active {
    background: rgba(16, 185, 129, 0.15);
    color: var(--status-green, #10b981);
  }

  .btn-text-danger {
    background: none;
    border: none;
    padding: 0;
    color: var(--status-red, #ef4444);
    font-size: 10px;
    cursor: pointer;
    text-decoration: underline;
  }

  .btn-text-danger:hover {
    opacity: 0.8;
  }

  .clearing-badge {
    font-size: 10px;
    color: var(--status-red, #ef4444);
    font-style: italic;
  }

  .agent-tip, .loading-creds {
    font-size: 11px;
    color: var(--text-secondary);
    line-height: 1.4;
  }

  .jump-load-error {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 4px 8px;
    margin-top: 4px;
    font-size: 11px;
    color: var(--status-red, #ef4444);
    background: rgba(239, 68, 68, 0.1);
    border: 1px solid rgba(239, 68, 68, 0.2);
    border-radius: var(--radius-sm);
  }

  .btn-retry-jump {
    padding: 2px 8px;
    font-size: 11px;
    color: var(--text-primary);
    background: var(--bg-surface);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-sm);
    cursor: pointer;
  }

  .agent-tip.warning {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    background: rgba(245, 158, 11, 0.08);
    border: 1px solid rgba(245, 158, 11, 0.3);
    border-radius: var(--radius-sm);
    padding: 8px 10px;
    color: var(--status-amber, #f59e0b);
  }

  .profile-error-banner {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 6px 10px;
    margin-bottom: 8px;
    font-size: 11px;
    color: var(--status-red, #ef4444);
    background: rgba(239, 68, 68, 0.1);
    border: 1px solid rgba(239, 68, 68, 0.2);
    border-radius: var(--radius-sm);
  }

  .btn-retry-profile {
    padding: 2px 8px;
    font-size: 11px;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    color: var(--text-primary);
    cursor: pointer;
    flex-shrink: 0;
  }

  .btn-retry-profile:hover:not(:disabled) {
    background: var(--bg-surface-hover);
  }

  .btn-retry-profile:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  textarea {
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    padding: 5px 8px;
    color: var(--text-primary);
    font-size: 11px;
    font-family: var(--font-mono);
    resize: vertical;
  }

  textarea:focus {
    outline: none;
    border-color: var(--accent-teal);
  }

  .group-header-row {
    display: flex;
    align-items: center;
    width: 100%;
  }

  .group-header-row .group-header {
    flex: 1;
    min-width: 0;
  }

  .standalone-group-creator {
    display: flex;
    gap: 6px;
    padding: 6px 12px;
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border-subtle);
  }

  .standalone-group-creator input {
    flex: 1;
    font-size: 12px;
    padding: 4px 8px;
    background: var(--bg-input);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    color: var(--text-primary);
  }

  .standalone-group-creator .btn-confirm-group,
  .standalone-group-creator .btn-cancel-group {
    font-size: 11px;
    padding: 3px 8px;
    border-radius: var(--radius-sm);
    cursor: pointer;
  }

  .standalone-group-creator .btn-confirm-group {
    background: var(--accent-teal);
    color: #000;
    border: none;
    font-weight: 500;
  }

  .standalone-group-creator .btn-cancel-group {
    background: transparent;
    border: 1px solid var(--border-subtle);
    color: var(--text-muted);
  }

  .group-empty-state {
    padding: 8px 16px;
    font-size: 11px;
    color: var(--text-muted);
    font-style: italic;
  }

  .group-empty-text {
    margin: 0;
  }

  .group-error-banner {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 6px 12px;
    margin: 4px 8px;
    font-size: 11px;
    color: var(--status-red, #ef4444);
    background: rgba(239, 68, 68, 0.1);
    border: 1px solid rgba(239, 68, 68, 0.2);
    border-radius: var(--radius-sm);
  }

  .btn-retry-load-groups {
    padding: 2px 6px;
    font-size: 11px;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    color: var(--text-primary);
    cursor: pointer;
  }

  .btn-retry-load-groups:hover {
    background: var(--bg-surface-hover);
  }

  .empty-state-actions {
    display: flex;
    gap: 8px;
    align-items: center;
    justify-content: center;
    margin-top: 4px;
  }

  .btn-create-group-empty {
    padding: 4px 12px;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    color: var(--text-primary);
    font-size: 11px;
    font-weight: 500;
    border-radius: var(--radius-sm);
    cursor: pointer;
  }

  .btn-create-group-empty:hover {
    background: var(--bg-surface-hover);
  }

  .group-action:disabled {
    opacity: 0.35;
    cursor: not-allowed;
  }

  @media (max-width: 1200px) {
    .connection-manager { width: 190px; }
  }
</style>
