<script lang="ts">
  import type {
    HostItem,
    HostProtocol,
    AuthMethod,
    HostCredentialStatus,
    SessionInfo,
  } from '../types/workspace';
  import {
    getHostCredentialStatus,
    setHostCredentials,
    listHostGroups,
    createHostGroup,
    renameHostGroup,
    deleteHostGroup,
    type HostGroup,
  } from '../services/tauriClient';

  interface Props {
    hosts: HostItem[];
    /**
     * True while the initial native host read is in flight. Lets the panel show
     * an honest loading state instead of "no hosts", which would be wrong.
     */
    isLoadingHosts?: boolean;
    selectedHostId?: string;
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
  }

  let {
    hosts,
    isLoadingHosts = false,
    // No default host id: a default would select a host that does not exist in a
    // real workspace, and would reference a fixture host by name.
    selectedHostId = '',
    onSelectHost,
    onSaveHost,
    onConnectHost,
    onDeleteHost,
    onToggleFavorite,
    onGroupsChanged,
    onCollapse,
  }: Props = $props();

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
  let formUsername = $state('ops');
  let formAuthMethod = $state<AuthMethod>('key_file');
  let formGroup = $state('生产环境');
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
  let isLoadingCreds = $state(false);
  let formError = $state<string | null>(null);
  let isSubmitting = $state(false);
  /**
   * Persisted groups.
   *
   * These used to live only in component state, so an empty group vanished on
   * reload and could never be renamed or deleted.
   */
  let hostGroups = $state<HostGroup[]>([]);
  let groupLoadError = $state<string | null>(null);
  let isCreatingGroup = $state(false);
  let newGroupName = $state('');
  let groupError = $state<string | null>(null);

  function toggleGroup(group: string) {
    expandedGroups[group] = !expandedGroups[group];
  }

  const filteredHosts = $derived(
    hosts.filter((h) => {
      const q = searchQuery.trim().toLowerCase();
      const matchesSearch =
        q === '' ||
        h.name.toLowerCase().includes(q) ||
        h.host.toLowerCase().includes(q) ||
        h.group.toLowerCase().includes(q);

      if (!matchesSearch) return false;
      if (activeFilter === 'fav') return h.isFavorite;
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

  async function reloadHostGroups() {
    groupLoadError = null;
    try {
      hostGroups = await listHostGroups();
    } catch (err) {
      hostGroups = [];
      groupLoadError = err instanceof Error ? err.message : String(err);
    }
  }

  $effect(() => {
    void reloadHostGroups();
  });

  function openGroupCreator() {
    newGroupName = '';
    groupError = null;
    isCreatingGroup = true;
  }

  function closeGroupCreator() {
    newGroupName = '';
    groupError = null;
    isCreatingGroup = false;
  }

  /**
   * Creates a group through the native store.
   *
   * Rust is the authority for normalisation and uniqueness, so the same name cannot
   * be accepted here and rejected there (or vice versa).
   */
  async function createGroup() {
    const name = newGroupName.trim().replace(/\s+/g, ' ');
    groupError = null;

    if (!name) {
      groupError = '请输入分组名称';
      return;
    }

    try {
      const created = await createHostGroup(name);
      await reloadHostGroups();
      expandedGroups[created.name] = true;
      formGroup = created.name;
      closeGroupCreator();
    } catch (err) {
      groupError = err instanceof Error ? err.message : String(err);
    }
  }

  /**
   * Renames a group. The native side also re-points its member hosts, so the group
   * does not silently empty itself.
   */
  async function renameGroup(groupName: string) {
    const target = hostGroups.find((g) => g.name === groupName);
    if (!target) return;

    const next = prompt('重命名分组', groupName);
    if (next === null) return;

    groupError = null;
    try {
      const renamed = await renameHostGroup(target.id, next);
      await reloadHostGroups();
      formGroup = renamed.name;
      await onGroupsChanged?.();
    } catch (err) {
      groupError = err instanceof Error ? err.message : String(err);
    }
  }

  /**
   * Deletes a group.
   *
   * A group that still holds hosts asks where they should go; it never deletes or
   * silently orphans them.
   */
  async function deleteGroup(groupName: string) {
    const target = hostGroups.find((g) => g.name === groupName);
    if (!target) return;

    const memberCount = hosts.filter((h) => h.group === groupName).length;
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

    groupError = null;
    try {
      await deleteHostGroup(target.id, moveHostsTo);
      await reloadHostGroups();
      await onGroupsChanged?.();
    } catch (err) {
      groupError = err instanceof Error ? err.message : String(err);
    }
  }

  function hostsByGroup(group: string) {
    return filteredHosts.filter((h) => h.group === group);
  }

  function openCreateModal() {
    modalMode = 'create';
    editingHostId = null;
    formName = '';
    formHost = '';
    formPort = 22;
    formProtocol = 'SSH';
    formUsername = 'ops';
    formAuthMethod = 'key_file';
    formGroup = groups().find((group) => group !== '未分组') ?? '未分组';
    formNotes = '';
    formIsDemo = false;
    formKeyPath = '';
    formPassword = '';
    formPrivateKey = '';
    formPassphrase = '';
    formClearPassword = false;
    formClearPrivateKey = false;
    formClearPassphrase = false;
    credentialStatus = null;
    isLoadingCreds = false;
    formError = null;
    closeGroupCreator();
    isModalOpen = true;
  }

  function openEditModal(host: HostItem, event: MouseEvent) {
    event.stopPropagation();
    modalMode = 'edit';
    editingHostId = host.id;
    formName = host.name;
    formHost = host.host;
    formPort = host.port;
    formProtocol = host.protocol;
    formUsername = host.username ?? 'ops';
    formAuthMethod = host.authMethod ?? 'key_file';
    formGroup = host.group;
    formNotes = host.notes ?? '';
    formIsDemo = Boolean(host.isDemo);
    formKeyPath = host.keyPath ?? '';
    formPassword = '';
    formPrivateKey = '';
    formPassphrase = '';
    formClearPassword = false;
    formClearPrivateKey = false;
    formClearPassphrase = false;
    credentialStatus = null;
    isLoadingCreds = true;
    formError = null;
    closeGroupCreator();
    isModalOpen = true;

    getHostCredentialStatus(host.id)
      .then((st) => {
        credentialStatus = st;
        if (st.keyPath && !formKeyPath) {
          formKeyPath = st.keyPath;
        }
      })
      .catch(() => {})
      .finally(() => {
        isLoadingCreds = false;
      });
  }

  function closeModal() {
    isModalOpen = false;
    formError = null;
    closeGroupCreator();
  }

  async function handleFormSubmit(e: Event) {
    e.preventDefault();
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

    if (formProtocol !== 'TIL' && (formPort < 1 || formPort > 65535)) {
      formError = '端口号必须在 1~65535 之间';
      return;
    }

    const username = formUsername.trim();
    if (formProtocol === 'SSH' && !username) {
      formError = 'SSH 用户名不能为空';
      return;
    }

    if (
      formProtocol === 'SSH' &&
      !formIsDemo &&
      formAuthMethod === 'password' &&
      !formPassword &&
      !credentialStatus?.hasPassword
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
    try {
      const targetHostId = editingHostId ?? `host-${Date.now()}`;
      let savedHost: HostItem | void = undefined;
      if (onSaveHost) {
        savedHost = await onSaveHost({
          id: targetHostId,
          name,
          host,
          port: Number(formPort),
          protocol: formProtocol,
          username,
          authMethod: formAuthMethod,
          keyPath: formKeyPath.trim() || undefined,
          isDemo: formIsDemo,
          group: formGroup.trim() || '未分组',
          notes: formNotes.trim(),
        });
      }

      const savedHostId = savedHost?.id ?? targetHostId;
      editingHostId = savedHostId;
      modalMode = 'edit';

      // Save credentials to OS keyring if any changed or if clearing
      if (
        formPassword ||
        formPrivateKey ||
        formPassphrase ||
        formClearPassword ||
        formClearPrivateKey ||
        formClearPassphrase ||
        formKeyPath
      ) {
        credentialStatus = await setHostCredentials({
          hostId: savedHostId,
          password: formPassword || null,
          privateKey: formPrivateKey || null,
          passphrase: formPassphrase || null,
          keyPath: formKeyPath.trim() || null,
          clearPassword: formClearPassword,
          clearPrivateKey: formClearPrivateKey,
          clearPassphrase: formClearPassphrase,
        });
        // Secrets have reached the native OS keyring. Do not retain plaintext in component memory.
        formPassword = '';
        formPrivateKey = '';
        formPassphrase = '';
        formClearPassword = false;
        formClearPrivateKey = false;
        formClearPassphrase = false;
      }

      if (savedHost && onConnectHost) {
        const session = await onConnectHost(savedHost);
        if (session?.status === 'error' && !session.pendingHostKeyChallenge) {
          formError = `连接失败：${session.errorMessage || '无法建立 SSH 会话'}`;
          return;
        }
      }

      closeModal();
    } catch (err) {
      formError = err instanceof Error ? err.message : String(err);
    } finally {
      isSubmitting = false;
    }
  }

  async function handleDelete(hostId: string, hostName: string, event: MouseEvent) {
    event.stopPropagation();
    if (confirm(`确定要删除主机「${hostName}」吗？`)) {
      if (onDeleteHost) {
        await onDeleteHost(hostId);
      }
    }
  }

  function handleFavoriteClick(hostId: string, event: MouseEvent) {
    event.stopPropagation();
    onToggleFavorite?.(hostId);
  }
</script>

<div class="connection-manager">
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
        title="新建主机连接"
        aria-label="新建主机连接"
        onclick={openCreateModal}
        data-testid="btn-add-host"
      >
        <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2">
          <line x1="12" y1="5" x2="12" y2="19" />
          <line x1="5" y1="12" x2="19" y2="12" />
        </svg>
      </button>
    </div>
  </div>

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
    {#if isLoadingHosts}
      <div class="empty-state" data-testid="hosts-loading">
        <p class="empty-title">正在读取主机列表…</p>
        <p class="empty-desc">从本机凭据与配置存储加载已保存的主机。</p>
      </div>
    {:else if filteredHosts.length === 0}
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
        <button class="btn-create-empty" onclick={openCreateModal}>+ 新建连接</button>
      </div>
    {:else}
      {#each groups() as group}
        {@const groupHosts = hostsByGroup(group)}
        {#if groupHosts.length > 0}
          <div class="host-group">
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

            <!-- Rename and delete act on the persisted group entity, not on a
                 frontend list. Only real groups can be changed; the implicit
                 ungrouped bucket is not one. -->
            {#if hostGroups.some((g) => g.name === group)}
              <div class="group-actions">
                <button
                  class="group-action"
                  title="重命名分组"
                  aria-label={`重命名分组 ${group}`}
                  onclick={() => renameGroup(group)}
                  data-testid={`btn-rename-group-${group}`}
                >✎</button>
                <button
                  class="group-action danger"
                  title="删除分组"
                  aria-label={`删除分组 ${group}`}
                  onclick={() => deleteGroup(group)}
                  data-testid={`btn-delete-group-${group}`}
                >✕</button>
              </div>
            {/if}

            {#if expandedGroups[group] !== false}
              <div class="host-list">
                {#each groupHosts as host (host.id)}
                  <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
                  <div
                    class="host-item"
                    class:selected={selectedHostId === host.id}
                    onclick={() => onSelectHost?.(host)}
                    data-testid={`host-item-${host.id}`}
                  >
                    <span
                      class="status-indicator"
                      class:status-online={host.status === 'online'}
                      title={host.status === 'online' ? '连接就绪' : '未连接'}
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
          </div>
        {/if}
      {/each}
    {/if}
  </div>

  <div class="connection-config-card">
    <div class="card-icon">
      <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2">
        <rect x="2" y="2" width="20" height="8" rx="2" ry="2" />
        <rect x="2" y="14" width="20" height="8" rx="2" ry="2" />
        <line x1="6" y1="6" x2="6.01" y2="6" />
        <line x1="6" y1="18" x2="6.01" y2="18" />
      </svg>
    </div>
    <div class="card-info">
      <span class="card-title">主机与安全边界</span>
      <span class="card-sub">本地认证 · 策略隔离 · 无明文密钥</span>
      <button class="card-link" onclick={openCreateModal}>+ 新建连接配置</button>
    </div>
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
      class="modal-box"
      role="dialog"
      aria-modal="true"
      aria-labelledby="modal-title"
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
        {#if formError}
          <div class="form-error" role="alert">{formError}</div>
        {/if}

        <div class="form-row">
          <label for="f-name">名称 *</label>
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
          <div class="form-row">
            <label for="f-host">主机地址 (IP / 域名) *</label>
            <input
              id="f-host"
              type="text"
              bind:value={formHost}
              placeholder="例如: 10.0.1.12"
              required
              data-testid="input-host-address"
            />
          </div>

          <div class="form-row">
            <label for="f-port">端口 *</label>
            <input
              id="f-port"
              type="number"
              bind:value={formPort}
              min="0"
              max="65535"
              required
              data-testid="input-host-port"
            />
          </div>
        </div>

        <div class="form-grid-2">
          <div class="form-row">
            <label for="f-proto">连接协议</label>
            <!--
              Only implemented protocols are offered.

              Listing RDP/Serial/TIL as disabled entries still fills the form with
              options the user can never pick, which invites the question of why they
              are there at all. They are hidden instead — except when an existing
              record already uses one, in which case the option is rendered so that
              record stays editable and visibly flagged rather than silently
              rewritten to SSH.
            -->
            <select id="f-proto" bind:value={formProtocol} data-testid="select-host-protocol">
              <option value="SSH">SSH</option>
              {#if formProtocol === 'RDP'}
                <option value="RDP">RDP（尚未接入，仅用于保留此现有配置）</option>
              {/if}
              {#if formProtocol === 'Serial'}
                <option value="Serial">Serial（尚未接入，仅用于保留此现有配置）</option>
              {/if}
              {#if formProtocol === 'TIL'}
                <option value="TIL">TIL 本地终端（尚未接入，仅用于保留此现有配置）</option>
              {/if}
            </select>
          </div>

          <div class="form-row">
            <label for="f-group">分组</label>
            <div class="group-control">
              <select id="f-group" bind:value={formGroup} data-testid="select-host-group">
                {#each groups() as group}
                  <option value={group}>{group}</option>
                {/each}
              </select>
              <button type="button" class="btn-create-group" onclick={openGroupCreator} data-testid="btn-create-group">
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
                    }
                  }}
                />
                <button type="button" class="btn-confirm-group" onclick={createGroup} data-testid="btn-confirm-group">创建</button>
                <button type="button" class="btn-cancel-group" onclick={closeGroupCreator}>取消</button>
              </div>
              {#if groupError}<div class="group-error" role="alert">{groupError}</div>{/if}
            {/if}
          </div>
        </div>

        <div class="form-grid-2">
          <div class="form-row">
            <label for="f-user">用户名</label>
            <input id="f-user" type="text" bind:value={formUsername} placeholder="ops" autocomplete="username" />
          </div>

          <div class="form-row">
            <label for="f-auth">认证方式</label>
            <select id="f-auth" bind:value={formAuthMethod}>
              <option value="key_file">私钥文件 (推荐)</option>
              <option value="password">密码认证</option>
              <option value="agent">SSH Agent</option>
            </select>
          </div>
        </div>

        <div class="form-row">
          <label for="f-notes">备注说明</label>
          <input id="f-notes" type="text" bind:value={formNotes} placeholder="用途或说明 (可选)" />
        </div>

        <div class="form-row checkbox-row">
          <label class="checkbox-label">
            <input type="checkbox" bind:checked={formIsDemo} data-testid="checkbox-is-demo" />
            <span class="checkbox-text">演示模拟模式 (Demo 隔离环境，不发起真实网络连接)</span>
          </label>
        </div>

        {#if formProtocol === 'SSH' && !formIsDemo}
          <div class="credential-section">
            <div class="section-title">
              <span>系统钥匙串凭据 (OS Keyring)</span>
              <span class="vault-secure-pill">已受保护</span>
            </div>

            {#if isLoadingCreds}
              <div class="loading-creds">正在读取安全钥匙串状态...</div>
            {:else}
              {#if formAuthMethod === 'password'}
                <div class="form-row">
                  <div class="cred-status-row">
                    <label for="f-password">主机登录密码</label>
                    <span class="cred-tag" class:active={credentialStatus?.hasPassword}>
                      {credentialStatus?.hasPassword ? '已配置安全密码' : '未配置'}
                    </span>
                    {#if credentialStatus?.hasPassword && !formClearPassword}
                      <button
                        type="button"
                        class="btn-text-danger"
                        onclick={() => { formClearPassword = true; formPassword = ''; }}
                      >
                        清除密码
                      </button>
                    {/if}
                    {#if formClearPassword}
                      <span class="clearing-badge">将在保存时清除</span>
                    {/if}
                  </div>
                  <input
                    id="f-password"
                    type="password"
                    bind:value={formPassword}
                    placeholder={credentialStatus?.hasPassword ? '留空保留现有密码，输入以替换' : '输入主机密码'}
                    autocomplete="new-password"
                    data-testid="input-host-password"
                  />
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

                <div class="form-row">
                  <div class="cred-status-row">
                    <label for="f-privkey">私钥内容 (可选，安全存入系统钥匙串)</label>
                    <span class="cred-tag" class:active={credentialStatus?.hasPrivateKey}>
                      {credentialStatus?.hasPrivateKey ? '钥匙串已存私钥' : '未存私钥'}
                    </span>
                    {#if credentialStatus?.hasPrivateKey && !formClearPrivateKey}
                      <button
                        type="button"
                        class="btn-text-danger"
                        onclick={() => { formClearPrivateKey = true; formPrivateKey = ''; }}
                      >
                        清除钥匙串私钥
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
                    <label for="f-passphrase">私钥解密密码短语 (可选)</label>
                    <span class="cred-tag" class:active={credentialStatus?.hasPassphrase}>
                      {credentialStatus?.hasPassphrase ? '已配置短语' : '未配置'}
                    </span>
                    {#if credentialStatus?.hasPassphrase && !formClearPassphrase}
                      <button
                        type="button"
                        class="btn-text-danger"
                        onclick={() => { formClearPassphrase = true; formPassphrase = ''; }}
                      >
                        清除短语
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
                    placeholder={credentialStatus?.hasPassphrase ? '留空保留现有短语，输入以替换' : '若私钥有密码保护请输入'}
                    autocomplete="new-password"
                    data-testid="input-host-passphrase"
                  />
                </div>
              {:else}
                <div class="agent-tip">
                  SSH Agent 模式将直接使用本地系统 SSH 代理守护进程 (例如 ssh-agent / pageant)。
                </div>
              {/if}
            {/if}
          </div>
        {/if}

        <div class="modal-actions">
          <button type="button" class="btn-cancel" onclick={closeModal}>取消</button>
          <button
            type="submit"
            class="btn-save"
            disabled={isSubmitting}
            data-testid="btn-connect-host"
          >
            {isSubmitting ? '正在连接...' : '连接'}
          </button>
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
    background: var(--status-green);
    flex-shrink: 0;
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
    margin: 8px;
    padding: 8px;
    background: var(--bg-panel);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    display: flex;
    gap: 8px;
  }

  .card-icon {
    color: var(--text-muted);
    margin-top: 2px;
  }

  .card-info {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .card-title {
    font-size: 11px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .card-sub {
    font-size: 10px;
    color: var(--text-muted);
  }

  .card-link {
    font-size: 10px;
    color: var(--accent-teal);
    text-align: left;
    margin-top: 2px;
    padding: 0;
  }

  .card-link:hover {
    text-decoration: underline;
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
    width: 440px;
    max-width: 95vw;
    background: var(--bg-surface);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-lg);
    box-shadow: 0 20px 40px rgba(0, 0, 0, 0.6);
    overflow: hidden;
  }

  .modal-header {
    height: 42px;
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

  label {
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

  .modal-actions {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    margin-top: 6px;
  }

  .btn-cancel {
    padding: 5px 12px;
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-sm);
    color: var(--text-secondary);
    font-size: 11px;
  }

  .btn-save {
    padding: 5px 16px;
    background: var(--accent-teal);
    color: #000;
    font-weight: 600;
    border: none;
    border-radius: var(--radius-sm);
    font-size: 11px;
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

  @media (max-width: 1200px) {
    .connection-manager { width: 190px; }
  }
</style>
