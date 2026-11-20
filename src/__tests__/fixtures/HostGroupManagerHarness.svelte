<script lang="ts">
  import ConnectionManager from '../../components/ConnectionManager.svelte';
  import type { HostItem, SessionInfo } from '../../types/workspace';

  interface Props {
    hosts?: HostItem[];
    isLoadingHosts?: boolean;
    selectedHostId?: string;
    onSelectHost?: (host: HostItem) => void;
    onSaveHost?: (host: Partial<HostItem> & { name: string; host: string }) => Promise<HostItem | void> | void;
    onConnectHost?: (host: HostItem) => Promise<SessionInfo | void> | void;
    onDeleteHost?: (hostId: string) => Promise<void> | void;
    onToggleFavorite?: (hostId: string) => Promise<void> | void;
    onGroupsChanged?: () => Promise<void> | void;
    onCollapse?: () => void;
  }

  let {
    hosts = [],
    isLoadingHosts = false,
    selectedHostId = '',
    onSelectHost,
    onSaveHost,
    onConnectHost,
    onDeleteHost,
    onToggleFavorite,
    onGroupsChanged,
    onCollapse,
  }: Props = $props();

  let overrideHosts = $state<HostItem[] | null>(null);
  let overrideIsLoadingHosts = $state<boolean | null>(null);
  let overrideSelectedHostId = $state<string | null>(null);

  let currentHosts = $derived(overrideHosts ?? hosts);
  let currentIsLoadingHosts = $derived(overrideIsLoadingHosts ?? isLoadingHosts);
  let currentSelectedHostId = $derived(overrideSelectedHostId ?? selectedHostId);

  export function setHosts(newHosts: HostItem[]) {
    overrideHosts = newHosts;
  }

  export function setIsLoadingHosts(loading: boolean) {
    overrideIsLoadingHosts = loading;
  }

  export function setSelectedHostId(id: string) {
    overrideSelectedHostId = id;
  }
</script>

<ConnectionManager
  hosts={currentHosts}
  isLoadingHosts={currentIsLoadingHosts}
  selectedHostId={currentSelectedHostId}
  {onSelectHost}
  {onSaveHost}
  {onConnectHost}
  {onDeleteHost}
  {onToggleFavorite}
  {onGroupsChanged}
  {onCollapse}
/>
