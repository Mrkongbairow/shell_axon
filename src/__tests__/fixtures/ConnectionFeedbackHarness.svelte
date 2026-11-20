<script lang="ts">
  import ConnectionManager from '../../components/ConnectionManager.svelte';
  import HostTabBar from '../../components/HostTabBar.svelte';
  import type { HostItem, SessionInfo, HostLifecycleSummary, HostRecencyEntry } from '../../types/workspace';

  let hosts = $state<HostItem[]>([]);
  let openHosts = $state<HostItem[]>([]);
  let activeHost = $state<HostItem | null>(null);
  let selectedHostId = $state<string | undefined>(undefined);
  let sessions = $state<Record<string, SessionInfo>>({});
  let lifecycles = $state<Record<string, HostLifecycleSummary>>({});
  let pendingHosts = $state<Record<string, 'connecting' | 'closing'>>({});
  let recentEntries = $state<HostRecencyEntry[]>([]);
  let isLoadingHosts = $state(false);
  let isLoadingRecent = $state(false);
  let recentLoadError = $state<string | null>(null);

  export function setHosts(h: HostItem[]) {
    hosts = h;
  }
  export function setOpenHosts(h: HostItem[]) {
    openHosts = h;
  }
  export function setActiveHost(h: HostItem | null) {
    activeHost = h;
  }
  export function setSelectedHostId(id: string | undefined) {
    selectedHostId = id;
  }
  export function setSessions(s: Record<string, SessionInfo>) {
    sessions = s;
  }
  export function setLifecycles(l: Record<string, HostLifecycleSummary>) {
    lifecycles = l;
  }
  export function setPendingHosts(p: Record<string, 'connecting' | 'closing'>) {
    pendingHosts = p;
  }
  export function setRecentEntries(r: HostRecencyEntry[]) {
    recentEntries = r;
  }
</script>

{#if openHosts.length > 0}
  <HostTabBar
    {activeHost}
    {openHosts}
    {sessions}
    {lifecycles}
    {pendingHosts}
  />
{/if}

<ConnectionManager
  {hosts}
  {selectedHostId}
  {sessions}
  {lifecycles}
  {pendingHosts}
  {recentEntries}
  {isLoadingHosts}
  {isLoadingRecent}
  {recentLoadError}
/>
