<script lang="ts">
  import HostTabBar from '../../components/HostTabBar.svelte';
  import type { HostItem, SessionInfo, HostLifecycleSummary } from '../../types/workspace';

  let activeHost = $state<HostItem | null>(null);
  let openHosts = $state<HostItem[]>([]);
  let sessions = $state<Record<string, SessionInfo>>({});
  let lifecycles = $state<Record<string, HostLifecycleSummary>>({});
  let pendingHosts = $state<Record<string, 'connecting' | 'closing'>>({});
  let onSelectTabCallback = $state<((hostId: string) => void) | undefined>(undefined);
  let onCloseTabCallback = $state<((hostId: string) => void) | undefined>(undefined);
  let onReconnectCallback = $state<((hostId: string) => void) | undefined>(undefined);

  export function setActiveHost(host: HostItem | null) {
    activeHost = host;
  }

  export function setOpenHosts(hosts: HostItem[]) {
    openHosts = hosts;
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

  export function setReconnectHandler(fn: (hostId: string) => void) {
    onReconnectCallback = fn;
  }

  export function setSelectTabHandler(fn: (hostId: string) => void) {
    onSelectTabCallback = fn;
  }

  export function setCloseTabHandler(fn: (hostId: string) => void) {
    onCloseTabCallback = fn;
  }
</script>

<HostTabBar
  {activeHost}
  {openHosts}
  {sessions}
  {lifecycles}
  {pendingHosts}
  onSelectTab={onSelectTabCallback}
  onCloseTab={onCloseTabCallback}
  onReconnectTab={onReconnectCallback}
/>
