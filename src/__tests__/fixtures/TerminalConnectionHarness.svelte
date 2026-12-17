<script lang="ts">
  import TerminalPanel from '../../components/TerminalPanel.svelte';
  import type { HostItem, SessionInfo, HostLifecycleSummary } from '../../types/workspace';
  import type { TerminalPreferences } from '../../services/terminalPreferences';

  let activeHost = $state<HostItem | null>(null);
  let activeSession = $state<SessionInfo | null>(null);
  let workspaceSessions = $state<Record<string, SessionInfo> | undefined>(undefined);
  let activeLifecycle = $state<HostLifecycleSummary | null>(null);
  let pendingConnect = $state(false);
  let onReconnectCallback = $state<(() => void) | undefined>(undefined);
  let terminalPreferences = $state<TerminalPreferences | undefined>(undefined);
  let panelRef = $state<any>(null);

  export function connect(host: HostItem, session: SessionInfo) {
    activeHost = host;
    activeSession = session;
  }

  export function setHost(host: HostItem | null) {
    activeHost = host;
  }

  export function setSession(session: SessionInfo | null) {
    activeSession = session;
  }

  export function setWorkspaceSessions(sessions: Record<string, SessionInfo>) {
    workspaceSessions = sessions;
  }

  export function setPendingConnect(pending: boolean) {
    pendingConnect = pending;
  }

  export function setLifecycle(lifecycle: HostLifecycleSummary | null) {
    activeLifecycle = lifecycle;
  }

  export function setReconnectHandler(fn: () => void) {
    onReconnectCallback = fn;
  }

  export function setTerminalPreferences(prefs: TerminalPreferences | undefined) {
    terminalPreferences = prefs;
  }

  export function prefillCommand(cmd: string) {
    panelRef?.prefillCommand(cmd);
  }

  export function getPanelRef() {
    return panelRef;
  }
</script>

<TerminalPanel
  bind:this={panelRef}
  {activeHost}
  {activeSession}
  {workspaceSessions}
  {activeLifecycle}
  {pendingConnect}
  onReconnect={onReconnectCallback}
  {terminalPreferences}
/>
