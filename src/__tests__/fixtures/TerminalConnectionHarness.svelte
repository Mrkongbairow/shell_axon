<script lang="ts">
  import TerminalPanel from '../../components/TerminalPanel.svelte';
  import type { HostItem, SessionInfo } from '../../types/workspace';

  let activeHost = $state<HostItem | null>(null);
  let activeSession = $state<SessionInfo | null>(null);

  export function connect(host: HostItem, session: SessionInfo) {
    activeHost = host;
    activeSession = session;
  }
</script>

<TerminalPanel {activeHost} {activeSession} />
