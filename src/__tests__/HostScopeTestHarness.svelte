<script lang="ts">
  import AiAssistantPanel from '../components/AiAssistantPanel.svelte';
  import type { HostItem, SessionInfo } from '../types/workspace';

  let activeHost = $state<HostItem | null>(null);
  let activeSession = $state<SessionInfo | null>(null);

  export function setHost(h: HostItem | null) {
    activeHost = h;
  }

  export function setSession(s: SessionInfo | null) {
    activeSession = s;
  }

  export function getHost() {
    return activeHost;
  }
</script>

<AiAssistantPanel {activeHost} {activeSession} />
