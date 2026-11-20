<script lang="ts">
  import SftpPanel from '../../components/SftpPanel.svelte';
  import type { SessionStatus } from '../../types/workspace';

  interface Props {
    activeHostId?: string;
    activeSessionId?: string;
    activeSessionStatus?: SessionStatus;
  }

  let {
    activeHostId,
    activeSessionId,
    activeSessionStatus,
  }: Props = $props();

  let overrideHostId = $state<string | undefined | null>(null);
  let overrideSessionId = $state<string | undefined | null>(null);
  let overrideSessionStatus = $state<SessionStatus | undefined | null>(null);

  let currentHostId = $derived(overrideHostId !== null ? overrideHostId : activeHostId);
  let currentSessionId = $derived(overrideSessionId !== null ? overrideSessionId : activeSessionId);
  let currentSessionStatus = $derived(overrideSessionStatus !== null ? overrideSessionStatus : activeSessionStatus);

  export function updateSession(
    hostId: string | undefined,
    sessionId: string | undefined,
    status: SessionStatus | undefined
  ) {
    overrideHostId = hostId;
    overrideSessionId = sessionId;
    overrideSessionStatus = status;
  }

  export function setSessionStatus(status: SessionStatus | undefined) {
    overrideSessionStatus = status;
  }
</script>

<SftpPanel
  files={[]}
  transfers={[]}
  activeHostId={currentHostId}
  activeSessionId={currentSessionId}
  activeSessionStatus={currentSessionStatus}
/>
