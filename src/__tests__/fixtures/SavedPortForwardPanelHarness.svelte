<script lang="ts">
  import SavedPortForwardPanel from '../../components/SavedPortForwardPanel.svelte';
  import SftpPanel from '../../components/SftpPanel.svelte';
  import type { SessionStatus } from '../../types/workspace';

  interface Props {
    activeHostId?: string;
    activeHostName?: string;
    activeSessionId?: string;
    activeSessionStatus?: SessionStatus;
    activeSessionGeneration?: number;
    mountSftpPanel?: boolean;
    onConfirmedSavedIds?: (ids: string[]) => void;
    onMutationSettled?: () => void;
  }

  let {
    activeHostId,
    activeHostName,
    activeSessionId,
    activeSessionStatus,
    activeSessionGeneration,
    mountSftpPanel = false,
    onConfirmedSavedIds,
    onMutationSettled,
  }: Props = $props();

  let overrideHostId = $state<string | undefined | null>(null);
  let overrideHostName = $state<string | undefined | null>(null);
  let overrideSessionId = $state<string | undefined | null>(null);
  let overrideSessionStatus = $state<SessionStatus | undefined | null>(null);
  let overrideSessionGeneration = $state<number | undefined | null>(null);

  let currentHostId = $derived(overrideHostId !== null ? overrideHostId : activeHostId);
  let currentHostName = $derived(overrideHostName !== null ? overrideHostName : activeHostName);
  let currentSessionId = $derived(overrideSessionId !== null ? overrideSessionId : activeSessionId);
  let currentSessionStatus = $derived(overrideSessionStatus !== null ? overrideSessionStatus : activeSessionStatus);
  let currentSessionGeneration = $derived(overrideSessionGeneration !== null ? overrideSessionGeneration : activeSessionGeneration);

  export function updateSession(
    hostId: string | undefined,
    hostName: string | undefined,
    sessionId: string | undefined,
    status: SessionStatus | undefined,
    generation: number | undefined
  ) {
    overrideHostId = hostId;
    overrideHostName = hostName;
    overrideSessionId = sessionId;
    overrideSessionStatus = status;
    overrideSessionGeneration = generation;
  }

  export function setSessionStatus(status: SessionStatus | undefined) {
    overrideSessionStatus = status;
  }

  export function setSessionGeneration(generation: number | undefined) {
    overrideSessionGeneration = generation;
  }
</script>

{#if mountSftpPanel}
  <SftpPanel
    files={[]}
    transfers={[]}
    activeToolTab="ports"
    activeHostId={currentHostId}
    activeHostName={currentHostName}
    activeSessionId={currentSessionId}
    activeSessionStatus={currentSessionStatus}
    activeSessionGeneration={currentSessionGeneration}
  />
{:else}
  <SavedPortForwardPanel
    activeHostId={currentHostId}
    activeHostName={currentHostName}
    activeSessionId={currentSessionId}
    activeSessionStatus={currentSessionStatus}
    activeSessionGeneration={currentSessionGeneration}
    {onConfirmedSavedIds}
    {onMutationSettled}
  />
{/if}
