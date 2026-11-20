<script lang="ts">
  import SftpPanel from '../../components/SftpPanel.svelte';
  import type { SessionStatus } from '../../types/workspace';

  interface Props {
    activeHostId?: string;
    activeSessionId?: string;
    activeSessionStatus?: SessionStatus;
    onPrefillCommand?: (command: string) => void;
    onReviewCommand?: (detail: any) => void;
  }

  let {
    activeHostId,
    activeSessionId,
    activeSessionStatus,
    onPrefillCommand,
    onReviewCommand,
  }: Props = $props();

  const NOT_SET = Symbol('NOT_SET');
  let overrideHostId = $state<string | undefined | typeof NOT_SET>(NOT_SET);
  let overrideSessionId = $state<string | undefined | typeof NOT_SET>(NOT_SET);
  let overrideSessionStatus = $state<SessionStatus | undefined | typeof NOT_SET>(NOT_SET);

  let currentHostId = $derived(overrideHostId !== NOT_SET ? overrideHostId : activeHostId);
  let currentSessionId = $derived(overrideSessionId !== NOT_SET ? overrideSessionId : activeSessionId);
  let currentSessionStatus = $derived(overrideSessionStatus !== NOT_SET ? overrideSessionStatus : activeSessionStatus);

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
  {onPrefillCommand}
  {onReviewCommand}
/>
