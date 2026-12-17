<script lang="ts">
  import SftpPanel from '../../components/SftpPanel.svelte';
  import type { HostProtocol, SessionStatus } from '../../types/workspace';

  interface Props {
    onPathConfirmed?: (path: string, hostId?: string) => void;
    onReviewCommand?: (op: {
      hostId: string;
      sessionId?: string;
      command: string;
      summary: string;
      risk: string;
      capability?: string;
      proposalId?: string;
      digest?: string;
      onSuccess?: () => void;
    }) => void;
    activeHostId?: string;
    activeSessionId?: string;
    activeSessionStatus?: SessionStatus;
    restoredPath?: string;
  }

  let {
    onPathConfirmed,
    onReviewCommand,
    activeHostId = 'host-alpha',
    activeSessionId = 'sess-alpha',
    activeSessionStatus = 'connected',
    restoredPath = '/host-alpha/path',
  }: Props = $props();

  let overrideHostId = $state<string | null>(null);
  let overrideSessionId = $state<string | null>(null);
  let overrideSessionStatus = $state<SessionStatus | null>(null);
  let generation = $state<number | undefined>(undefined);
  let overrideRestoredPath = $state<string | null | undefined>(undefined);
  let protocol = $state<HostProtocol>('SSH');

  let currentHostId = $derived(overrideHostId ?? activeHostId);
  let currentSessionId = $derived(overrideSessionId ?? activeSessionId);
  let currentSessionStatus = $derived(overrideSessionStatus ?? activeSessionStatus);
  let currentRestoredPath = $derived(overrideRestoredPath !== undefined ? (overrideRestoredPath ?? undefined) : restoredPath);

  export function updateSession(
    hostId: string,
    sessionId: string,
    status: SessionStatus,
    path?: string,
    nextProtocol: HostProtocol = 'SSH'
  ) {
    protocol = nextProtocol;
    overrideHostId = hostId;
    overrideSessionId = sessionId;
    overrideSessionStatus = status;
    overrideRestoredPath = path ?? null;
  }

  export function setSessionStatus(status: SessionStatus) {
    overrideSessionStatus = status;
  }

  export function setGeneration(next: number) {
    generation = next;
  }
</script>

<SftpPanel
  files={[]}
  transfers={[]}
  activeHostId={currentHostId}
  activeHostProtocol={protocol}
  activeSessionId={currentSessionId}
  activeSessionStatus={currentSessionStatus}
  activeSessionGeneration={generation}
  restoredPath={currentRestoredPath}
  {onPathConfirmed}
  {onReviewCommand}
/>
