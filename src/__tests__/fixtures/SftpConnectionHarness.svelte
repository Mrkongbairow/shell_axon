<script lang="ts">
  import SftpPanel from '../../components/SftpPanel.svelte';
  import type { SessionStatus } from '../../types/workspace';

  let sessionStatus = $state<SessionStatus>('error');

  export function setSessionStatus(nextStatus: SessionStatus) {
    sessionStatus = nextStatus;
  }
</script>

<SftpPanel
  files={[]}
  transfers={[]}
  activeHostId="host-real"
  activeSessionId="sess-demo-01"
  activeSessionStatus={sessionStatus}
/>
