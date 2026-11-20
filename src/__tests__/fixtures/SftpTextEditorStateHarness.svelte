<script lang="ts">
  import SftpTextEditor from '../../components/SftpTextEditor.svelte';
  import type { ComponentProps } from 'svelte';
  let { callbacks }: { callbacks: Pick<ComponentProps<typeof SftpTextEditor>, 'onClose' | 'onSaved' | 'onReleaseError' | 'onReview'> } = $props();
  let ownerActive = $state(true);
  let generation = $state(3);
  let sessionId = $state('sess-alpha');
  export function setOwner(active: boolean, nextGeneration = generation, nextSession = sessionId) {
    ownerActive = active; generation = nextGeneration; sessionId = nextSession;
  }
</script>
<SftpTextEditor hostId="host-alpha" hostLabel="原主机" {sessionId} path="/host-alpha/path/file.txt"
  {ownerActive} currentGeneration={generation} {...callbacks} />
