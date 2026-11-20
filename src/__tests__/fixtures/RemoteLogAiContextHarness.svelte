<script lang="ts">
  import RemoteLogPanel from '../../components/RemoteLogPanel.svelte';
  import AiAssistantPanel from '../../components/AiAssistantPanel.svelte';
  import type { HostItem, SessionInfo, RemoteLogContextAttachment } from '../../types/workspace';

  interface Props {
    initialHost?: HostItem | null;
    initialSession?: SessionInfo | null;
  }

  let { initialHost = null, initialSession = null }: Props = $props();

  let overrideHost = $state<HostItem | null | undefined>(undefined);
  let overrideSession = $state<SessionInfo | null | undefined>(undefined);

  let activeHost = $derived(overrideHost !== undefined ? overrideHost : initialHost);
  let activeSession = $derived(overrideSession !== undefined ? overrideSession : initialSession);
  let aiPanelRef: any = $state(null);

  export function setHost(h: HostItem | null) {
    overrideHost = h;
  }

  export function setSession(s: SessionInfo | null) {
    overrideSession = s;
  }

  export function getAiPanel() {
    return aiPanelRef;
  }

  function handleStageLogContext(attachment: RemoteLogContextAttachment) {
    aiPanelRef?.stageLogContext(attachment);
  }
</script>

<div class="harness-layout">
  <RemoteLogPanel
    {activeHost}
    {activeSession}
    onStageLogContext={handleStageLogContext}
  />
  <AiAssistantPanel
    bind:this={aiPanelRef}
    {activeHost}
    {activeSession}
  />
</div>
