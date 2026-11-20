<script lang="ts">
  import ConnectionManager from '../../components/ConnectionManager.svelte';
  import type { HostItem, SessionInfo, RuntimeProfileStatus } from '../../types/workspace';

  interface Props {
    hosts?: HostItem[];
    sshAgentSupported?: boolean;
    isIsolatedTrial?: boolean;
    memoryOnlyCredentials?: boolean;
    profileLoadError?: string | null;
    isLoadingRuntimeProfile?: boolean;
    onSaveHost?: (host: Partial<HostItem> & { name: string; host: string }) => Promise<HostItem | void> | void;
    onConnectHost?: (host: HostItem) => Promise<SessionInfo | void> | void;
    onRetryRuntimeProfile?: () => Promise<void | RuntimeProfileStatus | null> | void;
  }

  let {
    hosts = $bindable([]),
    sshAgentSupported = $bindable(false),
    isIsolatedTrial = $bindable(false),
    memoryOnlyCredentials = $bindable(false),
    profileLoadError = $bindable(null),
    isLoadingRuntimeProfile = $bindable(false),
    onSaveHost = undefined,
    onConnectHost = undefined,
    onRetryRuntimeProfile = undefined,
  }: Props = $props();

  export function setSshAgentSupported(val: boolean) {
    sshAgentSupported = val;
  }

  export function setIsIsolatedTrial(val: boolean) {
    isIsolatedTrial = val;
  }

  export function setMemoryOnlyCredentials(val: boolean) {
    memoryOnlyCredentials = val;
  }

  export function setProfileLoadError(val: string | null) {
    profileLoadError = val;
  }

  export function setIsLoadingRuntimeProfile(val: boolean) {
    isLoadingRuntimeProfile = val;
  }

  export function setHosts(val: HostItem[]) {
    hosts = val;
  }

  export function setOnRetryRuntimeProfile(val: (() => Promise<void | RuntimeProfileStatus | null> | void) | undefined) {
    onRetryRuntimeProfile = val;
  }
</script>

<ConnectionManager
  {hosts}
  {sshAgentSupported}
  {isIsolatedTrial}
  {memoryOnlyCredentials}
  {profileLoadError}
  {isLoadingRuntimeProfile}
  {onSaveHost}
  {onConnectHost}
  {onRetryRuntimeProfile}
/>
