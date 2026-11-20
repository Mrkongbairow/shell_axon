<script lang="ts">
  import SettingsModal from '../../components/SettingsModal.svelte';

  let isOpen = $state(true);
  let isIsolatedTrial = $state(false);
  let memoryOnlyCredentials = $state(false);
  let isLoadingRuntimeProfile = $state(false);
  let profileLoadError = $state<string | null>(null);
  let closeCount = $state(0);

  export function setIsOpen(val: boolean) {
    isOpen = val;
  }

  export function getIsOpen() {
    return isOpen;
  }

  export function getCloseCount() {
    return closeCount;
  }

  export function setIsIsolatedTrial(val: boolean) {
    isIsolatedTrial = val;
  }

  export function setMemoryOnlyCredentials(val: boolean) {
    memoryOnlyCredentials = val;
  }

  export function setIsLoadingRuntimeProfile(val: boolean) {
    isLoadingRuntimeProfile = val;
  }

  export function setProfileLoadError(val: string | null) {
    profileLoadError = val;
  }
</script>

<SettingsModal
  {isOpen}
  {isIsolatedTrial}
  {memoryOnlyCredentials}
  {isLoadingRuntimeProfile}
  {profileLoadError}
  onClose={() => {
    isOpen = false;
    closeCount += 1;
  }}
/>
