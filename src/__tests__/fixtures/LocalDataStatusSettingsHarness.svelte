<script lang="ts">
  import SettingsModal from '../../components/SettingsModal.svelte';

  let isOpen = $state(true);
  let isIsolatedTrial = $state(false);

  export function setIsOpen(val: boolean) {
    isOpen = val;
  }

  export function getIsOpen() {
    return isOpen;
  }

  export function setIsIsolatedTrial(val: boolean) {
    isIsolatedTrial = val;
  }
</script>

<SettingsModal
  {isOpen}
  {isIsolatedTrial}
  onClose={() => {
    isOpen = false;
  }}
/>
