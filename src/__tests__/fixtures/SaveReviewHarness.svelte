<script lang="ts">
  import OperationReviewDialog from '../../components/OperationReviewDialog.svelte';
  import type { ComponentProps } from 'svelte';
  type Operation = ComponentProps<typeof OperationReviewDialog>['operation'] & { onDismiss?: () => void };
  let { initialOperation }: { initialOperation: Operation } = $props();
  let override = $state<{ operation: Operation | null; open: boolean } | null>(null);
  const operation = $derived(override ? override.operation : initialOperation);
  const open = $derived(override ? override.open : true);
  export function showReview(next: Operation) { override = { operation: next, open: true }; }
  function close() { const dismissed = operation?.onDismiss; override = { operation: null, open: false }; dismissed?.(); }
</script>
<OperationReviewDialog isOpen={open} {operation} onClose={close} />
