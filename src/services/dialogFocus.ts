// The file editor can stay mounted beneath a command palette or a save review.
// Only the top dialog should redirect focus, including late terminal autofocus.
const layers = new WeakMap<Document, Array<() => void>>();

export function dialogFocus(panel: HTMLElement) {
  const doc = panel.ownerDocument;
  const stack = layers.get(doc) ?? [];
  layers.set(doc, stack);
  let last = panel;

  function restore() {
    if (stack.at(-1) !== restore || !panel.isConnected || panel.contains(doc.activeElement)) return;
    const target = panel.contains(last) && !last.matches(':disabled') ? last : panel;
    target.focus({ preventScroll: true });
  }

  function onFocus(event: FocusEvent) {
    if (stack.at(-1) !== restore) return;
    if (event.target instanceof HTMLElement && panel.contains(event.target)) last = event.target;
    else restore();
  }

  function onKey(event: KeyboardEvent) {
    if (stack.at(-1) !== restore || event.defaultPrevented || event.isComposing || event.keyCode === 229) return;
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
      // Do not send the user's next keystrokes to the obscured AI prompt.
      event.preventDefault();
      return;
    }
    if (event.key !== 'Tab' || event.ctrlKey || event.metaKey || event.altKey) return;
    const stops = Array.from(panel.querySelectorAll<HTMLElement>(
      'button:enabled, input:enabled, textarea:enabled, select:enabled, summary, [tabindex="0"]',
    )).filter(el => el.tabIndex >= 0 && !el.closest('[hidden], [inert]'));
    const first = stops[0] ?? panel;
    const lastStop = stops.at(-1) ?? panel;
    if (doc.activeElement === panel || doc.activeElement === (event.shiftKey ? first : lastStop)) {
      event.preventDefault();
      (event.shiftKey ? lastStop : first).focus();
    }
  }

  stack.push(restore);
  doc.addEventListener('focusin', onFocus);
  panel.addEventListener('keydown', onKey);
  restore();
  return {
    destroy() {
      doc.removeEventListener('focusin', onFocus);
      panel.removeEventListener('keydown', onKey);
      stack.splice(stack.indexOf(restore), 1);
      stack.at(-1)?.();
    },
  };
}
