/**
 * Cross-instance input ownership for RDP desktops.
 *
 * A viewer can be destroyed and rebuilt (switch to SSH and back) while the
 * remote desktop keeps its pressed-key state. Input owners therefore live in
 * this module rather than in one component instance:
 *
 * - `activeOwners` lets a rebuilt viewer find the state of the viewer it
 *   replaced, so keys that are still held are re-pressed instead of being left
 *   stuck after a suppressed release.
 * - `sendChains` serialises native batches per desktop. A late release from an
 *   old viewer can then never overtake a press sent by its replacement.
 */

import type { RdpInputEvent } from '../types/workspace';
import { sendRdpInput } from './tauriClient';

export type PressedRdpInput = Extract<RdpInputEvent, { kind: 'key' | 'pointerButton' }>;

export interface RdpInputOwner {
  sessionId: string;
  generation: number;
  pending: RdpInputEvent[];
  held: Map<string, PressedRdpInput>;
  dispatched: Map<string, PressedRdpInput>;
  animationFrame: number;
  sending: Promise<boolean> | null;
  /** Set when the owning viewer leaves; queued batches must not be sent. */
  retired: boolean;
}

/** Native rejects batches larger than this. */
export const RDP_INPUT_BATCH_SIZE = 64;

const activeOwners = new Map<string, RdpInputOwner>();
const sendChains = new Map<string, Promise<void>>();

export function rdpInputOwnerKey(
  owner: Pick<RdpInputOwner, 'sessionId' | 'generation'>
): string {
  return `${owner.sessionId}:${owner.generation}`;
}

export function pressedRdpInputId(event: PressedRdpInput): string {
  return event.kind === 'key' ? `key:${event.code}` : `button:${event.button}`;
}

/** Registers `owner` for its desktop and returns the owner it replaced. */
export function registerRdpInputOwner(owner: RdpInputOwner): RdpInputOwner | undefined {
  const key = rdpInputOwnerKey(owner);
  const previous = activeOwners.get(key);
  activeOwners.set(key, owner);
  return previous;
}

/** True when a newer owner for the same desktop has taken over input. */
export function hasNewerRdpInputOwner(owner: RdpInputOwner): boolean {
  const current = activeOwners.get(rdpInputOwnerKey(owner));
  return current !== undefined && current !== owner;
}

/** Drops a retired owner unless a replacement already claimed the desktop. */
export function retireRdpInputOwner(owner: RdpInputOwner): void {
  const key = rdpInputOwnerKey(owner);
  if (activeOwners.get(key) === owner && owner.dispatched.size === 0) {
    activeOwners.delete(key);
  }
}

/**
 * Sends one native batch after every earlier batch for the same desktop.
 *
 * The returned promise resolves true when the batch was handed to native and
 * false when the owner retired before its turn. The chain continues after a
 * failure so one rejected batch cannot block later releases. `allowRetired`
 * is used for the final releases that must still run after the viewer leaves.
 */
export function enqueueRdpInput(
  owner: RdpInputOwner,
  events: RdpInputEvent[],
  allowRetired = false
): Promise<boolean> {
  if (events.length === 0) return Promise.resolve(true);
  const key = rdpInputOwnerKey(owner);
  const previous = sendChains.get(key) ?? Promise.resolve();
  const run = previous.catch(() => {}).then(async () => {
    const wanted = () => allowRetired || !owner.retired;
    if (!wanted()) return false;
    return await sendRdpInput(owner.sessionId, owner.generation, events, wanted);
  });
  const settled = run.then(
    () => {},
    () => {}
  );
  sendChains.set(key, settled);
  void settled.then(() => {
    if (sendChains.get(key) === settled) sendChains.delete(key);
  });
  return run;
}

/**
 * Carries the pressed state that actually reached the native session into
 * `owner`.
 *
 * Only keys present in `dispatched` were sent to the desktop. A key that was
 * still queued when the old viewer closed was never pressed remotely, so it
 * must not be replayed on the new viewer. Keys that were pressed and have since
 * been lifted receive their release if it may not have been sent. This runs
 * after registration so the previous owner's pending release is suppressed.
 */
export function adoptRdpInputOwner(
  previous: RdpInputOwner,
  owner: RdpInputOwner
): Promise<boolean> {
  const send = (async () => {
    // Wait for the previous owner's in-flight batch. Its `dispatched` map is
    // updated only after native accepts it, so this is the point where we know
    // which inherited presses actually reached the desktop. A batch that was
    // skipped because the viewer retired is not replayed.
    try {
      await previous.sending;
    } catch {
      // A failed batch leaves the prior dispatched state untouched.
    }
    const events: RdpInputEvent[] = [];
    for (const event of previous.held.values()) {
      const id = pressedRdpInputId(event);
      if (!previous.dispatched.has(id)) continue;
      const press = { ...event, pressed: true };
      owner.held.set(id, press);
      owner.dispatched.set(id, press);
      events.push(press);
    }
    for (const [id, event] of previous.dispatched) {
      if (previous.held.has(id)) continue;
      const release = { ...event, pressed: false };
      owner.dispatched.delete(id);
      events.push(release);
    }
    if (events.length === 0) return true;

    let delivered = true;
    for (let index = 0; index < events.length; index += RDP_INPUT_BATCH_SIZE) {
      delivered = await enqueueRdpInput(
        owner,
        events.slice(index, index + RDP_INPUT_BATCH_SIZE)
      );
      if (!delivered) break;
    }
    return delivered;
  })();
  owner.sending = send;
  return send;
}

/**
 * Releases everything the owner dispatched, unless a replacement has taken the
 * desktop over (that replacement adopted the state instead).
 */
export async function releaseRdpInputOwner(owner: RdpInputOwner): Promise<void> {
  try {
    await owner.sending;
  } catch {
    // A failed in-flight batch must not block the final releases.
  }
  if (hasNewerRdpInputOwner(owner)) return;

  const releases = Array.from(owner.dispatched.values(), (event) => ({
    ...event,
    pressed: false as const,
  }));
  for (let index = 0; index < releases.length; index += RDP_INPUT_BATCH_SIZE) {
    if (hasNewerRdpInputOwner(owner)) return;
    try {
      await enqueueRdpInput(owner, releases.slice(index, index + RDP_INPUT_BATCH_SIZE), true);
    } catch {
      break;
    }
  }
  owner.dispatched.clear();
  owner.held.clear();
  retireRdpInputOwner(owner);
}

/** Test helper: forget every owner and queued send. */
export function resetRdpInputCoordinator(): void {
  activeOwners.clear();
  sendChains.clear();
}
