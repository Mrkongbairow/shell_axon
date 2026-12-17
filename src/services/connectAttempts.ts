/**
 * Per-host monotonic connect sequences.
 *
 * A connect reserves its sequence before it waits for old-session cleanup. If
 * the user closes the tab during that wait, the close reserves a newer
 * sequence and the waiting connect sees that it is no longer current. Seeding
 * from wall-clock milliseconds also keeps the order after a webview reload,
 * when this map is empty but the native manager still holds the previous
 * cancellation watermark.
 */
export class ConnectAttempts {
  private readonly sequences = new Map<string, number>();

  next(hostId: string): number {
    const previous = this.sequences.get(hostId) ?? Date.now() * 1000;
    const attempt = previous + 1;
    this.sequences.set(hostId, attempt);
    return attempt;
  }

  isCurrent(hostId: string, attempt: number): boolean {
    return this.sequences.get(hostId) === attempt;
  }

  current(hostId: string): number | undefined {
    return this.sequences.get(hostId);
  }
}
