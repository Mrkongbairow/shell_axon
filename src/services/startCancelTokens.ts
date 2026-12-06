/**
 * Cancellation bookkeeping for one panel-owned port-forward start.
 *
 * Every start gets a unique token. Cancellation and the "this start was
 * expected to fail" marker are stored against that token, never against the
 * rule id alone, so a completed or cancelled start cannot affect a later start
 * of the same saved rule.
 */
export interface StartCancelState {
  canceled: boolean;
  fulfilled: boolean;
}

export class StartCancelTokens {
  private readonly canceled = new Map<string, number>();
  private readonly fulfilled = new Map<string, number>();

  /** Records that the start identified by `token` should be cancelled. */
  request(ruleId: string, token: number): void {
    this.canceled.set(ruleId, token);
  }

  /**
   * Marks cancellation as fulfilled by a successful stop. The pending cancel
   * marker is removed so it cannot stop a future start; the fulfilled marker
   * stays for this token only so an expected start failure is not reported.
   */
  fulfill(ruleId: string, token: number): void {
    if (this.canceled.get(ruleId) === token) this.canceled.delete(ruleId);
    this.fulfilled.set(ruleId, token);
  }

  /**
   * Consumes a cancellation that belongs to `token`. Returns false when the
   * marker belongs to a different start of the same rule.
   */
  takeCancellation(ruleId: string, token: number): boolean {
    if (this.canceled.get(ruleId) !== token) return false;
    this.canceled.delete(ruleId);
    return true;
  }

  /** Consumes this token's remaining markers when its start settles. */
  settle(ruleId: string, token: number): StartCancelState {
    const canceled = this.takeCancellation(ruleId, token);
    const fulfilled = this.fulfilled.get(ruleId) === token;
    if (fulfilled) this.fulfilled.delete(ruleId);
    return { canceled, fulfilled };
  }
}
