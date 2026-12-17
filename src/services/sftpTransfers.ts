import type { SftpFileItem } from '../types/workspace';
import { canonicalizeRemotePath, type SftpTransferProgressEvent } from './tauriClient';

export const MAX_DOWNLOAD_SELECTION = 50;
const HISTORY_LIMIT = 50;

/** The displayed directory determines both the exact paths and the dispatch order. */
export function downloadableFiles(directory: string | null, files: readonly SftpFileItem[]) {
  const paths = new Map<string, string>();
  if (!directory || canonicalizeRemotePath(directory) !== directory) return paths;

  const prefix = directory === '/' ? '/' : directory + '/';
  for (const { name, isDirectory } of files) {
    if (isDirectory || !name || name.trim() !== name || name.includes('/') || name === '.' || name === '..') continue;
    const path = prefix + name;
    if (canonicalizeRemotePath(path) === path) paths.set(name, path);
  }
  return paths;
}

/** One instance per connected session. Keep active transfers even under heavy churn. */
export class TransferHistory {
  private finished = new Set<string>();

  update(rows: SftpTransferProgressEvent[], event: SftpTransferProgressEvent) {
    if (!event.transferId || this.finished.has(event.transferId)) return rows;
    const index = rows.findIndex(row => row.transferId === event.transferId);
    const prior = rows[index];
    if (prior && (prior.status !== 'in_progress' || prior.generation !== event.generation ||
        prior.direction !== event.direction || prior.filename !== event.filename ||
        (event.status === 'in_progress' && (event.bytesCompleted < prior.bytesCompleted ||
          event.progressPercent < prior.progressPercent)))) return rows;

    if (event.status === 'in_progress') {
      if (!prior) return [event, ...rows];
      const next = [...rows];
      next[index] = event;
      return next;
    }
    // Late progress must not bring a cleared row back into view.
    this.finished.add(event.transferId);
    if (this.finished.size > HISTORY_LIMIT) {
      const oldest = this.finished.values().next().value;
      if (oldest !== undefined) this.finished.delete(oldest);
    }
    // Order history by completion time, so a long-running file is still visible when it ends.
    const active = rows.filter(row => row.status === 'in_progress' && row.transferId !== event.transferId);
    const history = rows.filter(row => row.status !== 'in_progress');
    return [...active, event, ...history.slice(0, HISTORY_LIMIT - 1)];
  }
}
