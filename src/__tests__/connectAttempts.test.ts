import { afterEach, expect, it, vi } from 'vitest';
import { ConnectAttempts } from '../services/connectAttempts';

afterEach(() => {
  vi.useRealTimers();
});

it('a close during cleanup supersedes the connect that reserved an attempt first', () => {
  const attempts = new ConnectAttempts();
  const reserved = attempts.next('rdp-host');

  // The user closes the tab while the connect is waiting for old-session
  // cleanup; the close reserves the newer sequence.
  const closed = attempts.next('rdp-host');

  expect(closed).toBeGreaterThan(reserved);
  expect(attempts.isCurrent('rdp-host', reserved)).toBe(false);
  expect(attempts.isCurrent('rdp-host', closed)).toBe(true);
});

it('keeps increasing across a webview reload', () => {
  vi.useFakeTimers();
  vi.setSystemTime(new Date('2026-11-26T00:00:00Z'));
  const beforeReload = new ConnectAttempts().next('rdp-host');

  vi.setSystemTime(new Date('2026-11-26T00:00:01Z'));
  const afterReload = new ConnectAttempts().next('rdp-host');

  expect(afterReload).toBeGreaterThan(beforeReload);
});
