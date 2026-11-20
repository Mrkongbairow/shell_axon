import { afterEach, describe, expect, it, vi } from 'vitest';
import { mount, unmount, tick, flushSync } from 'svelte';
import RemoteLogPanel from '../components/RemoteLogPanel.svelte';
import RemoteLogPanelHarness from './fixtures/RemoteLogPanelHarness.svelte';
import * as client from '../services/tauriClient';
import { applyLogFollow, boundLogText, splitLinesInclusive, LOG_FOLLOW_MAX_LINES } from '../services/logFollow';
import type { HostItem, SessionInfo, RemoteLogTailResponse } from '../types/workspace';

const owned: Array<{ component: Record<string, unknown>; target: HTMLElement }> = [];

function attach(component: any, props: any) {
  const target = document.createElement('div');
  document.body.appendChild(target);
  const instance = mount(component, { target, props });
  owned.push({ component: instance, target });
  return target;
}

async function flush() {
  for (let n = 0; n < 16; n++) {
    flushSync();
    await Promise.resolve();
    await tick();
  }
}

afterEach(async () => {
  const errors: unknown[] = [];
  for (const item of owned.splice(0)) {
    try {
      await unmount(item.component);
    } catch (error) {
      errors.push(error);
    }
    item.target.remove();
  }
  try {
    if (vi.isFakeTimers()) {
      vi.clearAllTimers();
      vi.useRealTimers();
    }
    vi.restoreAllMocks();
  } catch (error) {
    errors.push(error);
  }
  if (errors.length) {
    throw new AggregateError(errors, 'Test teardown failed');
  }
});

const mockHost: HostItem = {
  id: 'grok-host-01',
  name: 'grok-host-01',
  host: '127.0.0.1',
  port: 22,
  username: 'grok',
  authMethod: 'password',
  protocol: 'SSH',
  os: 'Linux',
  group: 'test',
  latencyMs: 0,
  isFavorite: false,
  isDemo: false,
  status: 'offline',
};

const mockSession: SessionInfo = {
  hostId: mockHost.id,
  hostName: mockHost.name,
  sessionId: 'grok-session-01',
  generation: 1,
  status: 'connected',
  isDemo: false,
  connectedAtUtc: 1000,
  lastActivityUtc: 1000,
};

describe('GROK-03: Lossless Log Follow Boundaries and Line Counting', () => {
  it('splits lines inclusively preserving LF and CRLF delimiters without phantom trailing line', () => {
    expect(splitLinesInclusive('')).toEqual([]);
    expect(splitLinesInclusive('alpha\n')).toEqual(['alpha\n']);
    expect(splitLinesInclusive('alpha\r\n')).toEqual(['alpha\r\n']);
    expect(splitLinesInclusive('alpha')).toEqual(['alpha']);
    expect(splitLinesInclusive('alpha\nbeta\n')).toEqual(['alpha\n', 'beta\n']);
    expect(splitLinesInclusive('alpha\r\nbeta\r\n')).toEqual(['alpha\r\n', 'beta\r\n']);
    expect(splitLinesInclusive('alpha\nbeta')).toEqual(['alpha\n', 'beta']);
    expect(splitLinesInclusive('\n')).toEqual(['\n']);
    expect(splitLinesInclusive('\n\n')).toEqual(['\n', '\n']);
  });

  it('preserves boundary newline when initial content has trailing newline', () => {
    const result = applyLogFollow('alpha\n', 'appended', 'beta\n');
    expect(result.content).toBe('alpha\nbeta\n');
    expect(result.lineCount).toBe(2);
    expect(result.truncated).toBe(false);
  });

  it('correctly continues an unterminated partial line without injecting an unwanted newline', () => {
    const result = applyLogFollow('alpha', 'appended', 'beta\n');
    expect(result.content).toBe('alphabeta\n');
    expect(result.lineCount).toBe(1);
    expect(result.truncated).toBe(false);
  });

  it('preserves CRLF delimiters across follow increments', () => {
    const result = applyLogFollow('line1\r\n', 'appended', 'line2\r\n');
    expect(result.content).toBe('line1\r\nline2\r\n');
    expect(result.lineCount).toBe(2);
  });

  it('does not count trailing delimiter as phantom extra line or discard the 500th line', () => {
    const lines500 = Array.from({ length: LOG_FOLLOW_MAX_LINES }, (_, index) => `item-${index}\n`).join('');
    const bounded500 = boundLogText(lines500);
    expect(bounded500.lineCount).toBe(LOG_FOLLOW_MAX_LINES);
    expect(bounded500.truncated).toBe(false);
    expect(bounded500.content.startsWith('item-0\n')).toBe(true);
    expect(bounded500.content.endsWith(`item-${LOG_FOLLOW_MAX_LINES - 1}\n`)).toBe(true);

    const lines501 = Array.from({ length: LOG_FOLLOW_MAX_LINES + 1 }, (_, index) => `item-${index}\n`).join('');
    const bounded501 = boundLogText(lines501);
    expect(bounded501.lineCount).toBe(LOG_FOLLOW_MAX_LINES);
    expect(bounded501.truncated).toBe(true);
    expect(bounded501.content.startsWith('item-1\n')).toBe(true);
    expect(bounded501.content.endsWith(`item-${LOG_FOLLOW_MAX_LINES}\n`)).toBe(true);
  });

  it('handles unchanged, rotated, and gap follow modes', () => {
    expect(applyLogFollow('keep\n', 'unchanged', '').content).toBe('keep\n');
    expect(applyLogFollow('old\n', 'rotated', 'fresh\n').content).toBe('fresh\n');
    expect(applyLogFollow('old\n', 'gap', 'jumped\n').content).toBe('jumped\n');
  });
});

describe('GROK-02: RemoteLogPanel AI Snapshot Synchronization', () => {
  function makeSnapshot(overrides: Partial<RemoteLogTailResponse> = {}): RemoteLogTailResponse {
    const now = Math.floor(Date.now() / 1000);
    return {
      hostId: mockHost.id,
      sessionId: mockSession.sessionId,
      generation: 1,
      path: '/var/log/syslog',
      content: 'alpha\n',
      totalBytes: 6,
      readBytes: 6,
      lineCount: 1,
      truncated: false,
      isEmpty: false,
      timestampUtc: now,
      sourceTimestampUtc: now,
      snapshotStatus: 'ready',
      snapshotId: 'snap-alpha',
      expiresAtUtc: now + 300,
      sanitizedExcerptBytes: 6,
      sanitizedExcerptLines: 1,
      redactionCount: 0,
      excerptTruncated: false,
      ...overrides,
    };
  }

  it('obtains a fresh native snapshot without sinceOffset when staging after follow append', async () => {
    vi.useFakeTimers();
    vi.spyOn(document, 'hidden', 'get').mockReturnValue(false);
    vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('visible');

    const initial = makeSnapshot({ content: 'alpha\n', totalBytes: 6, snapshotId: 'snap-alpha' });
    const delta = makeSnapshot({
      content: 'beta\n',
      totalBytes: 11,
      readBytes: 5,
      follow: 'appended',
      endOffset: 11,
      snapshotId: 'snap-delta-not-for-merge',
    });
    const freshFull = makeSnapshot({
      content: 'alpha\nbeta\n',
      totalBytes: 11,
      readBytes: 11,
      lineCount: 2,
      snapshotId: 'snap-fresh-beta',
      expiresAtUtc: initial.expiresAtUtc! + 60,
    });

    const readSpy = vi.spyOn(client, 'readRemoteLogTail')
      .mockResolvedValueOnce(initial)
      .mockResolvedValueOnce(delta)
      .mockResolvedValueOnce(freshFull);

    const staged = vi.fn();
    const target = attach(RemoteLogPanel, {
      activeHost: mockHost,
      activeSession: mockSession,
      onStageLogContext: staged,
    });
    await flush();

    const input = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    input.value = '/var/log/syslog';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    await flush();

    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flush();
    expect(readSpy).toHaveBeenCalledTimes(1);

    (target.querySelector('[data-testid="btn-follow-remote-log"]') as HTMLButtonElement).click();
    await flush();
    await vi.advanceTimersByTimeAsync(5000);
    await flush();
    expect(readSpy).toHaveBeenCalledTimes(2);
    expect(readSpy.mock.calls[1]?.[0].sinceOffset).toBe(6);

    const displayed = target.querySelector('[data-testid="remote-log-text"]')?.textContent;
    expect(displayed).toBe('alpha\nbeta\n');

    const stageBtn = target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement;
    stageBtn.click();
    await flush();

    expect(readSpy).toHaveBeenCalledTimes(3);
    expect(readSpy.mock.calls[2]?.[0].sinceOffset).toBeUndefined();
    expect(readSpy.mock.calls[2]?.[0].path).toBe('/var/log/syslog');

    expect(staged).toHaveBeenCalledTimes(1);
    expect(staged.mock.calls[0]?.[0].snapshotId).toBe('snap-fresh-beta');
    expect(staged.mock.calls[0]?.[0].snapshotId).not.toBe('snap-alpha');
    expect(staged.mock.calls[0]?.[0].lineCount).toBe(2);
    expect(staged.mock.calls[0]?.[0].readBytes).toBe(11);
    expect(staged.mock.calls[0]?.[0].totalBytes).toBe(11);
    expect(staged.mock.calls[0]?.[0].hostId).toBe(mockHost.id);
    expect(staged.mock.calls[0]?.[0].sessionId).toBe(mockSession.sessionId);
    expect(staged.mock.calls[0]?.[0].generation).toBe(1);
    expect(staged.mock.calls[0]?.[0].path).toBe('/var/log/syslog');
    expect(staged.mock.calls[0]?.[0].expiresAtUtc).toBe(initial.expiresAtUtc! + 60);
    expect(target.querySelector('[data-testid="remote-log-error"]')).toBeNull();
  });

  it('stops follow before fresh snapshot read and ignores duplicate staging clicks while in-flight', async () => {
    vi.useFakeTimers();
    vi.spyOn(document, 'hidden', 'get').mockReturnValue(false);
    vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('visible');

    let resolveFresh: (val: RemoteLogTailResponse) => void;
    const freshPromise = new Promise<RemoteLogTailResponse>((resolve) => {
      resolveFresh = resolve;
    });

    const initial = makeSnapshot({ content: 'alpha\n', totalBytes: 6, snapshotId: 'snap-alpha' });
    const delta = makeSnapshot({
      content: 'beta\n',
      totalBytes: 11,
      follow: 'appended',
      snapshotId: 'snap-delta',
    });

    const readSpy = vi.spyOn(client, 'readRemoteLogTail')
      .mockResolvedValueOnce(initial)
      .mockResolvedValueOnce(delta)
      .mockImplementationOnce(() => freshPromise);

    const staged = vi.fn();
    const target = attach(RemoteLogPanel, {
      activeHost: mockHost,
      activeSession: mockSession,
      onStageLogContext: staged,
    });
    await flush();

    try {
      const input = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      input.value = '/var/log/syslog';
      input.dispatchEvent(new Event('input', { bubbles: true }));
      await flush();
      (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
      await flush();

      (target.querySelector('[data-testid="btn-follow-remote-log"]') as HTMLButtonElement).click();
      await flush();
      await vi.advanceTimersByTimeAsync(5000);
      await flush();

      const stageBtn = target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement;
      stageBtn.click();
      stageBtn.click();
      await flush();

      expect(readSpy).toHaveBeenCalledTimes(3);

      const followBtn = target.querySelector('[data-testid="btn-follow-remote-log"]') as HTMLButtonElement;
      expect(followBtn.textContent).toContain('持续跟踪');
      expect(followBtn.classList.contains('active')).toBe(false);

      const freshFull = makeSnapshot({ content: 'alpha\nbeta\n', snapshotId: 'snap-fresh-beta' });
      resolveFresh!(freshFull);
      await flush();

      expect(staged).toHaveBeenCalledTimes(1);
      expect(staged.mock.calls[0]?.[0].snapshotId).toBe('snap-fresh-beta');
    } finally {
      resolveFresh!(makeSnapshot({ content: 'fresh\n', snapshotId: 'snap-fallback' }));
    }
  });

  it('exposes error, preserves visible content and stages nothing when fresh read fails', async () => {
    vi.useFakeTimers();
    vi.spyOn(document, 'hidden', 'get').mockReturnValue(false);
    vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('visible');

    const initial = makeSnapshot({ content: 'alpha\n', totalBytes: 6, snapshotId: 'snap-alpha' });
    const delta = makeSnapshot({
      content: 'beta\n',
      totalBytes: 11,
      follow: 'appended',
      snapshotId: 'snap-delta',
    });

    vi.spyOn(client, 'readRemoteLogTail')
      .mockResolvedValueOnce(initial)
      .mockResolvedValueOnce(delta)
      .mockRejectedValueOnce(new Error('远端文件权限不足'));

    const staged = vi.fn();
    const target = attach(RemoteLogPanel, {
      activeHost: mockHost,
      activeSession: mockSession,
      onStageLogContext: staged,
    });
    await flush();

    const input = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    input.value = '/var/log/syslog';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    await flush();
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flush();

    (target.querySelector('[data-testid="btn-follow-remote-log"]') as HTMLButtonElement).click();
    await flush();
    await vi.advanceTimersByTimeAsync(5000);
    await flush();

    const stageBtn = target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement;
    stageBtn.click();
    await flush();

    expect(staged).not.toHaveBeenCalled();
    const errorBanner = target.querySelector('[data-testid="remote-log-error"]')?.textContent;
    expect(errorBanner).toContain('远端文件权限不足');
    const displayed = target.querySelector('[data-testid="remote-log-text"]')?.textContent;
    expect(displayed).toBe('alpha\nbeta\n');
  });

  it('stages nothing if user switches path while fresh snapshot is in flight', async () => {
    vi.useFakeTimers();
    vi.spyOn(document, 'hidden', 'get').mockReturnValue(false);
    vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('visible');

    let resolveFresh: (val: RemoteLogTailResponse) => void;
    const freshPromise = new Promise<RemoteLogTailResponse>((resolve) => {
      resolveFresh = resolve;
    });

    const initial = makeSnapshot({ content: 'alpha\n', totalBytes: 6, snapshotId: 'snap-alpha' });
    const delta = makeSnapshot({
      content: 'beta\n',
      totalBytes: 11,
      follow: 'appended',
      snapshotId: 'snap-delta',
    });

    const readSpy = vi.spyOn(client, 'readRemoteLogTail')
      .mockResolvedValueOnce(initial)
      .mockResolvedValueOnce(delta)
      .mockImplementationOnce(() => freshPromise);

    const staged = vi.fn();
    const target = attach(RemoteLogPanel, {
      activeHost: mockHost,
      activeSession: mockSession,
      onStageLogContext: staged,
    });
    await flush();

    try {
      const input = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      input.value = '/var/log/syslog';
      input.dispatchEvent(new Event('input', { bubbles: true }));
      await flush();
      (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
      await flush();
      expect(readSpy).toHaveBeenCalledTimes(1);

      (target.querySelector('[data-testid="btn-follow-remote-log"]') as HTMLButtonElement).click();
      await flush();
      await vi.advanceTimersByTimeAsync(5000);
      await flush();
      expect(readSpy).toHaveBeenCalledTimes(2);

      const displayed = target.querySelector('[data-testid="remote-log-text"]')?.textContent;
      expect(displayed).toBe('alpha\nbeta\n');

      const stageBtn = target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement;
      stageBtn.click();
      await flush();

      // Read #3 is now in flight
      expect(readSpy).toHaveBeenCalledTimes(3);
      expect(readSpy.mock.calls[2]?.[0].sinceOffset).toBeUndefined();

      // Duplicate/manual actions during in-flight read are disabled
      const loadBtn = target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement;
      expect(loadBtn.disabled).toBe(true);
      const refreshBtn = target.querySelector('[data-testid="btn-refresh-remote-log"]') as HTMLButtonElement;
      expect(refreshBtn.disabled).toBe(true);

      // Now user changes remote path while read #3 is pending
      input.value = '/var/log/other.log';
      input.dispatchEvent(new Event('input', { bubbles: true }));
      await flush();

      // Fresh read #3 completes late
      resolveFresh!(makeSnapshot({ content: 'fresh\n', snapshotId: 'snap-late' }));
      await flush();

      // Must NOT stage stale data
      expect(staged).not.toHaveBeenCalled();
    } finally {
      resolveFresh!(makeSnapshot({ content: 'fresh\n', snapshotId: 'snap-fallback' }));
    }
  });

  it('stages nothing and cleans up cleanly if component unmounts while fresh read is in flight', async () => {
    vi.useFakeTimers();
    vi.spyOn(document, 'hidden', 'get').mockReturnValue(false);
    vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('visible');

    let resolveFresh: (val: RemoteLogTailResponse) => void;
    const freshPromise = new Promise<RemoteLogTailResponse>((resolve) => {
      resolveFresh = resolve;
    });

    const initial = makeSnapshot({ content: 'alpha\n', totalBytes: 6, snapshotId: 'snap-alpha' });
    const delta = makeSnapshot({
      content: 'beta\n',
      totalBytes: 11,
      follow: 'appended',
      snapshotId: 'snap-delta',
    });

    const readSpy = vi.spyOn(client, 'readRemoteLogTail')
      .mockResolvedValueOnce(initial)
      .mockResolvedValueOnce(delta)
      .mockImplementationOnce(() => freshPromise);

    const staged = vi.fn();
    const target = attach(RemoteLogPanel, {
      activeHost: mockHost,
      activeSession: mockSession,
      onStageLogContext: staged,
    });
    await flush();

    try {
      const input = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      input.value = '/var/log/syslog';
      input.dispatchEvent(new Event('input', { bubbles: true }));
      await flush();
      (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
      await flush();

      (target.querySelector('[data-testid="btn-follow-remote-log"]') as HTMLButtonElement).click();
      await flush();
      await vi.advanceTimersByTimeAsync(5000);
      await flush();
      expect(readSpy).toHaveBeenCalledTimes(2);

      const stageBtn = target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement;
      stageBtn.click();
      await flush();

      expect(readSpy).toHaveBeenCalledTimes(3);
      expect(readSpy.mock.calls[2]?.[0].sinceOffset).toBeUndefined();

      const item = owned.pop();
      if (item) {
        await unmount(item.component);
        item.target.remove();
      }
      await flush();

      resolveFresh!(makeSnapshot({ content: 'fresh\n', snapshotId: 'snap-unmounted' }));
      await flush();

      expect(staged).not.toHaveBeenCalled();
    } finally {
      resolveFresh!(makeSnapshot({ content: 'fresh\n', snapshotId: 'snap-fallback' }));
    }
  });

  it('stages nothing if host or session switches while fresh snapshot is in flight', async () => {
    vi.useFakeTimers();
    vi.spyOn(document, 'hidden', 'get').mockReturnValue(false);
    vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('visible');

    let resolveFresh: (val: RemoteLogTailResponse) => void;
    const freshPromise = new Promise<RemoteLogTailResponse>((resolve) => {
      resolveFresh = resolve;
    });

    const initial = makeSnapshot({ content: 'alpha\n', totalBytes: 6, snapshotId: 'snap-alpha' });
    const delta = makeSnapshot({
      content: 'beta\n',
      totalBytes: 11,
      follow: 'appended',
      snapshotId: 'snap-delta',
    });

    const readSpy = vi.spyOn(client, 'readRemoteLogTail')
      .mockResolvedValueOnce(initial)
      .mockResolvedValueOnce(delta)
      .mockImplementationOnce(() => freshPromise);

    const staged = vi.fn();
    const target = document.createElement('div');
    document.body.appendChild(target);
    const harness = mount(RemoteLogPanelHarness, {
      target,
      props: {
        initialHost: mockHost,
        initialSession: mockSession,
        onStageLogContext: staged,
      },
    }) as any;
    owned.push({ component: harness, target });
    await flush();

    try {
      const input = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      input.value = '/var/log/syslog';
      input.dispatchEvent(new Event('input', { bubbles: true }));
      await flush();
      (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
      await flush();

      (target.querySelector('[data-testid="btn-follow-remote-log"]') as HTMLButtonElement).click();
      await flush();
      await vi.advanceTimersByTimeAsync(5000);
      await flush();
      expect(readSpy).toHaveBeenCalledTimes(2);

      const stageBtn = target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement;
      stageBtn.click();
      await flush();

      // Assert pending read #3 and no sinceOffset before switching
      expect(readSpy).toHaveBeenCalledTimes(3);
      expect(readSpy.mock.calls[2]?.[0].sinceOffset).toBeUndefined();

      // Drive harness export methods to switch host and session
      harness.setHost({ ...mockHost, id: 'grok-host-02', name: 'grok-host-02' });
      harness.setSession({ ...mockSession, hostId: 'grok-host-02', sessionId: 'grok-session-02' });
      await flush();

      // Hold physical read gate until promise settles
      resolveFresh!(makeSnapshot({ content: 'fresh\n', snapshotId: 'snap-host-switched' }));
      await flush();

      // Assert zero late staging
      expect(staged).not.toHaveBeenCalled();
    } finally {
      resolveFresh!(makeSnapshot({ content: 'fresh\n', snapshotId: 'snap-fallback' }));
    }
  });

  it('refreshes native snapshot before staging even after follow is stopped when merged content is present', async () => {
    vi.useFakeTimers();
    vi.spyOn(document, 'hidden', 'get').mockReturnValue(false);
    vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('visible');

    const initial = makeSnapshot({ content: 'alpha\n', totalBytes: 6, snapshotId: 'snap-alpha' });
    const delta = makeSnapshot({
      content: 'beta\n',
      totalBytes: 11,
      follow: 'appended',
      snapshotId: 'snap-delta',
    });
    const freshFull = makeSnapshot({
      content: 'alpha\nbeta\n',
      totalBytes: 11,
      lineCount: 2,
      snapshotId: 'snap-fresh-beta',
    });

    const readSpy = vi.spyOn(client, 'readRemoteLogTail')
      .mockResolvedValueOnce(initial)
      .mockResolvedValueOnce(delta)
      .mockResolvedValueOnce(freshFull);

    const staged = vi.fn();
    const target = attach(RemoteLogPanel, {
      activeHost: mockHost,
      activeSession: mockSession,
      onStageLogContext: staged,
    });
    await flush();

    const input = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    input.value = '/var/log/syslog';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    await flush();

    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flush();

    // Start follow and get delta
    (target.querySelector('[data-testid="btn-follow-remote-log"]') as HTMLButtonElement).click();
    await flush();
    await vi.advanceTimersByTimeAsync(5000);
    await flush();
    expect(readSpy).toHaveBeenCalledTimes(2);

    // Stop follow explicitly
    const followBtn = target.querySelector('[data-testid="btn-follow-remote-log"]') as HTMLButtonElement;
    expect(followBtn.textContent).toContain('停止持续跟踪');
    followBtn.click();
    await flush();
    expect(followBtn.textContent).toContain('持续跟踪');

    // Click stage AI context after stopping follow: must still request a fresh full snapshot
    const stageBtn = target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement;
    stageBtn.click();
    await flush();

    expect(readSpy).toHaveBeenCalledTimes(3);
    expect(readSpy.mock.calls[2]?.[0].sinceOffset).toBeUndefined();

    expect(staged).toHaveBeenCalledTimes(1);
    expect(staged.mock.calls[0]?.[0].snapshotId).toBe('snap-fresh-beta');
  });

  describe.each([
    {
      description: 'legacy "eligible" status',
      patch: { snapshotStatus: 'eligible' },
    },
    {
      description: 'unknown status',
      patch: { snapshotStatus: 'unknown' },
    },
    {
      description: 'ineligible status',
      patch: { snapshotStatus: 'ineligible' },
    },
    {
      description: 'missing status (null)',
      patch: { snapshotStatus: null },
    },
    {
      description: 'missing snapshotId (null)',
      patch: { snapshotId: null },
    },
    {
      description: 'empty content flag',
      patch: { isEmpty: true, readBytes: 0, content: '' },
    },
    {
      description: 'zero readBytes',
      patch: { readBytes: 0 },
    },
    {
      description: 'mismatched hostId',
      patch: { hostId: 'wrong-host-id' },
    },
    {
      description: 'mismatched sessionId',
      patch: { sessionId: 'wrong-session-id' },
    },
    {
      description: 'mismatched generation',
      patch: { generation: 99 },
    },
    {
      description: 'mismatched path',
      patch: { path: '/var/log/other-path.log' },
    },
  ])('rejects invalid fresh snapshot contract: $description', ({ patch }) => {
    it('displays error, does not stage context, and preserves visible merged content', async () => {
      vi.useFakeTimers();
      vi.spyOn(document, 'hidden', 'get').mockReturnValue(false);
      vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('visible');

      const initial = makeSnapshot({ content: 'alpha\n', totalBytes: 6, snapshotId: 'snap-alpha' });
      const delta = makeSnapshot({
        content: 'beta\n',
        totalBytes: 11,
        readBytes: 5,
        follow: 'appended',
        endOffset: 11,
        snapshotId: 'snap-delta-not-for-merge',
      });
      const invalidFresh = makeSnapshot({
        content: 'alpha\nbeta\n',
        totalBytes: 11,
        readBytes: 11,
        lineCount: 2,
        snapshotId: 'snap-fresh-beta',
        ...patch,
      });

      const readSpy = vi.spyOn(client, 'readRemoteLogTail')
        .mockResolvedValueOnce(initial)
        .mockResolvedValueOnce(delta)
        .mockResolvedValueOnce(invalidFresh);

      const staged = vi.fn();
      const target = attach(RemoteLogPanel, {
        activeHost: mockHost,
        activeSession: mockSession,
        onStageLogContext: staged,
      });
      await flush();

      const input = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
      input.value = '/var/log/syslog';
      input.dispatchEvent(new Event('input', { bubbles: true }));
      await flush();

      (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
      await flush();

      (target.querySelector('[data-testid="btn-follow-remote-log"]') as HTMLButtonElement).click();
      await flush();
      await vi.advanceTimersByTimeAsync(5000);
      await flush();

      expect(readSpy).toHaveBeenCalledTimes(2);
      expect(target.querySelector('[data-testid="remote-log-text"]')?.textContent).toBe('alpha\nbeta\n');

      const stageBtn = target.querySelector('[data-testid="btn-stage-ai-context"]') as HTMLButtonElement;
      stageBtn.click();
      await flush();

      expect(readSpy).toHaveBeenCalledTimes(3);
      expect(readSpy.mock.calls[2]?.[0].sinceOffset).toBeUndefined();

      expect(staged).not.toHaveBeenCalled();
      const errorBanner = target.querySelector('[data-testid="remote-log-error"]')?.textContent;
      expect(errorBanner).toContain('刷新日志快照元数据不符合加入 AI 条件，已取消加入');
      expect(target.querySelector('[data-testid="remote-log-text"]')?.textContent).toBe('alpha\nbeta\n');
    });
  });
});

describe('GROK-04: Sticky Truncation Metadata Across Follow Lifecycle', () => {
  function makeSnapshot(overrides: Partial<RemoteLogTailResponse> = {}): RemoteLogTailResponse {
    const now = Math.floor(Date.now() / 1000);
    return {
      hostId: mockHost.id,
      sessionId: mockSession.sessionId,
      generation: 1,
      path: '/var/log/large.log',
      content: 'alpha\n',
      totalBytes: 6,
      readBytes: 6,
      lineCount: 1,
      truncated: false,
      isEmpty: false,
      timestampUtc: now,
      sourceTimestampUtc: now,
      snapshotStatus: 'ready',
      snapshotId: 'snap-alpha',
      expiresAtUtc: now + 300,
      sanitizedExcerptBytes: 6,
      sanitizedExcerptLines: 1,
      redactionCount: 0,
      excerptTruncated: false,
      ...overrides,
    };
  }

  it('preserves truncated badge and line count across multiple unchanged polls, retains truncation on append, and clears on fresh complete replacement', async () => {
    vi.useFakeTimers();
    vi.spyOn(document, 'hidden', 'get').mockReturnValue(false);
    vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('visible');

    const initialLines = Array.from({ length: 456 }, (_, i) => `large-log-line-${i}\n`).join('');
    const initialTruncated = makeSnapshot({
      content: initialLines,
      totalBytes: 72051,
      readBytes: 65536,
      lineCount: 456,
      truncated: true,
      snapshotId: 'snap-large-01',
    });

    const unchangedPoll1 = makeSnapshot({
      content: '',
      totalBytes: 72051,
      readBytes: 0,
      lineCount: 0,
      truncated: false,
      follow: 'unchanged',
      snapshotId: 'snap-large-01',
    });

    const unchangedPoll2 = makeSnapshot({
      content: '',
      totalBytes: 72051,
      readBytes: 0,
      lineCount: 0,
      truncated: false,
      follow: 'unchanged',
      snapshotId: 'snap-large-01',
    });

    const appendedPoll = makeSnapshot({
      content: 'appended-line-456\r\n',
      totalBytes: 72070,
      readBytes: 19,
      lineCount: 1,
      truncated: false,
      follow: 'appended',
      endOffset: 72070,
      snapshotId: 'snap-large-01',
    });

    const freshCompleteReplacement = makeSnapshot({
      content: 'clean-line-0\nclean-line-1\n',
      totalBytes: 26,
      readBytes: 26,
      lineCount: 2,
      truncated: false,
      snapshotId: 'snap-complete-02',
    });

    const readSpy = vi.spyOn(client, 'readRemoteLogTail')
      .mockResolvedValueOnce(initialTruncated)
      .mockResolvedValueOnce(unchangedPoll1)
      .mockResolvedValueOnce(unchangedPoll2)
      .mockResolvedValueOnce(appendedPoll)
      .mockResolvedValueOnce(freshCompleteReplacement);

    const target = attach(RemoteLogPanel, {
      activeHost: mockHost,
      activeSession: mockSession,
    });
    await flush();

    const input = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    input.value = '/var/log/large.log';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    await flush();

    // 1. Initial load of truncated tail
    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flush();

    expect(readSpy).toHaveBeenCalledTimes(1);
    expect(target.querySelector('[data-testid="remote-log-truncated-badge"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="remote-log-info-display"]')?.textContent).toContain('456 行');
    expect(target.querySelector('[data-testid="remote-log-text"]')?.textContent).toBe(initialLines);

    // 2. Enable follow
    (target.querySelector('[data-testid="btn-follow-remote-log"]') as HTMLButtonElement).click();
    await flush();

    // 3. Unchanged poll 1: truncation badge, line count, and content must be preserved
    await vi.advanceTimersByTimeAsync(5000);
    await flush();

    expect(readSpy).toHaveBeenCalledTimes(2);
    expect(readSpy.mock.calls[1]?.[0].sinceOffset).toBe(72051);
    expect(target.querySelector('[data-testid="remote-log-truncated-badge"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="remote-log-info-display"]')?.textContent).toContain('456 行');
    expect(target.querySelector('[data-testid="remote-log-text"]')?.textContent).toBe(initialLines);

    // 4. Unchanged poll 2: truncation badge, line count, and content must STILL be preserved
    await vi.advanceTimersByTimeAsync(5000);
    await flush();

    expect(readSpy).toHaveBeenCalledTimes(3);
    expect(readSpy.mock.calls[2]?.[0].sinceOffset).toBe(72051);
    expect(target.querySelector('[data-testid="remote-log-truncated-badge"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="remote-log-info-display"]')?.textContent).toContain('456 行');
    expect(target.querySelector('[data-testid="remote-log-text"]')?.textContent).toBe(initialLines);

    // 5. Append poll: prior truncation must be retained on append, CRLF preserved, line count incremented
    await vi.advanceTimersByTimeAsync(5000);
    await flush();

    expect(readSpy).toHaveBeenCalledTimes(4);
    expect(readSpy.mock.calls[3]?.[0].sinceOffset).toBe(72051);
    expect(target.querySelector('[data-testid="remote-log-truncated-badge"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="remote-log-info-display"]')?.textContent).toContain('457 行');
    expect(target.querySelector('[data-testid="remote-log-text"]')?.textContent).toBe(
      `${initialLines}appended-line-456\r\n`
    );

    // 6. Fresh complete replacement (manual refresh without sinceOffset): clears truncation badge
    (target.querySelector('[data-testid="btn-refresh-remote-log"]') as HTMLButtonElement).click();
    await flush();

    expect(readSpy).toHaveBeenCalledTimes(5);
    expect(readSpy.mock.calls[4]?.[0].sinceOffset).toBeUndefined();
    expect(target.querySelector('[data-testid="remote-log-truncated-badge"]')).toBeNull();
    expect(target.querySelector('[data-testid="remote-log-info-display"]')?.textContent).toContain('2 行');
    expect(target.querySelector('[data-testid="remote-log-text"]')?.textContent).toBe('clean-line-0\nclean-line-1\n');
  });

  it('resets truncation badge when follow receives a rotated replacement with complete content', async () => {
    vi.useFakeTimers();
    vi.spyOn(document, 'hidden', 'get').mockReturnValue(false);
    vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('visible');

    const initialLines = Array.from({ length: 456 }, (_, i) => `item-${i}\n`).join('');
    const initialTruncated = makeSnapshot({
      content: initialLines,
      totalBytes: 72051,
      readBytes: 65536,
      lineCount: 456,
      truncated: true,
      snapshotId: 'snap-large-01',
    });

    const rotatedRes = makeSnapshot({
      content: 'rotated-short-1\nrotated-short-2\n',
      totalBytes: 32,
      readBytes: 32,
      lineCount: 2,
      truncated: false,
      follow: 'rotated',
      snapshotId: 'snap-rotated-02',
    });

    const readSpy = vi.spyOn(client, 'readRemoteLogTail')
      .mockResolvedValueOnce(initialTruncated)
      .mockResolvedValueOnce(rotatedRes);

    const target = attach(RemoteLogPanel, {
      activeHost: mockHost,
      activeSession: mockSession,
    });
    await flush();

    const input = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    input.value = '/var/log/large.log';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    await flush();

    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flush();

    expect(target.querySelector('[data-testid="remote-log-truncated-badge"]')).not.toBeNull();

    (target.querySelector('[data-testid="btn-follow-remote-log"]') as HTMLButtonElement).click();
    await flush();

    await vi.advanceTimersByTimeAsync(5000);
    await flush();

    expect(readSpy).toHaveBeenCalledTimes(2);
    expect(target.querySelector('[data-testid="remote-log-truncated-badge"]')).toBeNull();
    expect(target.querySelector('[data-testid="remote-log-info-display"]')?.textContent).toContain('2 行');
    expect(target.querySelector('[data-testid="remote-log-text"]')?.textContent).toBe('rotated-short-1\nrotated-short-2\n');
  });

  it('caps at 500 lines and sets truncation badge when follow append exceeds line bounds', async () => {
    vi.useFakeTimers();
    vi.spyOn(document, 'hidden', 'get').mockReturnValue(false);
    vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('visible');

    // 499 lines: not truncated
    const initial499 = Array.from({ length: 499 }, (_, i) => `line-${i}\n`).join('');
    const initialNotTruncated = makeSnapshot({
      content: initial499,
      totalBytes: 5000,
      readBytes: 5000,
      lineCount: 499,
      truncated: false,
      snapshotId: 'snap-499',
    });

    // Append 3 lines -> total 502 lines -> must cap to 500 lines and set truncated: true
    const append3Lines = makeSnapshot({
      content: 'overflow-1\noverflow-2\noverflow-3\n',
      totalBytes: 5035,
      readBytes: 35,
      lineCount: 3,
      truncated: false,
      follow: 'appended',
      endOffset: 5035,
      snapshotId: 'snap-499',
    });

    const readSpy = vi.spyOn(client, 'readRemoteLogTail')
      .mockResolvedValueOnce(initialNotTruncated)
      .mockResolvedValueOnce(append3Lines);

    const target = attach(RemoteLogPanel, {
      activeHost: mockHost,
      activeSession: mockSession,
    });
    await flush();

    const input = target.querySelector('[data-testid="input-remote-log-path"]') as HTMLInputElement;
    input.value = '/var/log/large.log';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    await flush();

    (target.querySelector('[data-testid="btn-load-remote-log"]') as HTMLButtonElement).click();
    await flush();

    expect(target.querySelector('[data-testid="remote-log-truncated-badge"]')).toBeNull();
    expect(target.querySelector('[data-testid="remote-log-info-display"]')?.textContent).toContain('499 行');

    (target.querySelector('[data-testid="btn-follow-remote-log"]') as HTMLButtonElement).click();
    await flush();

    await vi.advanceTimersByTimeAsync(5000);
    await flush();

    expect(readSpy).toHaveBeenCalledTimes(2);
    expect(target.querySelector('[data-testid="remote-log-truncated-badge"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="remote-log-info-display"]')?.textContent).toContain('500 行');
    const content = target.querySelector('[data-testid="remote-log-text"]')?.textContent ?? '';
    expect(content.endsWith('overflow-3\n')).toBe(true);
    expect(content.startsWith('line-0\n')).toBe(false);
    expect(content.startsWith('line-2\n')).toBe(true);
  });
});
