/**
 * Deterministic tests for terminal exit, EOF, and abnormal disconnect lifecycle feedback.
 *
 * Covers:
 * 1. Event validation and malformed/oversized event rejection.
 * 2. Lifecycle summary construction and sanitized reason formatting.
 * 3. TerminalPanel honest feedback states (clean exit 0, nonzero exit, EOF, abnormal, generic, error).
 * 4. Reconnect button affordance and no auto-reconnect guarantee.
 * 5. Session and host switching isolation (Host A lifecycle data never appears on Host B).
 * 6. Monotonic sequence and generation ordering invariants.
 * 7. Reconnect reset behavior.
 * 8. Closed and untracked session isolation.
 * 9. Retained single real command input surface (xterm) and prefill without newline.
 * 10. HostTabBar lifecycle summaries and visual distinguishability between benign and error states.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';
import TerminalConnectionHarness from './fixtures/TerminalConnectionHarness.svelte';
import HostTabBarHarness from './fixtures/HostTabBarHarness.svelte';
import type { HostItem, SessionInfo, TerminalStateEvent, HostLifecycleSummary } from '../types/workspace';
import * as tauriClient from '../services/tauriClient';

async function flushUi(rounds = 4) {
  for (let i = 0; i < rounds; i++) {
    await Promise.resolve();
    await tick();
  }
}

describe('Terminal Lifecycle Feedback & Validation', () => {
  let container: HTMLElement;
  const mountedInstances = new Set<Record<string, unknown>>();

  function safeMount<T = any>(comp: any, opts: any): T {
    const inst = mount(comp, opts);
    mountedInstances.add(inst as Record<string, unknown>);
    return inst as T;
  }

  async function safeUnmount(inst: any) {
    if (mountedInstances.has(inst)) {
      mountedInstances.delete(inst);
      await unmount(inst);
    }
  }

  const HOST_A: HostItem = {
    id: 'host-a',
    name: 'prod-web-01',
    host: '192.168.1.10',
    port: 22,
    protocol: 'SSH',
    os: 'Linux',
    latencyMs: 12,
    group: '生产环境',
    isFavorite: true,
    isDemo: false,
  };

  const HOST_B: HostItem = {
    id: 'host-b',
    name: 'prod-db-01',
    host: '192.168.1.20',
    port: 22,
    protocol: 'SSH',
    os: 'Linux',
    latencyMs: 15,
    group: '生产环境',
    isFavorite: false,
    isDemo: false,
  };

  const HOST_DEMO: HostItem = {
    id: 'demo-01',
    name: 'demo-sandbox',
    host: 'localhost',
    port: 22,
    protocol: 'SSH',
    os: 'Linux',
    latencyMs: 0,
    group: '演示环境',
    isFavorite: false,
    isDemo: true,
  };

  const SESSION_A: SessionInfo = {
    sessionId: 'sess-a-01',
    hostId: 'host-a',
    hostName: 'prod-web-01',
    status: 'connected',
    connectedAtUtc: 1700000000,
    lastActivityUtc: 1700000000,
    errorMessage: null,
    isDemo: false,
    generation: 1,
  };

  const SESSION_B: SessionInfo = {
    sessionId: 'sess-b-01',
    hostId: 'host-b',
    hostName: 'prod-db-01',
    status: 'connected',
    connectedAtUtc: 1700000000,
    lastActivityUtc: 1700000000,
    errorMessage: null,
    isDemo: false,
    generation: 1,
  };

  beforeEach(() => {
    mountedInstances.clear();
    container = document.createElement('div');
    document.body.appendChild(container);
    tauriClient.clearMockTerminalEventListeners();
  });

  afterEach(async () => {
    const cleanupErrors: unknown[] = [];
    for (const inst of Array.from(mountedInstances)) {
      mountedInstances.delete(inst);
      try {
        await unmount(inst);
      } catch (err) {
        cleanupErrors.push(err);
      }
    }

    try {
      container.remove();
      tauriClient.clearMockTerminalEventListeners();
      vi.restoreAllMocks();
    } catch (err) {
      cleanupErrors.push(err);
    }

    if (cleanupErrors.length > 0) {
      throw cleanupErrors[0];
    }
  });

  describe('1. Native Event Validation and Rejection', () => {
    it('accepts well-formed TerminalStateEvent with all fields', () => {
      const payload = {
        sessionId: 'sess-valid-01',
        generation: 1,
        sequence: 42,
        state: 'exit',
        exitStatus: 0,
        errorMessage: null,
        timestampUtc: 1700000000,
      };
      const validated = tauriClient.validateTerminalStateEvent(payload);
      expect(validated).not.toBeNull();
      expect(validated?.sessionId).toBe('sess-valid-01');
      expect(validated?.generation).toBe(1);
      expect(validated?.sequence).toBe(42);
      expect(validated?.state).toBe('exit');
      expect(validated?.exitStatus).toBe(0);
      expect(validated?.errorMessage).toBeNull();
      expect(validated?.timestampUtc).toBe(1700000000);
    });

    it('rejects non-object or null payloads', () => {
      expect(tauriClient.validateTerminalStateEvent(null)).toBeNull();
      expect(tauriClient.validateTerminalStateEvent(undefined)).toBeNull();
      expect(tauriClient.validateTerminalStateEvent('not-an-object')).toBeNull();
      expect(tauriClient.validateTerminalStateEvent(123)).toBeNull();
    });

    it('rejects missing, empty, whitespace-only, or whitespace-bearing sessionId', () => {
      const validBase = { generation: 1, sequence: 0, state: 'connected', timestampUtc: 1 };
      // Missing or empty
      expect(tauriClient.validateTerminalStateEvent(validBase)).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...validBase, sessionId: '' })).toBeNull();
      // Whitespace-only
      expect(tauriClient.validateTerminalStateEvent({ ...validBase, sessionId: ' ' })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...validBase, sessionId: '   ' })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...validBase, sessionId: '\t' })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...validBase, sessionId: '\n' })).toBeNull();
      // Leading, trailing, or internal whitespace
      expect(tauriClient.validateTerminalStateEvent({ ...validBase, sessionId: ' sess-01' })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...validBase, sessionId: 'sess-01 ' })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...validBase, sessionId: 'sess ion' })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...validBase, sessionId: 'sess\t01' })).toBeNull();
      // Valid session ID
      expect(tauriClient.validateTerminalStateEvent({ ...validBase, sessionId: 'sess-valid-01' })).not.toBeNull();
    });

    it('rejects oversized sessionId (> 128 chars)', () => {
      const oversizedId = 's'.repeat(129);
      expect(tauriClient.validateTerminalStateEvent({
        sessionId: oversizedId,
        generation: 1,
        sequence: 0,
        state: 'connected',
        timestampUtc: 1,
      })).toBeNull();
    });

    it('rejects sessionId containing control characters', () => {
      expect(tauriClient.validateTerminalStateEvent({
        sessionId: 'sess-bad\0id',
        generation: 1,
        sequence: 0,
        state: 'connected',
        timestampUtc: 1,
      })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({
        sessionId: 'sess-bad\nid',
        generation: 1,
        sequence: 0,
        state: 'connected',
        timestampUtc: 1,
      })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({
        sessionId: 'sess-bad\x1bid',
        generation: 1,
        sequence: 0,
        state: 'connected',
        timestampUtc: 1,
      })).toBeNull();
    });

    it('rejects non-integer, negative, or non-finite generation', () => {
      const base = { sessionId: 'sess-01', sequence: 0, state: 'connected', timestampUtc: 1 };
      expect(tauriClient.validateTerminalStateEvent({ ...base, generation: -1 })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...base, generation: 1.5 })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...base, generation: NaN })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...base, generation: Infinity })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...base, generation: '1' as any })).toBeNull();
    });

    it('strictly requires sequence and validates safe nonnegative integer', () => {
      const base = { sessionId: 'sess-01', generation: 1, state: 'connected', timestampUtc: 1 };
      // Missing sequence
      expect(tauriClient.validateTerminalStateEvent(base)).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...base, sequence: undefined })).toBeNull();
      // Null sequence
      expect(tauriClient.validateTerminalStateEvent({ ...base, sequence: null })).toBeNull();

      // Valid sequences (including 0 for connection/error events)
      expect(tauriClient.validateTerminalStateEvent({ ...base, sequence: 0 })?.sequence).toBe(0);
      expect(tauriClient.validateTerminalStateEvent({ ...base, sequence: 1 })?.sequence).toBe(1);
      expect(tauriClient.validateTerminalStateEvent({ ...base, sequence: 999999 })?.sequence).toBe(999999);

      // Invalid sequences
      expect(tauriClient.validateTerminalStateEvent({ ...base, sequence: -1 })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...base, sequence: 2.2 })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...base, sequence: NaN })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...base, sequence: Infinity })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...base, sequence: Number.MAX_SAFE_INTEGER + 10 })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...base, sequence: '3' as any })).toBeNull();
    });

    it('rejects unknown lifecycle states not matching the union', () => {
      const base = { sessionId: 'sess-01', generation: 1, sequence: 0, timestampUtc: 1 };
      expect(tauriClient.validateTerminalStateEvent({ ...base, state: 'teleported' as any })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...base, state: 'closed' as any })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...base, state: 'unknown' as any })).toBeNull();
    });

    it('accepts all known lifecycle states in TERMINAL_LIFECYCLE_STATES', () => {
      for (const state of tauriClient.TERMINAL_LIFECYCLE_STATES) {
        const validated = tauriClient.validateTerminalStateEvent({
          sessionId: 'sess-01',
          generation: 1,
          sequence: 0,
          state,
          timestampUtc: 100,
        });
        expect(validated).not.toBeNull();
        expect(validated?.state).toBe(state);
      }
    });

    it('rejects non-finite timestampUtc', () => {
      const base = { sessionId: 'sess-01', generation: 1, sequence: 0, state: 'connected' };
      expect(tauriClient.validateTerminalStateEvent({ ...base, timestampUtc: NaN })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...base, timestampUtc: Infinity })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...base, timestampUtc: 'now' as any })).toBeNull();
    });

    it('validates exitStatus in native u32 range [0, 4294967295] and rejects invalid values', () => {
      const base = { sessionId: 'sess-01', generation: 1, sequence: 0, state: 'exit', timestampUtc: 1 };
      // Valid boundary values
      expect(tauriClient.validateTerminalStateEvent({ ...base, exitStatus: 0 })?.exitStatus).toBe(0);
      expect(tauriClient.validateTerminalStateEvent({ ...base, exitStatus: 127 })?.exitStatus).toBe(127);
      expect(tauriClient.validateTerminalStateEvent({ ...base, exitStatus: 4294967295 })?.exitStatus).toBe(4294967295);
      expect(tauriClient.validateTerminalStateEvent({ ...base, exitStatus: null })?.exitStatus).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...base, exitStatus: undefined })?.exitStatus).toBeNull();

      // Invalid values
      expect(tauriClient.validateTerminalStateEvent({ ...base, exitStatus: -1 })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...base, exitStatus: 1.5 })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...base, exitStatus: 4294967296 })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...base, exitStatus: '0' as any })).toBeNull();
    });

    it('rejects malformed, oversized, or control-character-laden errorMessage', () => {
      const base = { sessionId: 'sess-01', generation: 1, sequence: 0, state: 'disconnected', timestampUtc: 1 };

      // Valid messages
      expect(tauriClient.validateTerminalStateEvent({ ...base, errorMessage: 'channel_stream_ended' })?.errorMessage).toBe('channel_stream_ended');
      expect(tauriClient.validateTerminalStateEvent({ ...base, errorMessage: null })?.errorMessage).toBeNull();

      // Invalid types
      expect(tauriClient.validateTerminalStateEvent({ ...base, errorMessage: 123 as any })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...base, errorMessage: {} as any })).toBeNull();

      // Oversized (> 1024 bytes)
      const oversizedMsg = 'E'.repeat(1025);
      expect(tauriClient.validateTerminalStateEvent({ ...base, errorMessage: oversizedMsg })).toBeNull();

      // Control characters
      expect(tauriClient.validateTerminalStateEvent({ ...base, errorMessage: 'error\0with-null' })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...base, errorMessage: 'error\nwith-newline' })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...base, errorMessage: 'error\rwith-cr' })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ ...base, errorMessage: 'error\x1b[31mwith-ansi' })).toBeNull();
    });
  });

  describe('2. Lifecycle Summary & Reason Sanitization', () => {
    it('sanitizes reasons by stripping control chars, collapsing spaces, and capping length', () => {
      const raw = '  Error:   something \t failed   \r\n ';
      const sanitized = tauriClient.sanitizeLifecycleReason(raw, 50);
      expect(sanitized).toBe('Error: something failed');

      const longReason = 'A'.repeat(200);
      const capped = tauriClient.sanitizeLifecycleReason(longReason, 50);
      expect(capped.length).toBeLessThanOrEqual(53);
      expect(capped.endsWith('...')).toBe(true);
    });

    it('builds clean exit summary for exit status 0', () => {
      const event: TerminalStateEvent = {
        sessionId: 'sess-01',
        generation: 1,
        sequence: 1,
        state: 'exit',
        exitStatus: 0,
        errorMessage: null,
        timestampUtc: 100,
      };
      const summary = tauriClient.buildLifecycleSummary(event, 'host-01');
      expect(summary.kind).toBe('clean_exit');
      expect(summary.isBenign).toBe(true);
      expect(summary.label).toBe('正常退出 (0)');
      expect(summary.tooltip).toContain('正常退出');
    });

    it('builds nonzero exit summary for exit status > 0', () => {
      const event: TerminalStateEvent = {
        sessionId: 'sess-01',
        generation: 1,
        sequence: 1,
        state: 'exit',
        exitStatus: 127,
        errorMessage: null,
        timestampUtc: 100,
      };
      const summary = tauriClient.buildLifecycleSummary(event, 'host-01');
      expect(summary.kind).toBe('nonzero_exit');
      expect(summary.isBenign).toBe(false);
      expect(summary.label).toBe('异常退出 (127)');
      expect(summary.tooltip).toContain('127');
    });

    it('builds EOF summary with and without exit status', () => {
      const eofWithExit: TerminalStateEvent = {
        sessionId: 'sess-01',
        generation: 1,
        sequence: 2,
        state: 'eof',
        exitStatus: 0,
        errorMessage: null,
        timestampUtc: 100,
      };
      const s1 = tauriClient.buildLifecycleSummary(eofWithExit, 'host-01');
      expect(s1.kind).toBe('eof');
      expect(s1.label).toBe('EOF (0)');
      expect(s1.isBenign).toBe(true);

      const eofNoExit: TerminalStateEvent = {
        sessionId: 'sess-01',
        generation: 1,
        sequence: 2,
        state: 'eof',
        exitStatus: null,
        errorMessage: null,
        timestampUtc: 100,
      };
      const s2 = tauriClient.buildLifecycleSummary(eofNoExit, 'host-01');
      expect(s2.kind).toBe('eof');
      expect(s2.label).toBe('EOF 结束');
      expect(s2.isBenign).toBe(true);
    });

    it('builds abnormal disconnect summary when errorMessage is present', () => {
      const event: TerminalStateEvent = {
        sessionId: 'sess-01',
        generation: 1,
        sequence: 3,
        state: 'disconnected',
        exitStatus: null,
        errorMessage: 'connection reset by peer',
        timestampUtc: 100,
      };
      const summary = tauriClient.buildLifecycleSummary(event, 'host-01');
      expect(summary.kind).toBe('abnormal_disconnect');
      expect(summary.isBenign).toBe(false);
      expect(summary.label).toContain('异常断开');
      expect(summary.tooltip).toContain('connection reset by peer');
    });
  });

  describe('3. TerminalPanel Honest Feedback States', () => {
    it('displays clean remote exit overlay for exit status 0 with reconnect button', async () => {
      const reconnectSpy = vi.fn();
      const harness = mount(TerminalConnectionHarness, { target: container });
      harness.connect(HOST_A, SESSION_A);
      harness.setReconnectHandler(reconnectSpy);
      await flushUi();

      tauriClient.emitMockTerminalState({
        sessionId: SESSION_A.sessionId,
        generation: SESSION_A.generation,
        sequence: 1,
        state: 'exit',
        exitStatus: 0,
        errorMessage: null,
        timestampUtc: Date.now(),
      });
      await flushUi();

      const overlay = container.querySelector('[data-testid="terminal-clean-exit-state"]');
      expect(overlay).not.toBeNull();
      expect(overlay?.textContent).toContain('远程进程已正常退出 (退出码 0)');

      const reconnectBtn = overlay?.querySelector('[data-testid="btn-terminal-reconnect"]') as HTMLButtonElement;
      expect(reconnectBtn).not.toBeNull();
      reconnectBtn.click();
      expect(reconnectSpy).toHaveBeenCalledTimes(1);
    });

    it('displays nonzero remote exit overlay for exit status 130 with reconnect button', async () => {
      const harness = mount(TerminalConnectionHarness, { target: container });
      harness.connect(HOST_A, SESSION_A);
      await flushUi();

      tauriClient.emitMockTerminalState({
        sessionId: SESSION_A.sessionId,
        generation: SESSION_A.generation,
        sequence: 1,
        state: 'exit',
        exitStatus: 130,
        errorMessage: null,
        timestampUtc: Date.now(),
      });
      await flushUi();

      const overlay = container.querySelector('[data-testid="terminal-nonzero-exit-state"]');
      expect(overlay).not.toBeNull();
      expect(overlay?.textContent).toContain('远程进程异常退出 (退出码 130)');

      const reconnectBtn = overlay?.querySelector('[data-testid="btn-terminal-reconnect"]');
      expect(reconnectBtn).not.toBeNull();
    });

    it('displays EOF overlay with exit code', async () => {
      const harness = mount(TerminalConnectionHarness, { target: container });
      harness.connect(HOST_A, SESSION_A);
      await flushUi();

      tauriClient.emitMockTerminalState({
        sessionId: SESSION_A.sessionId,
        generation: SESSION_A.generation,
        sequence: 1,
        state: 'eof',
        exitStatus: 0,
        errorMessage: null,
        timestampUtc: Date.now(),
      });
      await flushUi();

      const overlay = container.querySelector('[data-testid="terminal-eof-state"]');
      expect(overlay).not.toBeNull();
      expect(overlay?.textContent).toContain('远程通道已收到 EOF 结束符 (退出码 0)');
    });

    it('displays EOF overlay without exit code', async () => {
      const harness = mount(TerminalConnectionHarness, { target: container });
      harness.connect(HOST_A, SESSION_A);
      await flushUi();

      tauriClient.emitMockTerminalState({
        sessionId: SESSION_A.sessionId,
        generation: SESSION_A.generation,
        sequence: 1,
        state: 'eof',
        exitStatus: null,
        errorMessage: null,
        timestampUtc: Date.now(),
      });
      await flushUi();

      const overlay = container.querySelector('[data-testid="terminal-eof-state"]');
      expect(overlay).not.toBeNull();
      expect(overlay?.textContent).toContain('远程通道已收到 EOF 结束符 (无退出码)');
    });

    it('displays abnormal disconnect overlay with sanitized reason', async () => {
      const harness = mount(TerminalConnectionHarness, { target: container });
      harness.connect(HOST_A, SESSION_A);
      await flushUi();

      tauriClient.emitMockTerminalState({
        sessionId: SESSION_A.sessionId,
        generation: SESSION_A.generation,
        sequence: 1,
        state: 'disconnected',
        exitStatus: null,
        errorMessage: 'connection reset by peer',
        timestampUtc: Date.now(),
      });
      await flushUi();

      const overlay = container.querySelector('[data-testid="terminal-abnormal-disconnect-state"]');
      expect(overlay).not.toBeNull();
      expect(overlay?.textContent).toContain('终端异常断开：连接被对端重置');
      expect(overlay?.textContent).toContain('connection reset by peer');
      expect(overlay?.querySelector('[data-testid="btn-terminal-reconnect"]')).not.toBeNull();
    });

    it('displays understandable Chinese message and bounded technical detail for channel_stream_ended', async () => {
      const harness = safeMount(TerminalConnectionHarness, { target: container });
      harness.connect(HOST_A, SESSION_A);
      await flushUi();

      tauriClient.emitMockTerminalState({
        sessionId: SESSION_A.sessionId,
        generation: SESSION_A.generation,
        sequence: 1,
        state: 'disconnected',
        exitStatus: null,
        errorMessage: 'channel_stream_ended',
        timestampUtc: Date.now(),
      });
      await flushUi();

      const overlay = container.querySelector('[data-testid="terminal-abnormal-disconnect-state"]');
      expect(overlay).not.toBeNull();
      // Primary heading is understandable Chinese status text
      const heading = overlay?.querySelector('[data-testid="terminal-disconnect-heading"]');
      expect(heading?.textContent).toBe('终端异常断开：通道数据流中断');
      expect(heading?.textContent).not.toBe('终端异常断开：channel_stream_ended');

      // Technical detail is bounded and sanitized
      const detail = overlay?.querySelector('[data-testid="terminal-technical-detail"]');
      expect(detail?.textContent).toContain('channel_stream_ended');

      // Reconnect button is available
      expect(overlay?.querySelector('[data-testid="btn-terminal-reconnect"]')).not.toBeNull();

      await safeUnmount(harness);
    });

    it('displays specific heading and technical detail for keepalive_timeout without automatic reconnect', async () => {
      const reconnectSpy = vi.fn();
      const harness = safeMount(TerminalConnectionHarness, { target: container });
      harness.setReconnectHandler(reconnectSpy);
      harness.connect(HOST_A, SESSION_A);
      await flushUi();

      tauriClient.emitMockTerminalState({
        sessionId: SESSION_A.sessionId,
        generation: SESSION_A.generation,
        sequence: 1,
        state: 'disconnected',
        exitStatus: null,
        errorMessage: 'keepalive_timeout',
        timestampUtc: Date.now(),
      });
      await flushUi();

      const overlay = container.querySelector('[data-testid="terminal-abnormal-disconnect-state"]');
      expect(overlay).not.toBeNull();
      // Primary heading is specific Chinese keepalive-timeout text
      const heading = overlay?.querySelector('[data-testid="terminal-disconnect-heading"]');
      expect(heading?.textContent).toBe('终端连接已断开：服务器未响应');

      // Technical detail is bounded and preserves exact token
      const detail = overlay?.querySelector('[data-testid="terminal-technical-detail"]');
      expect(detail?.textContent).toContain('keepalive_timeout');

      // Reconnect button is available and reconnect was not invoked automatically
      expect(overlay?.querySelector('[data-testid="btn-terminal-reconnect"]')).not.toBeNull();
      expect(reconnectSpy).not.toHaveBeenCalled();

      await safeUnmount(harness);
    });

    it('displays generic disconnect overlay when there is no exit code and no reason', async () => {
      const harness = mount(TerminalConnectionHarness, { target: container });
      harness.connect(HOST_A, SESSION_A);
      await flushUi();

      tauriClient.emitMockTerminalState({
        sessionId: SESSION_A.sessionId,
        generation: SESSION_A.generation,
        sequence: 1,
        state: 'disconnected',
        exitStatus: null,
        errorMessage: null,
        timestampUtc: Date.now(),
      });
      await flushUi();

      const overlay = container.querySelector('[data-testid="terminal-disconnected-state"]');
      expect(overlay).not.toBeNull();
      expect(overlay?.textContent).toContain('终端连接已断开');
      expect(overlay?.querySelector('[data-testid="btn-terminal-reconnect"]')).not.toBeNull();
    });

    it('displays connection error overlay', async () => {
      const harness = mount(TerminalConnectionHarness, { target: container });
      harness.connect(HOST_A, SESSION_A);
      await flushUi();

      tauriClient.emitMockTerminalState({
        sessionId: SESSION_A.sessionId,
        generation: SESSION_A.generation,
        sequence: 1,
        state: 'error',
        exitStatus: null,
        errorMessage: 'authentication failed for user ops',
        timestampUtc: Date.now(),
      });
      await flushUi();

      const overlay = container.querySelector('[data-testid="terminal-error-state"]');
      expect(overlay).not.toBeNull();
      expect(overlay?.textContent).toContain('authentication failed for user ops');
    });

    it('never reconnects automatically when exit or disconnect occurs', async () => {
      const reconnectSpy = vi.fn();
      const harness = mount(TerminalConnectionHarness, { target: container });
      harness.connect(HOST_A, SESSION_A);
      harness.setReconnectHandler(reconnectSpy);
      await flushUi();

      tauriClient.emitMockTerminalState({
        sessionId: SESSION_A.sessionId,
        generation: SESSION_A.generation,
        sequence: 1,
        state: 'disconnected',
        exitStatus: 1,
        errorMessage: 'abrupt drop',
        timestampUtc: Date.now(),
      });
      await flushUi();

      // Ensure no auto-reconnect occurred without user clicking
      expect(reconnectSpy).not.toHaveBeenCalled();
    });
  });

  describe('4. Session and Host Switching Isolation', () => {
    it('resets old exit code and reason when active host/session changes', async () => {
      const harness = mount(TerminalConnectionHarness, { target: container });
      harness.connect(HOST_A, SESSION_A);
      await flushUi();

      // Host A exits with nonzero 127
      tauriClient.emitMockTerminalState({
        sessionId: SESSION_A.sessionId,
        generation: SESSION_A.generation,
        sequence: 1,
        state: 'exit',
        exitStatus: 127,
        errorMessage: null,
        timestampUtc: Date.now(),
      });
      await flushUi();

      expect(container.querySelector('[data-testid="terminal-nonzero-exit-state"]')).not.toBeNull();

      // Switch to Host B (which is connected)
      harness.connect(HOST_B, SESSION_B);
      await flushUi();

      // Host A's exit status 127 must NOT appear on Host B
      expect(container.querySelector('[data-testid="terminal-nonzero-exit-state"]')).toBeNull();
      expect(container.querySelector('[data-testid="terminal-clean-exit-state"]')).toBeNull();
    });

    it('ignores events for Session A while Host B is active', async () => {
      const harness = mount(TerminalConnectionHarness, { target: container });
      harness.connect(HOST_B, SESSION_B);
      await flushUi();

      // Event for Session A arrives while Session B is active
      tauriClient.emitMockTerminalState({
        sessionId: SESSION_A.sessionId,
        generation: 1,
        sequence: 10,
        state: 'exit',
        exitStatus: 255,
        errorMessage: 'host a crashed',
        timestampUtc: Date.now(),
      });
      await flushUi();

      // Session B must stay undisturbed
      expect(container.querySelector('[data-testid="terminal-nonzero-exit-state"]')).toBeNull();
      expect(container.querySelector('[data-testid="terminal-abnormal-disconnect-state"]')).toBeNull();
    });
  });

  describe('5. Generation and Sequence Ordering Invariants', () => {
    it('discards out-of-order sequence events in the same generation', async () => {
      const harness = mount(TerminalConnectionHarness, { target: container });
      harness.connect(HOST_A, SESSION_A);
      await flushUi();

      // Newer sequence 2 arrives first (nonzero exit 1)
      tauriClient.emitMockTerminalState({
        sessionId: SESSION_A.sessionId,
        generation: 1,
        sequence: 2,
        state: 'exit',
        exitStatus: 1,
        errorMessage: null,
        timestampUtc: Date.now(),
      });
      await flushUi();

      expect(container.querySelector('[data-testid="terminal-nonzero-exit-state"]')).not.toBeNull();

      // Older sequence 1 arrives late (clean exit 0)
      tauriClient.emitMockTerminalState({
        sessionId: SESSION_A.sessionId,
        generation: 1,
        sequence: 1,
        state: 'exit',
        exitStatus: 0,
        errorMessage: null,
        timestampUtc: Date.now(),
      });
      await flushUi();

      // Sequence 1 must NOT overwrite sequence 2
      expect(container.querySelector('[data-testid="terminal-nonzero-exit-state"]')).not.toBeNull();
      expect(container.querySelector('[data-testid="terminal-clean-exit-state"]')).toBeNull();
    });

    it('discards older generation events and accepts newer generation events', async () => {
      const sessionGen2: SessionInfo = { ...SESSION_A, generation: 2 };
      const harness = mount(TerminalConnectionHarness, { target: container });
      harness.connect(HOST_A, sessionGen2);
      await flushUi();

      // Generation 2 state arrives (clean exit 0)
      tauriClient.emitMockTerminalState({
        sessionId: SESSION_A.sessionId,
        generation: 2,
        sequence: 1,
        state: 'exit',
        exitStatus: 0,
        errorMessage: null,
        timestampUtc: Date.now(),
      });
      await flushUi();

      expect(container.querySelector('[data-testid="terminal-clean-exit-state"]')).not.toBeNull();

      // Stale generation 1 event arrives (nonzero exit 1)
      tauriClient.emitMockTerminalState({
        sessionId: SESSION_A.sessionId,
        generation: 1,
        sequence: 99,
        state: 'exit',
        exitStatus: 1,
        errorMessage: null,
        timestampUtc: Date.now(),
      });
      await flushUi();

      // Stale generation 1 must NOT overwrite generation 2
      expect(container.querySelector('[data-testid="terminal-clean-exit-state"]')).not.toBeNull();
      expect(container.querySelector('[data-testid="terminal-nonzero-exit-state"]')).toBeNull();
    });

    it('preserves keepalive_timeout on SessionInfo refresh and rejects stale generation events', async () => {
      let reconnectInvoked = 0;
      const harness = safeMount(TerminalConnectionHarness, { target: container });
      harness.setReconnectHandler(() => {
        reconnectInvoked += 1;
      });

      // 1. Start connected at generation 2
      const connectedG2: SessionInfo = {
        ...SESSION_A,
        status: 'connected',
        generation: 2,
        errorMessage: null,
      };
      harness.connect(HOST_A, connectedG2);
      await flushUi();
      expect(container.querySelector('[data-testid="terminal-abnormal-disconnect-state"]')).toBeNull();

      // 2. Emit the final keepalive event on generation 2
      tauriClient.emitMockTerminalState({
        sessionId: SESSION_A.sessionId,
        generation: 2,
        sequence: 1,
        state: 'disconnected',
        exitStatus: null,
        errorMessage: 'keepalive_timeout',
        timestampUtc: Date.now(),
      });
      await flushUi();

      let overlay = container.querySelector('[data-testid="terminal-abnormal-disconnect-state"]');
      expect(overlay).not.toBeNull();
      let heading = overlay?.querySelector('[data-testid="terminal-disconnect-heading"]');
      expect(heading?.textContent).toBe('终端连接已断开：服务器未响应');
      let detail = overlay?.querySelector('[data-testid="terminal-technical-detail"]');
      expect(detail?.textContent).toContain('keepalive_timeout');

      // 3. Native closure advances authoritative SessionInfo to generation 3.
      // Its generation 2 final events remain legitimate; only G-2 or older is stale.
      const refreshedG3: SessionInfo = {
        ...SESSION_A,
        status: 'disconnected',
        generation: 3,
        errorMessage: 'keepalive_timeout',
      };
      harness.setSession(refreshedG3);
      await flushUi();

      // Verify real rendered explanation survives refresh
      overlay = container.querySelector('[data-testid="terminal-abnormal-disconnect-state"]');
      expect(overlay).not.toBeNull();
      heading = overlay?.querySelector('[data-testid="terminal-disconnect-heading"]');
      expect(heading?.textContent).toBe('终端连接已断开：服务器未响应');
      detail = overlay?.querySelector('[data-testid="terminal-technical-detail"]');
      expect(detail?.textContent).toContain('keepalive_timeout');

      // 4. A truly stale generation 1 event (G-2) arrives after refresh.
      tauriClient.emitMockTerminalState({
        sessionId: SESSION_A.sessionId,
        generation: 1,
        sequence: 99,
        state: 'disconnected',
        exitStatus: null,
        errorMessage: 'stale_channel_stream_ended',
        timestampUtc: Date.now(),
      });
      await flushUi();

      // The generation 2 final cause must survive this stale event.
      overlay = container.querySelector('[data-testid="terminal-abnormal-disconnect-state"]');
      expect(overlay).not.toBeNull();
      heading = overlay?.querySelector('[data-testid="terminal-disconnect-heading"]');
      expect(heading?.textContent).toBe('终端连接已断开：服务器未响应');
      detail = overlay?.querySelector('[data-testid="terminal-technical-detail"]');
      expect(detail?.textContent).toContain('keepalive_timeout');
      expect(detail?.textContent).not.toContain('stale_channel_stream_ended');

      // Verify stale event rejection via authoritative lifecycle reducer
      const currentLifecycles: Record<string, HostLifecycleSummary> = {
        [HOST_A.id]: {
          hostId: HOST_A.id,
          sessionId: SESSION_A.sessionId,
          generation: 2,
          sequence: 1,
          state: 'disconnected',
          exitStatus: null,
          errorMessage: 'keepalive_timeout',
          kind: 'abnormal_disconnect',
          label: '异常断开: 响应超时',
          tooltip: '终端连接已断开：服务器未响应 (keepalive_timeout)',
          isBenign: false,
          timestampUtc: Date.now(),
        },
      };
      const reduceResult = tauriClient.reduceTerminalLifecycleState(
        {
          sessionId: SESSION_A.sessionId,
          generation: 1,
          sequence: 99,
          state: 'disconnected',
          exitStatus: null,
          errorMessage: 'stale_channel_stream_ended',
          timestampUtc: Date.now(),
        },
        { [HOST_A.id]: refreshedG3 },
        currentLifecycles
      );
      expect(reduceResult.accepted).toBe(false);
      expect(reduceResult.rejectionReason).toBe('stale_generation');

      // 5. Verify reconnect remains a manual action and does not auto-reconnect
      const reconnectBtn = overlay?.querySelector('[data-testid="btn-terminal-reconnect"]');
      expect(reconnectBtn).not.toBeNull();
      expect(reconnectInvoked).toBe(0);

      // 6. Verify new session clears old explanation with existing harness methods
      const newSessionG4: SessionInfo = {
        ...SESSION_A,
        generation: 4,
        status: 'connecting',
        errorMessage: null,
      };
      harness.connect(HOST_A, newSessionG4);
      await flushUi();

      expect(container.querySelector('[data-testid="terminal-abnormal-disconnect-state"]')).toBeNull();
      expect(container.querySelector('[data-testid="terminal-connecting-state"]')).not.toBeNull();

      await safeUnmount(harness);
    });
  });

  describe('6. Reconnect Reset', () => {
    it('resets old exit code and reason when a new connection or reconnect occurs', async () => {
      const harness = mount(TerminalConnectionHarness, { target: container });
      harness.connect(HOST_A, SESSION_A);
      await flushUi();

      // Exit with error
      tauriClient.emitMockTerminalState({
        sessionId: SESSION_A.sessionId,
        generation: 1,
        sequence: 1,
        state: 'exit',
        exitStatus: 127,
        errorMessage: null,
        timestampUtc: Date.now(),
      });
      await flushUi();
      expect(container.querySelector('[data-testid="terminal-nonzero-exit-state"]')).not.toBeNull();

      // Explicit reconnect initiates with new generation and connecting status
      const reconnectedSession: SessionInfo = {
        ...SESSION_A,
        generation: 2,
        status: 'connecting',
        errorMessage: null,
      };
      harness.connect(HOST_A, reconnectedSession);
      await flushUi();

      // Nonzero exit overlay must be cleared
      expect(container.querySelector('[data-testid="terminal-nonzero-exit-state"]')).toBeNull();
      expect(container.querySelector('[data-testid="terminal-connecting-state"]')).not.toBeNull();
    });
  });

  describe('7. Closed & Untracked Session Isolation', () => {
    it('drops events for closed or unknown session IDs', async () => {
      const harness = mount(TerminalConnectionHarness, { target: container });
      harness.connect(HOST_A, SESSION_A);
      await flushUi();

      // Event for untracked session
      tauriClient.emitMockTerminalState({
        sessionId: 'sess-unknown-999',
        generation: 1,
        sequence: 1,
        state: 'disconnected',
        exitStatus: 255,
        errorMessage: 'untracked fatal error',
        timestampUtc: Date.now(),
      });
      await flushUi();

      // Active session A remains unaffected
      expect(container.querySelector('[data-testid="terminal-abnormal-disconnect-state"]')).toBeNull();
      expect(container.querySelector('[data-testid="terminal-nonzero-exit-state"]')).toBeNull();
    });
  });

  describe('8. Retained Single Real Command Input Surface (xterm)', () => {
    it('renders only the xterm surface and no secondary command input for real SSH', async () => {
      const harness = mount(TerminalConnectionHarness, { target: container });
      harness.connect(HOST_A, SESSION_A);
      await flushUi();

      // xterm container and hint dock are present
      expect(container.querySelector('[data-testid="xterm-screen-container"]')).not.toBeNull();
      expect(container.querySelector('[data-testid="terminal-input-hint"]')).not.toBeNull();

      // Secondary command input box must NOT be rendered for real sessions
      expect(container.querySelector('[data-testid="input-terminal-cmd"]')).toBeNull();
    });

    it('prefillCommand sends sanitized input without appending Enter for real sessions', async () => {
      const sendInputSpy = vi.spyOn(tauriClient, 'sendTerminalInput').mockResolvedValue({
        sessionId: SESSION_A.sessionId,
        lines: [],
        activePrompt: '$',
      });

      const harness = mount(TerminalConnectionHarness, { target: container });
      harness.connect(HOST_A, SESSION_A);
      await flushUi();

      // Prefill a command with trailing newlines
      harness.prefillCommand('ls -la\r\n');
      await flushUi();

      // Must have stripped \r\n and sent plain "ls -la" without trailing enter
      expect(sendInputSpy).toHaveBeenCalledWith(SESSION_A.sessionId, 'ls -la');
      expect(sendInputSpy).not.toHaveBeenCalledWith(expect.anything(), expect.stringMatching(/[\r\n]$/));
    });

    it('keeps demo command input box isolated for demo hosts', async () => {
      const harness = mount(TerminalConnectionHarness, { target: container });
      const demoSession: SessionInfo = { ...SESSION_A, hostId: HOST_DEMO.id, isDemo: true };
      harness.connect(HOST_DEMO, demoSession);
      await flushUi();

      // Demo command box is present
      expect(container.querySelector('[data-testid="input-terminal-cmd"]')).not.toBeNull();
      // Real xterm hint dock is hidden for demo
      expect(container.querySelector('[data-testid="terminal-input-hint"]')).toBeNull();
    });
  });

  describe('9. HostTabBar Lifecycle Summaries & Distinguishability', () => {
    it('displays clean exit summary with benign badge and tooltip', async () => {
      const harness = mount(HostTabBarHarness, { target: container });
      harness.setOpenHosts([HOST_A]);
      harness.setActiveHost(HOST_A);
      const disconnectedSession: SessionInfo = {
        ...SESSION_A,
        status: 'disconnected',
      };
      harness.setSessions({ [HOST_A.id]: disconnectedSession });

      const cleanSummary = tauriClient.buildLifecycleSummary(
        {
          sessionId: disconnectedSession.sessionId,
          generation: disconnectedSession.generation,
          sequence: 1,
          state: 'exit',
          exitStatus: 0,
          errorMessage: null,
          timestampUtc: 100,
        },
        HOST_A.id
      );
      harness.setLifecycles({ [HOST_A.id]: cleanSummary });
      await flushUi();

      const dot = container.querySelector(`[data-testid="tab-dot-${HOST_A.id}"]`);
      expect(dot?.classList.contains('clean-exit')).toBe(true);

      const badge = container.querySelector(`[data-testid="tab-lifecycle-${HOST_A.id}"]`);
      expect(badge?.textContent?.trim()).toBe('正常退出 (0)');
      expect(badge?.classList.contains('benign')).toBe(true);
      expect(badge?.classList.contains('error')).toBe(false);

      const subbar = container.querySelector('[data-testid="subbar-status-badge"]');
      expect(subbar?.textContent?.trim()).toBe('正常退出 (0)');
      expect(subbar?.classList.contains('badge-error')).toBe(false);
    });

    it('displays nonzero exit summary with error badge and distinct red indicator', async () => {
      const harness = mount(HostTabBarHarness, { target: container });
      harness.setOpenHosts([HOST_A]);
      harness.setActiveHost(HOST_A);
      const disconnectedSession: SessionInfo = {
        ...SESSION_A,
        status: 'disconnected',
      };
      harness.setSessions({ [HOST_A.id]: disconnectedSession });

      const nonzeroSummary = tauriClient.buildLifecycleSummary(
        {
          sessionId: disconnectedSession.sessionId,
          generation: disconnectedSession.generation,
          sequence: 1,
          state: 'exit',
          exitStatus: 127,
          errorMessage: null,
          timestampUtc: 100,
        },
        HOST_A.id
      );
      harness.setLifecycles({ [HOST_A.id]: nonzeroSummary });
      await flushUi();

      const dot = container.querySelector(`[data-testid="tab-dot-${HOST_A.id}"]`);
      expect(dot?.classList.contains('nonzero-exit')).toBe(true);

      const badge = container.querySelector(`[data-testid="tab-lifecycle-${HOST_A.id}"]`);
      expect(badge?.textContent?.trim()).toBe('异常退出 (127)');
      expect(badge?.classList.contains('error')).toBe(true);
      expect(badge?.classList.contains('benign')).toBe(false);

      const subbar = container.querySelector('[data-testid="subbar-status-badge"]');
      expect(subbar?.textContent?.trim()).toBe('异常退出 (127)');
      expect(subbar?.classList.contains('badge-error')).toBe(true);
    });

    it('displays abnormal disconnect summary distinct from benign disconnect', async () => {
      const harness = mount(HostTabBarHarness, { target: container });
      harness.setOpenHosts([HOST_A]);
      harness.setActiveHost(HOST_A);
      const disconnectedSession: SessionInfo = {
        ...SESSION_A,
        status: 'disconnected',
        errorMessage: 'read ECONNRESET',
      };
      harness.setSessions({ [HOST_A.id]: disconnectedSession });

      const abnormalSummary = tauriClient.buildLifecycleSummary(
        {
          sessionId: disconnectedSession.sessionId,
          generation: disconnectedSession.generation,
          sequence: 1,
          state: 'disconnected',
          exitStatus: null,
          errorMessage: 'read ECONNRESET',
          timestampUtc: 100,
        },
        HOST_A.id
      );
      harness.setLifecycles({ [HOST_A.id]: abnormalSummary });
      await flushUi();

      const dot = container.querySelector(`[data-testid="tab-dot-${HOST_A.id}"]`);
      expect(dot?.classList.contains('abnormal-disconnect')).toBe(true);

      const badge = container.querySelector(`[data-testid="tab-lifecycle-${HOST_A.id}"]`);
      expect(badge?.classList.contains('error')).toBe(true);
      expect(badge?.textContent).toContain('异常断开');

      const subbar = container.querySelector('[data-testid="subbar-status-badge"]');
      expect(subbar?.textContent).toContain('异常断开');
      expect(subbar?.classList.contains('badge-error')).toBe(true);
    });

    it('displays understandable tab badge and subbar for channel_stream_ended without raw code as primary text', async () => {
      const harness = safeMount(HostTabBarHarness, { target: container });
      harness.setOpenHosts([HOST_A]);
      harness.setActiveHost(HOST_A);
      const disconnectedSession: SessionInfo = {
        ...SESSION_A,
        status: 'disconnected',
        errorMessage: 'channel_stream_ended',
      };
      harness.setSessions({ [HOST_A.id]: disconnectedSession });

      const abnormalSummary = tauriClient.buildLifecycleSummary(
        {
          sessionId: disconnectedSession.sessionId,
          generation: disconnectedSession.generation,
          sequence: 1,
          state: 'disconnected',
          exitStatus: null,
          errorMessage: 'channel_stream_ended',
          timestampUtc: 100,
        },
        HOST_A.id
      );
      harness.setLifecycles({ [HOST_A.id]: abnormalSummary });
      await flushUi();

      const dot = container.querySelector(`[data-testid="tab-dot-${HOST_A.id}"]`);
      expect(dot?.classList.contains('abnormal-disconnect')).toBe(true);

      const badge = container.querySelector(`[data-testid="tab-lifecycle-${HOST_A.id}"]`);
      expect(badge?.classList.contains('error')).toBe(true);
      expect(badge?.textContent).toContain('通道流中断');
      expect(badge?.textContent).not.toBe('channel_stream_ended');

      const subbar = container.querySelector('[data-testid="subbar-status-badge"]');
      expect(subbar?.textContent).toContain('通道流中断');
      expect(subbar?.getAttribute('title')).toContain('channel_stream_ended');
      expect(subbar?.classList.contains('badge-error')).toBe(true);

      await safeUnmount(harness);
    });

    it('displays keepalive timeout summary with 响应超时 badge and error indicator', async () => {
      const harness = safeMount(HostTabBarHarness, { target: container });
      harness.setOpenHosts([HOST_A]);
      harness.setActiveHost(HOST_A);
      const disconnectedSession: SessionInfo = {
        ...SESSION_A,
        status: 'disconnected',
        errorMessage: 'keepalive_timeout',
      };
      harness.setSessions({ [HOST_A.id]: disconnectedSession });

      const keepaliveSummary = tauriClient.buildLifecycleSummary(
        {
          sessionId: disconnectedSession.sessionId,
          generation: disconnectedSession.generation,
          sequence: 1,
          state: 'disconnected',
          exitStatus: null,
          errorMessage: 'keepalive_timeout',
          timestampUtc: 100,
        },
        HOST_A.id
      );
      harness.setLifecycles({ [HOST_A.id]: keepaliveSummary });
      await flushUi();

      const dot = container.querySelector(`[data-testid="tab-dot-${HOST_A.id}"]`);
      expect(dot?.classList.contains('abnormal-disconnect')).toBe(true);

      const badge = container.querySelector(`[data-testid="tab-lifecycle-${HOST_A.id}"]`);
      expect(badge?.classList.contains('error')).toBe(true);
      expect(badge?.textContent?.trim()).toBe('异常断开: 响应超时');

      const subbar = container.querySelector('[data-testid="subbar-status-badge"]');
      expect(subbar?.textContent?.trim()).toBe('异常断开: 响应超时');
      expect(subbar?.classList.contains('badge-error')).toBe(true);

      await safeUnmount(harness);
    });
  });

  describe('10. Real Sequence and App Merge Coverage', () => {
    it('exercises Exit(0) -> EOF -> Disconnected on generation G, and preserves clean_exit when SessionInfo advances to generation G+1', () => {
      const initialSession: SessionInfo = {
        sessionId: 'sess-merge-01',
        hostId: 'host-merge-01',
        hostName: 'merge-host',
        status: 'connected',
        connectedAtUtc: 1700000000,
        lastActivityUtc: 1700000000,
        errorMessage: null,
        isDemo: false,
        generation: 2,
      };

      let sessions: Record<string, SessionInfo> = {
        ['host-merge-01']: initialSession,
      };

      let lifecycles: Record<string, HostLifecycleSummary> = {
        ['host-merge-01']: {
          hostId: 'host-merge-01',
          sessionId: 'sess-merge-01',
          generation: 2,
          sequence: 0,
          state: 'connected',
          exitStatus: null,
          errorMessage: null,
          kind: 'connected',
          label: '已连接',
          tooltip: '会话已安全连接',
          isBenign: true,
          timestampUtc: 1700000000,
        },
      };

      // 1. Exit event (generation 2, seq 10, exitStatus 0)
      const exitEvent: TerminalStateEvent = {
        sessionId: 'sess-merge-01',
        generation: 2,
        sequence: 10,
        state: 'exit',
        exitStatus: 0,
        errorMessage: null,
        timestampUtc: 1700000010,
      };
      const res1 = tauriClient.reduceTerminalLifecycleState(exitEvent, sessions, lifecycles);
      expect(res1.accepted).toBe(true);
      expect(res1.summary?.kind).toBe('clean_exit');
      expect(res1.summary?.exitStatus).toBe(0);
      expect(res1.summary?.label).toBe('正常退出 (0)');
      expect(res1.summary?.sequence).toBe(10);
      expect(res1.summary?.isBenign).toBe(true);
      lifecycles = res1.nextLifecycles;

      // 2. Optional EOF event (generation 2, seq 11, exitStatus 0)
      const eofEvent: TerminalStateEvent = {
        sessionId: 'sess-merge-01',
        generation: 2,
        sequence: 11,
        state: 'eof',
        exitStatus: 0,
        errorMessage: null,
        timestampUtc: 1700000011,
      };
      const res2 = tauriClient.reduceTerminalLifecycleState(eofEvent, sessions, lifecycles);
      expect(res2.accepted).toBe(true);
      expect(res2.summary?.kind).toBe('eof');
      expect(res2.summary?.sequence).toBe(11);
      expect(res2.summary?.exitStatus).toBe(0);
      lifecycles = res2.nextLifecycles;

      // 3. Disconnected event (generation 2, seq 12, exitStatus 0, no error)
      const discEvent: TerminalStateEvent = {
        sessionId: 'sess-merge-01',
        generation: 2,
        sequence: 12,
        state: 'disconnected',
        exitStatus: 0,
        errorMessage: null,
        timestampUtc: 1700000012,
      };
      const res3 = tauriClient.reduceTerminalLifecycleState(discEvent, sessions, lifecycles);
      expect(res3.accepted).toBe(true);
      expect(res3.summary?.kind).toBe('clean_exit');
      expect(res3.summary?.label).toBe('正常退出 (0)');
      expect(res3.summary?.exitStatus).toBe(0);
      expect(res3.summary?.sequence).toBe(12);
      expect(res3.summary?.isBenign).toBe(true);
      lifecycles = res3.nextLifecycles;

      // 4. Authoritative SessionInfo advances to generation G+1 (generation: 3, status: 'disconnected')
      sessions = {
        ['host-merge-01']: {
          ...initialSession,
          generation: 3,
          status: 'disconnected',
          errorMessage: null,
        },
      };
      lifecycles = tauriClient.syncAuthoritativeSessionLifecycles(sessions, lifecycles);

      // Assert final summary remains truthful clean_exit 0 and is not erased by generation advance
      const finalSummary = lifecycles['host-merge-01'];
      expect(finalSummary).toBeDefined();
      expect(finalSummary!.kind).toBe('clean_exit');
      expect(finalSummary!.label).toBe('正常退出 (0)');
      expect(finalSummary!.exitStatus).toBe(0);
      expect(finalSummary!.isBenign).toBe(true);
      expect(finalSummary!.generation).toBe(2);
      expect(finalSummary!.sequence).toBe(12);
    });

    it('exercises Exit(nonzero) -> EOF -> Disconnected on generation G, preserving nonzero_exit when SessionInfo advances to G+1', () => {
      const initialSession: SessionInfo = {
        sessionId: 'sess-merge-02',
        hostId: 'host-merge-02',
        hostName: 'merge-host-2',
        status: 'connected',
        connectedAtUtc: 1700000000,
        lastActivityUtc: 1700000000,
        errorMessage: null,
        isDemo: false,
        generation: 4,
      };

      let sessions: Record<string, SessionInfo> = {
        ['host-merge-02']: initialSession,
      };

      let lifecycles: Record<string, HostLifecycleSummary> = {};

      // 1. Exit 130
      const exitEvent: TerminalStateEvent = {
        sessionId: 'sess-merge-02',
        generation: 4,
        sequence: 1,
        state: 'exit',
        exitStatus: 130,
        errorMessage: null,
        timestampUtc: 1700000010,
      };
      const res1 = tauriClient.reduceTerminalLifecycleState(exitEvent, sessions, lifecycles);
      expect(res1.accepted).toBe(true);
      expect(res1.summary?.kind).toBe('nonzero_exit');
      expect(res1.summary?.label).toBe('异常退出 (130)');
      expect(res1.summary?.exitStatus).toBe(130);
      expect(res1.summary?.isBenign).toBe(false);
      lifecycles = res1.nextLifecycles;

      // 2. EOF
      const eofEvent: TerminalStateEvent = {
        sessionId: 'sess-merge-02',
        generation: 4,
        sequence: 2,
        state: 'eof',
        exitStatus: 130,
        errorMessage: null,
        timestampUtc: 1700000011,
      };
      const res2 = tauriClient.reduceTerminalLifecycleState(eofEvent, sessions, lifecycles);
      expect(res2.accepted).toBe(true);
      lifecycles = res2.nextLifecycles;

      // 3. Disconnected
      const discEvent: TerminalStateEvent = {
        sessionId: 'sess-merge-02',
        generation: 4,
        sequence: 3,
        state: 'disconnected',
        exitStatus: 130,
        errorMessage: null,
        timestampUtc: 1700000012,
      };
      const res3 = tauriClient.reduceTerminalLifecycleState(discEvent, sessions, lifecycles);
      expect(res3.accepted).toBe(true);
      expect(res3.summary?.kind).toBe('nonzero_exit');
      expect(res3.summary?.label).toBe('异常退出 (130)');
      expect(res3.summary?.isBenign).toBe(false);
      lifecycles = res3.nextLifecycles;

      // 4. SessionInfo changes to disconnected generation G+1
      sessions = {
        ['host-merge-02']: {
          ...initialSession,
          generation: 5,
          status: 'disconnected',
          errorMessage: null,
        },
      };
      lifecycles = tauriClient.syncAuthoritativeSessionLifecycles(sessions, lifecycles);

      // Assert nonzero summary is preserved truthfully
      const finalSummary = lifecycles['host-merge-02'];
      expect(finalSummary).toBeDefined();
      expect(finalSummary!.kind).toBe('nonzero_exit');
      expect(finalSummary!.label).toBe('异常退出 (130)');
      expect(finalSummary!.exitStatus).toBe(130);
      expect(finalSummary!.isBenign).toBe(false);
    });

    it('handles Exit -> Disconnected without EOF (optional EOF omitted)', () => {
      const initialSession: SessionInfo = {
        sessionId: 'sess-merge-03',
        hostId: 'host-merge-03',
        hostName: 'merge-host-3',
        status: 'connected',
        connectedAtUtc: 1700000000,
        lastActivityUtc: 1700000000,
        errorMessage: null,
        isDemo: false,
        generation: 1,
      };
      let sessions = { ['host-merge-03']: initialSession };
      let lifecycles: Record<string, HostLifecycleSummary> = {};

      // Exit
      const r1 = tauriClient.reduceTerminalLifecycleState({
        sessionId: 'sess-merge-03',
        generation: 1,
        sequence: 1,
        state: 'exit',
        exitStatus: 0,
        errorMessage: null,
        timestampUtc: 100,
      }, sessions, lifecycles);
      lifecycles = r1.nextLifecycles;

      // Disconnected directly without EOF
      const r2 = tauriClient.reduceTerminalLifecycleState({
        sessionId: 'sess-merge-03',
        generation: 1,
        sequence: 2,
        state: 'disconnected',
        exitStatus: 0,
        errorMessage: null,
        timestampUtc: 101,
      }, sessions, lifecycles);
      expect(r2.accepted).toBe(true);
      expect(r2.summary?.kind).toBe('clean_exit');
      lifecycles = r2.nextLifecycles;

      // Advance SessionInfo to generation 2 disconnected
      sessions = {
        ['host-merge-03']: {
          ...initialSession,
          generation: 2,
          status: 'disconnected',
        },
      };
      lifecycles = tauriClient.syncAuthoritativeSessionLifecycles(sessions, lifecycles);
      expect(lifecycles['host-merge-03']?.kind).toBe('clean_exit');
    });

    it('rejects stale generations older than current authoritative session', () => {
      const activeSession: SessionInfo = {
        sessionId: 'sess-guard-01',
        hostId: 'host-guard-01',
        hostName: 'guard-host',
        status: 'connected',
        connectedAtUtc: 100,
        lastActivityUtc: 100,
        errorMessage: null,
        isDemo: false,
        generation: 3,
      };
      const sessions = { ['host-guard-01']: activeSession };
      const lifecycles: Record<string, HostLifecycleSummary> = {
        ['host-guard-01']: {
          hostId: 'host-guard-01',
          sessionId: 'sess-guard-01',
          generation: 3,
          sequence: 1,
          state: 'connected',
          exitStatus: null,
          errorMessage: null,
          kind: 'connected',
          label: '已连接',
          tooltip: '已连接',
          isBenign: true,
          timestampUtc: 100,
        },
      };

      // Stale generation 2 (< active generation 3)
      const staleEv: TerminalStateEvent = {
        sessionId: 'sess-guard-01',
        generation: 2,
        sequence: 99,
        state: 'exit',
        exitStatus: 0,
        errorMessage: null,
        timestampUtc: 101,
      };
      const r1 = tauriClient.reduceTerminalLifecycleState(staleEv, sessions, lifecycles);
      expect(r1.accepted).toBe(false);
      expect(r1.rejectionReason).toBe('stale_generation');

      // If session is disconnected at generation 3, manager advanced generation from 2 -> 3.
      // Generation 2 is acceptable as just-closed (3 - 1 = 2), but generation 1 is stale (< 2).
      const discSessions = {
        ['host-guard-01']: { ...activeSession, status: 'disconnected' as const, generation: 3 },
      };
      const staleEvGen1: TerminalStateEvent = {
        sessionId: 'sess-guard-01',
        generation: 1,
        sequence: 99,
        state: 'exit',
        exitStatus: 0,
        errorMessage: null,
        timestampUtc: 101,
      };
      const r2 = tauriClient.reduceTerminalLifecycleState(staleEvGen1, discSessions, lifecycles);
      expect(r2.accepted).toBe(false);
      expect(r2.rejectionReason).toBe('stale_generation');
    });

    it('rejects out-of-order and duplicate same-generation sequence numbers', () => {
      const session: SessionInfo = {
        sessionId: 'sess-seq-01',
        hostId: 'host-seq-01',
        hostName: 'seq-host',
        status: 'connected',
        connectedAtUtc: 100,
        lastActivityUtc: 100,
        errorMessage: null,
        isDemo: false,
        generation: 1,
      };
      const sessions = { ['host-seq-01']: session };
      const lifecycles: Record<string, HostLifecycleSummary> = {
        ['host-seq-01']: {
          hostId: 'host-seq-01',
          sessionId: 'sess-seq-01',
          generation: 1,
          sequence: 5,
          state: 'exit',
          exitStatus: 1,
          errorMessage: null,
          kind: 'nonzero_exit',
          label: '异常退出 (1)',
          tooltip: '',
          isBenign: false,
          timestampUtc: 100,
        },
      };

      // Out-of-order sequence (sequence 3 <= existing sequence 5)
      const outOfOrderEv: TerminalStateEvent = {
        sessionId: 'sess-seq-01',
        generation: 1,
        sequence: 3,
        state: 'exit',
        exitStatus: 0,
        errorMessage: null,
        timestampUtc: 101,
      };
      const r1 = tauriClient.reduceTerminalLifecycleState(outOfOrderEv, sessions, lifecycles);
      expect(r1.accepted).toBe(false);
      expect(r1.rejectionReason).toBe('out_of_order_sequence');

      // Duplicate sequence (sequence 5 == existing sequence 5)
      const duplicateEv: TerminalStateEvent = {
        ...outOfOrderEv,
        sequence: 5,
      };
      const r2 = tauriClient.reduceTerminalLifecycleState(duplicateEv, sessions, lifecycles);
      expect(r2.accepted).toBe(false);
      expect(r2.rejectionReason).toBe('out_of_order_sequence');

      // Newer sequence (sequence 6 > existing sequence 5) is accepted
      const newerEv: TerminalStateEvent = {
        ...outOfOrderEv,
        sequence: 6,
      };
      const r3 = tauriClient.reduceTerminalLifecycleState(newerEv, sessions, lifecycles);
      expect(r3.accepted).toBe(true);
      expect(r3.summary?.sequence).toBe(6);
    });

    it('rejects events with a different session ID or for untracked sessions', () => {
      const session: SessionInfo = {
        sessionId: 'sess-track-01',
        hostId: 'host-track-01',
        hostName: 'track-host',
        status: 'connected',
        connectedAtUtc: 100,
        lastActivityUtc: 100,
        errorMessage: null,
        isDemo: false,
        generation: 1,
      };
      const sessions = { ['host-track-01']: session };
      const lifecycles: Record<string, HostLifecycleSummary> = {};

      // Completely untracked session ID
      const untrackedEv: TerminalStateEvent = {
        sessionId: 'sess-unknown-999',
        generation: 1,
        sequence: 1,
        state: 'exit',
        exitStatus: 0,
        errorMessage: null,
        timestampUtc: 100,
      };
      const r1 = tauriClient.reduceTerminalLifecycleState(untrackedEv, sessions, lifecycles);
      expect(r1.accepted).toBe(false);
      expect(r1.rejectionReason).toBe('untracked_session');

      // Conflicting session on host tab with generation <= existing
      const existingLifecycles: Record<string, HostLifecycleSummary> = {
        ['host-track-01']: {
          hostId: 'host-track-01',
          sessionId: 'sess-old-tab',
          generation: 2,
          sequence: 1,
          state: 'connected',
          exitStatus: null,
          errorMessage: null,
          kind: 'connected',
          label: '已连接',
          tooltip: '',
          isBenign: true,
          timestampUtc: 100,
        },
      };
      const conflictEv: TerminalStateEvent = {
        sessionId: 'sess-track-01',
        generation: 2, // generation <= existing.generation (2 <= 2), but sessionId doesn't match
        sequence: 2,
        state: 'exit',
        exitStatus: 0,
        errorMessage: null,
        timestampUtc: 101,
      };
      const r2 = tauriClient.reduceTerminalLifecycleState(conflictEv, sessions, existingLifecycles);
      expect(r2.accepted).toBe(false);
      expect(r2.rejectionReason).toBe('stale_or_conflicting_session');
    });

    it('rejects events after host/session is removed from workspace', () => {
      // Empty sessions map (host was closed/removed)
      const sessions: Record<string, SessionInfo> = {};
      const lifecycles: Record<string, HostLifecycleSummary> = {};

      const ev: TerminalStateEvent = {
        sessionId: 'sess-removed-01',
        generation: 1,
        sequence: 1,
        state: 'exit',
        exitStatus: 0,
        errorMessage: null,
        timestampUtc: 100,
      };
      const r = tauriClient.reduceTerminalLifecycleState(ev, sessions, lifecycles);
      expect(r.accepted).toBe(false);
      expect(r.rejectionReason).toBe('untracked_session');
      expect(r.nextLifecycles).toEqual({});
    });

    it('ui sequence test: truthful Exit -> EOF -> Disconnected does not cross hosts and is reset by explicit reconnect', async () => {
      const terminalHarness = mount(TerminalConnectionHarness, { target: container });
      const tabHarness = mount(HostTabBarHarness, { target: container });

      let sessionA: SessionInfo = { ...SESSION_A, generation: 1, status: 'connected' };
      let sessionB: SessionInfo = { ...SESSION_B, generation: 1, status: 'connected' };
      let sessions: Record<string, SessionInfo> = {
        [HOST_A.id]: sessionA,
        [HOST_B.id]: sessionB,
      };
      let lifecycles: Record<string, HostLifecycleSummary> = {};

      tabHarness.setOpenHosts([HOST_A, HOST_B]);
      tabHarness.setActiveHost(HOST_A);
      tabHarness.setSessions(sessions);
      tabHarness.setLifecycles(lifecycles);

      terminalHarness.connect(HOST_A, sessionA);
      terminalHarness.setLifecycle(null);
      await flushUi();

      // 1. Process Exit(0) on Host A
      const exitEv: TerminalStateEvent = {
        sessionId: SESSION_A.sessionId,
        generation: 1,
        sequence: 1,
        state: 'exit',
        exitStatus: 0,
        errorMessage: null,
        timestampUtc: Date.now(),
      };
      lifecycles = tauriClient.reduceTerminalLifecycleState(exitEv, sessions, lifecycles).nextLifecycles;

      // 2. Process EOF(0) on Host A
      const eofEv: TerminalStateEvent = {
        sessionId: SESSION_A.sessionId,
        generation: 1,
        sequence: 2,
        state: 'eof',
        exitStatus: 0,
        errorMessage: null,
        timestampUtc: Date.now(),
      };
      lifecycles = tauriClient.reduceTerminalLifecycleState(eofEv, sessions, lifecycles).nextLifecycles;

      // 3. Process Disconnected(0) on Host A
      const discEv: TerminalStateEvent = {
        sessionId: SESSION_A.sessionId,
        generation: 1,
        sequence: 3,
        state: 'disconnected',
        exitStatus: 0,
        errorMessage: null,
        timestampUtc: Date.now(),
      };
      lifecycles = tauriClient.reduceTerminalLifecycleState(discEv, sessions, lifecycles).nextLifecycles;

      // 4. Native manager advances Host A SessionInfo to generation 2 disconnected
      sessionA = {
        ...sessionA,
        generation: 2,
        status: 'disconnected',
      };
      sessions = {
        ...sessions,
        [HOST_A.id]: sessionA,
      };
      lifecycles = tauriClient.syncAuthoritativeSessionLifecycles(sessions, lifecycles);

      // Update harnesses with synchronized authoritative state
      tabHarness.setSessions(sessions);
      tabHarness.setLifecycles(lifecycles);
      terminalHarness.connect(HOST_A, sessionA);
      terminalHarness.setLifecycle(lifecycles[HOST_A.id] ?? null);
      await flushUi();

      // Verify Host A displays truthful clean-exit feedback on tab and terminal
      const tabDotA = container.querySelector(`[data-testid="tab-dot-${HOST_A.id}"]`);
      expect(tabDotA?.classList.contains('clean-exit')).toBe(true);

      const tabBadgeA = container.querySelector(`[data-testid="tab-lifecycle-${HOST_A.id}"]`);
      expect(tabBadgeA?.textContent?.trim()).toBe('正常退出 (0)');
      expect(tabBadgeA?.classList.contains('benign')).toBe(true);

      const terminalOverlayA = container.querySelector('[data-testid="terminal-clean-exit-state"]');
      expect(terminalOverlayA).not.toBeNull();
      expect(terminalOverlayA?.textContent).toContain('远程进程已正常退出 (退出码 0)');

      // Verify Host B is completely isolated: no exit badge, tab dot is connected
      const tabDotB = container.querySelector(`[data-testid="tab-dot-${HOST_B.id}"]`);
      expect(tabDotB?.classList.contains('clean-exit')).toBe(false);
      expect(tabDotB?.classList.contains('connected')).toBe(true);
      expect(container.querySelector(`[data-testid="tab-lifecycle-${HOST_B.id}"]`)).toBeNull();

      // Switch terminal to Host B: clean exit overlay must not appear on Host B
      terminalHarness.connect(HOST_B, sessionB);
      terminalHarness.setLifecycle(lifecycles[HOST_B.id] || null);
      await flushUi();
      expect(container.querySelector('[data-testid="terminal-clean-exit-state"]')).toBeNull();

      // Switch back to Host A
      terminalHarness.connect(HOST_A, sessionA);
      terminalHarness.setLifecycle(lifecycles[HOST_A.id] ?? null);
      await flushUi();
      expect(container.querySelector('[data-testid="terminal-clean-exit-state"]')).not.toBeNull();

      // 5. Explicit reconnect on Host A: resets lifecycle to connecting
      const reconnectSession: SessionInfo = {
        ...SESSION_A,
        generation: 3,
        status: 'connecting',
        errorMessage: null,
      };
      sessions = { ...sessions, [HOST_A.id]: reconnectSession };
      lifecycles = {
        ...lifecycles,
        [HOST_A.id]: {
          hostId: HOST_A.id,
          sessionId: '',
          generation: 0,
          sequence: 0,
          state: 'connecting',
          exitStatus: null,
          errorMessage: null,
          kind: 'connecting',
          label: '连接中...',
          tooltip: '正在连接...',
          isBenign: true,
          timestampUtc: Date.now(),
        },
      };

      tabHarness.setSessions(sessions);
      tabHarness.setLifecycles(lifecycles);
      terminalHarness.connect(HOST_A, reconnectSession);
      terminalHarness.setLifecycle(lifecycles[HOST_A.id] ?? null);
      await flushUi();

      // Clean exit overlay must be cleared, connecting overlay shown, tab dot resets to connecting
      expect(container.querySelector('[data-testid="terminal-clean-exit-state"]')).toBeNull();
      expect(container.querySelector('[data-testid="terminal-connecting-state"]')).not.toBeNull();
      const tabDotAReconnect = container.querySelector(`[data-testid="tab-dot-${HOST_A.id}"]`);
      expect(tabDotAReconnect?.classList.contains('clean-exit')).toBe(false);
      expect(tabDotAReconnect?.classList.contains('connecting')).toBe(true);
    });
  });

  describe('11. Authoritative Session Liveness & Dropped/Missing Event Resilience', () => {
    it('handles connected -> authoritative disconnected with no matching event: TerminalPanel & HostTabBar show disconnected, prior connected summary cannot override', async () => {
      const tabHarness = mount(HostTabBarHarness, { target: container });
      tabHarness.setOpenHosts([HOST_A]);
      tabHarness.setActiveHost(HOST_A);

      const terminalHarness = mount(TerminalConnectionHarness, { target: container });

      // 1. Initially connected with a prior 'connected' summary
      let sessions: Record<string, SessionInfo> = { [HOST_A.id]: SESSION_A };
      let lifecycles: Record<string, HostLifecycleSummary> = {
        [HOST_A.id]: {
          hostId: HOST_A.id,
          sessionId: SESSION_A.sessionId,
          generation: SESSION_A.generation,
          sequence: 1,
          state: 'connected',
          exitStatus: null,
          errorMessage: null,
          kind: 'connected',
          label: '已连接',
          tooltip: '会话已安全连接',
          isBenign: true,
          timestampUtc: Date.now(),
        },
      };

      tabHarness.setSessions(sessions);
      tabHarness.setLifecycles(lifecycles);
      terminalHarness.connect(HOST_A, SESSION_A);
      terminalHarness.setLifecycle(lifecycles[HOST_A.id] ?? null);
      await flushUi();

      expect(container.querySelector(`[data-testid="tab-dot-${HOST_A.id}"]`)?.classList.contains('connected')).toBe(true);
      expect(container.querySelector('.status-indicator-dot')?.classList.contains('connected')).toBe(true);

      // 2. Authoritative SessionInfo changes to disconnected, but terminal event was DROPPED (no event received)
      const disconnectedSession: SessionInfo = {
        ...SESSION_A,
        status: 'disconnected',
        errorMessage: null,
      };
      sessions = { [HOST_A.id]: disconnectedSession };

      // Case A: Even before lifecycle sync (or if lifecycles still has stale 'connected' summary)
      // HostTabBar must NOT show connected because authoritative SessionInfo is disconnected!
      tabHarness.setSessions(sessions);
      await flushUi();
      const tabDotBeforeSync = container.querySelector(`[data-testid="tab-dot-${HOST_A.id}"]`);
      expect(tabDotBeforeSync?.classList.contains('connected')).toBe(false);
      expect(tabDotBeforeSync?.classList.contains('disconnected')).toBe(true);
      const subbarBeforeSync = container.querySelector('[data-testid="subbar-status-badge"]');
      expect(subbarBeforeSync?.textContent?.trim()).toBe('已断开');
      expect(subbarBeforeSync?.classList.contains('badge-connected')).toBe(false);
      expect(subbarBeforeSync?.classList.contains('badge-error')).toBe(false);

      // TerminalPanel with disconnected session and stale lifecycle must NOT show connected!
      terminalHarness.connect(HOST_A, disconnectedSession);
      await flushUi();
      const termDotBeforeSync = container.querySelector('.status-indicator-dot');
      expect(termDotBeforeSync?.classList.contains('connected')).toBe(false);
      expect(container.querySelector('[data-testid="terminal-disconnected-state"]')).not.toBeNull();
      expect(container.querySelector('[data-testid="terminal-disconnected-state"]')?.textContent).toContain('终端连接已断开');

      // Case B: Background syncAuthoritativeSessionLifecycles runs
      lifecycles = tauriClient.syncAuthoritativeSessionLifecycles(sessions, lifecycles);
      expect(lifecycles[HOST_A.id]?.state).toBe('disconnected');
      expect(lifecycles[HOST_A.id]?.kind).toBe('disconnected');
      expect(lifecycles[HOST_A.id]?.label).toBe('已断开');

      tabHarness.setLifecycles(lifecycles);
      terminalHarness.setLifecycle(lifecycles[HOST_A.id] ?? null);
      await flushUi();

      const tabDotAfterSync = container.querySelector(`[data-testid="tab-dot-${HOST_A.id}"]`);
      expect(tabDotAfterSync?.classList.contains('connected')).toBe(false);
      expect(tabDotAfterSync?.classList.contains('disconnected')).toBe(true);
      const subbarAfterSync = container.querySelector('[data-testid="subbar-status-badge"]');
      expect(subbarAfterSync?.textContent?.trim()).toBe('已断开');
      expect(subbarAfterSync?.classList.contains('badge-connected')).toBe(false);
      expect(subbarAfterSync?.classList.contains('badge-error')).toBe(false);
      const termDotAfterSync = container.querySelector('.status-indicator-dot');
      expect(termDotAfterSync?.classList.contains('connected')).toBe(false);
      expect(container.querySelector('[data-testid="terminal-disconnected-state"]')).not.toBeNull();
    });

    it('handles connected -> authoritative error with no matching event: TerminalPanel & HostTabBar show error, prior connected summary cannot override', async () => {
      const tabHarness = mount(HostTabBarHarness, { target: container });
      tabHarness.setOpenHosts([HOST_A]);
      tabHarness.setActiveHost(HOST_A);

      const terminalHarness = mount(TerminalConnectionHarness, { target: container });

      // 1. Initially connected with a prior 'connected' summary
      let sessions: Record<string, SessionInfo> = { [HOST_A.id]: SESSION_A };
      let lifecycles: Record<string, HostLifecycleSummary> = {
        [HOST_A.id]: {
          hostId: HOST_A.id,
          sessionId: SESSION_A.sessionId,
          generation: SESSION_A.generation,
          sequence: 1,
          state: 'connected',
          exitStatus: null,
          errorMessage: null,
          kind: 'connected',
          label: '已连接',
          tooltip: '会话已安全连接',
          isBenign: true,
          timestampUtc: Date.now(),
        },
      };

      tabHarness.setSessions(sessions);
      tabHarness.setLifecycles(lifecycles);
      terminalHarness.connect(HOST_A, SESSION_A);
      terminalHarness.setLifecycle(lifecycles[HOST_A.id] ?? null);
      await flushUi();

      // 2. Authoritative SessionInfo transitions to error, but terminal event was DROPPED
      const errorSession: SessionInfo = {
        ...SESSION_A,
        status: 'error',
        errorMessage: 'Connection closed by remote host',
      };
      sessions = { [HOST_A.id]: errorSession };

      // Stale connected summary in lifecycles cannot override authoritative error
      tabHarness.setSessions(sessions);
      await flushUi();
      const tabDot = container.querySelector(`[data-testid="tab-dot-${HOST_A.id}"]`);
      expect(tabDot?.classList.contains('connected')).toBe(false);
      expect(tabDot?.classList.contains('error')).toBe(true);

      const subbarErrorBeforeSync = container.querySelector('[data-testid="subbar-status-badge"]');
      expect(subbarErrorBeforeSync?.textContent?.trim()).toContain('连接失败');
      expect(subbarErrorBeforeSync?.classList.contains('badge-connected')).toBe(false);
      expect(subbarErrorBeforeSync?.classList.contains('badge-error')).toBe(true);

      terminalHarness.connect(HOST_A, errorSession);
      await flushUi();
      const termDot = container.querySelector('.status-indicator-dot');
      expect(termDot?.classList.contains('connected')).toBe(false);
      expect(termDot?.classList.contains('error')).toBe(true);
      const errorOverlay = container.querySelector('[data-testid="terminal-error-state"]');
      expect(errorOverlay).not.toBeNull();
      expect(errorOverlay?.textContent).toContain('Connection closed by remote host');

      // After syncAuthoritativeSessionLifecycles
      lifecycles = tauriClient.syncAuthoritativeSessionLifecycles(sessions, lifecycles);
      expect(lifecycles[HOST_A.id]?.state).toBe('error');
      expect(lifecycles[HOST_A.id]?.kind).toBe('error');
      expect(lifecycles[HOST_A.id]?.isBenign).toBe(false);

      tabHarness.setLifecycles(lifecycles);
      terminalHarness.setLifecycle(lifecycles[HOST_A.id] ?? null);
      await flushUi();

      const tabBadge = container.querySelector(`[data-testid="tab-lifecycle-${HOST_A.id}"]`);
      expect(tabBadge?.textContent).toContain('连接失败');
      expect(tabBadge?.classList.contains('error')).toBe(true);

      const subbarErrorAfterSync = container.querySelector('[data-testid="subbar-status-badge"]');
      expect(subbarErrorAfterSync?.textContent?.trim()).toContain('连接失败');
      expect(subbarErrorAfterSync?.classList.contains('badge-connected')).toBe(false);
      expect(subbarErrorAfterSync?.classList.contains('badge-error')).toBe(true);
    });

    it('retains truthful Exit (0 & nonzero) and EOF details when manager advances generation G to G+1 after PTY close', async () => {
      const tabHarness = mount(HostTabBarHarness, { target: container });
      tabHarness.setOpenHosts([HOST_A]);
      tabHarness.setActiveHost(HOST_A);

      const terminalHarness = mount(TerminalConnectionHarness, { target: container });

      // Part A: Clean exit 0 with generation advance from 1 to 2
      let sessionA: SessionInfo = { ...SESSION_A, generation: 1, status: 'connected' };
      let sessions = { [HOST_A.id]: sessionA };
      let lifecycles: Record<string, HostLifecycleSummary> = {};

      tabHarness.setSessions(sessions);
      tabHarness.setLifecycles(lifecycles);
      terminalHarness.connect(HOST_A, sessionA);
      await flushUi();

      // Native event: clean exit 0
      const exit0Event: TerminalStateEvent = {
        sessionId: sessionA.sessionId,
        generation: 1,
        sequence: 1,
        state: 'exit',
        exitStatus: 0,
        errorMessage: null,
        timestampUtc: 100,
      };
      lifecycles = tauriClient.reduceTerminalLifecycleState(exit0Event, sessions, lifecycles).nextLifecycles;

      // Native manager advances SessionInfo to generation 2 disconnected
      sessionA = { ...sessionA, generation: 2, status: 'disconnected' };
      sessions = { [HOST_A.id]: sessionA };
      lifecycles = tauriClient.syncAuthoritativeSessionLifecycles(sessions, lifecycles);

      // Must retain clean_exit (0) and not be wiped to generic disconnected
      expect(lifecycles[HOST_A.id]?.kind).toBe('clean_exit');
      expect(lifecycles[HOST_A.id]?.exitStatus).toBe(0);

      tabHarness.setSessions(sessions);
      tabHarness.setLifecycles(lifecycles);
      terminalHarness.connect(HOST_A, sessionA);
      terminalHarness.setLifecycle(lifecycles[HOST_A.id] ?? null);
      await flushUi();

      const tabDotA = container.querySelector(`[data-testid="tab-dot-${HOST_A.id}"]`);
      expect(tabDotA?.classList.contains('clean-exit')).toBe(true);
      const tabBadgeA = container.querySelector(`[data-testid="tab-lifecycle-${HOST_A.id}"]`);
      expect(tabBadgeA?.textContent?.trim()).toBe('正常退出 (0)');

      const cleanOverlay = container.querySelector('[data-testid="terminal-clean-exit-state"]');
      expect(cleanOverlay).not.toBeNull();
      expect(cleanOverlay?.textContent).toContain('远程进程已正常退出 (退出码 0)');

      // Part B: Nonzero exit 143 (SIGTERM) with generation advance from 2 to 3
      sessionA = { ...sessionA, generation: 2, status: 'connected' };
      sessions = { [HOST_A.id]: sessionA };
      const exit143Event: TerminalStateEvent = {
        sessionId: sessionA.sessionId,
        generation: 2,
        sequence: 2,
        state: 'exit',
        exitStatus: 143,
        errorMessage: null,
        timestampUtc: 200,
      };
      lifecycles = tauriClient.reduceTerminalLifecycleState(exit143Event, sessions, lifecycles).nextLifecycles;

      // Advance to gen 3 disconnected
      sessionA = { ...sessionA, generation: 3, status: 'disconnected' };
      sessions = { [HOST_A.id]: sessionA };
      lifecycles = tauriClient.syncAuthoritativeSessionLifecycles(sessions, lifecycles);

      expect(lifecycles[HOST_A.id]?.kind).toBe('nonzero_exit');
      expect(lifecycles[HOST_A.id]?.exitStatus).toBe(143);

      tabHarness.setSessions(sessions);
      tabHarness.setLifecycles(lifecycles);
      terminalHarness.connect(HOST_A, sessionA);
      terminalHarness.setLifecycle(lifecycles[HOST_A.id] ?? null);
      await flushUi();

      const tabDotNonzero = container.querySelector(`[data-testid="tab-dot-${HOST_A.id}"]`);
      expect(tabDotNonzero?.classList.contains('nonzero-exit')).toBe(true);
      const tabBadgeNonzero = container.querySelector(`[data-testid="tab-lifecycle-${HOST_A.id}"]`);
      expect(tabBadgeNonzero?.textContent?.trim()).toBe('异常退出 (143)');
      expect(tabBadgeNonzero?.classList.contains('error')).toBe(true);

      const nonzeroOverlay = container.querySelector('[data-testid="terminal-nonzero-exit-state"]');
      expect(nonzeroOverlay).not.toBeNull();
      expect(nonzeroOverlay?.textContent).toContain('远程进程异常退出 (退出码 143)');
    });

    it('handles dropped/malformed events and ensures stale connected events cannot reactivate a disconnected session', async () => {
      const tabHarness = mount(HostTabBarHarness, { target: container });
      tabHarness.setOpenHosts([HOST_A]);
      tabHarness.setActiveHost(HOST_A);

      const terminalHarness = mount(TerminalConnectionHarness, { target: container });

      // Host A is disconnected
      const disconnectedSession: SessionInfo = {
        ...SESSION_A,
        status: 'disconnected',
      };
      const sessions = { [HOST_A.id]: disconnectedSession };
      let lifecycles: Record<string, HostLifecycleSummary> = {
        [HOST_A.id]: {
          hostId: HOST_A.id,
          sessionId: disconnectedSession.sessionId,
          generation: disconnectedSession.generation,
          sequence: 1,
          state: 'disconnected',
          exitStatus: null,
          errorMessage: null,
          kind: 'disconnected',
          label: '已断开',
          tooltip: '终端连接已断开',
          isBenign: true,
          timestampUtc: Date.now(),
        },
      };

      tabHarness.setSessions(sessions);
      tabHarness.setLifecycles(lifecycles);
      terminalHarness.connect(HOST_A, disconnectedSession);
      terminalHarness.setLifecycle(lifecycles[HOST_A.id] ?? null);
      await flushUi();

      // 1. Verify malformed events are rejected by validator
      expect(tauriClient.validateTerminalStateEvent(null)).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ sessionId: '', state: 'connected' })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ sessionId: 'sess-a-01', sequence: -1, state: 'connected' })).toBeNull();
      expect(tauriClient.validateTerminalStateEvent({ sessionId: 'sess-a-01', sequence: 1, state: 'invalid_state' })).toBeNull();

      // 2. Verify stale connected event cannot reactivate a disconnected session via reducer
      const staleConnectedEvent: TerminalStateEvent = {
        sessionId: disconnectedSession.sessionId,
        generation: disconnectedSession.generation,
        sequence: 2,
        state: 'connected',
        exitStatus: null,
        errorMessage: null,
        timestampUtc: Date.now(),
      };
      const reduceRes = tauriClient.reduceTerminalLifecycleState(staleConnectedEvent, sessions, lifecycles);
      expect(reduceRes.accepted).toBe(false);
      expect(reduceRes.rejectionReason).toBe('stale_or_conflicting_session');

      // 3. Verify stale connected event does not reactivate TerminalPanel
      tauriClient.emitMockTerminalState(staleConnectedEvent);
      await flushUi();

      const tabDot = container.querySelector(`[data-testid="tab-dot-${HOST_A.id}"]`);
      expect(tabDot?.classList.contains('connected')).toBe(false);
      expect(tabDot?.classList.contains('disconnected')).toBe(true);

      const termDot = container.querySelector('.status-indicator-dot');
      expect(termDot?.classList.contains('connected')).toBe(false);
      expect(container.querySelector('[data-testid="terminal-disconnected-state"]')).not.toBeNull();
    });

    it('preserves complete host isolation on host switch when one host is disconnected and another is connected', async () => {
      const tabHarness = mount(HostTabBarHarness, { target: container });
      tabHarness.setOpenHosts([HOST_A, HOST_B]);
      tabHarness.setActiveHost(HOST_A);

      const terminalHarness = mount(TerminalConnectionHarness, { target: container });

      // Host A is disconnected with exitStatus 1
      const sessionA: SessionInfo = { ...SESSION_A, status: 'disconnected', generation: 2 };
      // Host B is connected
      const sessionB: SessionInfo = { ...SESSION_B, status: 'connected', generation: 1 };

      const sessions = {
        [HOST_A.id]: sessionA,
        [HOST_B.id]: sessionB,
      };

      const lifecycles: Record<string, HostLifecycleSummary> = {
        [HOST_A.id]: {
          hostId: HOST_A.id,
          sessionId: sessionA.sessionId,
          generation: 1,
          sequence: 1,
          state: 'exit',
          exitStatus: 1,
          errorMessage: null,
          kind: 'nonzero_exit',
          label: '异常退出 (1)',
          tooltip: '远程进程异常退出 (退出码: 1)',
          isBenign: false,
          timestampUtc: 100,
        },
        [HOST_B.id]: {
          hostId: HOST_B.id,
          sessionId: sessionB.sessionId,
          generation: 1,
          sequence: 1,
          state: 'connected',
          exitStatus: null,
          errorMessage: null,
          kind: 'connected',
          label: '已连接',
          tooltip: '会话已安全连接',
          isBenign: true,
          timestampUtc: 100,
        },
      };

      tabHarness.setSessions(sessions);
      tabHarness.setLifecycles(lifecycles);

      // Terminal on Host A
      terminalHarness.connect(HOST_A, sessionA);
      terminalHarness.setLifecycle(lifecycles[HOST_A.id] ?? null);
      await flushUi();

      expect(container.querySelector('[data-testid="terminal-nonzero-exit-state"]')).not.toBeNull();
      const dotA = container.querySelector(`[data-testid="tab-dot-${HOST_A.id}"]`);
      expect(dotA?.classList.contains('nonzero-exit')).toBe(true);

      const dotB = container.querySelector(`[data-testid="tab-dot-${HOST_B.id}"]`);
      expect(dotB?.classList.contains('connected')).toBe(true);

      // Switch terminal to Host B
      tabHarness.setActiveHost(HOST_B);
      terminalHarness.connect(HOST_B, sessionB);
      terminalHarness.setLifecycle(lifecycles[HOST_B.id] ?? null);
      await flushUi();

      expect(container.querySelector('[data-testid="terminal-nonzero-exit-state"]')).toBeNull();
      expect(container.querySelector('[data-testid="terminal-disconnected-state"]')).toBeNull();
      const termDotB = container.querySelector('.status-indicator-dot');
      expect(termDotB?.classList.contains('connected')).toBe(true);

      // Switch back to Host A
      tabHarness.setActiveHost(HOST_A);
      terminalHarness.connect(HOST_A, sessionA);
      terminalHarness.setLifecycle(lifecycles[HOST_A.id] ?? null);
      await flushUi();

      expect(container.querySelector('[data-testid="terminal-nonzero-exit-state"]')).not.toBeNull();
    });

    it('resets old exit status and error reason upon explicit reconnect without auto-reconnecting', async () => {
      let reconnectTriggered = false;
      const tabHarness = mount(HostTabBarHarness, { target: container });
      tabHarness.setOpenHosts([HOST_A]);
      tabHarness.setActiveHost(HOST_A);

      const terminalHarness = mount(TerminalConnectionHarness, { target: container });
      terminalHarness.setReconnectHandler(() => {
        reconnectTriggered = true;
      });

      // Initially disconnected with nonzero exit code 255
      let sessionA: SessionInfo = {
        ...SESSION_A,
        status: 'disconnected',
        errorMessage: null,
        generation: 1,
      };
      let sessions = { [HOST_A.id]: sessionA };
      let lifecycles: Record<string, HostLifecycleSummary> = {
        [HOST_A.id]: {
          hostId: HOST_A.id,
          sessionId: sessionA.sessionId,
          generation: 1,
          sequence: 1,
          state: 'exit',
          exitStatus: 255,
          errorMessage: null,
          kind: 'nonzero_exit',
          label: '异常退出 (255)',
          tooltip: '远程进程异常退出 (退出码: 255)',
          isBenign: false,
          timestampUtc: 100,
        },
      };

      tabHarness.setSessions(sessions);
      tabHarness.setLifecycles(lifecycles);
      terminalHarness.connect(HOST_A, sessionA);
      terminalHarness.setLifecycle(lifecycles[HOST_A.id] ?? null);
      await flushUi();

      expect(container.querySelector('[data-testid="terminal-nonzero-exit-state"]')).not.toBeNull();
      expect(reconnectTriggered).toBe(false);

      // Click reconnect button (explicit reconnect)
      const reconnectBtn = container.querySelector('[data-testid="btn-terminal-reconnect"]') as HTMLButtonElement;
      expect(reconnectBtn).not.toBeNull();
      reconnectBtn.click();
      await flushUi();
      expect(reconnectTriggered).toBe(true);

      // Reconnect begins: session changes to connecting with higher generation
      sessionA = {
        ...SESSION_A,
        status: 'connecting',
        errorMessage: null,
        generation: 2,
      };
      sessions = { [HOST_A.id]: sessionA };
      lifecycles = {
        [HOST_A.id]: {
          hostId: HOST_A.id,
          sessionId: sessionA.sessionId,
          generation: 2,
          sequence: 0,
          state: 'connecting',
          exitStatus: null,
          errorMessage: null,
          kind: 'connecting',
          label: '连接中...',
          tooltip: '正在建立连接...',
          isBenign: true,
          timestampUtc: Date.now(),
        },
      };

      tabHarness.setSessions(sessions);
      tabHarness.setLifecycles(lifecycles);
      terminalHarness.connect(HOST_A, sessionA);
      terminalHarness.setLifecycle(lifecycles[HOST_A.id] ?? null);
      await flushUi();

      // Old exit state is cleared
      expect(container.querySelector('[data-testid="terminal-nonzero-exit-state"]')).toBeNull();
      expect(container.querySelector('[data-testid="terminal-connecting-state"]')).not.toBeNull();
      const dotReconnecting = container.querySelector(`[data-testid="tab-dot-${HOST_A.id}"]`);
      expect(dotReconnecting?.classList.contains('connecting')).toBe(true);
      expect(dotReconnecting?.classList.contains('nonzero-exit')).toBe(false);

      // Connection established
      sessionA = {
        ...sessionA,
        status: 'connected',
      };
      sessions = { [HOST_A.id]: sessionA };
      lifecycles = tauriClient.syncAuthoritativeSessionLifecycles(sessions, lifecycles);

      tabHarness.setSessions(sessions);
      tabHarness.setLifecycles(lifecycles);
      terminalHarness.connect(HOST_A, sessionA);
      terminalHarness.setLifecycle(lifecycles[HOST_A.id] ?? null);
      await flushUi();

      expect(container.querySelector('[data-testid="terminal-connecting-state"]')).toBeNull();
      expect(container.querySelector('[data-testid="terminal-nonzero-exit-state"]')).toBeNull();
      const dotConnected = container.querySelector(`[data-testid="tab-dot-${HOST_A.id}"]`);
      expect(dotConnected?.classList.contains('connected')).toBe(true);
    });

    it('bounds and sanitizes error reasons and falls back safely to fixed message when sanitization yields empty string', async () => {
      // 1. Pure sanitization function behavior
      expect(tauriClient.sanitizeLifecycleReason('<script>alert("xss")</script>')).toBe('scriptalert("xss")/script');
      expect(tauriClient.sanitizeLifecycleReason('line1\x00\x1f\x7fline2')).toBe('line1 line2');
      expect(tauriClient.sanitizeLifecycleReason('<><\x00\x1f\x7f>')).toBe('');
      expect(tauriClient.sanitizeLifecycleReason('   ')).toBe('');
      expect(tauriClient.sanitizeLifecycleReason(null)).toBe('');
      expect(tauriClient.sanitizeLifecycleReason(undefined)).toBe('');

      const veryLong = 'a'.repeat(300);
      const sanitizedLong = tauriClient.sanitizeLifecycleReason(veryLong, 256);
      expect(sanitizedLong.length).toBeLessThanOrEqual(259);
      expect(sanitizedLong.endsWith('...')).toBe(true);

      // 2. TerminalPanel error overlay displays safe fallback if error message sanitizes to empty
      const terminalHarness = mount(TerminalConnectionHarness, { target: container });
      const maliciousSession: SessionInfo = {
        ...SESSION_A,
        status: 'error',
        errorMessage: '<><\x00\x1f\x7f>', // Strips completely to ""
      };
      terminalHarness.connect(HOST_A, maliciousSession);
      await flushUi();

      const errorOverlay = container.querySelector('[data-testid="terminal-error-state"]');
      expect(errorOverlay).not.toBeNull();
      const errorMsgEl = errorOverlay?.querySelector('.status-msg-error');
      // Never render raw unsanitized input or empty text; must show safe fixed fallback
      expect(errorMsgEl?.textContent).toBe('连接发生错误');
      expect(errorMsgEl?.innerHTML).not.toContain('<');

      // 3. When error message has content with HTML tags, only text is rendered
      const xssSession: SessionInfo = {
        ...SESSION_A,
        status: 'error',
        errorMessage: '<img src=x onerror=alert(1)>Auth Failed',
      };
      terminalHarness.connect(HOST_A, xssSession);
      await flushUi();

      const xssOverlay = container.querySelector('[data-testid="terminal-error-state"]');
      const xssMsgEl = xssOverlay?.querySelector('.status-msg-error');
      expect(xssMsgEl?.textContent).toBe('img src=x onerror=alert(1)Auth Failed');
      expect(container.querySelector('img')).toBeNull();
    });
  });

  describe('12. Unsynced Subbar Resilience, Reconnect Isolation & G-2 Rejection', () => {
    it('ensures unsynced subbar does not display "已连接"/green badge after authoritative disconnect or error', async () => {
      const tabHarness = mount(HostTabBarHarness, { target: container });
      tabHarness.setOpenHosts([HOST_A]);
      tabHarness.setActiveHost(HOST_A);

      // Initially connected with raw lifecycle summary indicating "已连接"
      const staleConnectedSummary: HostLifecycleSummary = {
        hostId: HOST_A.id,
        sessionId: SESSION_A.sessionId,
        generation: 1,
        sequence: 1,
        state: 'connected',
        exitStatus: null,
        errorMessage: null,
        kind: 'connected',
        label: '已连接',
        tooltip: '会话已安全连接',
        isBenign: true,
        timestampUtc: 100,
      };

      // 1. Authoritative session becomes disconnected, but lifecycles still has stale connected summary
      tabHarness.setSessions({
        [HOST_A.id]: {
          ...SESSION_A,
          status: 'disconnected',
          errorMessage: null,
        },
      });
      tabHarness.setLifecycles({ [HOST_A.id]: staleConnectedSummary });
      await flushUi();

      const subbarDisc = container.querySelector('[data-testid="subbar-status-badge"]');
      expect(subbarDisc).not.toBeNull();
      expect(subbarDisc?.textContent?.trim()).toBe('已断开');
      expect(subbarDisc?.classList.contains('badge-connected')).toBe(false);
      expect(subbarDisc?.classList.contains('badge-error')).toBe(false);
      expect(subbarDisc?.getAttribute('title')).toBe('状态: 已断开');

      // 2. Authoritative session becomes error with an error message
      tabHarness.setSessions({
        [HOST_A.id]: {
          ...SESSION_A,
          status: 'error',
          errorMessage: 'Auth token expired',
        },
      });
      tabHarness.setLifecycles({ [HOST_A.id]: staleConnectedSummary });
      await flushUi();

      const subbarErr = container.querySelector('[data-testid="subbar-status-badge"]');
      expect(subbarErr).not.toBeNull();
      expect(subbarErr?.textContent?.trim()).toContain('连接失败');
      expect(subbarErr?.textContent?.trim()).not.toBe('已连接');
      expect(subbarErr?.classList.contains('badge-connected')).toBe(false);
      expect(subbarErr?.classList.contains('badge-error')).toBe(true);
      expect(subbarErr?.getAttribute('title')).toContain('连接失败：Auth token expired');
    });

    it('rejects prior session final details after reconnecting to a new session or generation', async () => {
      const tabHarness = mount(HostTabBarHarness, { target: container });
      const terminalHarness = mount(TerminalConnectionHarness, { target: container });

      tabHarness.setOpenHosts([HOST_A]);
      tabHarness.setActiveHost(HOST_A);

      // Previous session had exitStatus 130
      const oldSessionSummary: HostLifecycleSummary = {
        hostId: HOST_A.id,
        sessionId: 'sess-old-01',
        generation: 1,
        sequence: 5,
        state: 'exit',
        exitStatus: 130,
        errorMessage: null,
        kind: 'nonzero_exit',
        label: '异常退出 (130)',
        tooltip: '远程进程异常退出 (退出码: 130)',
        isBenign: false,
        timestampUtc: 100,
      };

      // 1. Reconnect with a new sessionId ('sess-new-02', generation 1, connecting)
      const newSessionConnecting: SessionInfo = {
        sessionId: 'sess-new-02',
        hostId: HOST_A.id,
        hostName: HOST_A.name,
        status: 'connecting',
        generation: 1,
        lastActivityUtc: 200,
        isDemo: false,
      };

      tabHarness.setSessions({ [HOST_A.id]: newSessionConnecting });
      tabHarness.setLifecycles({ [HOST_A.id]: oldSessionSummary });
      terminalHarness.connect(HOST_A, newSessionConnecting);
      terminalHarness.setLifecycle(oldSessionSummary);
      await flushUi();

      // Old exit details must NOT appear in tab or subbar or terminal
      const tabDot = container.querySelector(`[data-testid="tab-dot-${HOST_A.id}"]`);
      expect(tabDot?.classList.contains('nonzero-exit')).toBe(false);
      expect(tabDot?.classList.contains('connecting')).toBe(true);

      const tabBadge = container.querySelector(`[data-testid="tab-lifecycle-${HOST_A.id}"]`);
      expect(tabBadge?.textContent?.trim()).toBe('连接中...');
      expect(tabBadge?.textContent?.trim()).not.toContain('130');

      const subbar = container.querySelector('[data-testid="subbar-status-badge"]');
      expect(subbar?.textContent?.trim()).toBe('连接中...');
      expect(subbar?.textContent?.trim()).not.toContain('130');

      expect(container.querySelector('[data-testid="terminal-nonzero-exit-state"]')).toBeNull();
      expect(container.querySelector('[data-testid="terminal-connecting-state"]')).not.toBeNull();

      // 2. New session connects ('sess-new-02', connected)
      const newSessionConnected: SessionInfo = {
        ...newSessionConnecting,
        status: 'connected',
      };
      const sessions = { [HOST_A.id]: newSessionConnected };
      const syncedLifecycles = tauriClient.syncAuthoritativeSessionLifecycles(sessions, {
        [HOST_A.id]: oldSessionSummary,
      });

      // syncAuthoritativeSessionLifecycles must replace incompatible old summary with new connected summary
      expect(syncedLifecycles[HOST_A.id]?.sessionId).toBe('sess-new-02');
      expect(syncedLifecycles[HOST_A.id]?.kind).toBe('connected');
      expect(syncedLifecycles[HOST_A.id]?.label).toBe('已连接');

      tabHarness.setSessions(sessions);
      tabHarness.setLifecycles(syncedLifecycles);
      terminalHarness.connect(HOST_A, newSessionConnected);
      terminalHarness.setLifecycle(syncedLifecycles[HOST_A.id] ?? null);
      await flushUi();

      const subbarConnected = container.querySelector('[data-testid="subbar-status-badge"]');
      expect(subbarConnected?.textContent?.trim()).toBe('已连接');
      expect(subbarConnected?.classList.contains('badge-connected')).toBe(true);
      expect(subbarConnected?.classList.contains('badge-error')).toBe(false);
    });

    it('strictly rejects G-2 older exit details across reducer, sync, HostTabBar, and TerminalPanel', async () => {
      // Authoritative session is disconnected at generation 3
      // Legitimate just-closed generation is G-1 = 2
      // G-2 is generation 1, which is STALE and must be rejected!
      const sessionGen3: SessionInfo = {
        sessionId: 'sess-gen3-01',
        hostId: HOST_A.id,
        hostName: HOST_A.name,
        status: 'disconnected',
        generation: 3,
        lastActivityUtc: 300,
        isDemo: false,
      };
      const sessions = { [HOST_A.id]: sessionGen3 };

      // 1. Reducer rejects G-2 terminal state event
      const eventG2: TerminalStateEvent = {
        sessionId: 'sess-gen3-01',
        generation: 1, // G-2 relative to generation 3
        sequence: 1,
        state: 'exit',
        exitStatus: 127,
        errorMessage: null,
        timestampUtc: 100,
      };
      const reduceRes = tauriClient.reduceTerminalLifecycleState(eventG2, sessions, {});
      expect(reduceRes.accepted).toBe(false);
      expect(reduceRes.rejectionReason).toBe('stale_generation');

      // 2. syncAuthoritativeSessionLifecycles rejects G-2 summary and replaces with disconnected
      const g2Summary: HostLifecycleSummary = {
        hostId: HOST_A.id,
        sessionId: 'sess-gen3-01',
        generation: 1, // G-2
        sequence: 1,
        state: 'exit',
        exitStatus: 0,
        errorMessage: null,
        kind: 'clean_exit',
        label: '正常退出 (0)',
        tooltip: '远程进程已正常退出 (退出码: 0)',
        isBenign: true,
        timestampUtc: 100,
      };
      const synced = tauriClient.syncAuthoritativeSessionLifecycles(sessions, {
        [HOST_A.id]: g2Summary,
      });
      // Must NOT preserve clean_exit from G-2
      expect(synced[HOST_A.id]?.kind).toBe('disconnected');
      expect(synced[HOST_A.id]?.label).toBe('已断开');
      expect(synced[HOST_A.id]?.generation).toBe(3);

      // 3. HostTabBar rejects G-2 summary from displaying clean_exit badge
      const tabHarness = mount(HostTabBarHarness, { target: container });
      tabHarness.setOpenHosts([HOST_A]);
      tabHarness.setActiveHost(HOST_A);
      tabHarness.setSessions(sessions);
      tabHarness.setLifecycles({ [HOST_A.id]: g2Summary });
      await flushUi();

      const dot = container.querySelector(`[data-testid="tab-dot-${HOST_A.id}"]`);
      expect(dot?.classList.contains('clean-exit')).toBe(false);
      expect(dot?.classList.contains('disconnected')).toBe(true);
      expect(container.querySelector(`[data-testid="tab-lifecycle-${HOST_A.id}"]`)).toBeNull();

      const subbar = container.querySelector('[data-testid="subbar-status-badge"]');
      expect(subbar?.textContent?.trim()).toBe('已断开');
      expect(subbar?.textContent?.trim()).not.toContain('正常退出');

      // 4. TerminalPanel rejects G-2 summary from displaying clean exit overlay
      const terminalHarness = mount(TerminalConnectionHarness, { target: container });
      terminalHarness.connect(HOST_A, sessionGen3);
      terminalHarness.setLifecycle(g2Summary);
      await flushUi();

      expect(container.querySelector('[data-testid="terminal-clean-exit-state"]')).toBeNull();
      expect(container.querySelector('[data-testid="terminal-disconnected-state"]')).not.toBeNull();
    });
  });

  describe('13. Authoritative SessionInfo Wins Liveness (Codex Boundary Checks)', () => {
    // (a) authoritative error + stale clean exit
    it('(a) authoritative error + stale clean exit: rejects green clean-exit badge and displays error on tab and subbar', async () => {
      const sessionError: SessionInfo = {
        sessionId: 'sess-err-01',
        hostId: HOST_A.id,
        hostName: HOST_A.name,
        status: 'error',
        errorMessage: 'Connection refused: port 22 unreachable',
        generation: 1,
        lastActivityUtc: 100,
        isDemo: false,
      };

      const staleCleanExitSummary: HostLifecycleSummary = {
        hostId: HOST_A.id,
        sessionId: 'sess-err-01',
        generation: 1,
        sequence: 2,
        state: 'exit',
        exitStatus: 0,
        errorMessage: null,
        kind: 'clean_exit',
        label: '正常退出 (0)',
        tooltip: '远程进程已正常退出 (退出码: 0)',
        isBenign: true,
        timestampUtc: 100,
      };

      // 1. HostTabBar before App sync: authoritative status=error must reject same-session clean_exit summary
      const tabHarness = mount(HostTabBarHarness, { target: container });
      tabHarness.setOpenHosts([HOST_A]);
      tabHarness.setActiveHost(HOST_A);
      tabHarness.setSessions({ [HOST_A.id]: sessionError });
      tabHarness.setLifecycles({ [HOST_A.id]: staleCleanExitSummary });
      await flushUi();

      // Tab dot must be error (red), never clean-exit (green)
      const tabDot = container.querySelector(`[data-testid="tab-dot-${HOST_A.id}"]`);
      expect(tabDot?.classList.contains('error')).toBe(true);
      expect(tabDot?.classList.contains('clean-exit')).toBe(false);
      expect(tabDot?.classList.contains('connected')).toBe(false);

      // Tab lifecycle badge must show error, never '正常退出 (0)'
      const tabBadge = container.querySelector(`[data-testid="tab-lifecycle-${HOST_A.id}"]`);
      expect(tabBadge).not.toBeNull();
      expect(tabBadge?.textContent?.trim()).toContain('连接失败');
      expect(tabBadge?.textContent?.trim()).not.toContain('正常退出');
      expect(tabBadge?.classList.contains('error')).toBe(true);
      expect(tabBadge?.classList.contains('benign')).toBe(false);

      // Subbar status badge must show error, never '正常退出'
      const subbar = container.querySelector('[data-testid="subbar-status-badge"]');
      expect(subbar).not.toBeNull();
      expect(subbar?.textContent?.trim()).toContain('连接失败');
      expect(subbar?.textContent?.trim()).not.toContain('正常退出');
      expect(subbar?.classList.contains('badge-error')).toBe(true);
      expect(subbar?.classList.contains('badge-connected')).toBe(false);

      // 2. syncAuthoritativeSessionLifecycles replaces stale clean_exit with authoritative error summary
      const synced = tauriClient.syncAuthoritativeSessionLifecycles(
        { [HOST_A.id]: sessionError },
        { [HOST_A.id]: staleCleanExitSummary }
      );
      expect(synced[HOST_A.id]?.kind).toBe('error');
      expect(synced[HOST_A.id]?.state).toBe('error');
      expect(synced[HOST_A.id]?.exitStatus).toBeNull();
      expect(synced[HOST_A.id]?.errorMessage).toBe('Connection refused: port 22 unreachable');

      // 3. Reducer rejects conflicting non-error state event when authoritative session is in error status
      const exitEvent: TerminalStateEvent = {
        sessionId: 'sess-err-01',
        generation: 1,
        sequence: 3,
        state: 'exit',
        exitStatus: 0,
        errorMessage: null,
        timestampUtc: 110,
      };
      const reduceRes = tauriClient.reduceTerminalLifecycleState(
        exitEvent,
        { [HOST_A.id]: sessionError },
        synced
      );
      expect(reduceRes.accepted).toBe(false);
      expect(reduceRes.rejectionReason).toBe('stale_or_conflicting_session');
    });

    // (b) authoritative connected/connecting + stale final summary
    it('(b) authoritative connected/connecting + stale final summary: does not display final details as live status', async () => {
      const tabHarness = mount(HostTabBarHarness, { target: container });
      tabHarness.setOpenHosts([HOST_A]);
      tabHarness.setActiveHost(HOST_A);

      const staleFinalSummary: HostLifecycleSummary = {
        hostId: HOST_A.id,
        sessionId: 'sess-live-01',
        generation: 2,
        sequence: 5,
        state: 'exit',
        exitStatus: 0,
        errorMessage: null,
        kind: 'clean_exit',
        label: '正常退出 (0)',
        tooltip: '远程进程已正常退出 (退出码: 0)',
        isBenign: true,
        timestampUtc: 100,
      };

      // Part 1: Authoritative connected + stale final summary
      const sessionConnected: SessionInfo = {
        sessionId: 'sess-live-01',
        hostId: HOST_A.id,
        hostName: HOST_A.name,
        status: 'connected',
        generation: 2,
        lastActivityUtc: 200,
        isDemo: false,
      };

      tabHarness.setSessions({ [HOST_A.id]: sessionConnected });
      tabHarness.setLifecycles({ [HOST_A.id]: staleFinalSummary });
      await flushUi();

      const tabDotConn = container.querySelector(`[data-testid="tab-dot-${HOST_A.id}"]`);
      expect(tabDotConn?.classList.contains('connected')).toBe(true);
      expect(tabDotConn?.classList.contains('clean-exit')).toBe(false);
      expect(tabDotConn?.classList.contains('disconnected')).toBe(false);

      // Connected tab does not render final exit badge
      const tabBadgeConn = container.querySelector(`[data-testid="tab-lifecycle-${HOST_A.id}"]`);
      expect(tabBadgeConn).toBeNull();

      const subbarConn = container.querySelector('[data-testid="subbar-status-badge"]');
      expect(subbarConn?.textContent?.trim()).toBe('已连接');
      expect(subbarConn?.textContent?.trim()).not.toContain('正常退出');
      expect(subbarConn?.classList.contains('badge-connected')).toBe(true);
      expect(subbarConn?.classList.contains('badge-error')).toBe(false);

      // syncAuthoritativeSessionLifecycles replaces stale exit summary with clean connected summary
      const syncedConn = tauriClient.syncAuthoritativeSessionLifecycles(
        { [HOST_A.id]: sessionConnected },
        { [HOST_A.id]: staleFinalSummary }
      );
      expect(syncedConn[HOST_A.id]?.kind).toBe('connected');
      expect(syncedConn[HOST_A.id]?.state).toBe('connected');
      expect(syncedConn[HOST_A.id]?.exitStatus).toBeNull();

      // Part 2: Authoritative connecting + stale final summary
      const sessionConnecting: SessionInfo = {
        sessionId: 'sess-live-01',
        hostId: HOST_A.id,
        hostName: HOST_A.name,
        status: 'connecting',
        generation: 2,
        lastActivityUtc: 200,
        isDemo: false,
      };

      tabHarness.setSessions({ [HOST_A.id]: sessionConnecting });
      tabHarness.setLifecycles({ [HOST_A.id]: staleFinalSummary });
      await flushUi();

      const tabDotConnecting = container.querySelector(`[data-testid="tab-dot-${HOST_A.id}"]`);
      expect(tabDotConnecting?.classList.contains('connecting')).toBe(true);
      expect(tabDotConnecting?.classList.contains('clean-exit')).toBe(false);

      const tabBadgeConnecting = container.querySelector(`[data-testid="tab-lifecycle-${HOST_A.id}"]`);
      expect(tabBadgeConnecting?.textContent?.trim()).toBe('连接中...');
      expect(tabBadgeConnecting?.textContent?.trim()).not.toContain('正常退出');

      const subbarConnecting = container.querySelector('[data-testid="subbar-status-badge"]');
      expect(subbarConnecting?.textContent?.trim()).toBe('连接中...');
      expect(subbarConnecting?.textContent?.trim()).not.toContain('正常退出');
    });

    // (c) authoritative disconnected + connected summary that carries exitStatus=0
    it('(c) authoritative disconnected + connected summary carrying exitStatus=0: rejects fake exit detail and replaces with clean disconnected', async () => {
      const sessionDisc: SessionInfo = {
        sessionId: 'sess-c-01',
        hostId: HOST_A.id,
        hostName: HOST_A.name,
        status: 'disconnected',
        generation: 1,
        lastActivityUtc: 100,
        isDemo: false,
      };

      // Stale connected summary carrying contaminated exitStatus=0
      const contaminatedConnectedSummary: HostLifecycleSummary = {
        hostId: HOST_A.id,
        sessionId: 'sess-c-01',
        generation: 1,
        sequence: 1,
        state: 'connected',
        exitStatus: 0,
        errorMessage: null,
        kind: 'connected',
        label: '已连接',
        tooltip: '会话已安全连接',
        isBenign: true,
        timestampUtc: 100,
      };

      // 1. syncAuthoritativeSessionLifecycles must not preserve this as truthful exit details
      const synced = tauriClient.syncAuthoritativeSessionLifecycles(
        { [HOST_A.id]: sessionDisc },
        { [HOST_A.id]: contaminatedConnectedSummary }
      );
      expect(synced[HOST_A.id]?.kind).toBe('disconnected');
      expect(synced[HOST_A.id]?.state).toBe('disconnected');
      expect(synced[HOST_A.id]?.exitStatus).toBeNull();
      expect(synced[HOST_A.id]?.label).toBe('已断开');

      // 2. Also verify isAlreadyMatchingConnected cleans contaminated summary when session is connected
      const sessionConn: SessionInfo = {
        ...sessionDisc,
        status: 'connected',
      };
      const syncedConn = tauriClient.syncAuthoritativeSessionLifecycles(
        { [HOST_A.id]: sessionConn },
        { [HOST_A.id]: contaminatedConnectedSummary }
      );
      expect(syncedConn[HOST_A.id]?.kind).toBe('connected');
      expect(syncedConn[HOST_A.id]?.exitStatus).toBeNull();

      // 3. HostTabBar rejects contaminated connected summary when authoritative is disconnected
      const tabHarness = safeMount(HostTabBarHarness, { target: container });
      tabHarness.setOpenHosts([HOST_A]);
      tabHarness.setActiveHost(HOST_A);
      tabHarness.setSessions({ [HOST_A.id]: sessionDisc });
      tabHarness.setLifecycles({ [HOST_A.id]: contaminatedConnectedSummary });
      await flushUi();

      const tabDot = container.querySelector(`[data-testid="tab-dot-${HOST_A.id}"]`);
      expect(tabDot?.classList.contains('disconnected')).toBe(true);
      expect(tabDot?.classList.contains('connected')).toBe(false);
      expect(tabDot?.classList.contains('clean-exit')).toBe(false);

      const subbar = container.querySelector('[data-testid="subbar-status-badge"]');
      expect(subbar?.textContent?.trim()).toBe('已断开');
      expect(subbar?.textContent?.trim()).not.toBe('已连接');
      expect(subbar?.textContent?.trim()).not.toContain('正常退出');

      await safeUnmount(tabHarness);
    });

    // (d) a valid G -> G+1 final detail still retained
    it('(d) valid G -> G+1 final detail retained across session generation advance and cleared on explicit reconnect', async () => {
      // Authoritative session advances to G+1 = 2 upon disconnect/actor exit
      const sessionGPlus1: SessionInfo = {
        sessionId: 'sess-d-01',
        hostId: HOST_A.id,
        hostName: HOST_A.name,
        status: 'disconnected',
        generation: 2, // G+1
        lastActivityUtc: 200,
        isDemo: false,
      };

      // Genuine G = 1 final exit summary
      const genuineGExitSummary: HostLifecycleSummary = {
        hostId: HOST_A.id,
        sessionId: 'sess-d-01',
        generation: 1, // G
        sequence: 4,
        state: 'exit',
        exitStatus: 0,
        errorMessage: null,
        kind: 'clean_exit',
        label: '正常退出 (0)',
        tooltip: '远程进程已正常退出 (退出码: 0)',
        isBenign: true,
        timestampUtc: 150,
      };

      // 1. syncAuthoritativeSessionLifecycles retains genuine G final detail across G -> G+1
      const synced = tauriClient.syncAuthoritativeSessionLifecycles(
        { [HOST_A.id]: sessionGPlus1 },
        { [HOST_A.id]: genuineGExitSummary }
      );
      expect(synced[HOST_A.id]?.kind).toBe('clean_exit');
      expect(synced[HOST_A.id]?.state).toBe('exit');
      expect(synced[HOST_A.id]?.exitStatus).toBe(0);
      expect(synced[HOST_A.id]?.generation).toBe(1);
      expect(synced[HOST_A.id]?.label).toBe('正常退出 (0)');

      // 2. HostTabBar displays legitimate G final details under G+1 disconnected session
      const tabHarness = safeMount(HostTabBarHarness, { target: container });
      tabHarness.setOpenHosts([HOST_A]);
      tabHarness.setActiveHost(HOST_A);
      tabHarness.setSessions({ [HOST_A.id]: sessionGPlus1 });
      tabHarness.setLifecycles({ [HOST_A.id]: genuineGExitSummary });
      await flushUi();

      const tabDot = container.querySelector(`[data-testid="tab-dot-${HOST_A.id}"]`);
      expect(tabDot?.classList.contains('clean-exit')).toBe(true);
      expect(tabDot?.classList.contains('disconnected')).toBe(false);

      const tabBadge = container.querySelector(`[data-testid="tab-lifecycle-${HOST_A.id}"]`);
      expect(tabBadge?.textContent?.trim()).toBe('正常退出 (0)');
      expect(tabBadge?.classList.contains('benign')).toBe(true);

      const subbar = container.querySelector('[data-testid="subbar-status-badge"]');
      expect(subbar?.textContent?.trim()).toBe('正常退出 (0)');

      await safeUnmount(tabHarness);

      // 3. Explicit reconnect to a new generation clears prior exitStatus in buildLifecycleSummary
      const reconnectEvent: TerminalStateEvent = {
        sessionId: 'sess-d-01',
        generation: 2,
        sequence: 1,
        state: 'connecting',
        exitStatus: null,
        errorMessage: null,
        timestampUtc: 250,
      };
      const reconnectSummary = tauriClient.buildLifecycleSummary(
        reconnectEvent,
        HOST_A.id,
        genuineGExitSummary
      );
      expect(reconnectSummary.exitStatus).toBeNull();
      expect(reconnectSummary.kind).toBe('connecting');
      expect(reconnectSummary.label).toBe('连接中...');
    });
  });
});
