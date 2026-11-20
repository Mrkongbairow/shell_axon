/**
 * Focused tests for Terminal Display Preferences Live Sync.
 *
 * Verifies:
 * 1. Bounded integer validation and clamping for font size (10..32) and scrollback (100..50000).
 * 2. Mock and actual Xterm terminal adapter live options update in place without recreation or buffer loss.
 * 3. Controlled @xterm/xterm module double proving successful init (hasInitFailed false),
 *    single constructor invocation, deferred boundary option propagation, and pending write flushing.
 * 4. Active, background, and newly created session tabs update options in place without recreation or output loss.
 * 5. SettingsModal save single-flight guard, real error provenance, Scenario A close/reopen lock release,
 *    and Scenario B newer unsaved draft preservation.
 * 6. App workspace startup restoration, rendered terminal DOM option updates, truthful error banner,
 *    actionable retry with loading feedback and concurrent request coalescing, and stale read rejection.
 * 7. Preference mutation sends zero terminal input, triggers no unexpected reconnects, and makes no AI requests.
 * 8. Strict resource ownership: all mounted components and adapters are disposed/unmounted and awaited
 *    in afterEach with window.alert and mock restorations in finally blocks.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';

import App from '../App.svelte';
import SettingsModal from '../components/SettingsModal.svelte';
import TerminalConnectionHarness from './fixtures/TerminalConnectionHarness.svelte';
import * as tauriClient from '../services/tauriClient';
import {
  MockTerminalAdapter,
  XtermAdapter,
  BoundedPendingWrites,
} from '../services/terminalAdapter';
import {
  validateTerminalFontSize,
  validateTerminalScrollback,
  resolveTerminalPreferences,
  DEFAULT_TERMINAL_PREFERENCES,
} from '../services/terminalPreferences';
import type { AppSettings, HostItem, SessionInfo } from '../types/workspace';

// Controlled local module doubles for @xterm/xterm and @xterm/addon-fit
const { mockTerminalInstances } = vi.hoisted(() => {
  return {
    mockTerminalInstances: [] as any[],
  };
});

vi.mock('@xterm/xterm', () => {
  return {
    Terminal: class ControlledMockTerminal {
      options: Record<string, any>;
      cols = 80;
      rows = 24;
      element: HTMLElement | null = null;
      isDisposed = false;
      written: Array<string | Uint8Array> = [];
      dataListeners: Array<(data: string) => void> = [];
      resizeListeners: Array<(size: { cols: number; rows: number }) => void> = [];

      constructor(options?: any) {
        this.options = { ...options };
        mockTerminalInstances.push(this);
      }

      open(parent: HTMLElement) {
        this.element = parent;
      }

      loadAddon(_addon: any) {}

      write(data: string | Uint8Array) {
        this.written.push(data);
      }

      clear() {
        this.written = [];
      }

      focus() {}

      dispose() {
        this.isDisposed = true;
      }

      onData(listener: (data: string) => void) {
        this.dataListeners.push(listener);
        return {
          dispose: () => {
            this.dataListeners = this.dataListeners.filter((l) => l !== listener);
          },
        };
      }

      onResize(listener: (size: { cols: number; rows: number }) => void) {
        this.resizeListeners.push(listener);
        return {
          dispose: () => {
            this.resizeListeners = this.resizeListeners.filter((l) => l !== listener);
          },
        };
      }
    },
  };
});

vi.mock('@xterm/addon-fit', () => {
  return {
    FitAddon: class ControlledMockFitAddon {
      isDisposed = false;
      fit() {}
      dispose() {
        this.isDisposed = true;
      }
    },
  };
});

async function flushUi(rounds = 6) {
  for (let i = 0; i < rounds; i++) {
    await new Promise((resolve) => setTimeout(resolve, 0));
    await tick();
  }
}

const mockHost1: HostItem = {
  id: 'host-01',
  name: 'prod-web',
  host: '10.0.0.1',
  port: 22,
  protocol: 'SSH',
  os: 'Linux',
  latencyMs: 12,
  group: 'Web',
  status: 'online',
  isFavorite: false,
  isDemo: false,
};

const mockHost2: HostItem = {
  id: 'host-02',
  name: 'prod-db',
  host: '10.0.0.2',
  port: 22,
  protocol: 'SSH',
  os: 'Linux',
  latencyMs: 14,
  group: 'DB',
  status: 'online',
  isFavorite: false,
  isDemo: false,
};

const mockSession1: SessionInfo = {
  sessionId: 'sess-01',
  hostId: 'host-01',
  hostName: 'prod-web',
  status: 'connected',
  connectedAtUtc: 1700000000,
  lastActivityUtc: 1700000000,
  isDemo: false,
  generation: 1,
};

const mockSession2: SessionInfo = {
  sessionId: 'sess-02',
  hostId: 'host-02',
  hostName: 'prod-db',
  status: 'connected',
  connectedAtUtc: 1700000000,
  lastActivityUtc: 1700000000,
  isDemo: false,
  generation: 1,
};

describe('Terminal Preferences Domain & Bounded Validation', () => {
  it('validates integer font size within [10, 32] and rounds non-integers', () => {
    expect(validateTerminalFontSize(10)).toBe(10);
    expect(validateTerminalFontSize(32)).toBe(32);
    expect(validateTerminalFontSize(14.4)).toBe(14);
    expect(validateTerminalFontSize(14.6)).toBe(15);

    // Out of bounds and non-finite values fall back safely
    expect(validateTerminalFontSize(9, 13)).toBe(13);
    expect(validateTerminalFontSize(33, 13)).toBe(13);
    expect(validateTerminalFontSize(NaN, 13)).toBe(13);
    expect(validateTerminalFontSize(Infinity, 13)).toBe(13);
    expect(validateTerminalFontSize('invalid' as unknown as number, 13)).toBe(13);
    expect(validateTerminalFontSize(null as unknown as number, 13)).toBe(13);
  });

  it('validates integer scrollback lines within [100, 50000] and rounds non-integers', () => {
    expect(validateTerminalScrollback(100)).toBe(100);
    expect(validateTerminalScrollback(50000)).toBe(50000);
    expect(validateTerminalScrollback(1234.2)).toBe(1234);
    expect(validateTerminalScrollback(1234.8)).toBe(1235);

    // Out of bounds and non-finite values fall back safely
    expect(validateTerminalScrollback(99, 1000)).toBe(1000);
    expect(validateTerminalScrollback(50001, 1000)).toBe(1000);
    expect(validateTerminalScrollback(NaN, 1000)).toBe(1000);
    expect(validateTerminalScrollback(Infinity, 1000)).toBe(1000);
    expect(validateTerminalScrollback('bad' as unknown as number, 1000)).toBe(1000);
  });

  it('resolves partial AppSettings and partial preferences into bounded TerminalPreferences', () => {
    const fromAppSettings = resolveTerminalPreferences({
      terminalFontSize: 18,
      terminalScrollbackLines: 2500,
    });
    expect(fromAppSettings).toEqual({ fontSize: 18, scrollback: 2500 });

    const fromDirectPrefs = resolveTerminalPreferences({
      fontSize: 22,
      scrollback: 5000,
    });
    expect(fromDirectPrefs).toEqual({ fontSize: 22, scrollback: 5000 });

    const fallbackCustom = { fontSize: 15, scrollback: 2000 };
    const invalidInput = resolveTerminalPreferences(
      { fontSize: 999, scrollback: -50 },
      fallbackCustom
    );
    expect(invalidInput).toEqual(fallbackCustom);
  });

  it('bounds pending pre-init writes and truncates oversized payloads safely', () => {
    const pending = new BoundedPendingWrites(256);
    expect(pending.getByteLength()).toBe(0);

    // Append moderate payload
    pending.append('chunk-1; ');
    expect(pending.getByteLength()).toBe(9);

    // Oversized single write is truncated to tail within cap
    const largePayload = 'A'.repeat(500);
    pending.append(largePayload);
    expect(pending.getByteLength()).toBeLessThanOrEqual(256);

    const received: string[] = [];
    pending.flushTo({
      write: (data) => received.push(typeof data === 'string' ? data : new TextDecoder().decode(data)),
    });
    expect(pending.getByteLength()).toBe(0);
    expect(received.join('').length).toBeLessThanOrEqual(256);
  });
});

describe('Terminal Adapters In-Place Option Updates', () => {
  let container: HTMLElement;
  const ownedAdapters: Array<{ dispose: () => void; isDisposed?: () => boolean }> = [];

  function trackAdapter<T extends { dispose: () => void }>(adapter: T): T {
    ownedAdapters.push(adapter);
    return adapter;
  }

  beforeEach(() => {
    container = document.createElement('div');
    document.body.appendChild(container);
    mockTerminalInstances.length = 0;
  });

  afterEach(() => {
    let cleanupErr: unknown = null;
    try {
      for (const ad of ownedAdapters) {
        try {
          if (!ad.isDisposed?.()) {
            ad.dispose();
          }
        } catch (e) {
          if (!cleanupErr) cleanupErr = e;
        }
      }
      ownedAdapters.length = 0;
      mockTerminalInstances.length = 0;
    } finally {
      if (container.parentNode) {
        container.remove();
      }
    }
    if (cleanupErr) throw cleanupErr;
  });

  it('MockTerminalAdapter updates options in place and applies font size to DOM element without clearing buffer', () => {
    const adapter = trackAdapter(new MockTerminalAdapter({ fontSize: 14, scrollback: 1000 }));
    adapter.open(container);
    adapter.write('retained line 1\r\n');

    const screenEl = container.querySelector<HTMLElement>('.xterm-mock-screen');
    expect(screenEl).not.toBeNull();
    expect(screenEl!.style.fontSize).toBe('14px');
    expect(adapter.getBufferText()).toContain('retained line 1');

    // Update options in place
    adapter.updateOptions({ fontSize: 20, scrollback: 3000 });

    expect(screenEl!.style.fontSize).toBe('20px');
    expect(adapter.getOptions().fontSize).toBe(20);
    expect(adapter.getOptions().scrollback).toBe(3000);
    // Buffer text must be completely preserved
    expect(adapter.getBufferText()).toContain('retained line 1');
  });

  it('XtermAdapter constructs exactly one terminal double, initializes successfully without failure, and updates options in place', async () => {
    const adapter = trackAdapter(new XtermAdapter({ fontSize: 13, scrollback: 1000 }));
    adapter.open(container);
    adapter.write('initial adapter line\r\n');

    await adapter.init();

    // Init must succeed and construct exactly one terminal double
    expect(adapter.hasInitFailed?.()).toBe(false);
    expect(mockTerminalInstances.length).toBe(1);

    const termDouble = mockTerminalInstances[0];
    expect(termDouble.options.fontSize).toBe(13);
    expect(termDouble.options.scrollback).toBe(1000);
    expect(adapter.getOptions().fontSize).toBe(13);
    expect(adapter.getOptions().scrollback).toBe(1000);
    expect(adapter.getBufferText()).toContain('initial adapter line');

    // Update options in place
    adapter.updateOptions({ fontSize: 24, scrollback: 4000 });

    // Strictly one constructed terminal instance (no recreation)
    expect(mockTerminalInstances.length).toBe(1);
    expect(termDouble.options.fontSize).toBe(24);
    expect(termDouble.options.scrollback).toBe(4000);
    expect(adapter.getOptions().fontSize).toBe(24);
    expect(adapter.getOptions().scrollback).toBe(4000);
    expect(adapter.getBufferText()).toContain('initial adapter line');
    expect(termDouble.isDisposed).toBe(false);
    expect(adapter.isDisposed()).toBe(false);

    // Explicit disposal disposes the double
    adapter.dispose();
    expect(termDouble.isDisposed).toBe(true);
    expect(adapter.isDisposed()).toBe(true);
  });

  it('XtermAdapter deferred boundary receives newest options upon creation and flushes pending writes', async () => {
    const adapter = trackAdapter(new XtermAdapter({ fontSize: 13, scrollback: 1000 }));
    adapter.open(container);
    adapter.write('pending write before init\r\n');

    expect(adapter.getPendingByteLength?.()).toBeGreaterThan(0);

    // Call init() and live update options before awaiting settlement
    const initPromise = adapter.init();
    adapter.updateOptions({ fontSize: 26, scrollback: 6000 });

    await initPromise;

    expect(adapter.hasInitFailed?.()).toBe(false);
    expect(mockTerminalInstances.length).toBe(1);

    const termDouble = mockTerminalInstances[0];
    // The newly initialized terminal instance received the newest options
    expect(termDouble.options.fontSize).toBe(26);
    expect(termDouble.options.scrollback).toBe(6000);
    expect(adapter.getOptions().fontSize).toBe(26);
    expect(adapter.getOptions().scrollback).toBe(6000);

    // Pre-init pending write was flushed to the terminal double
    expect(termDouble.written).toContain('pending write before init\r\n');
    expect(adapter.getPendingByteLength?.()).toBe(0);
    expect(adapter.getBufferText()).toContain('pending write before init\r\n');
  });
});

describe('TerminalPanel Multi-Tab Options Propagation & In-Place Update', () => {
  let target: HTMLElement;
  const mountedComponents: any[] = [];

  function trackComponent<T>(inst: T): T {
    mountedComponents.push(inst);
    return inst;
  }

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(async () => {
    let cleanupErr: unknown = null;
    try {
      for (const comp of mountedComponents) {
        try {
          await unmount(comp);
        } catch (e) {
          if (!cleanupErr) cleanupErr = e;
        }
      }
      mountedComponents.length = 0;
      await flushUi(2);
    } finally {
      if (target.parentNode) {
        target.remove();
      }
    }
    if (cleanupErr) throw cleanupErr;
  });

  it('updates active, background, and newly created session tabs without recreating adapters or losing buffer', async () => {
    const harness = trackComponent(mount(TerminalConnectionHarness, { target }));
    harness.setTerminalPreferences({ fontSize: 13, scrollback: 1000 });
    harness.connect(mockHost1, mockSession1);

    await flushUi();

    const panelRef = harness.getPanelRef();
    expect(panelRef).not.toBeNull();

    // Tab 1 is active
    const adapter1 = panelRef.getActiveAdapter();
    expect(adapter1).not.toBeNull();
    adapter1.write('output on tab 1\r\n');
    expect(adapter1.getOptions?.()?.fontSize).toBe(13);

    // Switch to Session 2 (Tab 2 becomes active, Tab 1 goes to background)
    harness.connect(mockHost2, mockSession2);
    await flushUi();

    const adapter2 = panelRef.getActiveAdapter();
    expect(adapter2).not.toBeNull();
    expect(adapter2).not.toBe(adapter1);
    adapter2.write('output on tab 2\r\n');

    // Update preferences to 19px / 4500 lines
    harness.setTerminalPreferences({ fontSize: 19, scrollback: 4500 });
    await flushUi();

    // Active Tab 2 received new options
    expect(adapter2.getOptions?.()?.fontSize).toBe(19);
    expect(adapter2.getOptions?.()?.scrollback).toBe(4500);
    expect(adapter2.getBufferText()).toContain('output on tab 2');
    expect(adapter2.isDisposed()).toBe(false);

    // Background Tab 1 also received new options in place
    const backgroundAdapter1 = panelRef.getSessionAdapter('sess-01');
    expect(backgroundAdapter1).toBe(adapter1); // Strictly identical instance
    expect(backgroundAdapter1.getOptions?.()?.fontSize).toBe(19);
    expect(backgroundAdapter1.getOptions?.()?.scrollback).toBe(4500);
    expect(backgroundAdapter1.getBufferText()).toContain('output on tab 1');
    expect(backgroundAdapter1.isDisposed()).toBe(false);

    // Create a brand new Session 3
    const mockSession3: SessionInfo = {
      sessionId: 'sess-03',
      hostId: 'host-01',
      hostName: 'prod-web',
      status: 'connected',
      connectedAtUtc: 1700000000,
      lastActivityUtc: 1700000000,
      isDemo: false,
      generation: 1,
    };
    harness.connect(mockHost1, mockSession3);
    await flushUi();

    const adapter3 = panelRef.getActiveAdapter();
    expect(adapter3).not.toBeNull();
    expect(adapter3.getOptions?.()?.fontSize).toBe(19);
    expect(adapter3.getOptions?.()?.scrollback).toBe(4500);
  });

  it('honors font size in demo view simulation while retaining bounded buffer', async () => {
    const demoHost: HostItem = { ...mockHost1, isDemo: true };
    const demoSession: SessionInfo = { ...mockSession1, isDemo: true };

    const harness = trackComponent(mount(TerminalConnectionHarness, { target }));
    harness.setTerminalPreferences({ fontSize: 21, scrollback: 2000 });
    harness.connect(demoHost, demoSession);

    await flushUi();

    const demoView = target.querySelector<HTMLElement>('.pane-body.terminal-view');
    expect(demoView).not.toBeNull();
    expect(demoView!.style.fontSize).toBe('21px');

    harness.setTerminalPreferences({ fontSize: 27, scrollback: 2000 });
    await flushUi();

    expect(demoView!.style.fontSize).toBe('27px');
  });
});

describe('SettingsModal Preferences Path Ownership & Guarding', () => {
  let target: HTMLElement;
  const mountedComponents: any[] = [];
  const cleanupDeferreds: Array<() => void> = [];
  const originalAlert = window.alert;

  function trackComponent<T>(inst: T): T {
    mountedComponents.push(inst);
    return inst;
  }

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
    window.alert = vi.fn();
    cleanupDeferreds.length = 0;
  });

  afterEach(async () => {
    let cleanupErr: unknown = null;
    try {
      while (cleanupDeferreds.length > 0) {
        try {
          cleanupDeferreds.shift()!();
        } catch (e) {
          if (!cleanupErr) cleanupErr = e;
        }
      }
      for (const comp of mountedComponents) {
        try {
          await unmount(comp);
        } catch (e) {
          if (!cleanupErr) cleanupErr = e;
        }
      }
      mountedComponents.length = 0;
      await flushUi(2);
    } finally {
      if (target.parentNode) {
        target.remove();
      }
      window.alert = originalAlert;
      vi.restoreAllMocks();
    }
    if (cleanupErr) throw cleanupErr;
  });

  it('guards against duplicate concurrent preference saves and propagates only acknowledged backend response', async () => {
    const initialSettings: AppSettings = {
      executionMode: 'SuggestOnly',
      defaultAiProviderId: 'deepseek',
      terminalFontSize: 13,
      terminalScrollbackLines: 1000,
      autoRedactContext: true,
      maxContextBytes: 32768,
    };

    let resolveSave: ((val: AppSettings) => void) | null = null;
    let saveCallCount = 0;

    vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialSettings);
    vi.spyOn(tauriClient, 'saveAppSettings').mockImplementation(async () => {
      saveCallCount++;
      return new Promise<AppSettings>((resolve) => {
        resolveSave = resolve;
      });
    });

    const onSettingsSaved = vi.fn();
    const onAiConfigMutated = vi.fn();

    trackComponent(
      mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
          onAiConfigMutated,
          onSettingsSaved,
        },
      })
    );

    await flushUi();

    // REQUIRED DOM query
    const prefTab = target.querySelector<HTMLButtonElement>('[data-testid="tab-preferences"]');
    expect(prefTab).not.toBeNull();
    prefTab!.click();
    await flushUi();

    // Edit font and scrollback in draft form
    const fontInput = target.querySelector<HTMLInputElement>('#s-font');
    const scrollInput = target.querySelector<HTMLInputElement>('#s-scroll');
    expect(fontInput).not.toBeNull();
    expect(scrollInput).not.toBeNull();

    fontInput!.value = '25';
    fontInput!.dispatchEvent(new Event('input'));
    scrollInput!.value = '4000';
    scrollInput!.dispatchEvent(new Event('input'));
    await flushUi();

    const saveBtn = target.querySelector<HTMLButtonElement>('[data-testid="btn-save-preferences"]');
    expect(saveBtn).not.toBeNull();

    // Click save once
    saveBtn!.click();
    await flushUi();

    expect(saveCallCount).toBe(1);
    expect(saveBtn!.disabled).toBe(true);
    expect(saveBtn!.textContent).toContain('保存中...');
    expect(fontInput!.disabled).toBe(false);
    expect(scrollInput!.disabled).toBe(false);

    // Attempt concurrent click while save is in flight
    saveBtn!.click();
    await flushUi();
    expect(saveCallCount).toBe(1); // Guard prevented duplicate invocation

    // Backend acknowledges with validated payload
    const acknowledgedResponse: AppSettings = {
      ...initialSettings,
      terminalFontSize: 25,
      terminalScrollbackLines: 4000,
    };
    resolveSave!(acknowledgedResponse);
    await flushUi();

    expect(onSettingsSaved).toHaveBeenCalledTimes(1);
    expect(onSettingsSaved).toHaveBeenCalledWith(acknowledgedResponse);
    expect(onAiConfigMutated).toHaveBeenCalledWith(
      expect.objectContaining({ type: 'settings_saved' })
    );
    expect(saveBtn!.disabled).toBe(false);
  });

  it('Scenario A: close/reopen during pending save releases physical lock, propagates ack to parent, and updates view', async () => {
    let getSettingsCallCount = 0;
    let resolveSave: ((val: AppSettings) => void) | null = null;

    vi.spyOn(tauriClient, 'getAppSettings').mockImplementation(async () => {
      getSettingsCallCount++;
      return {
        executionMode: 'SuggestOnly',
        defaultAiProviderId: 'deepseek',
        terminalFontSize: 13,
        terminalScrollbackLines: 1000,
        autoRedactContext: true,
        maxContextBytes: 32768,
      };
    });

    vi.spyOn(tauriClient, 'saveAppSettings').mockImplementation(async () => {
      return new Promise<AppSettings>((resolve) => {
        resolveSave = resolve;
      });
    });

    vi.spyOn(tauriClient, 'listHosts').mockResolvedValue([mockHost1]);
    vi.spyOn(tauriClient, 'listActiveSessions').mockResolvedValue([mockSession1]);

    const app = trackComponent(mount(App, { target }));
    await flushUi();

    // Open settings modal
    app.openSettings();
    await flushUi();

    const prefTab = target.querySelector<HTMLButtonElement>('[data-testid="tab-preferences"]');
    expect(prefTab).not.toBeNull();
    prefTab!.click();
    await flushUi();

    const fontInput = target.querySelector<HTMLInputElement>('#s-font');
    expect(fontInput).not.toBeNull();
    fontInput!.value = '20';
    fontInput!.dispatchEvent(new Event('input'));
    await flushUi();

    const saveBtn = target.querySelector<HTMLButtonElement>('[data-testid="btn-save-preferences"]');
    expect(saveBtn).not.toBeNull();
    saveBtn!.click();
    await flushUi();

    expect(saveBtn!.disabled).toBe(true);

    // Close settings modal
    const closeBtn = target.querySelector<HTMLButtonElement>('button.close-btn');
    expect(closeBtn).not.toBeNull();
    closeBtn!.click();
    await flushUi();

    // Reopen settings modal (triggers loadAllData which reads old 13 from backend)
    app.openSettings();
    await flushUi();

    expect(getSettingsCallCount).toBeGreaterThanOrEqual(2);

    // Now native save20 settles
    resolveSave!({
      executionMode: 'SuggestOnly',
      defaultAiProviderId: 'deepseek',
      terminalFontSize: 20,
      terminalScrollbackLines: 1000,
      autoRedactContext: true,
      maxContextBytes: 32768,
    });
    await flushUi();

    // Verify living App received acknowledged 20
    expect(app.getTerminalPreferences().fontSize).toBe(20);

    // Switch to preferences tab in reopened modal
    const reopenedPrefTab = target.querySelector<HTMLButtonElement>('[data-testid="tab-preferences"]');
    expect(reopenedPrefTab).not.toBeNull();
    reopenedPrefTab!.click();
    await flushUi();

    const reopenedSaveBtn = target.querySelector<HTMLButtonElement>('[data-testid="btn-save-preferences"]');
    expect(reopenedSaveBtn).not.toBeNull();
    // Physical save lock must be released (not stuck saving)
    expect(reopenedSaveBtn!.disabled).toBe(false);
    expect(reopenedSaveBtn!.textContent).toContain('保存偏好设置');

    const reopenedFontInput = target.querySelector<HTMLInputElement>('#s-font');
    expect(reopenedFontInput).not.toBeNull();
    expect(reopenedFontInput!.value).toBe('20');
  });

  it('Scenario B: preserves newer unsaved modal draft when previous save is acknowledged', async () => {
    let resolveSave: ((val: AppSettings) => void) | null = null;

    vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue({
      executionMode: 'SuggestOnly',
      defaultAiProviderId: 'deepseek',
      terminalFontSize: 13,
      terminalScrollbackLines: 1000,
      autoRedactContext: true,
      maxContextBytes: 32768,
    });

    vi.spyOn(tauriClient, 'saveAppSettings').mockImplementation(async () => {
      return new Promise<AppSettings>((resolve) => {
        resolveSave = resolve;
      });
    });

    const onSettingsSaved = vi.fn();
    const onAiConfigMutated = vi.fn();

    trackComponent(
      mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
          onAiConfigMutated,
          onSettingsSaved,
        },
      })
    );

    await flushUi();

    const prefTab = target.querySelector<HTMLButtonElement>('[data-testid="tab-preferences"]');
    expect(prefTab).not.toBeNull();
    prefTab!.click();
    await flushUi();

    const fontInput = target.querySelector<HTMLInputElement>('#s-font');
    expect(fontInput).not.toBeNull();
    fontInput!.value = '20';
    fontInput!.dispatchEvent(new Event('input'));
    await flushUi();

    const saveBtn = target.querySelector<HTMLButtonElement>('[data-testid="btn-save-preferences"]');
    expect(saveBtn).not.toBeNull();
    saveBtn!.click();
    await flushUi();

    expect(saveBtn!.disabled).toBe(true);
    expect(fontInput!.disabled).toBe(false);

    // User types new unsaved draft 25 while save is pending
    fontInput!.value = '25';
    fontInput!.dispatchEvent(new Event('input'));
    await flushUi();

    // Native save resolves acknowledging font 20
    resolveSave!({
      executionMode: 'SuggestOnly',
      defaultAiProviderId: 'deepseek',
      terminalFontSize: 20,
      terminalScrollbackLines: 1000,
      autoRedactContext: true,
      maxContextBytes: 32768,
    });
    await flushUi();

    // Acknowledged 20 sent to parent living App
    expect(onSettingsSaved).toHaveBeenCalledTimes(1);
    expect(onSettingsSaved).toHaveBeenCalledWith(
      expect.objectContaining({ terminalFontSize: 20 })
    );

    // Modal form must preserve the newer unsaved draft 25
    expect(fontInput!.value).toBe('25');
    // Lock released
    expect(saveBtn!.disabled).toBe(false);
  });

  it('Scenario C: preserves newer draft font25 and changed-and-changed-back intent across late ordinary read while untouched scrollback hydrates', async () => {
    let delayedReadResolve: ((val: AppSettings) => void) | null = null;
    cleanupDeferreds.push(() => {
      delayedReadResolve?.({
        executionMode: 'SuggestOnly',
        defaultAiProviderId: 'deepseek',
        terminalFontSize: 13,
        terminalScrollbackLines: 1000,
        autoRedactContext: true,
        maxContextBytes: 32768,
      });
    });

    const initialSettings: AppSettings = {
      executionMode: 'SuggestOnly',
      defaultAiProviderId: 'deepseek',
      terminalFontSize: 13,
      terminalScrollbackLines: 1000,
      autoRedactContext: true,
      maxContextBytes: 32768,
    };

    let deferRead = false;
    let readCount = 0;
    vi.spyOn(tauriClient, 'getAppSettings').mockImplementation(async () => {
      readCount++;
      if (deferRead) {
        // Reopened read: deliberately delayed while user edits the form
        return new Promise<AppSettings>((resolve) => {
          delayedReadResolve = resolve;
        });
      }
      // Initial reads (App startup and first SettingsModal open) complete normally
      return initialSettings;
    });

    vi.spyOn(tauriClient, 'listHosts').mockResolvedValue([mockHost1]);
    vi.spyOn(tauriClient, 'listActiveSessions').mockResolvedValue([mockSession1]);

    const app = trackComponent(mount(App, { target }));
    await flushUi();

    // Open settings modal initially
    app.openSettings();
    await flushUi();

    const prefTab = target.querySelector<HTMLButtonElement>('[data-testid="tab-preferences"]');
    expect(prefTab).not.toBeNull();
    prefTab!.click();
    await flushUi();

    // Verify initial values
    const fontInput = target.querySelector<HTMLInputElement>('#s-font');
    const scrollInput = target.querySelector<HTMLInputElement>('#s-scroll');
    const contextInput = target.querySelector<HTMLInputElement>('#s-context-limit');
    expect(fontInput).not.toBeNull();
    expect(scrollInput).not.toBeNull();
    expect(contextInput).not.toBeNull();
    expect(fontInput!.value).toBe('13');
    expect(scrollInput!.value).toBe('1000');
    expect(contextInput!.value).toBe('32768');

    // Close settings modal (modal instance is retained in App)
    const closeBtn = target.querySelector<HTMLButtonElement>('button.close-btn');
    expect(closeBtn).not.toBeNull();
    closeBtn!.click();
    await flushUi();

    // Defer the exact intended reopen read
    deferRead = true;

    // Reopen settings modal: triggers loadAllData() where getAppSettings() is deliberately delayed
    app.openSettings();
    await flushUi();

    expect(readCount).toBeGreaterThanOrEqual(2);
    expect(delayedReadResolve).not.toBeNull();

    // Switch to preferences tab while read is pending
    const reopenedPrefTab = target.querySelector<HTMLButtonElement>('[data-testid="tab-preferences"]');
    expect(reopenedPrefTab).not.toBeNull();
    reopenedPrefTab!.click();
    await flushUi();

    const reopenedFontInput = target.querySelector<HTMLInputElement>('#s-font');
    const reopenedScrollInput = target.querySelector<HTMLInputElement>('#s-scroll');
    const reopenedContextInput = target.querySelector<HTMLInputElement>('#s-context-limit');
    expect(reopenedFontInput).not.toBeNull();
    expect(reopenedScrollInput).not.toBeNull();
    expect(reopenedContextInput).not.toBeNull();

    // 1. User types new font draft: 25 (while read is pending)
    reopenedFontInput!.value = '25';
    reopenedFontInput!.dispatchEvent(new Event('input'));

    // 2. Changed-and-changed-back intent countercase:
    // User types 65536, then explicitly changes it back to 32768
    reopenedContextInput!.value = '65536';
    reopenedContextInput!.dispatchEvent(new Event('input'));
    reopenedContextInput!.value = '32768';
    reopenedContextInput!.dispatchEvent(new Event('input'));

    // 3. Positive control: scrollback is untouched (remains 1000)
    await flushUi();

    // Deliberately delayed read finally arrives with:
    // - old font response: 13 (must NOT overwrite user's new draft 25)
    // - backend updated scrollback: 4500 (untouched field MUST restore/hydrate to 4500)
    // - backend updated context: 131072 (countercase: user intent 32768 must be preserved)
    delayedReadResolve!({
      ...initialSettings,
      terminalFontSize: 13,
      terminalScrollbackLines: 4500,
      maxContextBytes: 131072,
    });
    await flushUi();

    // Assert: new font 25 survived old response 13
    expect(reopenedFontInput!.value).toBe('25');

    // Assert positive control: untouched scrollback hydrated to 4500
    expect(reopenedScrollInput!.value).toBe('4500');

    // Assert countercase: changed-and-changed-back intent preserved 32768 against 131072
    expect(reopenedContextInput!.value).toBe('32768');

    // Assert form is enabled and can be saved
    const saveBtn = target.querySelector<HTMLButtonElement>('[data-testid="btn-save-preferences"]');
    expect(saveBtn).not.toBeNull();
    expect(saveBtn!.disabled).toBe(false);

    let savedPayload: AppSettings | null = null;
    vi.spyOn(tauriClient, 'saveAppSettings').mockImplementation(async (settings) => {
      savedPayload = settings;
      return settings;
    });

    saveBtn!.click();
    await flushUi();

    expect(savedPayload).not.toBeNull();
    expect(savedPayload!.terminalFontSize).toBe(25);
    expect(savedPayload!.terminalScrollbackLines).toBe(4500);
    expect(savedPayload!.maxContextBytes).toBe(32768);
  });

  it('failed save preserves error provenance and does not call onSettingsSaved', async () => {
    const initialSettings: AppSettings = {
      executionMode: 'SuggestOnly',
      defaultAiProviderId: 'deepseek',
      terminalFontSize: 13,
      terminalScrollbackLines: 1000,
      autoRedactContext: true,
      maxContextBytes: 32768,
    };

    vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(initialSettings);
    vi.spyOn(tauriClient, 'saveAppSettings').mockRejectedValue(
      new Error('Native store write locked: permission denied')
    );

    const onSettingsSaved = vi.fn();
    const onAiConfigMutated = vi.fn();

    trackComponent(
      mount(SettingsModal, {
        target,
        props: {
          isOpen: true,
          onClose: vi.fn(),
          onAiConfigMutated,
          onSettingsSaved,
        },
      })
    );

    await flushUi();

    const prefTab = target.querySelector<HTMLButtonElement>('[data-testid="tab-preferences"]');
    expect(prefTab).not.toBeNull();
    prefTab!.click();
    await flushUi();

    const saveBtn = target.querySelector<HTMLButtonElement>('[data-testid="btn-save-preferences"]');
    expect(saveBtn).not.toBeNull();
    saveBtn!.click();
    await flushUi();

    // Verifies real backend error provenance
    const errEl = target.querySelector<HTMLElement>('[data-testid="preferences-save-error"]');
    expect(errEl).not.toBeNull();
    expect(errEl!.textContent).toContain('Native store write locked: permission denied');
    expect(onSettingsSaved).not.toHaveBeenCalled();
    expect(onAiConfigMutated).not.toHaveBeenCalled();
    expect(saveBtn!.disabled).toBe(false);
  });
});

describe('Workspace App Integration & Lifecycle Resilience', () => {
  let target: HTMLElement;
  const mountedComponents: any[] = [];
  const cleanupDeferreds: Array<() => void> = [];
  const originalAlert = window.alert;

  function trackComponent<T>(inst: T): T {
    mountedComponents.push(inst);
    return inst;
  }

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
    window.alert = vi.fn();
    cleanupDeferreds.length = 0;
  });

  afterEach(async () => {
    let cleanupErr: unknown = null;
    try {
      while (cleanupDeferreds.length > 0) {
        try {
          cleanupDeferreds.shift()!();
        } catch (e) {
          if (!cleanupErr) cleanupErr = e;
        }
      }
      for (const comp of mountedComponents) {
        try {
          await unmount(comp);
        } catch (e) {
          if (!cleanupErr) cleanupErr = e;
        }
      }
      mountedComponents.length = 0;
      await flushUi(2);
    } finally {
      if (target.parentNode) {
        target.remove();
      }
      window.alert = originalAlert;
      vi.restoreAllMocks();
    }
    if (cleanupErr) throw cleanupErr;
  });

  it('loads persisted terminal preferences on workspace startup and applies them to actual rendered terminal view', async () => {
    const persistedSettings: AppSettings = {
      executionMode: 'SuggestOnly',
      defaultAiProviderId: 'deepseek',
      terminalFontSize: 17,
      terminalScrollbackLines: 3200,
      autoRedactContext: true,
      maxContextBytes: 32768,
    };

    vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue(persistedSettings);
    vi.spyOn(tauriClient, 'listHosts').mockResolvedValue([mockHost1]);
    vi.spyOn(tauriClient, 'listActiveSessions').mockResolvedValue([mockSession1]);

    const app = trackComponent(mount(App, { target }));
    await flushUi();

    const currentPrefs = app.getTerminalPreferences();
    expect(currentPrefs).toEqual({ fontSize: 17, scrollback: 3200 });

    // Select the host to activate the session in TerminalPanel
    const hostItem = target.querySelector<HTMLElement>('[data-testid="host-item-host-01"]');
    expect(hostItem).not.toBeNull();
    hostItem!.click();
    await flushUi();

    // Assert that the actual rendered terminal view element style reflects the font size
    const terminalEl = target.querySelector<HTMLElement>('.xterm-mock-screen, .pane-body.terminal-view');
    expect(terminalEl).not.toBeNull();
    expect(terminalEl!.style.fontSize).toBe('17px');
  });

  it('handles startup read failure truthfully with error banner, retains defaults, and coalesces duplicate retries', async () => {
    let startupFail = true;

    vi.spyOn(tauriClient, 'getAppSettings').mockImplementation(async () => {
      if (startupFail) {
        throw new Error('Database disk I/O failure on load');
      }
      return {
        executionMode: 'SuggestOnly',
        defaultAiProviderId: 'deepseek',
        terminalFontSize: 22,
        terminalScrollbackLines: 2400,
        autoRedactContext: true,
        maxContextBytes: 32768,
      };
    });
    vi.spyOn(tauriClient, 'listHosts').mockResolvedValue([mockHost1]);
    vi.spyOn(tauriClient, 'listActiveSessions').mockResolvedValue([mockSession1]);

    const app = trackComponent(mount(App, { target }));
    await flushUi();

    // Truthful error banner is displayed
    const errorBanner = target.querySelector<HTMLElement>('[data-testid="terminal-preferences-error-banner"]');
    expect(errorBanner).not.toBeNull();
    expect(errorBanner!.textContent).toContain('Database disk I/O failure on load');

    // Terminal preferences retain working defaults without crashing
    expect(app.getTerminalPreferences()).toEqual(DEFAULT_TERMINAL_PREFERENCES);

    const retryBtn = target.querySelector<HTMLButtonElement>('[data-testid="btn-retry-terminal-preferences"]');
    expect(retryBtn).not.toBeNull();
    expect(retryBtn!.disabled).toBe(false);
    expect(retryBtn!.textContent).toContain('重试');

    // Bind deferred directly to the actual App retry being tested
    let retryResolve: ((val: AppSettings) => void) | null = null;
    let retryDispatchedCount = 0;
    cleanupDeferreds.push(() => {
      retryResolve?.({
        executionMode: 'SuggestOnly',
        defaultAiProviderId: 'deepseek',
        terminalFontSize: 22,
        terminalScrollbackLines: 2400,
        autoRedactContext: true,
        maxContextBytes: 32768,
      });
    });

    vi.spyOn(tauriClient, 'getAppSettings').mockImplementation(() => {
      retryDispatchedCount++;
      return new Promise<AppSettings>((resolve) => {
        retryResolve = resolve;
      });
    });

    // 1. Trigger retry via actual DOM control
    retryBtn!.click();
    await flushUi();

    // 2. Assert retry remains visible, busy, and disabled while unresolved
    expect(retryDispatchedCount).toBe(1);
    const unresolvedBanner = target.querySelector<HTMLElement>('[data-testid="terminal-preferences-error-banner"]');
    expect(unresolvedBanner).not.toBeNull();
    expect(unresolvedBanner!.textContent).toContain('Database disk I/O failure on load');
    expect(retryBtn!.disabled).toBe(true);
    expect(retryBtn!.textContent).toContain('重试中…');

    // 3. Duplicate attempts do not dispatch extra reads
    retryBtn!.click(); // DOM click on disabled button
    const pConcurrent = app.retryLoadTerminalPreferences(); // concurrent programmatic call
    await flushUi();
    expect(retryDispatchedCount).toBe(1); // strictly coalesced, no extra reads

    // 4. Settle deferred read with success
    retryResolve!({
      executionMode: 'SuggestOnly',
      defaultAiProviderId: 'deepseek',
      terminalFontSize: 22,
      terminalScrollbackLines: 2400,
      autoRedactContext: true,
      maxContextBytes: 32768,
    });
    await pConcurrent;
    await flushUi();

    // 5. Success settlement: error banner clears and updated preferences reach living App
    expect(target.querySelector('[data-testid="terminal-preferences-error-banner"]')).toBeNull();
    expect(app.getTerminalPreferences()).toEqual({ fontSize: 22, scrollback: 2400 });

    const hostItem = target.querySelector<HTMLElement>('[data-testid="host-item-host-01"]');
    expect(hostItem).not.toBeNull();
    hostItem!.click();
    await flushUi();

    const terminalEl = target.querySelector<HTMLElement>('.xterm-mock-screen, .pane-body.terminal-view');
    expect(terminalEl).not.toBeNull();
    expect(terminalEl!.style.fontSize).toBe('22px');
  });

  it('handles retry failure settlement by retaining error banner with updated message and re-enabling retry button', async () => {
    vi.spyOn(tauriClient, 'getAppSettings').mockRejectedValueOnce(
      new Error('Initial read failure: offline')
    );
    vi.spyOn(tauriClient, 'listHosts').mockResolvedValue([mockHost1]);
    vi.spyOn(tauriClient, 'listActiveSessions').mockResolvedValue([mockSession1]);

    const app = trackComponent(mount(App, { target }));
    await flushUi();

    const banner = target.querySelector<HTMLElement>('[data-testid="terminal-preferences-error-banner"]');
    expect(banner).not.toBeNull();
    expect(banner!.textContent).toContain('Initial read failure: offline');

    const retryBtn = target.querySelector<HTMLButtonElement>('[data-testid="btn-retry-terminal-preferences"]');
    expect(retryBtn).not.toBeNull();

    let retryReject: ((err: Error) => void) | null = null;
    cleanupDeferreds.push(() => {
      retryReject?.(new Error('Cleanup rejection fallback'));
    });

    vi.spyOn(tauriClient, 'getAppSettings').mockImplementation(() => {
      return new Promise<AppSettings>((_, reject) => {
        retryReject = reject;
      });
    });

    // Trigger retry via DOM control
    retryBtn!.click();
    await flushUi();

    // Remains visible and busy during pending retry
    expect(retryBtn!.disabled).toBe(true);
    expect(retryBtn!.textContent).toContain('重试中…');
    expect(target.querySelector('[data-testid="terminal-preferences-error-banner"]')).not.toBeNull();

    // Settle with failure
    retryReject!(new Error('Retry failed: timeout connecting to native store'));
    await flushUi();

    // Failure settlement: banner remains visible with updated error message and button is re-enabled
    const failedBanner = target.querySelector<HTMLElement>('[data-testid="terminal-preferences-error-banner"]');
    expect(failedBanner).not.toBeNull();
    expect(failedBanner!.textContent).toContain('Retry failed: timeout connecting to native store');
    expect(retryBtn!.disabled).toBe(false);
    expect(retryBtn!.textContent).toContain('重试');
  });

  it('discards stale delayed startup read when newer preference save has already been acknowledged', async () => {
    let startupReadResolve: ((val: AppSettings) => void) | null = null;
    let getSettingsCallCount = 0;

    vi.spyOn(tauriClient, 'getAppSettings').mockImplementation(async () => {
      getSettingsCallCount++;
      if (getSettingsCallCount === 1) {
        // Delayed startup read
        return new Promise<AppSettings>((resolve) => {
          startupReadResolve = resolve;
        });
      }
      // SettingsModal load read
      return {
        executionMode: 'SuggestOnly',
        defaultAiProviderId: 'deepseek',
        terminalFontSize: 13,
        terminalScrollbackLines: 1000,
        autoRedactContext: true,
        maxContextBytes: 32768,
      };
    });

    vi.spyOn(tauriClient, 'saveAppSettings').mockResolvedValue({
      executionMode: 'SuggestOnly',
      defaultAiProviderId: 'deepseek',
      terminalFontSize: 28,
      terminalScrollbackLines: 4800,
      autoRedactContext: true,
      maxContextBytes: 32768,
    });
    vi.spyOn(tauriClient, 'listHosts').mockResolvedValue([mockHost1]);
    vi.spyOn(tauriClient, 'listActiveSessions').mockResolvedValue([mockSession1]);

    const app = trackComponent(mount(App, { target }));
    await flushUi();

    // Select the host to activate the session in TerminalPanel
    const hostItem = target.querySelector<HTMLElement>('[data-testid="host-item-host-01"]');
    expect(hostItem).not.toBeNull();
    hostItem!.click();
    await flushUi();

    // Startup read is still in flight; default preferences are active
    expect(app.getTerminalPreferences().fontSize).toBe(13);

    // User opens settings and saves new acknowledged preferences (28px)
    app.openSettings();
    await flushUi();

    const prefTab = target.querySelector<HTMLButtonElement>('[data-testid="tab-preferences"]');
    expect(prefTab).not.toBeNull();
    prefTab!.click();
    await flushUi();

    const saveBtn = target.querySelector<HTMLButtonElement>('[data-testid="btn-save-preferences"]');
    expect(saveBtn).not.toBeNull();
    saveBtn!.click();
    await flushUi();

    // App has accepted the newer acknowledged save: 28px
    expect(app.getTerminalPreferences().fontSize).toBe(28);

    const terminalEl = target.querySelector<HTMLElement>('.xterm-mock-screen, .pane-body.terminal-view');
    expect(terminalEl).not.toBeNull();
    expect(terminalEl!.style.fontSize).toBe('28px');

    // Now the delayed startup read finally arrives with stale 14px data
    startupReadResolve!({
      executionMode: 'SuggestOnly',
      defaultAiProviderId: 'deepseek',
      terminalFontSize: 14,
      terminalScrollbackLines: 1200,
      autoRedactContext: true,
      maxContextBytes: 32768,
    });
    await flushUi();

    // Stale delayed read must NOT overwrite the newer acknowledged save
    expect(app.getTerminalPreferences().fontSize).toBe(28);
    expect(app.getTerminalPreferences().scrollback).toBe(4800);
    expect(terminalEl!.style.fontSize).toBe('28px');
  });

  it('preference save does not send shell commands, trigger reconnects, or make AI calls', async () => {
    const inputSpy = vi.spyOn(tauriClient, 'sendTerminalInput');
    const connectSpy = vi.spyOn(tauriClient, 'connectSession');
    const testAiSpy = vi.spyOn(tauriClient, 'testAiProvider');
    const sendAiSpy = vi.spyOn(tauriClient, 'sendAiChatMessage');
    const previewAiSpy = vi.spyOn(tauriClient, 'previewAiContext');

    vi.spyOn(tauriClient, 'getAppSettings').mockResolvedValue({
      executionMode: 'SuggestOnly',
      defaultAiProviderId: 'deepseek',
      terminalFontSize: 13,
      terminalScrollbackLines: 1000,
      autoRedactContext: true,
      maxContextBytes: 32768,
    });
    vi.spyOn(tauriClient, 'saveAppSettings').mockResolvedValue({
      executionMode: 'SuggestOnly',
      defaultAiProviderId: 'deepseek',
      terminalFontSize: 20,
      terminalScrollbackLines: 2500,
      autoRedactContext: true,
      maxContextBytes: 32768,
    });
    vi.spyOn(tauriClient, 'listHosts').mockResolvedValue([mockHost1]);
    vi.spyOn(tauriClient, 'listActiveSessions').mockResolvedValue([mockSession1]);

    const app = trackComponent(mount(App, { target }));
    await flushUi();

    inputSpy.mockClear();
    connectSpy.mockClear();
    testAiSpy.mockClear();
    sendAiSpy.mockClear();
    previewAiSpy.mockClear();

    // Open settings and save preferences
    app.openSettings();
    await flushUi();

    const prefTab = target.querySelector<HTMLButtonElement>('[data-testid="tab-preferences"]');
    expect(prefTab).not.toBeNull();
    prefTab!.click();
    await flushUi();

    const saveBtn = target.querySelector<HTMLButtonElement>('[data-testid="btn-save-preferences"]');
    expect(saveBtn).not.toBeNull();
    saveBtn!.click();
    await flushUi();

    // Preferences updated without shell side effects or AI side effects
    expect(app.getTerminalPreferences().fontSize).toBe(20);
    expect(inputSpy).not.toHaveBeenCalled();
    expect(connectSpy).not.toHaveBeenCalled();
    expect(testAiSpy).not.toHaveBeenCalled();
    expect(sendAiSpy).not.toHaveBeenCalled();
    expect(previewAiSpy).not.toHaveBeenCalled();
  });
});
