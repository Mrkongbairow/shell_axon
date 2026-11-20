import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mount, tick, unmount } from 'svelte';
import TopBar from '../components/TopBar.svelte';
import * as tauriClient from '../services/tauriClient';

async function flushUi() {
  await Promise.resolve();
  await tick();
}

/**
 * Polls until `predicate` holds, flushing the UI each tick.
 *
 * Bounded so a genuine failure surfaces as a clear timeout rather than a hang,
 * and used instead of a fixed sleep so the test does not race the App's
 * debounced layout writes.
 */
async function waitFor(predicate: () => boolean, timeoutMs = 2000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) {
      throw new Error('waitFor timed out waiting for the expected condition');
    }
    await new Promise((resolve) => setTimeout(resolve, 20));
    await flushUi();
  }
}

describe('TopBar workspace layout controls', () => {
  let target: HTMLElement;

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(() => {
    document.body.innerHTML = '';
  });

  it('provides one stable menu for hiding and restoring every optional panel', async () => {
    const onToggleHostPanel = vi.fn();
    const onToggleDemoLog = vi.fn();
    const onToggleSftpPanel = vi.fn();
    const onToggleAiPanel = vi.fn();
    const component = mount(TopBar, {
      target,
      props: {
        hostPanelVisible: false,
        demoLogVisible: true,
        demoLogAvailable: true,
        sftpPanelVisible: false,
        aiPanelVisible: false,
        onToggleHostPanel,
        onToggleDemoLog,
        onToggleSftpPanel,
        onToggleAiPanel,
      },
    });

    (target.querySelector('[data-testid="btn-layout-menu"]') as HTMLButtonElement).click();
    await flushUi();

    const hostToggle = target.querySelector('[data-testid="layout-toggle-hosts"]') as HTMLButtonElement;
    const logToggle = target.querySelector('[data-testid="layout-toggle-logs"]') as HTMLButtonElement;
    const sftpToggle = target.querySelector('[data-testid="layout-toggle-sftp"]') as HTMLButtonElement;
    const aiToggle = target.querySelector('[data-testid="layout-toggle-ai"]') as HTMLButtonElement;
    expect(hostToggle.getAttribute('aria-checked')).toBe('false');
    expect(logToggle.getAttribute('aria-checked')).toBe('true');

    hostToggle.click();
    logToggle.click();
    sftpToggle.click();
    aiToggle.click();

    expect(onToggleHostPanel).toHaveBeenCalledTimes(1);
    expect(onToggleDemoLog).toHaveBeenCalledTimes(1);
    expect(onToggleSftpPanel).toHaveBeenCalledTimes(1);
    expect(onToggleAiPanel).toHaveBeenCalledTimes(1);
    unmount(component);
  });

  /**
   * The workspace control lists real saved views and switches among them.
   * Switching changes open tabs and panels only.
   */
  it('opens the workspace menu and switches without claiming the feature is missing', async () => {
    const onSwitchWorkspace = vi.fn();
    const component = mount(TopBar, {
      target,
      props: {
        activeWorkspace: '个人工作区',
        activeWorkspaceId: 'personal',
        workspaces: [
          { id: 'personal', name: '个人工作区' },
          { id: 'duty', name: '值班' },
        ],
        onSwitchWorkspace,
      },
    });
    await flushUi();

    const button = target.querySelector('[data-testid="btn-workspace-switcher"]') as HTMLButtonElement;
    expect(button).not.toBeNull();
    expect(button.getAttribute('title') ?? '').not.toContain('尚未实现');
    expect(button.textContent).toContain('个人工作区');
    button.click();
    await flushUi();
    const duty = target.querySelector('[data-workspace-id="duty"]') as HTMLButtonElement;
    expect(duty).not.toBeNull();
    duty.click();
    expect(onSwitchWorkspace).toHaveBeenCalledWith('duty');

    unmount(component);
  });
});

describe('Workspace layout persistence', () => {
  let target: HTMLElement;

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
    document.body.innerHTML = '';
  });

  it('writes the layout through the native store after a toggle', async () => {
    const saveSpy = vi.spyOn(tauriClient, 'saveWorkspaceLayout').mockImplementation(async (l) => l);

    const App = (await import('../App.svelte')).default;
    const component = mount(App, { target });

    // Wait until the workspace has read its persisted layout and performed the
    // first debounced write. Only then is a later toggle guaranteed to schedule
    // the write this test observes — otherwise the initial load's write could
    // land after the toggle and mask it.
    await waitFor(() => saveSpy.mock.calls.length > 0);
    saveSpy.mockClear();

    (target.querySelector('[data-testid="btn-layout-menu"]') as HTMLButtonElement).click();
    await flushUi();

    const aiToggle = target.querySelector('[data-testid="layout-toggle-ai"]') as HTMLButtonElement;
    expect(aiToggle).not.toBeNull();
    // Capture the current state so the assertion does not encode the default
    // (the AI panel now starts collapsed): the write must reflect the toggle.
    const aiWasVisible = aiToggle.getAttribute('aria-checked') === 'true';
    aiToggle.click();

    // The write is debounced, so wait for it rather than sleeping a fixed time.
    await waitFor(() => saveSpy.mock.calls.length > 0);

    const written = saveSpy.mock.calls[saveSpy.mock.calls.length - 1]?.[0];
    expect(written?.aiPanelVisible).toBe(!aiWasVisible);

    unmount(component);
  });
});
