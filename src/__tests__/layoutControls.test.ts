import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mount, tick, unmount } from 'svelte';
import TopBar from '../components/TopBar.svelte';
import * as tauriClient from '../services/tauriClient';

async function flushUi() {
  await Promise.resolve();
  await tick();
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
   * A chevron that opens nothing is worse than no indicator: it teaches the user
   * that clicking does not work. Multi-workspace switching is not implemented, so
   * the workspace is a label.
   */
  it('renders the workspace as a label, not a dead dropdown', async () => {
    const component = mount(TopBar, {
      target,
      props: { activeWorkspace: '个人工作区' },
    });
    await flushUi();

    expect(target.textContent).toContain('个人工作区');
    // No chevron affordance implying an expandable menu.
    expect(target.querySelector('.workspace-dropdown')).toBeNull();
    const label = target.querySelector('.workspace-label');
    expect(label).not.toBeNull();
    expect(label?.getAttribute('title')).toContain('尚未实现');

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
    await flushUi();
    await flushUi();

    (target.querySelector('[data-testid="btn-layout-menu"]') as HTMLButtonElement).click();
    await flushUi();

    const aiToggle = target.querySelector('[data-testid="layout-toggle-ai"]') as HTMLButtonElement;
    expect(aiToggle).not.toBeNull();
    aiToggle.click();

    // The write is debounced, so let the timer fire.
    await new Promise((resolve) => setTimeout(resolve, 350));
    await flushUi();

    expect(saveSpy).toHaveBeenCalled();
    const written = saveSpy.mock.calls[saveSpy.mock.calls.length - 1]?.[0];
    expect(written?.aiPanelVisible).toBe(false);

    unmount(component);
  });
});
