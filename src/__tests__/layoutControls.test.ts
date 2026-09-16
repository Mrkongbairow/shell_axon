import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mount, tick, unmount } from 'svelte';
import TopBar from '../components/TopBar.svelte';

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
});
