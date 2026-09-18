import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mount, tick, unmount } from 'svelte';
import * as tauriClient from '../services/tauriClient';

/**
 * The host list is gated on *two* pieces of workspace state: `activeNav` and
 * `isHostPanelVisible`. Collapsing the panel — from its own control or from the
 * top-bar layout menu — sets the second to false. Before the fix, clicking the
 * "连接" navigation item only re-assigned `activeNav` to the value it already
 * held, so nothing re-rendered and the host list never came back: the button
 * looked dead and the only way to restore the panel was the layout menu.
 *
 * These tests drive the real `App` so the interaction between the two pieces of
 * state is exercised end to end rather than re-implemented.
 */

async function flushUi() {
  await Promise.resolve();
  await tick();
}

async function mountApp(target: HTMLElement) {
  const App = (await import('../App.svelte')).default;
  const component = mount(App, { target });
  // Let the async host / layout / session reads settle.
  await flushUi();
  await flushUi();
  await flushUi();
  return component;
}

/** The single global navigation entry that shows the connections workspace. */
const NAV_CONNECTIONS = '[aria-label="连接"]';

describe('Sidebar navigation restores the host list', () => {
  let target: HTMLElement;

  beforeEach(() => {
    // The layout write is debounced and would otherwise mutate the shared
    // browser layout between mounts; keep it inert so each test starts from the
    // same default (host panel visible).
    vi.spyOn(tauriClient, 'saveWorkspaceLayout').mockImplementation(async (layout) => layout);
    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  it('re-shows the host panel after it was collapsed from its own control', async () => {
    const component = await mountApp(target);

    // The panel starts visible.
    expect(target.querySelector('.connection-manager')).not.toBeNull();

    // Collapse it through its own control.
    (target.querySelector('[data-testid="btn-collapse-hosts"]') as HTMLButtonElement).click();
    await flushUi();
    expect(target.querySelector('.connection-manager')).toBeNull();

    // Clicking "连接" must bring the host list back.
    (target.querySelector(NAV_CONNECTIONS) as HTMLButtonElement).click();
    await flushUi();

    expect(target.querySelector('.connection-manager')).not.toBeNull();
    unmount(component);
  });

  it('re-shows the host panel after it was collapsed from the top-bar layout menu', async () => {
    const component = await mountApp(target);

    (target.querySelector('[data-testid="btn-layout-menu"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="layout-toggle-hosts"]') as HTMLButtonElement).click();
    await flushUi();
    expect(target.querySelector('.connection-manager')).toBeNull();

    (target.querySelector(NAV_CONNECTIONS) as HTMLButtonElement).click();
    await flushUi();

    expect(target.querySelector('.connection-manager')).not.toBeNull();
    unmount(component);
  });
});
