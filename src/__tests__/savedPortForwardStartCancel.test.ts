import { mount, tick, unmount, flushSync } from 'svelte';
import { expect, it, vi } from 'vitest';
import SavedPortForwardPanel from '../components/SavedPortForwardPanel.svelte';
import type { SavedPortForwardsSnapshot } from '../types/workspace';

const service = vi.hoisted(() => ({
  list: vi.fn(),
  reload: vi.fn(),
  save: vi.fn(),
  start: vi.fn(),
  stop: vi.fn(),
  remove: vi.fn(),
}));

vi.mock('../services/portForwardPersistenceClient', () => ({
  listSavedPortForwards: service.list,
  reloadSavedPortForwards: service.reload,
  savePortForwardDefinition: service.save,
  startSavedPortForward: service.start,
  stopSavedPortForward: service.stop,
  deleteSavedPortForward: service.remove,
}));

async function flushUi(rounds = 8) {
  for (let i = 0; i < rounds; i++) {
    flushSync();
    await new Promise((resolve) => setTimeout(resolve, 10));
    await tick();
  }
}

it('lets the panel cancel a start that is still waiting for SSH', async () => {
  let rejectStart!: (error: Error) => void;
  const startPromise = new Promise<never>((_resolve, reject) => {
    rejectStart = reject;
  });
  const snapshot: SavedPortForwardsSnapshot = {
    rules: [
      {
        definition: {
          id: 'pf-starting',
          owner: { kind: 'reservation' },
          forwardType: 'local',
          localPort: 34567,
          remoteTarget: '127.0.0.1:3000',
          description: 'starting rule',
        },
        runtime: null,
        ownerAvailable: true,
        hostName: null,
      },
    ],
    isReady: true,
    loadError: null,
    lastUpdatedAtUtc: 1_700_000_000,
  };
  service.list.mockResolvedValue(snapshot);
  service.reload.mockResolvedValue(snapshot);
  service.start.mockReturnValue(startPromise);
  service.stop.mockResolvedValue(true);

  const target = document.createElement('div');
  document.body.appendChild(target);
  const component = mount(SavedPortForwardPanel, { target, props: {} });
  try {
    await flushUi();
    const startButton = target.querySelector<HTMLButtonElement>(
      '[data-testid="saved-pf-start-pf-starting"]'
    );
    if (!startButton) {
      // The row's start action is identified by its action button; find it by text.
      const buttons = Array.from(target.querySelectorAll<HTMLButtonElement>('.saved-action-start'));
      expect(buttons.length).toBe(1);
      buttons[0]!.click();
    } else {
      startButton.click();
    }
    await flushUi(2);

    const cancelButton = target.querySelector<HTMLButtonElement>(
      '[data-testid="saved-pf-cancel-start-pf-starting"]'
    );
    expect(cancelButton).not.toBeNull();
    expect(cancelButton!.textContent ?? '').toContain('取消启动');
    cancelButton!.click();
    await flushUi(2);

    expect(service.stop).toHaveBeenCalledWith('pf-starting');
    rejectStart(new Error('start cancelled'));
    await flushUi(2);
    expect(target.textContent ?? '').not.toContain('启动规则');
  } finally {
    await unmount(component);
    target.remove();
    vi.clearAllMocks();
  }
});
