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

function snapshotFor(id: string, port: number): SavedPortForwardsSnapshot {
  return {
    rules: [
      {
        definition: {
          id,
          owner: { kind: 'reservation' },
          forwardType: 'local',
          localPort: port,
          remoteTarget: '127.0.0.1:3000',
          description: 'synthetic rule',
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
}

it('lets the panel cancel a start that is still waiting for SSH', async () => {
  let rejectStart!: (error: Error) => void;
  const startPromise = new Promise<never>((_resolve, reject) => {
    rejectStart = reject;
  });
  const snapshot = snapshotFor('pf-starting', 34567);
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

it('does not stop a later start after a successful cancellation', async () => {
  let resolveStart!: (value: unknown) => void;
  const startPromise = new Promise((resolve) => {
    resolveStart = resolve;
  });
  const snapshot = snapshotFor('pf-canceled-start', 34569);
  service.list.mockResolvedValue(snapshot);
  service.reload.mockResolvedValue(snapshot);
  service.start.mockReturnValue(startPromise);
  service.stop.mockResolvedValue(true);

  const target = document.createElement('div');
  document.body.appendChild(target);
  const component = mount(SavedPortForwardPanel, { target, props: {} });
  try {
    await flushUi();
    target.querySelector<HTMLButtonElement>('.saved-action-start')!.click();
    await flushUi(2);
    target
      .querySelector<HTMLButtonElement>(
        '[data-testid="saved-pf-cancel-start-pf-canceled-start"]'
      )!
      .click();
    await flushUi(2);
    expect(service.stop).toHaveBeenCalledTimes(1);

    // The stop already removed the published rule. The completed start must not
    // keep a rule-id marker that would stop a future start of the same rule.
    resolveStart({
      id: 'pf-canceled-start',
      forwardType: 'local',
      localPort: 34569,
      remoteTarget: '127.0.0.1:3000',
      description: 'synthetic rule',
      status: 'active',
      isTunnel: false,
      sessionId: '',
      sessionGeneration: 0,
    });
    await flushUi(3);
    expect(service.stop).toHaveBeenCalledTimes(1);
  } finally {
    await unmount(component);
    target.remove();
    vi.clearAllMocks();
  }
});

it('stops the rule again when a cancelled start publishes after the first stop', async () => {
  let resolveStart!: (value: unknown) => void;
  const startPromise = new Promise((resolve) => {
    resolveStart = resolve;
  });
  const snapshot = snapshotFor('pf-late-start', 34568);
  service.list.mockResolvedValue(snapshot);
  service.reload.mockResolvedValue(snapshot);
  service.start.mockReturnValue(startPromise);
  // The click can land before the native manager registers the rule, so the
  // first stop has nothing to remove.
  service.stop.mockResolvedValueOnce(false).mockResolvedValue(true);

  const target = document.createElement('div');
  document.body.appendChild(target);
  const component = mount(SavedPortForwardPanel, { target, props: {} });
  try {
    await flushUi();
    target.querySelector<HTMLButtonElement>('.saved-action-start')!.click();
    await flushUi(2);

    const cancelButton = target.querySelector<HTMLButtonElement>(
      '[data-testid="saved-pf-cancel-start-pf-late-start"]'
    );
    expect(cancelButton).not.toBeNull();
    cancelButton!.click();
    await flushUi(2);
    expect(service.stop).toHaveBeenCalledTimes(1);
    expect(service.stop).toHaveBeenLastCalledWith('pf-late-start');

    resolveStart({
      id: 'pf-late-start',
      forwardType: 'local',
      localPort: 34568,
      remoteTarget: '127.0.0.1:3000',
      description: 'synthetic rule',
      status: 'active',
      isTunnel: false,
      sessionId: '',
      sessionGeneration: 0,
    });
    await flushUi(3);

    expect(service.stop).toHaveBeenCalledTimes(2);
    expect(service.stop).toHaveBeenLastCalledWith('pf-late-start');
    expect(target.textContent ?? '').not.toContain('启动规则');
    expect(target.textContent ?? '').not.toContain('取消规则');
  } finally {
    await unmount(component);
    target.remove();
    vi.clearAllMocks();
  }
});
