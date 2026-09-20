import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mount, unmount, tick } from 'svelte';
import SettingsModal from '../components/SettingsModal.svelte';
import * as tauriClient from '../services/tauriClient';
import type { ProviderStatus } from '../types/workspace';

/**
 * Provider status model.
 *
 * The defect this covers: the UI rendered both `ready` ("configured, not yet
 * tested") and `connected` ("a connection test passed") as the same text
 * ("已连接"). A user who never started Ollama could therefore be told it was
 * connected. The core invariant below is that no provider reads as connected until
 * a real test has succeeded, and that every status has its own wording.
 */

async function flushUi() {
  await Promise.resolve();
  await tick();
  await Promise.resolve();
  await tick();
}

describe('provider status five-state model', () => {
  let target: HTMLElement;

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  async function openProvidersTab() {
    const component = mount(SettingsModal, {
      target,
      props: { isOpen: true, onClose: vi.fn() },
    });
    await flushUi();
    (target.querySelector('[data-testid="tab-providers"]') as HTMLButtonElement).click();
    await flushUi();
    return component;
  }

  function findTestButton(): HTMLButtonElement {
    const buttons = Array.from(target.querySelectorAll('.action-link')) as HTMLButtonElement[];
    const button = buttons.find((b) => b.textContent?.includes('测试连接'));
    expect(button, 'the 测试连接 button must exist').toBeDefined();
    return button!;
  }

  it('never shows a provider as 已连接 before a connection test has succeeded', async () => {
    await openProvidersTab();

    // Nothing has been tested in this fresh workspace.
    expect(target.textContent).not.toContain('已连接');

    // Ollama has a valid loopback endpoint by default, but a valid endpoint is not a
    // verdict: it is "configured, not yet tested".
    const ollamaCard = target.querySelector('[data-testid="provider-card-ollama"]') as HTMLButtonElement;
    expect(ollamaCard).not.toBeNull();
    expect(ollamaCard.textContent).toContain('已配置 · 未测试');
    expect(ollamaCard.textContent).not.toContain('已连接');
  });

  it('renders a distinct label for every provider status', async () => {
    const statuses: ProviderStatus[] = [
      'unconfigured',
      'ready',
      'testing',
      'error',
      'connected',
      'pending',
    ];
    vi.spyOn(tauriClient, 'listAiProviders').mockResolvedValue(
      statuses.map((status, index) => ({
        id: `p-${status}`,
        name: `Provider ${status}`,
        protocol: 'OpenAI 官方',
        baseUrl: 'https://api.openai.com/v1',
        model: 'gpt-4o',
        hasApiKey: false,
        keyMasked: '',
        status,
        timeoutSecs: 30,
        isDefault: index === 0,
      }))
    );

    await openProvidersTab();

    for (const label of [
      '未配置',
      '已配置 · 未测试',
      '正在测试…',
      '测试失败',
      '连接测试通过',
      '待确认',
    ]) {
      expect(target.textContent, `every status needs its own label: ${label}`).toContain(label);
    }

    // The two that used to be collapsed into one string must now differ.
    expect(target.textContent).toContain('已配置 · 未测试');
    expect(target.textContent).toContain('连接测试通过');
  });

  it('records a failed connection test and still shows it after reopening settings', async () => {
    const component = await openProvidersTab();

    // Test the keyless local provider (Ollama): switch to it, then test.
    (target.querySelector('[data-testid="provider-card-ollama"]') as HTMLButtonElement).click();
    await flushUi();
    findTestButton().click();
    await flushUi();

    // The verdict is recorded on the provider, not only shown as a transient banner.
    expect(target.textContent).toContain('测试失败');
    unmount(component);

    // Reopen settings: the failure is still there.
    const reopened = await openProvidersTab();
    expect(target.textContent).toContain('测试失败');
    unmount(reopened);

    // Restore the shared browser provider store so later tests see a clean state.
    await tauriClient.saveAiProvider({
      id: 'ollama',
      name: 'Ollama',
      protocol: 'Ollama 本地',
      baseUrl: 'http://localhost:11434',
      model: 'llama3',
    });
  });
});
