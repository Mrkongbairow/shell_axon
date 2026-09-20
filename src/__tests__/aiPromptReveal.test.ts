import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { mount, tick, unmount } from 'svelte';

/**
 * Regression coverage for a silent-failure defect: when the AI assistant panel
 * was hidden it was unmounted, so `aiAssistantRef` was null and a submitted
 * prompt was dropped with no error and no panel — while the originating input was
 * already cleared. The user saw the text vanish and nothing happen.
 *
 * These tests drive the real App so both entry points (the top search box and the
 * terminal's "生成命令" box) are exercised end to end.
 */

const AI_PANEL = 'aside[aria-label="AI 排障助手"]';
const SFTP_PANEL = '.sftp-panel';

async function flushUi() {
  await Promise.resolve();
  await tick();
}

async function flushAll(rounds = 4) {
  for (let i = 0; i < rounds; i += 1) {
    await flushUi();
  }
}

function submitThrough(input: HTMLInputElement) {
  input.dispatchEvent(new Event('input', { bubbles: true }));
  const form = input.closest('form') as HTMLFormElement;
  expect(form, 'the input must belong to a form').not.toBeNull();
  form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
}

describe('AI prompt entry points while the assistant panel is hidden', () => {
  let target: HTMLElement;

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(() => {
    document.body.innerHTML = '';
  });

  async function mountApp() {
    const App = (await import('../App.svelte')).default;
    const component = mount(App, { target });
    await flushAll();
    return component;
  }

  /** Hides the AI panel through the layout menu, whichever way it started. */
  async function hideAiPanel() {
    if (target.querySelector(AI_PANEL)) {
      (target.querySelector('[data-testid="btn-layout-menu"]') as HTMLButtonElement).click();
      await flushUi();
      (target.querySelector('[data-testid="layout-toggle-ai"]') as HTMLButtonElement).click();
      await flushUi();
    }
    expect(target.querySelector(AI_PANEL), 'precondition: the AI panel is hidden').toBeNull();
  }

  it('reveals the panel and dispatches a prompt submitted from the top search box', async () => {
    const component = await mountApp();
    await hideAiPanel();

    const input = target.querySelector(
      'input[aria-label="全局搜索与 AI 指令输入"]'
    ) as HTMLInputElement;
    expect(input, 'the top search input must exist').not.toBeNull();
    input.value = '检查 nginx 状态';
    submitThrough(input);
    await flushAll();

    const panel = target.querySelector(AI_PANEL);
    expect(panel, 'submitting from the top box must reveal the assistant panel').not.toBeNull();
    expect(panel!.textContent).toContain('检查 nginx 状态');

    unmount(component);
  });

  it('reveals the panel and dispatches a prompt submitted from the terminal "生成命令" box', async () => {
    const component = await mountApp();
    await hideAiPanel();

    const input = target.querySelector(
      'input[aria-label="AI 生成命令输入框"]'
    ) as HTMLInputElement;
    expect(input, 'the terminal AI prompt input must exist').not.toBeNull();
    input.value = '查看磁盘占用';
    submitThrough(input);
    await flushAll();

    const panel = target.querySelector(AI_PANEL);
    expect(
      panel,
      'submitting from the terminal box must reveal the assistant panel'
    ).not.toBeNull();
    expect(panel!.textContent).toContain('查看磁盘占用');

    unmount(component);
  });

  /**
   * The reveal must not be a side effect that also forces the other optional
   * panels open: the workspace stays "host list + terminal" unless the user asks
   * for more.
   */
  it('does not reveal the SFTP panel as a side effect of dispatching a prompt', async () => {
    const component = await mountApp();
    await hideAiPanel();

    const before = target.querySelector(SFTP_PANEL) !== null;

    const input = target.querySelector(
      'input[aria-label="全局搜索与 AI 指令输入"]'
    ) as HTMLInputElement;
    input.value = '排查 502';
    submitThrough(input);
    await flushAll();

    expect(target.querySelector(AI_PANEL)).not.toBeNull();
    expect(target.querySelector(SFTP_PANEL) !== null).toBe(before);

    unmount(component);
  });
});
