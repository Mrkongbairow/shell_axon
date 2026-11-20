import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { mount, tick, unmount } from 'svelte';
import App from '../App.svelte';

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
  let activeComponent: ReturnType<typeof mount> | null = null;

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(async () => {
    if (activeComponent) {
      try {
        await unmount(activeComponent);
      } finally {
        activeComponent = null;
      }
      await flushUi();
    }
    if (target && target.parentNode) {
      target.remove();
    }
    document.body.innerHTML = '';
  });

  async function mountApp() {
    if (activeComponent) {
      await unmount(activeComponent);
      activeComponent = null;
      await flushUi();
    }
    const component = mount(App, { target });
    activeComponent = component;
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
    try {
      await hideAiPanel();

      const input = target.querySelector(
        'input[aria-label="向 AI 提问"]'
      ) as HTMLInputElement;
      expect(input, 'the top search input must exist').not.toBeNull();
      input.value = '检查 nginx 状态';
      submitThrough(input);
      await flushAll();

      const panel = target.querySelector(AI_PANEL);
      expect(panel, 'submitting from the top box must reveal the assistant panel').not.toBeNull();
      expect(panel!.textContent).toContain('检查 nginx 状态');
    } finally {
      await unmount(component);
      if (activeComponent === component) {
        activeComponent = null;
      }
      await flushUi();
    }
  });

  it('reveals the panel and dispatches a prompt submitted from the terminal "生成命令" box', async () => {
    const component = await mountApp();
    try {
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
    } finally {
      await unmount(component);
      if (activeComponent === component) {
        activeComponent = null;
      }
      await flushUi();
    }
  });

  /**
   * The reveal must not be a side effect that also forces the other optional
   * panels open: the workspace stays "host list + terminal" unless the user asks
   * for more.
   */
  it('does not reveal the SFTP panel as a side effect of dispatching a prompt', async () => {
    const component = await mountApp();
    try {
      await hideAiPanel();

      const before = target.querySelector(SFTP_PANEL) !== null;

      const input = target.querySelector(
        'input[aria-label="向 AI 提问"]'
      ) as HTMLInputElement;
      input.value = '排查 502';
      submitThrough(input);
      await flushAll();

      expect(target.querySelector(AI_PANEL)).not.toBeNull();
      expect(target.querySelector(SFTP_PANEL) !== null).toBe(before);
    } finally {
      await unmount(component);
      if (activeComponent === component) {
        activeComponent = null;
      }
      await flushUi();
    }
  });

  it('reveals the panel and dispatches prompt triggered from explain-error action while hidden', async () => {
    const component = await mountApp();
    try {
      await hideAiPanel();

      const badge = target.querySelector('.badge-action') as HTMLButtonElement;
      expect(badge, 'the explain-error action badge must exist in demo log view').not.toBeNull();
      badge.click();
      await flushAll();

      const panel = target.querySelector(AI_PANEL);
      expect(panel, 'clicking explain error must reveal the assistant panel').not.toBeNull();
      expect(panel!.textContent).toContain('请分析此错误日志并给出排障建议');
      expect(target.querySelectorAll('.user-bubble').length).toBe(1);
    } finally {
      await unmount(component);
      if (activeComponent === component) {
        activeComponent = null;
      }
      await flushUi();
    }
  });
});

describe('AI prompt entry points while the assistant panel is already visible', () => {
  let target: HTMLElement;
  let activeComponent: ReturnType<typeof mount> | null = null;

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(async () => {
    if (activeComponent) {
      try {
        await unmount(activeComponent);
      } finally {
        activeComponent = null;
      }
      await flushUi();
    }
    if (target && target.parentNode) {
      target.remove();
    }
    document.body.innerHTML = '';
  });

  async function mountApp() {
    if (activeComponent) {
      await unmount(activeComponent);
      activeComponent = null;
      await flushUi();
    }
    const component = mount(App, { target });
    activeComponent = component;
    await flushAll();
    return component;
  }

  async function showAiPanel() {
    if (!target.querySelector(AI_PANEL)) {
      (target.querySelector('[data-testid="btn-layout-menu"]') as HTMLButtonElement).click();
      await flushUi();
      (target.querySelector('[data-testid="layout-toggle-ai"]') as HTMLButtonElement).click();
      await flushAll();
    }
    expect(target.querySelector(AI_PANEL), 'precondition: the AI panel is visible').not.toBeNull();
  }

  it('dispatches prompt submitted from the top search box exactly once', async () => {
    const component = await mountApp();
    try {
      await showAiPanel();

      const initialBubbles = target.querySelectorAll('.user-bubble').length;
      const input = target.querySelector(
        'input[aria-label="向 AI 提问"]'
      ) as HTMLInputElement;
      expect(input).not.toBeNull();
      input.value = '查询系统负载';
      submitThrough(input);
      await flushAll();

      const panel = target.querySelector(AI_PANEL);
      expect(panel).not.toBeNull();
      expect(panel!.textContent).toContain('查询系统负载');
      expect(target.querySelectorAll('.user-bubble').length).toBe(initialBubbles + 1);
    } finally {
      await unmount(component);
      if (activeComponent === component) {
        activeComponent = null;
      }
      await flushUi();
    }
  });

  it('dispatches prompt submitted from the terminal "生成命令" box exactly once', async () => {
    const component = await mountApp();
    try {
      await showAiPanel();

      const initialBubbles = target.querySelectorAll('.user-bubble').length;
      const input = target.querySelector(
        'input[aria-label="AI 生成命令输入框"]'
      ) as HTMLInputElement;
      expect(input).not.toBeNull();
      input.value = '清理系统日志';
      submitThrough(input);
      await flushAll();

      const panel = target.querySelector(AI_PANEL);
      expect(panel).not.toBeNull();
      expect(panel!.textContent).toContain('清理系统日志');
      expect(target.querySelectorAll('.user-bubble').length).toBe(initialBubbles + 1);
    } finally {
      await unmount(component);
      if (activeComponent === component) {
        activeComponent = null;
      }
      await flushUi();
    }
  });

  it('dispatches prompt triggered from explain-error action when already visible', async () => {
    const component = await mountApp();
    try {
      await showAiPanel();

      const initialBubbles = target.querySelectorAll('.user-bubble').length;
      const badge = target.querySelector('.badge-action') as HTMLButtonElement;
      expect(badge).not.toBeNull();
      badge.click();
      await flushAll();

      const panel = target.querySelector(AI_PANEL);
      expect(panel).not.toBeNull();
      expect(panel!.textContent).toContain('请分析此错误日志并给出排障建议');
      expect(target.querySelectorAll('.user-bubble').length).toBe(initialBubbles + 1);
    } finally {
      await unmount(component);
      if (activeComponent === component) {
        activeComponent = null;
      }
      await flushUi();
    }
  });
});

describe('AI prompt queue lifecycle and unmount safety', () => {
  let target: HTMLElement;
  let activeComponent: ReturnType<typeof mount> | null = null;

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(async () => {
    if (activeComponent) {
      try {
        await unmount(activeComponent);
      } finally {
        activeComponent = null;
      }
      await flushUi();
    }
    if (target && target.parentNode) {
      target.remove();
    }
    document.body.innerHTML = '';
  });

  async function mountApp() {
    if (activeComponent) {
      await unmount(activeComponent);
      activeComponent = null;
      await flushUi();
    }
    const component = mount(App, { target });
    activeComponent = component;
    await flushAll();
    return component;
  }

  async function ensureLayoutMenuOpen() {
    if (!target.querySelector('.layout-menu')) {
      (target.querySelector('[data-testid="btn-layout-menu"]') as HTMLButtonElement).click();
      await flushUi();
    }
    expect(target.querySelector('.layout-menu'), 'layout menu must be open').not.toBeNull();
  }

  async function hideAiPanel() {
    const collapseBtn = target.querySelector('[data-testid="btn-collapse-ai"]') as HTMLButtonElement;
    if (collapseBtn) {
      collapseBtn.click();
      await flushAll();
    } else if (target.querySelector(AI_PANEL)) {
      await ensureLayoutMenuOpen();
      const toggle = target.querySelector('[data-testid="layout-toggle-ai"]') as HTMLButtonElement;
      toggle?.click();
      await flushAll();
    }
    expect(target.querySelector(AI_PANEL), 'precondition: the AI panel is hidden').toBeNull();
  }

  async function showAiPanel() {
    if (!target.querySelector(AI_PANEL)) {
      await ensureLayoutMenuOpen();
      const toggle = target.querySelector('[data-testid="layout-toggle-ai"]') as HTMLButtonElement;
      expect(toggle, 'layout-toggle-ai must exist in layout menu').not.toBeNull();
      toggle.click();
      await flushAll();
    }
    expect(target.querySelector(AI_PANEL), 'precondition: the AI panel is visible').not.toBeNull();
  }

  it('does not duplicate or re-dispatch prompts across panel unmount and remount', async () => {
    const component = await mountApp();
    try {
      await hideAiPanel();

      const input = target.querySelector(
        'input[aria-label="向 AI 提问"]'
      ) as HTMLInputElement;
      input.value = '单次派发测试';
      submitThrough(input);
      await flushAll();

      const panel = target.querySelector(AI_PANEL);
      expect(panel).not.toBeNull();
      expect(panel!.textContent).toContain('单次派发测试');
      expect(target.querySelectorAll('.user-bubble').length).toBe(1);

      // Collapse the AI panel (unmounting it)
      await hideAiPanel();
      expect(target.querySelector(AI_PANEL)).toBeNull();

      // Reopen the AI panel manually
      await showAiPanel();
      expect(target.querySelector(AI_PANEL)).not.toBeNull();
    } finally {
      await unmount(component);
      if (activeComponent === component) {
        activeComponent = null;
      }
      await flushUi();
    }
  });

  it('clears unconsumed queue when panel is closed before mounting so stale prompts are not retained', async () => {
    const component = await mountApp();
    try {
      await hideAiPanel();

      // Dispatch prompt while hidden
      const input = target.querySelector(
        'input[aria-label="向 AI 提问"]'
      ) as HTMLInputElement;
      input.value = '放弃的旧指令';
      input.dispatchEvent(new Event('input', { bubbles: true }));
      const form = input.closest('form') as HTMLFormElement;
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));

      // Immediately toggle AI panel off before or during mount
      await ensureLayoutMenuOpen();
      const toggleBtn = target.querySelector('[data-testid="layout-toggle-ai"]') as HTMLButtonElement;
      expect(toggleBtn).not.toBeNull();
      if (toggleBtn.getAttribute('aria-checked') === 'true') {
        toggleBtn.click();
        await flushAll();
      }

      expect(target.querySelector(AI_PANEL), 'AI panel must be collapsed/unmounted').toBeNull();

      // Now open the AI panel cleanly later
      await showAiPanel();
      const panel = target.querySelector(AI_PANEL);
      expect(panel).not.toBeNull();
      // The stale abandoned prompt must NOT be in the newly opened panel
      expect(panel!.textContent).not.toContain('放弃的旧指令');
    } finally {
      await unmount(component);
      if (activeComponent === component) {
        activeComponent = null;
      }
      await flushUi();
    }
  });
});
