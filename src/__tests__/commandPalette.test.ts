import { describe, expect, it, vi } from 'vitest';
import { mount, tick, unmount } from 'svelte';
import { buildCommandPaletteItems, filterPaletteItems } from '../services/commandPalette';
import { shouldOpenCommandPalette } from '../services/terminalShortcutOrigin';
import CommandPalette from '../components/CommandPalette.svelte';
import TopBar from '../components/TopBar.svelte';

const hosts = [
  { id: 'h1', name: 'web-prod', host: '10.0.0.8', port: 22, protocol: 'SSH', group: '生产' },
  { id: 'h2', name: 'db', host: '10.0.0.9', port: 22, protocol: 'SSH', group: '数据' },
  { id: '  ', name: 'blank', host: '10.0.0.10', port: 22, protocol: 'SSH', group: '数据' },
];

describe('command palette model', () => {
  it('lists hosts and local workspace commands without remote execution', () => {
    const items = buildCommandPaletteItems({
      hosts,
      activeHostId: 'h1',
      hostPanelVisible: true,
      sftpPanelVisible: false,
      aiPanelVisible: false,
      demoLogAvailable: false,
      demoLogVisible: true,
    });

    expect(items.map((item) => item.id)).toEqual([
      'host:h1',
      'host:h2',
      'panel:hosts',
      'panel:sftp',
      'panel:ai',
      'focus:ai-search',
    ]);
    expect(items[0]?.detail).toContain('当前');
    expect(items.find((item) => item.id === 'panel:hosts')?.label).toBe('隐藏主机列表');
    expect(items.find((item) => item.id === 'panel:sftp')?.label).toBe('显示 SFTP 与主机工具');
    expect(items.some((item) => item.id === 'panel:logs')).toBe(false);
    expect(new Set(items.map((item) => item.action.type))).toEqual(
      new Set(['select-host', 'toggle-panel', 'focus-ai-search']),
    );
  });

  it('offers the demo log split only for a demo host', () => {
    const items = buildCommandPaletteItems({
      hosts: [],
      activeHostId: null,
      hostPanelVisible: true,
      sftpPanelVisible: false,
      aiPanelVisible: true,
      demoLogAvailable: true,
      demoLogVisible: false,
    });
    expect(items.find((item) => item.id === 'panel:logs')?.label).toBe('显示日志分屏');
    expect(items.find((item) => item.id === 'panel:ai')?.label).toBe('隐藏 AI 助手');
  });

  it('filters by name, address, and command text', () => {
    const items = buildCommandPaletteItems({
      hosts,
      activeHostId: null,
      hostPanelVisible: true,
      sftpPanelVisible: false,
      aiPanelVisible: false,
      demoLogAvailable: false,
      demoLogVisible: false,
    });
    expect(filterPaletteItems(items, '10.0.0.9').map((item) => item.id)).toEqual(['host:h2']);
    expect(filterPaletteItems(items, '提问').map((item) => item.id)).toEqual(['focus:ai-search']);
    expect(filterPaletteItems(items, '不存在')).toEqual([]);
  });
});

describe('command palette shortcut', () => {
  it('accepts Ctrl+Shift+P and Meta+Shift+P outside the terminal', () => {
    const ctrl = new KeyboardEvent('keydown', {
      key: 'p',
      ctrlKey: true,
      shiftKey: true,
      bubbles: true,
      cancelable: true,
    });
    expect(shouldOpenCommandPalette(ctrl)).toBe(true);
    const meta = new KeyboardEvent('keydown', {
      key: 'P',
      metaKey: true,
      shiftKey: true,
      bubbles: true,
      cancelable: true,
    });
    expect(shouldOpenCommandPalette(meta)).toBe(true);
  });

  it('leaves Ctrl+K, plain Ctrl+P, and terminal chords alone', () => {
    expect(
      shouldOpenCommandPalette(
        new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, bubbles: true, cancelable: true }),
      ),
    ).toBe(false);
    expect(
      shouldOpenCommandPalette(
        new KeyboardEvent('keydown', { key: 'p', ctrlKey: true, bubbles: true, cancelable: true }),
      ),
    ).toBe(false);

    const host = document.createElement('div');
    host.className = 'xterm-host-container';
    const area = document.createElement('textarea');
    area.className = 'xterm-helper-textarea';
    host.appendChild(area);
    document.body.appendChild(host);
    let seen: KeyboardEvent | null = null;
    area.addEventListener('keydown', (event) => {
      seen = event;
    });
    area.dispatchEvent(
      new KeyboardEvent('keydown', {
        key: 'p',
        ctrlKey: true,
        shiftKey: true,
        bubbles: true,
        cancelable: true,
      }),
    );
    expect(seen).not.toBeNull();
    expect(shouldOpenCommandPalette(seen!)).toBe(false);
    expect(seen!.defaultPrevented).toBe(false);
    host.remove();
  });
});

describe('command palette interaction', () => {
  it('selects a host from the keyboard and does not invent extra actions', async () => {
    const onPick = vi.fn();
    const onClose = vi.fn();
    const target = document.createElement('div');
    document.body.appendChild(target);
    const items = buildCommandPaletteItems({
      hosts,
      activeHostId: null,
      hostPanelVisible: true,
      sftpPanelVisible: false,
      aiPanelVisible: false,
      demoLogAvailable: false,
      demoLogVisible: false,
    });
    const component = mount(CommandPalette, { target, props: { items, onPick, onClose } });
    await tick();
    const input = target.querySelector('[data-testid="command-palette-input"]') as HTMLInputElement;
    input.value = 'db';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    await tick();
    input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
    await tick();
    expect(onPick).toHaveBeenCalledTimes(1);
    expect(onPick).toHaveBeenCalledWith({ type: 'select-host', hostId: 'h2' });
    expect(onClose).not.toHaveBeenCalled();
    await unmount(component);
    target.remove();
  });

  it('opens from the top bar button and keeps Ctrl+K on the AI field', async () => {
    const onOpen = vi.fn();
    const onSearch = vi.fn();
    const target = document.createElement('div');
    document.body.appendChild(target);
    const component = mount(TopBar, {
      target,
      props: { onOpenCommandPalette: onOpen, onSearch, focusAiSearchToken: 1 },
    });
    await tick();
    (target.querySelector('[data-testid="btn-command-palette"]') as HTMLButtonElement).click();
    expect(onOpen).toHaveBeenCalledTimes(1);

    const search = target.querySelector('input[aria-label="向 AI 提问"]') as HTMLInputElement;
    expect(document.activeElement).toBe(search);

    document.body.focus();
    window.dispatchEvent(
      new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, bubbles: true, cancelable: true }),
    );
    await tick();
    expect(document.activeElement).toBe(search);
    expect(onSearch).not.toHaveBeenCalled();
    await unmount(component);
    target.remove();
  });
});
