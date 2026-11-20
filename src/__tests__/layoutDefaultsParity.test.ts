import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { mount, tick, unmount } from 'svelte';
// Import the *real* Rust and App sources as raw strings through Vite's `?raw`
// loader. This keeps the anti-drift guarantee (we parse the actual files, never a
// copy of the numbers) while dropping the runtime dependency on `node:fs` /
// `process.cwd()`, so the test reads the same bytes no matter which directory it
// is launched from and `svelte-check` stays clean under the restricted
// `types: ["svelte", "vite/client"]` list (`vite/client` declares `*?raw`).
import layoutSrc from '../../src-tauri/src/settings/layout.rs?raw';
import appSrc from '../App.svelte?raw';
import topBarSrc from '../components/TopBar.svelte?raw';
import { DEFAULT_WORKSPACE_LAYOUT } from '../services/tauriClient';

/**
 * Guards the workspace layout defaults against drift.
 *
 * The default layout is defined in three places that must agree:
 *   1. `src-tauri/src/settings/layout.rs` — `impl Default for WorkspaceLayout`
 *      (the authoritative native default), plus the size default functions;
 *   2. `DEFAULT_WORKSPACE_LAYOUT` in `src/services/tauriClient.ts`;
 *   3. the initial `$state(...)` values in `src/App.svelte` (the first paint,
 *      shown before the native layout read resolves).
 *
 * If they disagree the workspace visibly expands then collapses on startup, so
 * these tests import the real Rust source and the real App source through Vite's
 * `?raw` loader rather than a copy of the numbers. When you change the default in
 * one place, change the others too.
 */

/** The message every parity assertion carries, so a failure points at the fix. */
const SYNC_HINT = '前端默认布局必须与 Rust layout.rs 的 impl Default 一致 —— 改这里时必须同步 layout.rs';

/** Extracts the body of `impl Default for WorkspaceLayout { ... }` (brace-matched). */
function extractImplDefaultBlock(src: string): string {
  const start = src.indexOf('impl Default for WorkspaceLayout');
  expect(start, 'layout.rs must define `impl Default for WorkspaceLayout`').toBeGreaterThanOrEqual(0);
  const open = src.indexOf('{', start);
  expect(open, '`impl Default` must have a body').toBeGreaterThanOrEqual(0);
  let depth = 0;
  for (let i = open; i < src.length; i += 1) {
    if (src[i] === '{') depth += 1;
    else if (src[i] === '}') {
      depth -= 1;
      if (depth === 0) return src.slice(open + 1, i);
    }
  }
  throw new Error('layout.rs: unterminated `impl Default for WorkspaceLayout` block');
}

/** Reads a boolean literal assigned to `field` inside the Default block. */
function parseBoolField(block: string, field: string): boolean {
  const match = block.match(new RegExp(`${field}\\s*:\\s*(true|false)`));
  expect(match, `layout.rs impl Default must set \`${field}\``).not.toBeNull();
  return match![1] === 'true';
}

/** Reads the integer returned by a `fn <name>() -> u32 { <n> }` default helper. */
function parseSizeFn(src: string, fn: string): number {
  const match = src.match(new RegExp(`fn\\s+${fn}\\s*\\(\\s*\\)\\s*->\\s*u32\\s*\\{\\s*(\\d+)`));
  expect(match, `layout.rs must define \`${fn}() -> u32\``).not.toBeNull();
  return Number(match![1]);
}

/** Reads an initial `let <name> = $state(true|false);` from App.svelte. */
function parseAppStateDefault(src: string, name: string): boolean {
  const match = src.match(new RegExp(`let\\s+${name}\\s*=\\s*\\$state\\(\\s*(true|false)\\s*\\)`));
  expect(match, `App.svelte must initialise \`${name}\` with a boolean $state(...)`).not.toBeNull();
  return match![1] === 'true';
}

/** Reads an initial `let <name> = $state(<number>);` from App.svelte. */
function parseAppNumberStateDefault(src: string, name: string): number {
  const match = src.match(new RegExp(`let\\s+${name}\\s*=\\s*\\$state\\(\\s*(\\d+)\\s*\\)`));
  expect(match, `App.svelte must initialise \`${name}\` with a number $state(...)`).not.toBeNull();
  return Number(match![1]);
}

/** Reads a `Vec::new()` assignment to `field` inside the Default block. */
function parseVecField(block: string, field: string): string[] {
  const match = block.match(new RegExp(`${field}\\s*:\\s*Vec::new\\(\\)`));
  expect(match, `layout.rs impl Default must set \`${field}\``).not.toBeNull();
  return [];
}

/** Reads a `None` assignment to `field` inside the Default block. */
function parseOptionField(block: string, field: string): string | null {
  const match = block.match(new RegExp(`${field}\\s*:\\s*None`));
  expect(match, `layout.rs impl Default must set \`${field}\``).not.toBeNull();
  return null;
}

/** Reads a `BTreeMap::new()` assignment to `field` inside the Default block. */
function parseMapField(block: string, field: string): Record<string, string> {
  const match = block.match(new RegExp(`${field}\\s*:\\s*(?:std::collections::)?BTreeMap::new\\(\\)`));
  expect(match, `layout.rs impl Default must set \`${field}\``).not.toBeNull();
  return {};
}

/** Reads a `HostToolTab::Sftp` or `HostToolTab::default()` assignment to `field` inside the Default block. */
function parseHostToolTabField(block: string, field: string): string {
  const match = block.match(new RegExp(`${field}\\s*:\\s*HostToolTab::(?:Sftp|default\\(\\))`));
  expect(match, `layout.rs impl Default must set \`${field}\``).not.toBeNull();
  return 'sftp';
}

/** Reads an initial `let <name> = $state<'...'>(...);` from App.svelte. */
function parseAppHostToolTabStateDefault(src: string, name: string): string {
  const match = src.match(new RegExp(`let\\s+${name}\\s*=\\s*\\$state(?:<[^>]+>)?\\(\\s*'([^']+)'\\s*\\)`));
  expect(match, `App.svelte must initialise \`${name}\` with a string $state(...)`).not.toBeNull();
  return match?.[1] ?? '';
}

/** The native default, parsed straight from the Rust source. */
function rustDefaultLayout() {
  const block = extractImplDefaultBlock(layoutSrc);
  return {
    hostPanelVisible: parseBoolField(block, 'host_panel_visible'),
    sftpPanelVisible: parseBoolField(block, 'sftp_panel_visible'),
    aiPanelVisible: parseBoolField(block, 'ai_panel_visible'),
    demoLogVisible: parseBoolField(block, 'demo_log_visible'),
    hostPanelWidth: parseSizeFn(layoutSrc, 'default_host_panel_width'),
    aiPanelWidth: parseSizeFn(layoutSrc, 'default_ai_panel_width'),
    sftpPanelHeight: parseSizeFn(layoutSrc, 'default_sftp_panel_height'),
    openHostIds: parseVecField(block, 'open_host_ids'),
    activeHostId: parseOptionField(block, 'active_host_id'),
    sftpLastPaths: parseMapField(block, 'sftp_last_paths'),
    hostToolTab: parseHostToolTabField(block, 'host_tool_tab'),
  };
}

/** Reads a boolean default assigned to a component prop (`<name> = true|false`). */
function parsePropDefault(src: string, name: string): boolean {
  const match = src.match(new RegExp(`${name}\\s*=\\s*(true|false)`));
  expect(match, `Component source must define default for \`${name}\``).not.toBeNull();
  return match![1] === 'true';
}

describe('workspace layout default parity (anti-drift)', () => {
  it('DEFAULT_WORKSPACE_LAYOUT equals the Rust impl Default', () => {
    expect(DEFAULT_WORKSPACE_LAYOUT, SYNC_HINT).toEqual(rustDefaultLayout());
  });

  it('App.svelte first-paint $state defaults equal the Rust impl Default', () => {
    expect(
      {
        hostPanelVisible: parseAppStateDefault(appSrc, 'isHostPanelVisible'),
        sftpPanelVisible: parseAppStateDefault(appSrc, 'isSftpPanelVisible'),
        aiPanelVisible: parseAppStateDefault(appSrc, 'isAiPanelVisible'),
        demoLogVisible: parseAppStateDefault(appSrc, 'isDemoLogVisible'),
      },
      SYNC_HINT
    ).toEqual({
      hostPanelVisible: rustDefaultLayout().hostPanelVisible,
      sftpPanelVisible: rustDefaultLayout().sftpPanelVisible,
      aiPanelVisible: rustDefaultLayout().aiPanelVisible,
      demoLogVisible: rustDefaultLayout().demoLogVisible,
    });
  });

  it('App.svelte first-paint hostToolTab default equals the Rust impl Default', () => {
    expect(
      parseAppHostToolTabStateDefault(appSrc, 'hostToolTab'),
      SYNC_HINT
    ).toEqual(rustDefaultLayout().hostToolTab);
  });

  it('App.svelte first-paint dimension defaults equal the Rust impl Default', () => {
    expect(
      {
        hostPanelWidth: parseAppNumberStateDefault(appSrc, 'hostPanelWidth'),
        aiPanelWidth: parseAppNumberStateDefault(appSrc, 'aiPanelWidth'),
        sftpPanelHeight: parseAppNumberStateDefault(appSrc, 'sftpPanelHeight'),
      },
      SYNC_HINT
    ).toEqual({
      hostPanelWidth: rustDefaultLayout().hostPanelWidth,
      aiPanelWidth: rustDefaultLayout().aiPanelWidth,
      sftpPanelHeight: rustDefaultLayout().sftpPanelHeight,
    });
  });

  it('TopBar.svelte prop defaults equal the Rust impl Default', () => {
    expect(
      {
        hostPanelVisible: parsePropDefault(topBarSrc, 'hostPanelVisible'),
        sftpPanelVisible: parsePropDefault(topBarSrc, 'sftpPanelVisible'),
        aiPanelVisible: parsePropDefault(topBarSrc, 'aiPanelVisible'),
        demoLogVisible: parsePropDefault(topBarSrc, 'demoLogVisible'),
      },
      SYNC_HINT
    ).toEqual({
      hostPanelVisible: rustDefaultLayout().hostPanelVisible,
      sftpPanelVisible: rustDefaultLayout().sftpPanelVisible,
      aiPanelVisible: rustDefaultLayout().aiPanelVisible,
      demoLogVisible: rustDefaultLayout().demoLogVisible,
    });
  });
});

const AI_PANEL = 'aside[aria-label="AI 排障助手"]';
const SFTP_PANEL = '.sftp-panel';
const HOST_PANEL = '.connection-manager';
const TERMINAL_PANEL = '.terminal-panel';

async function flushUi() {
  await Promise.resolve();
  await tick();
}

async function flushAll(rounds = 5) {
  for (let i = 0; i < rounds; i += 1) await flushUi();
}

describe('workspace first paint matches the settled layout (no flicker)', () => {
  let target: HTMLElement;

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(() => {
    document.body.innerHTML = '';
  });

  function snapshot() {
    return {
      host: target.querySelector(HOST_PANEL) !== null,
      terminal: target.querySelector(TERMINAL_PANEL) !== null,
      ai: target.querySelector(AI_PANEL) !== null,
      sftp: target.querySelector(SFTP_PANEL) !== null,
    };
  }

  /**
   * The optional panels must never flash: the first paint (before the native
   * layout read resolves) is compared against the settled DOM after it resolves.
   * Both are read from the real App, so a "start visible, then collapse" default
   * would make the two snapshots differ and fail here.
   */
  it('renders host list + terminal on the first paint and never expands AI/SFTP first', async () => {
    const App = (await import('../App.svelte')).default;
    const component = mount(App, { target });

    // Read synchronously, before any await: this is the genuine first paint.
    const firstPaint = snapshot();

    await flushAll();
    const settled = snapshot();

    expect(firstPaint, 'the first paint must already be the final layout').toEqual(settled);
    expect(firstPaint).toEqual({ host: true, terminal: true, ai: false, sftp: false });

    unmount(component);
  });
});
