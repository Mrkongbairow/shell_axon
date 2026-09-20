import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { mount, tick, unmount } from 'svelte';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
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
 * these tests read the real Rust source and the real App source rather than a
 * copy of the numbers. When you change the default in one place, change the
 * others too.
 */

const RUST_LAYOUT_PATH = resolve(process.cwd(), 'src-tauri/src/settings/layout.rs');
const APP_PATH = resolve(process.cwd(), 'src/App.svelte');

/** The message every parity assertion carries, so a failure points at the fix. */
const SYNC_HINT = '前端默认布局必须与 Rust layout.rs 的 impl Default 一致 —— 改这里时必须同步 layout.rs';

function readSource(path: string): string {
  return readFileSync(path, 'utf8');
}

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

/** The native default, parsed straight from the Rust source. */
function rustDefaultLayout() {
  const src = readSource(RUST_LAYOUT_PATH);
  const block = extractImplDefaultBlock(src);
  return {
    hostPanelVisible: parseBoolField(block, 'host_panel_visible'),
    sftpPanelVisible: parseBoolField(block, 'sftp_panel_visible'),
    aiPanelVisible: parseBoolField(block, 'ai_panel_visible'),
    demoLogVisible: parseBoolField(block, 'demo_log_visible'),
    hostPanelWidth: parseSizeFn(src, 'default_host_panel_width'),
    aiPanelWidth: parseSizeFn(src, 'default_ai_panel_width'),
    sftpPanelHeight: parseSizeFn(src, 'default_sftp_panel_height'),
  };
}

describe('workspace layout default parity (anti-drift)', () => {
  it('DEFAULT_WORKSPACE_LAYOUT equals the Rust impl Default', () => {
    expect(DEFAULT_WORKSPACE_LAYOUT, SYNC_HINT).toEqual(rustDefaultLayout());
  });

  it('App.svelte first-paint $state defaults equal the Rust impl Default', () => {
    const src = readSource(APP_PATH);
    expect(
      {
        hostPanelVisible: parseAppStateDefault(src, 'isHostPanelVisible'),
        sftpPanelVisible: parseAppStateDefault(src, 'isSftpPanelVisible'),
        aiPanelVisible: parseAppStateDefault(src, 'isAiPanelVisible'),
        demoLogVisible: parseAppStateDefault(src, 'isDemoLogVisible'),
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
