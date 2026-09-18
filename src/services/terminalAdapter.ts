//! Terminal Adapter abstraction providing xterm.js integration and headless test fallback.
import type { Terminal } from '@xterm/xterm';
import type { FitAddon } from '@xterm/addon-fit';

export interface TerminalAdapterOptions {
  fontSize?: number;
  fontFamily?: string;
  scrollback?: number;
  theme?: {
    background?: string;
    foreground?: string;
    cursor?: string;
  };
}

export interface ITerminalAdapter {
  open(container: HTMLElement): void;
  write(data: string | Uint8Array): void;
  clear(): void;
  dispose(): void;
  fit(): void;
  getDimensions(): { cols: number; rows: number };
  onData(listener: (data: string) => void): { dispose: () => void };
  onResize(listener: (size: { cols: number; rows: number }) => void): { dispose: () => void };
  focus(): void;
  getBufferText(): string;
  isDisposed(): boolean;
  getContainer(): HTMLElement | null;
  simulateInput?(data: string): void;
  simulateResize?(cols: number, rows: number): void;
}

let forceMockTerminalGlobal = false;

export function setUseMockTerminal(useMock: boolean): void {
  forceMockTerminalGlobal = useMock;
}

/**
 * Maximum bytes retained by an adapter's diagnostic text buffer.
 *
 * The adapter keeps a plain-text tail of what was written so callers can inspect
 * recent output without touching the renderer. A terminal session can stream
 * hundreds of megabytes (a `tail -f`, a build log, `yes`), so this copy must be
 * bounded independently of the terminal's own scrollback. When the cap is
 * exceeded the oldest output is dropped and the most recent output is kept.
 */
export const MAX_ADAPTER_BUFFER_BYTES = 64 * 1024;

/** UTF-8 byte length of a string, without allocating an encoded copy. */
function utf8ByteLength(text: string): number {
  let bytes = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code < 0x80) {
      bytes += 1;
    } else if (code < 0x800) {
      bytes += 2;
    } else if (code >= 0xd800 && code <= 0xdbff) {
      // High surrogate: assume a following low surrogate (4-byte sequence).
      bytes += 4;
      i += 1;
    } else {
      bytes += 3;
    }
  }
  return bytes;
}

/**
 * Byte-bounded tail buffer with deterministic eviction.
 *
 * Eviction drops whole chunks from the front, so the retained text is always a
 * clean suffix of the stream. A single oversized chunk is truncated from the
 * front at a UTF-8 character boundary, never mid-codepoint.
 *
 * The live range is tracked with a cursor rather than `Array.prototype.shift`,
 * which is O(n): a terminal streaming small chunks would otherwise degrade to
 * quadratic time and stall the renderer.
 */
class BoundedTailBuffer {
  private chunks: string[] = [];
  /** Index of the first live chunk; everything before it is dead. */
  private head = 0;
  private bytes = 0;

  constructor(private readonly maxBytes: number) {}

  append(text: string): void {
    if (!text) return;

    let chunk = text;
    let chunkBytes = utf8ByteLength(chunk);

    if (chunkBytes > this.maxBytes) {
      // Keep the tail of the oversized chunk, cut on a character boundary.
      const dropBytes = chunkBytes - this.maxBytes;
      let dropChars = 0;
      let dropped = 0;
      while (dropChars < chunk.length && dropped < dropBytes) {
        const code = chunk.charCodeAt(dropChars);
        if (code >= 0xd800 && code <= 0xdbff && dropChars + 1 < chunk.length) {
          dropped += 4;
          dropChars += 2;
        } else if (code < 0x80) {
          dropped += 1;
          dropChars += 1;
        } else if (code < 0x800) {
          dropped += 2;
          dropChars += 1;
        } else {
          dropped += 3;
          dropChars += 1;
        }
      }
      chunk = chunk.slice(dropChars);
      chunkBytes = utf8ByteLength(chunk);
      this.chunks = [];
      this.head = 0;
      this.bytes = 0;
    }

    this.chunks.push(chunk);
    this.bytes += chunkBytes;

    while (this.bytes > this.maxBytes && this.chunks.length - this.head > 1) {
      this.bytes -= utf8ByteLength(this.chunks[this.head]!);
      // Drop the reference so the evicted chunk can be collected.
      this.chunks[this.head] = '';
      this.head += 1;
    }

    // Compact once the dead prefix dominates, keeping the array proportional to
    // the live range rather than to total bytes ever written.
    if (this.head > 64 && this.head * 2 > this.chunks.length) {
      this.chunks = this.chunks.slice(this.head);
      this.head = 0;
    }
  }

  clear(): void {
    this.chunks = [];
    this.head = 0;
    this.bytes = 0;
  }

  toString(): string {
    return this.head === 0 ? this.chunks.join('') : this.chunks.slice(this.head).join('');
  }
}

export class MockTerminalAdapter implements ITerminalAdapter {
  private buffer = new BoundedTailBuffer(MAX_ADAPTER_BUFFER_BYTES);
  private container: HTMLElement | null = null;
  private cols = 80;
  private rows = 24;
  private disposed = false;
  private dataListeners: Array<(data: string) => void> = [];
  private resizeListeners: Array<(size: { cols: number; rows: number }) => void> = [];
  private textDecoder = new TextDecoder('utf-8', { fatal: false });

  constructor(options?: TerminalAdapterOptions) {
    if (options?.scrollback) {
      // Configurable scrollback
    }
  }

  open(container: HTMLElement): void {
    this.container = container;
    // Create a mock terminal display inside container for visual verification
    const mockEl = document.createElement('div');
    mockEl.className = 'xterm-mock-screen';
    mockEl.setAttribute('role', 'textbox');
    mockEl.setAttribute('aria-label', 'xterm-terminal-screen');
    mockEl.setAttribute('tabindex', '0');
    this.container.appendChild(mockEl);
  }

  write(data: string | Uint8Array): void {
    if (this.disposed) return;
    const str = typeof data === 'string' ? data : this.textDecoder.decode(data);
    this.buffer.append(str);

    if (this.container) {
      const screenEl = this.container.querySelector('.xterm-mock-screen');
      if (screenEl) {
        screenEl.textContent = this.buffer.toString();
      }
    }
  }

  clear(): void {
    this.buffer.clear();
    if (this.container) {
      const screenEl = this.container.querySelector('.xterm-mock-screen');
      if (screenEl) {
        screenEl.textContent = '';
      }
    }
  }

  dispose(): void {
    this.disposed = true;
    this.dataListeners = [];
    this.resizeListeners = [];
    // Release the retained output rather than holding it for the lifetime of the
    // adapter instance.
    this.buffer.clear();
    if (this.container) {
      while (this.container.firstChild) {
        this.container.removeChild(this.container.firstChild);
      }
      this.container = null;
    }
  }

  fit(): void {
    if (this.container && this.container.clientWidth > 0 && this.container.clientHeight > 0) {
      const charWidth = 9;
      const charHeight = 17;
      const newCols = Math.max(10, Math.floor(this.container.clientWidth / charWidth));
      const newRows = Math.max(5, Math.floor(this.container.clientHeight / charHeight));
      if (newCols !== this.cols || newRows !== this.rows) {
        this.cols = newCols;
        this.rows = newRows;
        for (const listener of this.resizeListeners) {
          listener({ cols: this.cols, rows: this.rows });
        }
      }
    }
  }

  getDimensions(): { cols: number; rows: number } {
    return { cols: this.cols, rows: this.rows };
  }

  onData(listener: (data: string) => void): { dispose: () => void } {
    this.dataListeners.push(listener);
    return {
      dispose: () => {
        this.dataListeners = this.dataListeners.filter((l) => l !== listener);
      },
    };
  }

  onResize(listener: (size: { cols: number; rows: number }) => void): { dispose: () => void } {
    this.resizeListeners.push(listener);
    return {
      dispose: () => {
        this.resizeListeners = this.resizeListeners.filter((l) => l !== listener);
      },
    };
  }

  focus(): void {
    if (this.container) {
      const screenEl = this.container.querySelector<HTMLElement>('.xterm-mock-screen');
      screenEl?.focus();
    }
  }

  getBufferText(): string {
    return this.buffer.toString();
  }

  isDisposed(): boolean {
    return this.disposed;
  }

  getContainer(): HTMLElement | null {
    return this.container;
  }

  simulateInput(data: string): void {
    for (const listener of this.dataListeners) {
      listener(data);
    }
  }

  simulateResize(cols: number, rows: number): void {
    this.cols = cols;
    this.rows = rows;
    for (const listener of this.resizeListeners) {
      listener({ cols, rows });
    }
  }
}

export class XtermAdapter implements ITerminalAdapter {
  private term: Terminal | null = null;
  private fitAddon: FitAddon | null = null;
  private container: HTMLElement | null = null;
  private disposed = false;
  /**
   * Bounded tail of what has been written, for diagnostics.
   *
   * This is deliberately NOT an unbounded mirror of the stream: xterm already
   * owns the scrollback, and a session can emit hundreds of megabytes. Keeping a
   * second unbounded copy would grow renderer memory without bound.
   */
  private bufferCopy = new BoundedTailBuffer(MAX_ADAPTER_BUFFER_BYTES);
  private textDecoder = new TextDecoder('utf-8', { fatal: false });
  private dataListeners: Array<(data: string) => void> = [];
  private resizeListeners: Array<(size: { cols: number; rows: number }) => void> = [];
  private options: TerminalAdapterOptions;

  constructor(options?: TerminalAdapterOptions) {
    this.options = options ?? {};
  }

  async init(): Promise<void> {
    const { Terminal } = await import('@xterm/xterm');
    const { FitAddon } = await import('@xterm/addon-fit');

    this.term = new Terminal({
      cursorBlink: true,
      fontSize: this.options.fontSize ?? 13,
      fontFamily: this.options.fontFamily ?? "'JetBrains Mono', 'Fira Code', monospace",
      scrollback: this.options.scrollback ?? 5000,
      theme: {
        background: this.options.theme?.background ?? '#0c0e14',
        foreground: this.options.theme?.foreground ?? '#e6edf3',
        cursor: this.options.theme?.cursor ?? '#58a6ff',
      },
    });

    this.fitAddon = new FitAddon();
    this.term.loadAddon(this.fitAddon);

    this.term.onData((data: string) => {
      for (const listener of this.dataListeners) {
        listener(data);
      }
    });

    this.term.onResize((size: { cols: number; rows: number }) => {
      for (const listener of this.resizeListeners) {
        listener(size);
      }
    });
  }

  open(container: HTMLElement): void {
    this.container = container;
    if (this.term) {
      this.term.open(container);
      try {
        this.fitAddon?.fit();
      } catch {
        // Container might not have layout yet
      }
    }
  }

  write(data: string | Uint8Array): void {
    if (this.disposed) return;
    const str = typeof data === 'string' ? data : this.textDecoder.decode(data);
    this.bufferCopy.append(str);
    if (this.term) {
      this.term.write(data);
    }
  }

  clear(): void {
    this.bufferCopy.clear();
    this.term?.clear();
  }

  dispose(): void {
    this.disposed = true;
    this.dataListeners = [];
    this.resizeListeners = [];
    // Release retained output instead of holding it until the adapter is GC'd.
    this.bufferCopy.clear();
    try {
      this.fitAddon?.dispose();
    } catch {
      // Ignored
    }
    try {
      this.term?.dispose();
    } catch {
      // Ignored
    }
    this.term = null;
    this.fitAddon = null;
    this.container = null;
  }

  fit(): void {
    if (!this.disposed && this.fitAddon) {
      try {
        this.fitAddon.fit();
      } catch {
        // Container not rendered yet
      }
    }
  }

  getDimensions(): { cols: number; rows: number } {
    if (this.term) {
      return { cols: this.term.cols ?? 80, rows: this.term.rows ?? 24 };
    }
    return { cols: 80, rows: 24 };
  }

  onData(listener: (data: string) => void): { dispose: () => void } {
    this.dataListeners.push(listener);
    return {
      dispose: () => {
        this.dataListeners = this.dataListeners.filter((l) => l !== listener);
      },
    };
  }

  onResize(listener: (size: { cols: number; rows: number }) => void): { dispose: () => void } {
    this.resizeListeners.push(listener);
    return {
      dispose: () => {
        this.resizeListeners = this.resizeListeners.filter((l) => l !== listener);
      },
    };
  }

  focus(): void {
    this.term?.focus();
  }

  getBufferText(): string {
    return this.bufferCopy.toString();
  }

  isDisposed(): boolean {
    return this.disposed;
  }

  getContainer(): HTMLElement | null {
    return this.container;
  }
}

export function createTerminalAdapter(
  options?: TerminalAdapterOptions,
  forceMock?: boolean
): ITerminalAdapter {
  const isBrowser = typeof window !== 'undefined';
  const isMockExplicit = forceMock || forceMockTerminalGlobal;
  const isJsdom = isBrowser && navigator.userAgent.includes('jsdom');
  const hasCanvas =
    isBrowser &&
    typeof HTMLCanvasElement !== 'undefined' &&
    typeof HTMLCanvasElement.prototype.getContext === 'function';

  if (!isBrowser || isMockExplicit || isJsdom || !hasCanvas) {
    return new MockTerminalAdapter(options);
  }

  try {
    const adapter = new XtermAdapter(options);
    // Asynchronously initialize real xterm
    adapter.init().catch(() => {
      // Fallback if dynamic import fails
    });
    return adapter;
  } catch {
    return new MockTerminalAdapter(options);
  }
}
