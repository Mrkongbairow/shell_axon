//! Terminal Adapter abstraction providing xterm.js integration and headless test fallback.
import type { Terminal } from '@xterm/xterm';
import type { FitAddon } from '@xterm/addon-fit';
import {
  validateTerminalFontSize,
  validateTerminalScrollback,
  DEFAULT_TERMINAL_FONT_SIZE,
  DEFAULT_TERMINAL_SCROLLBACK,
} from './terminalPreferences';

export interface TerminalAdapterOptions {
  fontSize?: number;
  fontFamily?: string;
  scrollback?: number;
  theme?: {
    background?: string;
    foreground?: string;
    cursor?: string;
  };
  maxPendingBytes?: number;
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
  updateOptions(options: Partial<TerminalAdapterOptions>): void;
  getOptions?(): TerminalAdapterOptions;
  simulateInput?(data: string): void;
  simulateResize?(cols: number, rows: number): void;
  getPendingByteLength?(): number;
  hasInitFailed?(): boolean;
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
      if (i + 1 < text.length) {
        const next = text.charCodeAt(i + 1);
        if (next >= 0xdc00 && next <= 0xdfff) {
          bytes += 4;
          i += 1;
          continue;
        }
      }
      bytes += 3;
    } else {
      bytes += 3;
    }
  }
  return bytes;
}

/** Keep the tail of an oversized string, cutting cleanly on character boundaries. */
function truncateStringToTail(chunk: string, maxBytes: number): string {
  const chunkBytes = utf8ByteLength(chunk);
  if (chunkBytes <= maxBytes) return chunk;

  const dropBytes = chunkBytes - maxBytes;
  let dropChars = 0;
  let dropped = 0;
  while (dropChars < chunk.length && dropped < dropBytes) {
    const code = chunk.charCodeAt(dropChars);
    if (code >= 0xd800 && code <= 0xdbff && dropChars + 1 < chunk.length) {
      const next = chunk.charCodeAt(dropChars + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        dropped += 4;
        dropChars += 2;
        continue;
      }
    }
    if (code < 0x80) {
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
  return chunk.slice(dropChars);
}

/** Keep the tail of an oversized Uint8Array, cutting cleanly on UTF-8 sequence boundaries. */
function truncateUint8ArrayToTail(data: Uint8Array, maxBytes: number): Uint8Array {
  if (data.byteLength <= maxBytes) return data;
  let dropBytes = data.byteLength - maxBytes;
  // If drop cut falls on a continuation byte (10xxxxxx), advance to next lead byte.
  while (dropBytes < data.byteLength && (data[dropBytes]! & 0xc0) === 0x80) {
    dropBytes++;
  }
  return data.subarray(dropBytes);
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
      chunk = truncateStringToTail(chunk, this.maxBytes);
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

/**
 * Maximum bytes retained by an adapter's pre-init pending writes buffer.
 *
 * Before dynamic xterm initialization completes, or if initialization fails,
 * remote terminal output can append arbitrary strings or Uint8Arrays. To
 * prevent unbounded heap growth from a hostile or flooded remote stream,
 * pending writes are bounded to an explicit byte cap. Oldest chunks are evicted
 * while preserving the newest useful tail.
 */
export const MAX_PENDING_WRITE_BYTES = 64 * 1024;

interface PendingWriteItem {
  data: string | Uint8Array;
  bytes: number;
}

export class BoundedPendingWrites {
  private chunks: Array<PendingWriteItem | null> = [];
  private head = 0;
  private totalBytes = 0;

  constructor(private readonly maxBytes: number = MAX_PENDING_WRITE_BYTES) {}

  append(raw: string | Uint8Array): void {
    if (!raw) return;
    if (typeof raw !== 'string' && raw.byteLength === 0) return;
    if (typeof raw === 'string' && raw.length === 0) return;

    let data = raw;
    let bytes = typeof data === 'string' ? utf8ByteLength(data) : data.byteLength;
    if (bytes === 0) return;

    // Single chunk exceeds cap: truncate from front to keep newest useful tail.
    if (bytes > this.maxBytes) {
      data =
        typeof data === 'string'
          ? truncateStringToTail(data, this.maxBytes)
          : truncateUint8ArrayToTail(data, this.maxBytes);
      bytes = typeof data === 'string' ? utf8ByteLength(data) : data.byteLength;
      this.clear();
      if (bytes === 0) return;
    }

    this.chunks.push({ data, bytes });
    this.totalBytes += bytes;

    // Evict oldest chunks while total bytes exceed cap and we have > 1 chunk.
    while (this.totalBytes > this.maxBytes && this.chunks.length - this.head > 1) {
      const oldest = this.chunks[this.head];
      if (oldest) {
        this.totalBytes -= oldest.bytes;
        this.chunks[this.head] = null;
      }
      this.head += 1;
    }

    // Compact periodically once dead prefix dominates.
    if (this.head > 64 && this.head * 2 > this.chunks.length) {
      this.chunks = this.chunks.slice(this.head);
      this.head = 0;
    }
  }

  flushTo(target: { write: (data: string | Uint8Array) => void }): void {
    const live = this.head === 0 ? this.chunks : this.chunks.slice(this.head);
    this.chunks = [];
    this.head = 0;
    this.totalBytes = 0;
    for (const item of live) {
      if (item) {
        target.write(item.data);
      }
    }
  }

  clear(): void {
    this.chunks = [];
    this.head = 0;
    this.totalBytes = 0;
  }

  getByteLength(): number {
    return this.totalBytes;
  }

  getCount(): number {
    let count = 0;
    for (let i = this.head; i < this.chunks.length; i++) {
      if (this.chunks[i]) count++;
    }
    return count;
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
  private options: TerminalAdapterOptions;

  constructor(options?: TerminalAdapterOptions) {
    this.options = { ...options };
    if (options?.fontSize !== undefined) {
      this.options.fontSize = validateTerminalFontSize(options.fontSize, DEFAULT_TERMINAL_FONT_SIZE);
    }
    if (options?.scrollback !== undefined) {
      this.options.scrollback = validateTerminalScrollback(options.scrollback, DEFAULT_TERMINAL_SCROLLBACK);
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
    if (this.options.fontSize) {
      mockEl.style.fontSize = `${this.options.fontSize}px`;
    }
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

  getPendingByteLength(): number {
    return 0;
  }

  hasInitFailed(): boolean {
    return false;
  }

  updateOptions(newOptions: Partial<TerminalAdapterOptions>): void {
    if (this.disposed) return;
    if (newOptions.fontSize !== undefined) {
      this.options.fontSize = validateTerminalFontSize(
        newOptions.fontSize,
        this.options.fontSize ?? DEFAULT_TERMINAL_FONT_SIZE
      );
      if (this.container) {
        const screenEl = this.container.querySelector<HTMLElement>('.xterm-mock-screen');
        if (screenEl && this.options.fontSize) {
          screenEl.style.fontSize = `${this.options.fontSize}px`;
        }
      }
    }
    if (newOptions.scrollback !== undefined) {
      this.options.scrollback = validateTerminalScrollback(
        newOptions.scrollback,
        this.options.scrollback ?? DEFAULT_TERMINAL_SCROLLBACK
      );
    }
    if (newOptions.fontFamily !== undefined) {
      this.options.fontFamily = newOptions.fontFamily;
    }
    if (newOptions.theme !== undefined) {
      this.options.theme = { ...this.options.theme, ...newOptions.theme };
    }
  }

  getOptions(): TerminalAdapterOptions {
    return { ...this.options };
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
  private pendingBuffer: BoundedPendingWrites;
  private pendingFocus = false;
  private pendingFlushed = false;
  private initFailed = false;
  private initPromise: Promise<void> | null = null;

  constructor(options?: TerminalAdapterOptions) {
    this.options = { ...options };
    if (options?.fontSize !== undefined) {
      this.options.fontSize = validateTerminalFontSize(options.fontSize, DEFAULT_TERMINAL_FONT_SIZE);
    }
    if (options?.scrollback !== undefined) {
      this.options.scrollback = validateTerminalScrollback(options.scrollback, DEFAULT_TERMINAL_SCROLLBACK);
    }
    this.pendingBuffer = new BoundedPendingWrites(
      this.options.maxPendingBytes ?? MAX_PENDING_WRITE_BYTES
    );
  }

  async init(): Promise<void> {
    if (this.disposed) return;
    if (this.term || this.initFailed) return;
    if (this.initPromise) return this.initPromise;

    this.initPromise = (async () => {
      try {
        const { Terminal } = await import('@xterm/xterm');
        const { FitAddon } = await import('@xterm/addon-fit');

        if (this.disposed) {
          this.pendingBuffer.clear();
          return;
        }

        const term = new Terminal({
          cursorBlink: true,
          fontSize: validateTerminalFontSize(this.options.fontSize, DEFAULT_TERMINAL_FONT_SIZE),
          fontFamily: this.options.fontFamily ?? "'JetBrains Mono', 'Fira Code', monospace",
          scrollback: validateTerminalScrollback(this.options.scrollback, DEFAULT_TERMINAL_SCROLLBACK),
          theme: {
            background: this.options.theme?.background ?? '#0c0e14',
            foreground: this.options.theme?.foreground ?? '#e6edf3',
            cursor: this.options.theme?.cursor ?? '#58a6ff',
          },
        });

        if (this.options.fontSize !== undefined) {
          term.options.fontSize = this.options.fontSize;
        }
        if (this.options.scrollback !== undefined) {
          term.options.scrollback = this.options.scrollback;
        }

        this.fitAddon = new FitAddon();
        term.loadAddon(this.fitAddon);

        term.onData((data: string) => {
          for (const listener of this.dataListeners) {
            listener(data);
          }
        });

        term.onResize((size: { cols: number; rows: number }) => {
          for (const listener of this.resizeListeners) {
            listener(size);
          }
        });

        if (this.container) {
          try {
            term.open(this.container);
            try {
              this.fitAddon?.fit();
            } catch {
              // Container might not have layout yet
            }
          } catch {
            // Container might not have complete DOM layout in headless environments
          }
        }

        if (this.pendingFocus) {
          term.focus();
          this.pendingFocus = false;
        }

        // Flush pre-init pending writes exactly once before exposing this.term
        if (!this.pendingFlushed) {
          this.pendingFlushed = true;
          this.pendingBuffer.flushTo(term);
        }

        this.term = term;
      } catch (err) {
        this.initFailed = true;
        this.pendingBuffer.clear();
        console.error('Failed to initialize XtermAdapter:', err);
      } finally {
        this.initPromise = null;
      }
    })();

    return this.initPromise;
  }

  open(container: HTMLElement): void {
    this.container = container;
    if (this.term) {
      try {
        this.term.open(container);
        try {
          this.fitAddon?.fit();
        } catch {
          // Container might not have layout yet
        }
      } catch {
        // Container might not have complete DOM layout in headless environments
      }
    }
  }

  write(data: string | Uint8Array): void {
    if (this.disposed) return;
    const str = typeof data === 'string' ? data : this.textDecoder.decode(data);
    this.bufferCopy.append(str);
    if (this.term) {
      this.term.write(data);
    } else if (!this.initFailed) {
      this.pendingBuffer.append(data);
    }
  }

  clear(): void {
    this.bufferCopy.clear();
    this.pendingBuffer.clear();
    this.term?.clear();
  }

  dispose(): void {
    this.disposed = true;
    this.dataListeners = [];
    this.resizeListeners = [];
    this.pendingBuffer.clear();
    this.pendingFocus = false;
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
    if (!this.disposed && this.fitAddon && this.container) {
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
    if (this.term) {
      this.term.focus();
    } else {
      this.pendingFocus = true;
    }
  }

  simulateInput(data: string): void {
    for (const listener of this.dataListeners) {
      listener(data);
    }
  }

  simulateResize(cols: number, rows: number): void {
    for (const listener of this.resizeListeners) {
      listener({ cols, rows });
    }
  }

  getBufferText(): string {
    return this.bufferCopy.toString();
  }

  getPendingByteLength(): number {
    return this.pendingBuffer.getByteLength();
  }

  hasInitFailed(): boolean {
    return this.initFailed;
  }

  isDisposed(): boolean {
    return this.disposed;
  }

  getContainer(): HTMLElement | null {
    return this.container;
  }

  updateOptions(newOptions: Partial<TerminalAdapterOptions>): void {
    if (this.disposed) return;
    if (newOptions.fontSize !== undefined) {
      const validatedFont = validateTerminalFontSize(
        newOptions.fontSize,
        this.options.fontSize ?? DEFAULT_TERMINAL_FONT_SIZE
      );
      this.options.fontSize = validatedFont;
      if (this.term) {
        this.term.options.fontSize = validatedFont;
      }
    }
    if (newOptions.scrollback !== undefined) {
      const validatedScrollback = validateTerminalScrollback(
        newOptions.scrollback,
        this.options.scrollback ?? DEFAULT_TERMINAL_SCROLLBACK
      );
      this.options.scrollback = validatedScrollback;
      if (this.term) {
        this.term.options.scrollback = validatedScrollback;
      }
    }
    if (newOptions.fontFamily !== undefined) {
      this.options.fontFamily = newOptions.fontFamily;
      if (this.term) {
        this.term.options.fontFamily = newOptions.fontFamily;
      }
    }
    if (newOptions.theme !== undefined) {
      this.options.theme = { ...this.options.theme, ...newOptions.theme };
      if (this.term) {
        this.term.options.theme = { ...this.term.options.theme, ...newOptions.theme };
      }
    }
  }

  getOptions(): TerminalAdapterOptions {
    if (this.term) {
      return {
        ...this.options,
        fontSize: this.term.options.fontSize ?? this.options.fontSize,
        scrollback: this.term.options.scrollback ?? this.options.scrollback,
      };
    }
    return { ...this.options };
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
