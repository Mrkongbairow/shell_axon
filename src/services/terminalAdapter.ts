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

export class MockTerminalAdapter implements ITerminalAdapter {
  private buffer = '';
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
    this.buffer += str;

    if (this.container) {
      const screenEl = this.container.querySelector('.xterm-mock-screen');
      if (screenEl) {
        screenEl.textContent = this.buffer;
      }
    }
  }

  clear(): void {
    this.buffer = '';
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
    return this.buffer;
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
  private bufferCopy = '';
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
    this.bufferCopy += str;
    if (this.term) {
      this.term.write(data);
    }
  }

  clear(): void {
    this.bufferCopy = '';
    this.term?.clear();
  }

  dispose(): void {
    this.disposed = true;
    this.dataListeners = [];
    this.resizeListeners = [];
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
    return this.bufferCopy;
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
