declare module '@xterm/xterm' {
  export interface ITerminalOptions {
    cursorBlink?: boolean;
    fontSize?: number;
    fontFamily?: string;
    lineHeight?: number;
    theme?: {
      background?: string;
      foreground?: string;
      cursor?: string;
      selectionBackground?: string;
      black?: string;
      red?: string;
      green?: string;
      yellow?: string;
      blue?: string;
      magenta?: string;
      cyan?: string;
      white?: string;
    };
    cols?: number;
    rows?: number;
    convertEol?: boolean;
    scrollback?: number;
  }

  export interface IDisposable {
    dispose(): void;
  }

  export class Terminal {
    cols: number;
    rows: number;
    element?: HTMLElement;
    textarea?: HTMLTextAreaElement;
    options: ITerminalOptions;

    constructor(options?: ITerminalOptions);
    open(parent: HTMLElement): void;
    write(data: string | Uint8Array, callback?: () => void): void;
    writeln(data: string | Uint8Array, callback?: () => void): void;
    clear(): void;
    focus(): void;
    blur(): void;
    resize(cols: number, rows: number): void;
    dispose(): void;
    loadAddon(addon: any): void;
    onData(listener: (data: string) => void): IDisposable;
    onResize(listener: (size: { cols: number; rows: number }) => void): IDisposable;
    onKey(listener: (event: { key: string; domEvent: KeyboardEvent }) => void): IDisposable;
  }
}

declare module '@xterm/addon-fit' {
  import type { Terminal } from '@xterm/xterm';

  export class FitAddon {
    constructor();
    activate(terminal: Terminal): void;
    dispose(): void;
    fit(): void;
    proposeDimensions(): { cols: number; rows: number } | undefined;
  }
}
