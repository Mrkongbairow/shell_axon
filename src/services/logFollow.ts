/** Bounds for a followed log view. They match the native tail cap. */
export const LOG_FOLLOW_MAX_BYTES = 64 * 1024;
export const LOG_FOLLOW_MAX_LINES = 500;

export interface BoundedLogText {
  content: string;
  truncated: boolean;
  lineCount: number;
  byteLength: number;
}

function utf8Bytes(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

/**
 * Splits text into lines preserving line delimiters (LF / CRLF).
 * An unterminated trailing line is yielded as a partial line without a trailing delimiter.
 * An empty string yields an empty array (0 lines).
 */
export function splitLinesInclusive(text: string): string[] {
  if (text.length === 0) return [];
  return text.match(/[^\n]*\n|[^\n]+$/g) ?? [];
}

export function boundLogText(
  text: string,
  maxBytes = LOG_FOLLOW_MAX_BYTES,
  maxLines = LOG_FOLLOW_MAX_LINES,
): BoundedLogText {
  let truncated = false;
  let lines = splitLinesInclusive(text);
  if (lines.length > maxLines) {
    lines = lines.slice(lines.length - maxLines);
    truncated = true;
  }
  let content = lines.join('');
  let bytes = utf8Bytes(content);
  if (bytes.length > maxBytes) {
    truncated = true;
    const sliced = bytes.slice(bytes.length - maxBytes);
    let start = 0;
    while (start < sliced.length && (sliced[start]! & 0xc0) === 0x80) start += 1;
    content = new TextDecoder().decode(sliced.slice(start));
    bytes = utf8Bytes(content);
  }
  const lineCount = splitLinesInclusive(content).length;
  return { content, truncated, lineCount, byteLength: bytes.length };
}

/**
 * Applies one polled follow step onto the text already on screen.
 * Missing or unknown kinds replace the view, so an old snapshot response cannot
 * be mistaken for an append.
 */
export function applyLogFollow(previous: string, follow: string | null | undefined, incoming: string): BoundedLogText {
  if (follow === 'unchanged') return boundLogText(previous);
  if (follow === 'appended') return boundLogText(previous + incoming);
  return boundLogText(incoming);
}
