import { describe, expect, it } from 'vitest';
import { applyLogFollow, LOG_FOLLOW_MAX_BYTES, LOG_FOLLOW_MAX_LINES } from '../services/logFollow';

describe('bounded log follow', () => {
  it('appends only the new text and keeps the earlier lines', () => {
    const next = applyLogFollow('alpha\n', 'appended', 'beta\n');
    expect(next.content).toBe('alpha\nbeta\n');
    expect(next.truncated).toBe(false);
    expect(next.lineCount).toBe(2);
  });

  it('leaves the screen unchanged when the file did not grow', () => {
    const next = applyLogFollow('alpha\n', 'unchanged', '');
    expect(next.content).toBe('alpha\n');
  });

  it('replaces the screen when the file shrinks or a gap is skipped', () => {
    expect(applyLogFollow('alpha\n', 'rotated', 'new').content).toBe('new');
    expect(applyLogFollow('alpha\n', 'gap', 'tail').content).toBe('tail');
    expect(applyLogFollow('alpha\n', undefined, 'full snapshot').content).toBe('full snapshot');
  });

  it('keeps only the newest 500 lines and 64 KiB', () => {
    const many = Array.from({ length: LOG_FOLLOW_MAX_LINES + 2 }, (_, index) => `line-${index}`).join('\n');
    const lines = applyLogFollow('', 'appended', many);
    expect(lines.lineCount).toBe(LOG_FOLLOW_MAX_LINES);
    expect(lines.truncated).toBe(true);
    expect(lines.content.startsWith('line-2\n')).toBe(true);

    const bulky = '字'.repeat(LOG_FOLLOW_MAX_BYTES);
    const bytes = applyLogFollow('', 'appended', bulky);
    expect(bytes.byteLength).toBeLessThanOrEqual(LOG_FOLLOW_MAX_BYTES);
    expect(bytes.truncated).toBe(true);
    expect(bytes.content.endsWith('字')).toBe(true);
  });
});
