import { expect, it } from 'vitest';
import { StartCancelTokens } from '../services/startCancelTokens';

it('does not let a fulfilled cancellation hide the next start failure', () => {
  const tokens = new StartCancelTokens();
  tokens.request('rule', 1);
  tokens.fulfill('rule', 1);

  // The first start settles and consumes its own expected-failure marker.
  expect(tokens.settle('rule', 1)).toEqual({ canceled: false, fulfilled: true });

  // A later start with a different token gets no cancellation marker and its
  // failure is therefore reported normally.
  expect(tokens.settle('rule', 2)).toEqual({ canceled: false, fulfilled: false });
});

it('does not consume another start token cancellation', () => {
  const tokens = new StartCancelTokens();
  tokens.request('rule', 3);

  expect(tokens.takeCancellation('rule', 4)).toBe(false);
  expect(tokens.takeCancellation('rule', 3)).toBe(true);
  expect(tokens.takeCancellation('rule', 3)).toBe(false);
});

it('keeps an orphan starting runtime marker away from panel starts', () => {
  const tokens = new StartCancelTokens();
  tokens.request('rule', 0);

  expect(tokens.settle('rule', 1)).toEqual({ canceled: false, fulfilled: false });
  expect(tokens.settle('rule', 0)).toEqual({ canceled: true, fulfilled: false });
});
