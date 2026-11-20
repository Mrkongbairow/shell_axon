import { mount, unmount, tick } from 'svelte';

export async function flushUi(): Promise<void> {
  await Promise.resolve();
  await tick();
  await Promise.resolve();
  await tick();
}

export function safeMountHelper<T extends Record<string, any>>(
  tracker: TestCleanupTracker,
  component: any,
  options: { target: HTMLElement; props?: T },
  mountFn: (c: any, o: any) => ReturnType<typeof mount> = mount
): ReturnType<typeof mount> {
  const instance = mountFn(component, options);
  tracker.registerInstance(instance);
  return instance;
}

export async function safeUnmountHelper(
  tracker: TestCleanupTracker,
  instance: ReturnType<typeof mount>,
  unmountFn: (inst: any) => Promise<void> | void = unmount
): Promise<void> {
  try {
    await unmountFn(instance);
  } finally {
    tracker.unregisterInstance(instance);
  }
}

export const safeMount = safeMountHelper;
export const safeUnmount = safeUnmountHelper;

export interface OwnedTestDeferred<T = unknown> {
  promise: Promise<T>;
  resolve: (value: T | PromiseLike<T>) => void;
  reject: (reason?: unknown) => void;
  isSettled: () => boolean;
  settleIfPending: (fallbackValue?: T) => void;
}

export class TestCleanupTracker {
  private instances: Set<ReturnType<typeof mount>> = new Set();
  private disposers: Array<() => Promise<void> | void> = [];
  private deferreds: Array<OwnedTestDeferred<any>> = [];
  private cleanupState: 'idle' | 'running' | 'completed' = 'idle';

  public registerInstance(instance: ReturnType<typeof mount>): void {
    this.instances.add(instance);
  }

  public unregisterInstance(instance: ReturnType<typeof mount>): void {
    this.instances.delete(instance);
  }

  public hasInstance(instance: ReturnType<typeof mount>): boolean {
    return this.instances.has(instance);
  }

  public registerDisposer(disposer: () => Promise<void> | void): void {
    this.disposers.push(disposer);
  }

  public createDeferred<T>(defaultSettlement?: T): OwnedTestDeferred<T> {
    let resolveFn!: (value: T | PromiseLike<T>) => void;
    let rejectFn!: (reason?: unknown) => void;
    let settled = false;

    const promise = new Promise<T>((resolve, reject) => {
      resolveFn = (val) => {
        settled = true;
        resolve(val);
      };
      rejectFn = (err) => {
        settled = true;
        reject(err);
      };
    });

    // Suppress unhandled rejection warning if settled with error during cleanup
    promise.catch(() => {});

    const deferred: OwnedTestDeferred<T> = {
      promise,
      resolve: (val) => {
        if (!settled) {
          resolveFn(val);
        }
      },
      reject: (err) => {
        if (!settled) {
          rejectFn(err);
        }
      },
      isSettled: () => settled,
      settleIfPending: (fallbackValue?: T) => {
        if (!settled) {
          if (defaultSettlement !== undefined) {
            resolveFn(defaultSettlement);
          } else if (fallbackValue !== undefined) {
            resolveFn(fallbackValue);
          } else {
            resolveFn(undefined as unknown as T);
          }
        }
      },
    };

    this.deferreds.push(deferred);
    return deferred;
  }

  public get isCleanupRunning(): boolean {
    return this.cleanupState === 'running';
  }

  public get isCleanupCompleted(): boolean {
    return this.cleanupState === 'completed';
  }

  public async runCleanup(): Promise<void> {
    this.cleanupState = 'running';
    const errors: unknown[] = [];

    // 1. Settle all pending owned deferreds so any component or promise awaiting them can complete
    for (const d of this.deferreds) {
      try {
        d.settleIfPending();
      } catch (err) {
        errors.push(err);
      }
    }
    this.deferreds = [];

    // 2. Unmount any remaining registered active instances
    const activeInstances = Array.from(this.instances);
    this.instances.clear();
    for (const inst of activeInstances.reverse()) {
      try {
        await unmount(inst);
      } catch (err) {
        errors.push(err);
      }
    }

    // 3. Run all explicit registered disposers in LIFO order
    while (this.disposers.length > 0) {
      const disposer = this.disposers.pop()!;
      try {
        await disposer();
      } catch (err) {
        errors.push(err);
      }
    }

    // 4. Mark cleanup completed
    this.cleanupState = 'completed';

    // 5. Aggregate and rethrow errors (preserves falsy rejections as well)
    if (errors.length === 1) {
      throw errors[0];
    } else if (errors.length > 1) {
      throw new AggregateError(
        errors,
        `Test cleanup encountered ${errors.length} error(s) during disposal`
      );
    }
  }
}

export interface LifecycleTeardownOptions {
  tracker: TestCleanupTracker;
  target?: HTMLElement | null;
  preexistingDescriptor?: PropertyDescriptor | undefined;
  restoreMocks?: () => void;
  flush?: () => Promise<void>;
}

export async function executeLifecycleTeardown(
  options: LifecycleTeardownOptions
): Promise<void> {
  let hasCleanupError = false;
  let cleanupError: unknown = undefined;

  // 1. Run tracker cleanup first (unmounts, disposers, deferreds)
  try {
    await options.tracker.runCleanup();
  } catch (err) {
    hasCleanupError = true;
    cleanupError = err;
  }

  const postCleanupErrors: unknown[] = [];

  // 2. Remove target element from DOM
  try {
    if (options.target && options.target.parentNode) {
      options.target.parentNode.removeChild(options.target);
    }
  } catch (err) {
    postCleanupErrors.push(err);
  }

  // 3. Restore exact preexisting window.__TAURI_INTERNALS__ descriptor or delete if previously absent
  try {
    if (options.preexistingDescriptor !== undefined) {
      Object.defineProperty(window, '__TAURI_INTERNALS__', options.preexistingDescriptor);
    } else {
      delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
    }
  } catch (err) {
    postCleanupErrors.push(err);
  }

  // 4. Restore mocks AFTER owned work has completed
  try {
    if (options.restoreMocks) {
      options.restoreMocks();
    }
  } catch (err) {
    postCleanupErrors.push(err);
  }

  // 5. Flush any pending microtasks/ticks
  try {
    if (options.flush) {
      await options.flush();
    }
  } catch (err) {
    postCleanupErrors.push(err);
  }

  // 6. Truthful error aggregation & propagation (including falsy rejections like undefined or null)
  const allErrors: unknown[] = [];
  if (hasCleanupError) {
    allErrors.push(cleanupError);
  }
  allErrors.push(...postCleanupErrors);

  if (allErrors.length === 0) {
    return;
  }
  if (allErrors.length === 1) {
    throw allErrors[0];
  }
  throw new AggregateError(
    allErrors,
    `Lifecycle teardown encountered ${allErrors.length} error(s)`
  );
}
