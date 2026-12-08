export interface ScheduledTimer {
  id: number;
  delay: number;
  callback: () => unknown;
  cleared: boolean;
}

export interface TimerMockController {
  scheduled: ScheduledTimer[];
  restore(): void;
}

/**
 * Intercepts globalThis.setTimeout and globalThis.clearTimeout so tests can
 * inspect scheduled refresh delays (e.g. 32-bit timer clamping) without waiting.
 */
export function mockGlobalTimers(): TimerMockController {
  const originalSetTimeout = globalThis.setTimeout;
  const originalClearTimeout = globalThis.clearTimeout;
  const scheduled: ScheduledTimer[] = [];
  let nextId = 1;

  globalThis.setTimeout = ((fn: (...args: unknown[]) => unknown, delay = 0, ...args: unknown[]) => {
    const id = nextId++;
    scheduled.push({
      id,
      delay: Number(delay),
      callback: () => fn(...args),
      cleared: false,
    });
    return id as unknown as ReturnType<typeof setTimeout>;
  }) as typeof setTimeout;

  globalThis.clearTimeout = ((id: ReturnType<typeof setTimeout> | number | undefined) => {
    const entry = scheduled.find((item) => item.id === (id as unknown as number));
    if (entry) entry.cleared = true;
  }) as typeof clearTimeout;

  return {
    scheduled,
    restore() {
      globalThis.setTimeout = originalSetTimeout;
      globalThis.clearTimeout = originalClearTimeout;
    },
  };
}
