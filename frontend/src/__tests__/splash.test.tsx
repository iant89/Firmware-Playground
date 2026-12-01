import { act, renderHook } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { useSplash } from '../Splash';

beforeEach(() => {
  vi.useFakeTimers();
});

afterEach(() => {
  vi.useRealTimers();
});

describe('useSplash', () => {
  it('stays visible until both the minimum time and the readiness promise have passed', async () => {
    let finishReady!: () => void;
    const ready = new Promise<void>((resolve) => {
      finishReady = resolve;
    });
    const { result } = renderHook(() => useSplash(ready, 1000));
    expect(result.current).toEqual({ visible: true, fading: false });

    await act(async () => {
      vi.advanceTimersByTime(1500);
    });
    expect(result.current.fading).toBe(false); // readiness has not resolved yet

    await act(async () => {
      finishReady();
      await Promise.resolve();
    });
    expect(result.current).toEqual({ visible: true, fading: true });

    await act(async () => {
      vi.advanceTimersByTime(400);
    });
    expect(result.current).toEqual({ visible: false, fading: true });
  });

  it('still hides when readiness fails, so an unreachable API never traps the user on the splash', async () => {
    const ready = Promise.reject(new Error('offline'));
    const { result } = renderHook(() => useSplash(ready, 200));
    await act(async () => {
      await vi.runAllTimersAsync();
    });
    expect(result.current.visible).toBe(false);
  });
});
