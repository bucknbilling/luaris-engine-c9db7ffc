import { describe, it, expect, vi } from 'vitest';
import { Rng, deriveSeed, randomBuildSeed } from './seed.js';
import { randomKey } from '../server/src/crypto.js';

vi.mock('../server/src/crypto.js', async importOriginal => {
  const actual = await importOriginal<typeof import('../server/src/crypto.js')>();
  return { ...actual, randomKey: vi.fn(actual.randomKey) };
});

describe('Rng', () => {
  it('requests fresh entropy and preserves all 64 seed bits', () => {
    vi.mocked(randomKey).mockReturnValueOnce('0000000000000000').mockReturnValueOnce('ffffffffffffffff');
    expect(randomBuildSeed()).toBe(0n);
    expect(randomBuildSeed()).toBe(0xffffffffffffffffn);
    expect(vi.mocked(randomKey).mock.calls.slice(-2)).toEqual([[8], [8]]);
  });

  it('fails closed if cryptographic entropy is unavailable', () => {
    vi.mocked(randomKey).mockImplementationOnce(() => { throw new Error('entropy unavailable'); });
    expect(() => randomBuildSeed()).toThrow('entropy unavailable');
  });
  it('is deterministic for a given seed', () => {
    const a = new Rng(42n);
    const b = new Rng(42n);
    const seqA = Array.from({ length: 10 }, () => a.nextU32());
    const seqB = Array.from({ length: 10 }, () => b.nextU32());
    expect(seqA).toEqual(seqB);
  });

  it('produces different sequences for different seeds', () => {
    expect(new Rng(1n).nextU32()).not.toBe(new Rng(2n).nextU32());
  });

  it('pickInt returns within [0, n)', () => {
    const r = new Rng(99n);
    for (let i = 0; i < 100; i++) {
      const v = r.pickInt(10);
      expect(v).toBeGreaterThanOrEqual(0);
      expect(v).toBeLessThan(10);
    }
  });

  it('shuffle is a permutation', () => {
    const r = new Rng(7n);
    const arr = [1, 2, 3, 4, 5];
    const out = r.shuffle([...arr]);
    expect(out.sort()).toEqual(arr);
  });

  it('deriveSeed is stable for identical input', () => {
    expect(deriveSeed('hello')).toBe(deriveSeed('hello'));
    expect(deriveSeed('hello')).not.toBe(deriveSeed('world'));
  });
});
