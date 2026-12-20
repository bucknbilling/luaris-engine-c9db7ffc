import { randomKey, sha256Hex } from '../server/src/crypto.js';

// xorshift64* — fast, deterministic, sufficient for non-crypto obfuscation.
export class Rng {
  private state: bigint;
  constructor(seed: bigint) {
    this.state = seed === 0n ? 1n : seed;
  }

  nextU32(): number {
    let x = this.state;
    x ^= x >> 12n;
    x ^= (x << 25n) & 0xFFFFFFFFFFFFFFFFn;
    x ^= x >> 27n;
    this.state = x;
    return Number(((x * 0x2545F4914F6CDD1Dn) >> 32n) & 0xFFFFFFFFn);
  }

  pickInt(nExclusive: number): number {
    return this.nextU32() % nExclusive;
  }

  shuffle<T>(arr: T[]): T[] {
    for (let i = arr.length - 1; i > 0; i--) {
      const j = this.pickInt(i + 1);
      [arr[i], arr[j]] = [arr[j], arr[i]];
    }
    return arr;
  }
}

export function deriveSeed(input: string): bigint {
  const hex = sha256Hex(input).slice(0, 16);
  return BigInt('0x' + hex);
}

/** Customer builds must not derive their layout from public IDs or timestamps. */
export function randomBuildSeed(): bigint {
  return BigInt('0x' + randomKey(8));
}
