import { type Address, formatUnits } from 'viem';

export interface TokenInfo {
  symbol: string;
  decimals: number;
}

export function short(address: string): string {
  return `${address.slice(0, 6)}…${address.slice(-4)}`;
}

export function tokenAmount(amount: bigint, token: TokenInfo): string {
  return `${formatUnits(amount, token.decimals)} ${token.symbol}`;
}

/** "1d 2h", "3h 20m", "45s": the two largest units. */
export function duration(seconds: number): string {
  if (seconds <= 0) return '0s';
  const units: [string, number][] = [
    ['d', 86_400],
    ['h', 3600],
    ['m', 60],
    ['s', 1],
  ];
  const parts: string[] = [];
  let left = Math.floor(seconds);
  for (const [unit, size] of units) {
    if (left >= size) {
      parts.push(`${Math.floor(left / size)}${unit}`);
      left %= size;
    }
    if (parts.length === 2) break;
  }
  return parts.join(' ');
}

/** "in 3h 20m" while `at` is ahead of `now`, "already" once it has passed. */
export function until(at: number, now: number): string {
  return at > now ? `in ${duration(at - now)}` : 'already';
}

export function utc(unixSeconds: number): string {
  return `${new Date(unixSeconds * 1000).toISOString().slice(0, 16).replace('T', ' ')} UTC`;
}

export function sameAddress(a: Address | string | undefined, b: Address | string | undefined): boolean {
  return a !== undefined && b !== undefined && a.toLowerCase() === b.toLowerCase();
}
