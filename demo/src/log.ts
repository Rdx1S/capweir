const paint = (code: number) => (text: string) => (process.stdout.isTTY ? `\x1b[${code}m${text}\x1b[0m` : text);

export const bold = paint(1);
export const dim = paint(2);
export const red = paint(31);
export const green = paint(32);
export const yellow = paint(33);
export const cyan = paint(36);

export function step(n: number, title: string): void {
  console.log(`\n${bold(cyan(`[${n}]`))} ${bold(title)}`);
}

export function ok(message: string): void {
  console.log(`    ${green('✔')} ${message}`);
}

export function fail(message: string): void {
  console.log(`    ${red('✖')} ${message}`);
}

export function warn(message: string): void {
  console.log(`    ${yellow('!')} ${message}`);
}

export function info(message: string): void {
  console.log(`    ${dim('·')} ${dim(message)}`);
}

export function usd(amount: bigint): string {
  return `$${(Number(amount) / 1e6).toFixed(2)}`;
}

export function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
