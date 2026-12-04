import type { Address, Hex } from 'viem';
import type { Severity, WebhookConfig } from './config.ts';

export interface Alert {
  severity: Severity;
  /** The event name ("Initiated", "SafeFrozen") or the condition ("vault-low", "migration-pending"). */
  kind: string;
  message: string;
  safe?: Address;
  tx?: Hex;
  block?: bigint;
  /** Chain time the alert refers to, in unix seconds. */
  at?: number;
}

export interface Notifier {
  notify(alert: Alert): void | Promise<void>;
  /** False while alerts cannot be delivered (a revoked webhook, say), for /health. */
  healthy?(): boolean;
}

const RANK: Record<Severity, number> = { info: 0, warn: 1, critical: 2 };
const ICON: Record<Severity, string> = { info: 'ℹ️', warn: '⚠️', critical: '🚨' };

export function atLeast(severity: Severity, min: Severity): boolean {
  return RANK[severity] >= RANK[min];
}

/** One line for a chat: icon, message and a link to the transaction. */
export function alertText(alert: Alert, explorer?: string): string {
  const link = alert.tx ? (explorer ? ` ${explorer}/tx/${alert.tx}` : ` (tx ${alert.tx})`) : '';
  return `${ICON[alert.severity]} ${alert.message}${link}`;
}

const paint = (code: string) => (text: string) => (process.stdout.isTTY ? `\x1b[${code}m${text}\x1b[0m` : text);
const TAG: Record<Severity, string> = {
  info: paint('2')('info'),
  warn: paint('33')('WARN'),
  critical: paint('1;31')('CRIT'),
};

/** Prints every alert, as text or as JSON lines for a log pipeline. */
export class ConsoleNotifier implements Notifier {
  readonly #json: boolean;
  readonly #explorer?: string;
  readonly #out: (line: string) => void;

  constructor(opts: { json?: boolean; explorer?: string; out?: (line: string) => void } = {}) {
    this.#json = opts.json ?? false;
    this.#explorer = opts.explorer;
    this.#out = opts.out ?? ((line) => console.log(line));
  }

  notify(alert: Alert): void {
    if (this.#json) {
      this.#out(JSON.stringify({ time: new Date().toISOString(), ...alert, block: alert.block?.toString() }));
      return;
    }
    const link = alert.tx ? (this.#explorer ? ` ${this.#explorer}/tx/${alert.tx}` : ` · tx ${alert.tx}`) : '';
    this.#out(`${new Date().toISOString().slice(11, 19)} ${TAG[alert.severity]} ${alert.message}${link}`);
  }
}

const LIMIT: Record<WebhookConfig['format'], number> = { json: Number.MAX_SAFE_INTEGER, slack: 39_000, discord: 2000, telegram: 4096 };
const ATTEMPTS = 4;
/** Chat formats get up to this many waiting alerts in one message. */
const BATCH = 10;

function truncate(text: string, limit: number): string {
  return text.length <= limit ? text : `${text.slice(0, limit - 1)}…`;
}

/** Seconds to wait from a 429: the Retry-After header, or the JSON body's retry_after (Discord, Telegram). */
async function retryAfter(response: Response): Promise<number | undefined> {
  const header = Number(response.headers.get('retry-after'));
  if (Number.isFinite(header) && header >= 0 && response.headers.has('retry-after')) return header;
  try {
    const body = (await response.json()) as { retry_after?: unknown; parameters?: { retry_after?: unknown } };
    const seconds = Number(body.retry_after ?? body.parameters?.retry_after);
    return Number.isFinite(seconds) && seconds >= 0 ? seconds : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Posts alerts at or above a severity to a webhook: generic JSON, Slack, Discord or a Telegram bot. Each webhook
 * has one queue, delivered in order with critical alerts first; rate limits are waited out (Retry-After), and in a
 * burst a chat format gets several alerts per message, so a flood cannot push a critical alert out.
 */
export class WebhookNotifier implements Notifier {
  readonly #hook: WebhookConfig;
  readonly #explorer?: string;
  readonly #log: (line: string) => void;
  readonly #retryDelayMs: number;
  readonly #queue: Alert[] = [];
  #draining?: Promise<void>;
  #healthy = true;

  constructor(
    hook: WebhookConfig,
    explorer?: string,
    log: (line: string) => void = (line) => console.error(line),
    options: { retryDelayMs?: number } = {},
  ) {
    this.#hook = hook;
    this.#explorer = explorer;
    this.#log = log;
    this.#retryDelayMs = options.retryDelayMs ?? 2000;
  }

  /** Queues the alert; the promise settles once the queue is empty. */
  notify(alert: Alert): Promise<void> {
    if (!atLeast(alert.severity, this.#hook.minSeverity)) return Promise.resolve();
    const behind = alert.severity === 'critical' ? this.#queue.findIndex((a) => a.severity !== 'critical') : -1;
    if (behind === -1) this.#queue.push(alert);
    else this.#queue.splice(behind, 0, alert);
    this.#draining ??= this.#drain().finally(() => {
      this.#draining = undefined;
    });
    return this.#draining;
  }

  healthy(): boolean {
    return this.#healthy;
  }

  async #drain(): Promise<void> {
    while (this.#queue.length > 0) {
      const batch = this.#queue.splice(0, this.#hook.format === 'json' ? 1 : BATCH);
      await this.#deliver(batch);
    }
  }

  async #deliver(batch: Alert[]): Promise<void> {
    const body = JSON.stringify(this.#payload(batch));
    let problem = '';
    for (let attempt = 1; attempt <= ATTEMPTS; attempt++) {
      let wait = this.#retryDelayMs * attempt;
      try {
        const response = await fetch(this.#hook.url, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body,
          signal: AbortSignal.timeout(10_000),
        });
        if (response.ok) {
          this.#healthy = true;
          return;
        }
        problem = `HTTP ${response.status}`;
        if (response.status === 429) {
          const seconds = await retryAfter(response);
          if (seconds !== undefined) wait = Math.min(seconds, 60) * 1000;
        } else if (response.status < 500) {
          break; // refused: retrying would not help
        }
      } catch (err) {
        problem = this.#scrub(err);
      }
      if (attempt < ATTEMPTS) await new Promise((resolve) => setTimeout(resolve, wait));
    }
    this.#healthy = false;
    this.#log(`${this.#hook.format} webhook did not take ${batch.length} alert(s): ${problem}`);
  }

  /** An error message without the URL, which carries the webhook's token. */
  #scrub(err: unknown): string {
    const message = err instanceof Error ? err.message : String(err);
    return message.split(this.#hook.url).join('<webhook URL>');
  }

  #payload(batch: Alert[]): Record<string, unknown> {
    const text = truncate(batch.map((alert) => alertText(alert, this.#explorer)).join('\n'), LIMIT[this.#hook.format]);
    switch (this.#hook.format) {
      case 'slack':
        return { text };
      case 'discord':
        return { content: text };
      case 'telegram':
        return { chat_id: this.#hook.chatId, text, disable_web_page_preview: true };
      default: {
        const [alert] = batch;
        return { ...alert, block: alert.block?.toString(), text };
      }
    }
  }
}

/** Keeps alerts in memory; for tests and embedding. */
export class MemoryNotifier implements Notifier {
  readonly alerts: Alert[] = [];

  notify(alert: Alert): void {
    this.alerts.push(alert);
  }

  /** Returns the alerts received since the last call and forgets them. */
  take(): Alert[] {
    return this.alerts.splice(0);
  }
}

/** Fans an alert out to several notifiers without waiting for slow webhooks; `flush` waits for them. */
export class Notifiers implements Notifier {
  readonly #sinks: Notifier[];
  readonly #pending = new Set<Promise<void>>();

  constructor(sinks: Notifier[]) {
    this.#sinks = sinks;
  }

  notify(alert: Alert): void {
    for (const sink of this.#sinks) {
      const result = sink.notify(alert);
      if (!(result instanceof Promise)) continue;
      const tracked = result.catch((err: unknown) => console.error(`alert delivery failed: ${(err as Error).message}`));
      this.#pending.add(tracked);
      void tracked.finally(() => this.#pending.delete(tracked));
    }
  }

  async flush(): Promise<void> {
    await Promise.allSettled([...this.#pending]);
  }

  healthy(): boolean {
    return this.#sinks.every((sink) => sink.healthy?.() ?? true);
  }
}
