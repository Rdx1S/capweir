import assert from 'node:assert/strict';
import { type IncomingMessage, type ServerResponse, createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { test } from 'node:test';
import { Notifiers, WebhookNotifier } from '../src/alerts.ts';

async function receiver(handle: (req: IncomingMessage, body: string, res: ServerResponse) => void) {
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => {
      body += chunk;
    });
    req.on('end', () => handle(req, body, res));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return { url: `http://127.0.0.1:${port}`, close: () => new Promise<void>((resolve) => server.close(() => resolve())) };
}

test('each webhook gets the alerts at or above its severity, in its own format', async () => {
  const received: Record<string, unknown[]> = {};
  const hooks = await receiver((req, body, res) => {
    (received[req.url ?? ''] ??= []).push(JSON.parse(body));
    res.end('ok');
  });
  try {
    const notifiers = new Notifiers([
      new WebhookNotifier({ url: `${hooks.url}/slack`, format: 'slack', minSeverity: 'warn' }, 'https://explorer.test'),
      new WebhookNotifier({ url: `${hooks.url}/discord`, format: 'discord', minSeverity: 'warn' }),
      new WebhookNotifier({ url: `${hooks.url}/telegram`, format: 'telegram', minSeverity: 'critical', chatId: '-42' }),
      new WebhookNotifier({ url: `${hooks.url}/json`, format: 'json', minSeverity: 'info' }),
    ]);
    notifiers.notify({ severity: 'info', kind: 'Refilled', message: 'treasury: pocket topped up.' });
    notifiers.notify({ severity: 'critical', kind: 'Initiated', message: 'treasury: ESCAPE HATCH STARTED.', tx: '0xabc', block: 7n });
    await notifiers.flush();

    assert.deepEqual(received['/slack'], [{ text: '🚨 treasury: ESCAPE HATCH STARTED. https://explorer.test/tx/0xabc' }]);
    assert.deepEqual(received['/discord'], [{ content: '🚨 treasury: ESCAPE HATCH STARTED. (tx 0xabc)' }]);
    assert.deepEqual(received['/telegram'], [
      { chat_id: '-42', text: '🚨 treasury: ESCAPE HATCH STARTED. (tx 0xabc)', disable_web_page_preview: true },
    ]);
    assert.equal(received['/json'].length, 2);
    assert.deepEqual(received['/json'][1], {
      severity: 'critical',
      kind: 'Initiated',
      message: 'treasury: ESCAPE HATCH STARTED.',
      tx: '0xabc',
      block: '7',
      text: '🚨 treasury: ESCAPE HATCH STARTED. (tx 0xabc)',
    });
  } finally {
    await hooks.close();
  }
});

test('a refused alert is not retried, and the log never shows the secret URL', async () => {
  let requests = 0;
  const hooks = await receiver((_req, _body, res) => {
    requests++;
    res.statusCode = 404;
    res.end();
  });
  try {
    const lines: string[] = [];
    const secret = `${hooks.url}/services/T000/B000/secret-token`;
    const hook = new WebhookNotifier({ url: secret, format: 'slack', minSeverity: 'info' }, undefined, (line) => lines.push(line));
    await hook.notify({ severity: 'warn', kind: 'SafeFrozen', message: 'frozen' });
    assert.equal(requests, 1);
    assert.deepEqual(lines, ['slack webhook did not take 1 alert(s): HTTP 404']);
    assert.equal(hook.healthy(), false); // /health reports it
  } finally {
    await hooks.close();
  }
});

test('a webhook delivers in order with critical alerts first, waits out rate limits and batches a burst', async () => {
  const bodies: unknown[] = [];
  const times: number[] = [];
  const hooks = await receiver((_req, body, res) => {
    times.push(Date.now());
    bodies.push(JSON.parse(body));
    if (bodies.length === 1) {
      res.statusCode = 429;
      res.setHeader('retry-after', '1');
    }
    res.end();
  });
  try {
    const hook = new WebhookNotifier({ url: `${hooks.url}/slack`, format: 'slack', minSeverity: 'info' }, undefined, () => {}, {
      retryDelayMs: 10,
    });
    await Promise.all([
      hook.notify({ severity: 'warn', kind: 'PocketFrozen', message: 'first' }),
      hook.notify({ severity: 'warn', kind: 'GuardianSet', message: 'second' }),
      hook.notify({ severity: 'critical', kind: 'Initiated', message: 'urgent' }),
    ]);
    // The first alert was already on its way; the rest wait, the critical one first, in one message.
    assert.deepEqual(bodies, [{ text: '⚠️ first' }, { text: '⚠️ first' }, { text: '🚨 urgent\n⚠️ second' }]);
    assert.ok(times[1] - times[0] >= 950, 'the retry waited for Retry-After');
    assert.equal(hook.healthy(), true);
  } finally {
    await hooks.close();
  }
});
