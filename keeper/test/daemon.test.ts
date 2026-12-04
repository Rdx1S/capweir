// The keeper as an operator runs it: `node src/cli.ts run` in its own process, against a chain that mines a block
// every second, with its alerts going to a webhook, relays over HTTP, an RPC outage, a kill -9 and a restart.
import assert from 'node:assert/strict';
import { type ChildProcess, spawn } from 'node:child_process';
import { existsSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { type Address, type Hex, parseEther } from 'viem';
import { type Chain, deploy, skipChain, startAnvil, temporaryDir } from './helpers.ts';

const CLI = fileURLToPath(new URL('../src/cli.ts', import.meta.url));
const CAP = parseEther('100');
const PERIOD = 6; // seconds: windows reset while the test watches

interface Received {
  severity: string;
  kind: string;
  message: string;
}

async function listen(server: ReturnType<typeof createServer>): Promise<string> {
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

async function until<T>(what: string, check: () => Promise<T | undefined> | T | undefined, timeoutMs = 30_000): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = await check();
    if (value !== undefined && value !== false) return value;
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
}

describe('the keeper daemon', { skip: skipChain, timeout: 180_000 }, () => {
  let anvil: { rpcUrl: string; stop: () => void } | undefined;
  let chain: Chain;
  let safe: Address;
  let pocket: Hex;
  let agent: { key: Hex; address: Address };
  let dir: string;
  let port: number;
  let daemon: { child: ChildProcess; output: string[] } | undefined;
  const alerts: Received[] = [];
  let failing = false;
  const servers: ReturnType<typeof createServer>[] = [];

  const ofKind = (kind: string) => alerts.filter((a) => a.kind === kind);
  const start = () => {
    const child = spawn(process.execPath, [CLI, 'run', '--config', join(dir, 'keeper.json')], { stdio: ['ignore', 'pipe', 'pipe'] });
    const output: string[] = [];
    child.stdout?.on('data', (d) => output.push(String(d)));
    child.stderr?.on('data', (d) => output.push(String(d)));
    daemon = { child, output };
    return daemon;
  };
  const exited = (child: ChildProcess) =>
    new Promise<number | null>((resolve) => (child.exitCode !== null ? resolve(child.exitCode) : child.once('exit', (code) => resolve(code))));
  const post = (path: string, body: unknown) =>
    fetch(`http://127.0.0.1:${port}${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body, (_, v) => (typeof v === 'bigint' ? v.toString() : v)),
    });

  before(async () => {
    anvil = await startAnvil();
    chain = await deploy(anvil.rpcUrl);
    safe = await chain.createVault();
    await chain.mint(safe, parseEther('1000'));
    agent = await chain.account();
    pocket = await chain.setPocket(safe, 'research-agent', agent.address, CAP, PERIOD);
    const keeperKey = (await chain.account()).key;
    // From here on the chain mines a block every second, as a live one does.
    await chain.test.setIntervalMining({ interval: 1 });

    // A webhook that records every alert, and an RPC proxy the test can take down.
    const hook = createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => {
        body += chunk;
      });
      req.on('end', () => {
        alerts.push(JSON.parse(body));
        res.end('ok');
      });
    });
    const proxy = createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => {
        body += chunk;
      });
      req.on('end', async () => {
        if (failing) {
          res.statusCode = 503;
          res.end('down');
          return;
        }
        const upstream = await fetch(anvil?.rpcUrl ?? '', { method: 'POST', headers: { 'content-type': 'application/json' }, body });
        res.setHeader('content-type', 'application/json');
        res.end(await upstream.text());
      });
    });
    servers.push(hook, proxy);
    const hookUrl = await listen(hook);
    const rpcUrl = await listen(proxy);
    const probe = createServer();
    port = Number(new URL(await listen(probe)).port);
    await new Promise<void>((resolve) => probe.close(() => resolve()));

    dir = temporaryDir('keeper-daemon-');
    writeFileSync(join(dir, '.env'), `KEEPER_PRIVATE_KEY=${keeperKey}\nHOOK=${hookUrl}\n`);
    writeFileSync(
      join(dir, 'keeper.json'),
      JSON.stringify({
        rpcUrl,
        chainId: chain.chainId,
        pocketModule: chain.pocketModule,
        escapeHatch: chain.escapeHatch,
        pollSeconds: 1,
        safes: [{ address: safe, label: 'treasury', pockets: ['research-agent'] }],
        alerts: { webhooks: [{ url: '${HOOK}/alerts', format: 'json', minSeverity: 'info' }] },
        http: { listen: `127.0.0.1:${port}` },
      }),
    );
  });

  after(async () => {
    daemon?.child.kill('SIGKILL');
    for (const server of servers) server.close();
    anvil?.stop();
  });

  test('refills on its own, relays signed brakes, survives an outage and a kill -9, and stops cleanly', async () => {
    const first = start();
    const { child } = first;

    // 1. First look and first refill, then /health.
    await until('the first-look summary', () => ofKind('watching').length > 0);
    await until('the first refill', async () => (await chain.balance(agent.address)) === CAP);
    const health = await until('a healthy /health', async () => {
      const response = await fetch(`http://127.0.0.1:${port}/health`).catch(() => undefined);
      return response?.status === 200 ? response.json() : undefined;
    });
    assert.equal(health.ok, true);
    assert.equal(health.alerting, true);

    // 2. The agent spends 40; the keeper tops it up again as soon as the window resets.
    await chain.spend(agent.key, parseEther('40'));
    const spentAt = Date.now();
    await until('the refill after the window resets', async () => (await chain.balance(agent.address)) === CAP, 20_000);
    const waited = (Date.now() - spentAt) / 1000;
    assert.ok(waited < PERIOD + 4, `refilled ${waited.toFixed(1)}s after spending, within a window and a few blocks`);
    await until('two Refilled alerts', () => ofKind('Refilled').length === 2);

    // 3. The post-quantum key pulls the brake through the HTTP relay; a replay sends nothing.
    const deadline = (await chain.now()) + 86_400n;
    const freeze = { safe, guardian: chain.pqOwner, deadline, signature: await chain.freezeSignature(safe, deadline) };
    const sent = await post('/relay/freeze', freeze);
    assert.equal(sent.status, 200);
    assert.equal((await sent.json()).status, 'sent');
    assert.deepEqual(await (await post('/relay/freeze', freeze)).json(), { status: 'already-frozen' });
    const frozen = await until('the SafeFrozen alert', () => ofKind('SafeFrozen')[0]);
    assert.equal(frozen.severity, 'warn');
    assert.match(frozen.message, /every pocket frozen by the post-quantum key/);

    // 4. The escape hatch starts through the relay: a critical alert.
    const until1h = (await chain.now()) + 3600n;
    const initiate = { safe, deadline: until1h, signature: await chain.initiateSignature(safe, until1h) };
    assert.equal((await (await post('/relay/initiate', initiate)).json()).status, 'sent');
    const started = await until('the Initiated alert', () => ofKind('Initiated')[0]);
    assert.equal(started.severity, 'critical');

    // 5. The RPC goes down: after three failed passes the keeper says so, then that it recovered.
    failing = true;
    const down = await until('the keeper-failing alert', () => ofKind('keeper-failing')[0], 40_000);
    assert.equal(down.severity, 'critical');
    failing = false;
    await until('the recovery', () => alerts.find((a) => a.kind === 'resolved' && /completes its checks again/.test(a.message)), 20_000);

    // 6. kill -9: no cleanup, a stale lock. While it is down the owner cancels and the agent quarantines itself.
    child.kill('SIGKILL');
    await exited(child);
    assert.ok(existsSync(join(dir, 'keeper-state.json.lock')), 'the killed keeper left its lock behind');
    await chain.execSafe(safe, chain.escapeHatch, chain.hatchCall('cancel'));
    await chain.sendAs(agent.key, chain.pocketModule, chain.pocketCall('freezePocket', [safe, pocket]));
    const restarted = start();
    await until('the missed Cancelled alert', () => ofKind('Cancelled').length > 0);
    await until('the missed PocketFrozen alert', () => ofKind('PocketFrozen').length > 0);
    await new Promise((resolve) => setTimeout(resolve, 4000)); // a few more passes: nothing is reported twice
    assert.equal(ofKind('Cancelled').length, 1);
    assert.equal(ofKind('PocketFrozen').length, 1);
    assert.equal(ofKind('Initiated').length, 1);
    assert.equal(ofKind('watching').length, 1, 'a restart is not a first look');

    // 7. SIGTERM: a clean exit that releases the lock.
    restarted.child.kill('SIGTERM');
    assert.equal(await exited(restarted.child), 0);
    assert.ok(!existsSync(join(dir, 'keeper-state.json.lock')), 'the lock is released');
    const output = [...restarted.output].join('');
    assert.doesNotMatch(output, /^error:/m);
    if (process.env.KEEPER_E2E_VERBOSE) {
      console.log(`webhook received:\n${alerts.map((a) => `  ${a.severity.padEnd(8)} ${a.kind.padEnd(16)} ${a.message}`).join('\n')}`);
      console.log(`first daemon:\n${first.output.join('')}\nrestarted daemon:\n${output}`);
    }
  });
});
