import assert from 'node:assert/strict';
import { test } from 'node:test';
import { keccak256, toBytes } from 'viem';
import { ConfigError, parseConfig } from '../src/config.ts';

const SAFE = '0x246be5d7b69a1baefedf6d0fdb17831cf632fc27';
const base = {
  rpcUrl: 'https://sepolia.base.org',
  chainId: 84532,
  pocketModule: '0x3fce16cb293bf1d7fba85543ef5486edd3bc918b',
  escapeHatch: '0x9586a02035039733aa7c50821f42fa38b0b38125',
  safes: [{ address: SAFE, label: 'treasury', pockets: ['research-agent'] }],
};

test('defaults, checksummed addresses and pocket ids from labels', () => {
  const config = parseConfig(base, '/srv/keeper');
  assert.equal(config.safes[0].address, '0x246be5D7B69A1BAEFEdf6d0fdB17831cF632fc27');
  assert.deepEqual(config.safes[0].pockets, [{ id: keccak256(toBytes('research-agent')), label: 'research-agent', minRefill: undefined }]);
  assert.equal(config.stateFile, '/srv/keeper/keeper-state.json');
  assert.deepEqual(config.refill, { enabled: true, minRefill: { percent: 25 } });
  assert.deepEqual(config.reminders, [43_200, 21_600, 10_800, 3600, 900]);
  assert.equal(config.pollSeconds, 10);
  assert.equal(config.http, undefined);
  assert.deepEqual(config.webhooks, []);
  assert.equal(config.nativeSymbol, 'ETH');
});

test('pockets by id or label, refill thresholds as shares or token units', () => {
  const id = `0x${'ab'.repeat(32)}`;
  const config = parseConfig(
    {
      ...base,
      refill: { minRefill: '0.5' },
      safes: [{ address: SAFE, pockets: [id, { label: 'ops', minRefill: '10%' }] }],
    },
    '/',
  );
  assert.deepEqual(config.refill.minRefill, { units: '0.5' });
  assert.equal(config.safes[0].label, '0x246b…fc27');
  assert.deepEqual(config.safes[0].pockets[0], { id, label: '0xabababab…', minRefill: undefined });
  assert.deepEqual(config.safes[0].pockets[1].minRefill, { percent: 10 });
});

test('secrets come from the environment', () => {
  const config = parseConfig(
    {
      ...base,
      rpcUrl: '${RPC}',
      alerts: {
        webhooks: [
          { url: 'https://hooks.slack.com/services/${SLACK}', format: 'slack' },
          { url: 'https://api.telegram.org/bot${TG}/sendMessage', format: 'telegram', chatId: '-100', minSeverity: 'critical' },
        ],
      },
    },
    '/',
    { RPC: 'https://rpc.example', SLACK: 'T/B/x', TG: '123:abc' },
  );
  assert.equal(config.rpcUrl, 'https://rpc.example');
  assert.deepEqual(config.webhooks, [
    { url: 'https://hooks.slack.com/services/T/B/x', format: 'slack', minSeverity: 'warn' },
    { url: 'https://api.telegram.org/bot123:abc/sendMessage', format: 'telegram', minSeverity: 'critical', chatId: '-100' },
  ]);
  assert.throws(() => parseConfig({ ...base, rpcUrl: '${MISSING}' }, '/', {}), /config.rpcUrl uses \$\{MISSING\}, which is not set/);
});

test('the HTTP endpoint listens on loopback unless told otherwise', () => {
  assert.deepEqual(parseConfig({ ...base, http: {} }, '/').http, {
    host: '127.0.0.1',
    port: 8402,
    requestsPerMinute: 30,
    trustProxy: false,
  });
  assert.deepEqual(parseConfig({ ...base, http: { listen: '0.0.0.0:9000' } }, '/').http?.host, '0.0.0.0');
  assert.deepEqual(parseConfig({ ...base, http: { listen: '[::1]:9000' } }, '/').http?.host, '::1');
  assert.deepEqual(parseConfig({ ...base, http: { listen: '9001' } }, '/').http?.port, 9001);
});

test('mistakes are named precisely', () => {
  const cases: [unknown, RegExp][] = [
    [{ ...base, pollSecond: 5 }, /config.pollSecond is not a known setting/],
    [{ ...base, safes: [] }, /config.safes must list at least one Safe/],
    [{ ...base, safes: [{ address: SAFE }, { address: SAFE.toUpperCase().replace('0X', '0x') }] }, /config.safes\[1\] repeats/],
    [{ ...base, safes: [{ address: '0x1234' }] }, /config.safes\[0\].address must be an address/],
    [{ ...base, refill: { minRefill: '150%' } }, /config.refill.minRefill must be a share above 0% and at most 100%/],
    [{ ...base, refill: { minRefill: 5 } }, /config.refill.minRefill must be a string/],
    [{ ...base, alerts: { reminders: ['2w'] } }, /config.alerts.reminders\[0\] must be a number of seconds or a duration/],
    [{ ...base, alerts: { webhooks: [{ url: 'https://x.test', format: 'telegram' }] } }, /chatId must be a non-empty string/],
    [{ ...base, alerts: { webhooks: [{ url: 'ftp://x.test' }] } }, /url must be an http\(s\) URL/],
    [{ ...base, chainId: '84532' }, /config.chainId must be an integer/],
    [{ ...base, minKeeperBalance: '1e-3' }, /config.minKeeperBalance must be an amount of ether/],
    [{ ...base, pollSeconds: 3_000_000 }, /config.pollSeconds must be an integer from 1 to 86400/],
    [{ ...base, safes: [{ address: SAFE, fromBlock: -1 }] }, /config.safes\[0\].fromBlock must be a block number/],
  ];
  for (const [input, message] of cases) {
    assert.throws(() => parseConfig(input, '/'), (err: unknown) => err instanceof ConfigError && message.test(err.message));
  }
});

test('a malformed webhook URL is refused without echoing it, since it may hold a token', () => {
  const secret = 'https://api.telegram.orgbot123:SECRET/sendMessage x';
  assert.throws(
    () => parseConfig({ ...base, alerts: { webhooks: [{ url: secret, format: 'slack' }] } }, '/'),
    (err: unknown) => err instanceof ConfigError && !err.message.includes('SECRET'),
  );
});
