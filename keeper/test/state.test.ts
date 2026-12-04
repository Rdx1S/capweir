import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { clientKey } from '../src/server.ts';
import { lockState } from '../src/state.ts';

test('one keeper per state file: a live holder blocks, a dead one is taken over', () => {
  const path = join(mkdtempSync(join(tmpdir(), 'keeper-lock-')), 'keeper-state.json');
  writeFileSync(`${path}.lock`, String(process.ppid)); // a process that is alive
  assert.throws(() => lockState(path), /another keeper \(pid \d+\) is using/);
  writeFileSync(`${path}.lock`, '999999999'); // no such process
  const release = lockState(path);
  assert.ok(existsSync(`${path}.lock`));
  release();
  assert.ok(!existsSync(`${path}.lock`));
});

test('the rate limit counts IPv6 clients per /64', () => {
  assert.equal(clientKey('203.0.113.7'), '203.0.113.7');
  assert.equal(clientKey('::ffff:203.0.113.7'), '203.0.113.7');
  assert.equal(clientKey('2001:db8:1:2:3:4:5:6'), '2001:db8:1:2::/64');
  assert.equal(clientKey('2001:db8:1:2::9'), '2001:db8:1:2::/64');
  assert.equal(clientKey('2001:0DB8::1'), '2001:db8:0:0::/64');
});
