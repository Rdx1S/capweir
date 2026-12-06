// The compact signer's worker pool against fake workers that answer in-process: which worker runs what, crashes,
// workers that cannot start, closing early, and aborts. The real workers are covered by compact.test.ts.
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { type Endpoint, type StartWorker, type WorkerMessage, type WorkerReply, WorkerPool } from '../src/compact/pool.ts';

type Run = Extract<WorkerMessage, { kind: 'run' }>;

interface Behavior {
  /** What worker `worker` answers to a task: by default its own number. 'crash' kills the worker. */
  run?(worker: number, message: Run): WorkerReply | 'crash' | undefined;
  /** Whether the `n`th worker started fails to start. */
  failStart?(n: number): boolean;
  /** Whether workers stay silent instead of reporting that they are ready. */
  neverReady?: boolean;
  /** How long worker `worker` takes to report that it is ready, in ms: 1 by default. */
  readyAfter?(worker: number): number;
  /** Whether a worker says once more that it is ready, in the middle of each task. */
  readyAgain?: boolean;
}

function fakeWorkers(behavior: Behavior = {}) {
  const ran: { worker: number; args: unknown[] }[] = [];
  let started = 0;
  const spawn: StartWorker = async (onReply, onFailure) => {
    const worker = started++;
    if (behavior.failStart?.(worker)) throw new Error(`worker ${worker} could not start`);
    let alive = true;
    const endpoint: Endpoint = {
      post(message) {
        if (message.kind === 'init') {
          if (!behavior.neverReady) setTimeout(() => alive && onReply({ kind: 'ready' }), behavior.readyAfter?.(worker) ?? 1);
          return;
        }
        setTimeout(() => {
          if (!alive) return;
          ran.push({ worker, args: message.args });
          if (behavior.readyAgain) onReply({ kind: 'ready' });
          const reply = behavior.run?.(worker, message) ?? { kind: 'done', id: message.id, result: Uint8Array.of(worker) };
          if (reply === 'crash') {
            alive = false;
            onFailure(new Error(`worker ${worker} crashed`));
          } else {
            onReply(reply);
          }
        }, 1);
      },
      terminate() {
        alive = false;
      },
      hold() {},
    };
    return endpoint;
  };
  return { spawn, ran, started: () => started };
}

const noModule = async () => ({}) as WebAssembly.Module;

describe('the worker pool', () => {
  test('a redundant copy runs on another worker than the part it repeats', async () => {
    const fake = fakeWorkers();
    const pool = new WorkerPool(3, noModule, fake.spawn);
    await pool.within(undefined, async (job) => {
      const firsts = Array.from({ length: 12 }, (_, i) => job.submit('fors', [i]));
      const copies = firsts.map((first, i) => job.submit('fors', [i], first));
      const results = await Promise.all([...firsts, ...copies].map((part) => part.done));
      for (let i = 0; i < 12; i++) assert.notEqual(results[i][0], results[12 + i][0], `part ${i}`);
    });
    pool.close();
  });

  test('a crash fails its task and a new worker takes over the rest', async () => {
    let crashed = false;
    const fake = fakeWorkers({
      run: (worker) => {
        if (worker !== 0 || crashed) return undefined;
        crashed = true;
        return 'crash';
      },
    });
    const pool = new WorkerPool(2, noModule, fake.spawn);
    const outcomes = await pool.within(undefined, async (job) =>
      Promise.allSettled(Array.from({ length: 6 }, (_, i) => job.submit('fors', [i]).done)),
    );
    const failed = outcomes.filter((o) => o.status === 'rejected');
    assert.equal(failed.length, 1);
    assert.match(String((failed[0] as PromiseRejectedResult).reason), /worker 0 crashed/);
    assert.equal(fake.started(), 3, 'one replacement');
    pool.close();
  });

  test('a worker that loses its module says so and is replaced', async () => {
    const fake = fakeWorkers({
      run: (worker, message) =>
        worker === 0 ? { kind: 'failed', id: message.id, error: 'the module is gone', fatal: true } : undefined,
    });
    const pool = new WorkerPool(1, noModule, fake.spawn);
    await assert.rejects(pool.within(undefined, (job) => job.submit('verify', []).done), /the module is gone/);
    const [answer] = await pool.within(undefined, (job) => job.submit('verify', []).done);
    assert.equal(answer, 1, 'answered by the replacement, worker 1');
    pool.close();
  });

  test('a worker that cannot start leaves the others working, and the next operation tries again', async () => {
    // Worker 1 fails to start; worker 0 starts, which earns one more attempt (worker 2), and that fails too.
    const fake = fakeWorkers({ failStart: (n) => n === 1 || n === 2 });
    const pool = new WorkerPool(2, noModule, fake.spawn);
    const first = await pool.within(undefined, (job) =>
      Promise.all(Array.from({ length: 4 }, (_, i) => job.submit('fors', [i]).done)),
    );
    assert.deepEqual(new Set(first.map((r) => r[0])), new Set([0]));
    assert.equal(fake.started(), 3, 'no endless retries within an operation');
    const second = await pool.within(undefined, (job) =>
      Promise.all(Array.from({ length: 8 }, (_, i) => job.submit('fors', [i]).done)),
    );
    assert.deepEqual(new Set(second.map((r) => r[0])), new Set([0, 3]), 'the next operation started worker 3');
    pool.close();
  });

  test('when no worker can start, the queued tasks fail with the reason', async () => {
    const pool = new WorkerPool(2, noModule, fakeWorkers({ failStart: () => true }).spawn);
    await assert.rejects(pool.within(undefined, (job) => job.submit('verify', []).done), /could not start/);
    pool.close();
  });

  test('a worker that never says it is ready fails the operation at its start deadline, and says where it came from', { timeout: 20_000 }, async () => {
    // What a `worker` option pointed at some other script gives: it runs, and answers nothing.
    const silent = fakeWorkers({ neverReady: true });
    const elsewhere: StartWorker = async (onReply, onFailure) => ({
      ...(await silent.spawn(onReply, onFailure)),
      from: 'https://example.org/not-the-worker.js',
    });
    const pool = new WorkerPool(2, noModule, elsewhere, 50);
    await assert.rejects(
      pool.within(undefined, (job) => job.submit('verify', []).done),
      /^Error: a signer worker started from https:\/\/example\.org\/not-the-worker\.js did not answer within 0\.05 s: is that script the SDK's worker\?$/,
    );
    pool.close();

    // Once one worker from that location has answered, the script is the signer's: a worker slow to start is left
    // to start, and does its share. (A machine under heavy load starts workers that slowly.) That holds for a
    // worker started together with the first, and for one started after the first has answered.
    for (const together of [true, false]) {
      const uneven = fakeWorkers({ readyAfter: (worker) => (worker === 0 ? 1 : 200) });
      const named: StartWorker = async (onReply, onFailure) => ({ ...(await uneven.spawn(onReply, onFailure)), from: 'https://example.org/worker.js' });
      const patient = new WorkerPool(2, noModule, named, 50);
      const share = () => patient.within(undefined, (job) => Promise.all(Array.from({ length: 8 }, (_, i) => job.submit('fors', [i]).done)));
      // One task starts one worker; eight start both.
      if (!together) assert.deepEqual(await patient.within(undefined, (job) => job.submit('verify', []).done), Uint8Array.of(0));
      assert.deepEqual(new Set((await share()).map((r) => r[0])), new Set([0]));
      await new Promise((resolve) => setTimeout(resolve, 300));
      assert.deepEqual(new Set((await share()).map((r) => r[0])), new Set([0, 1]), `the slow worker was not cut off (${together})`);
      assert.equal(uneven.started(), 2);
      patient.close();
    }

    // The workers the SDK starts from its own location have no deadline: there is no other script to mistake.
    const own = new WorkerPool(1, noModule, fakeWorkers({ readyAfter: () => 200 }).spawn, 50);
    assert.deepEqual(await own.within(undefined, (job) => job.submit('verify', []).done), Uint8Array.of(0));
    own.close();
  });

  test('a worker saying it is ready while it works is not handed a second task', { timeout: 20_000 }, async () => {
    const fake = fakeWorkers({ readyAgain: true });
    const pool = new WorkerPool(1, noModule, fake.spawn);
    const results = await pool.within(undefined, (job) => Promise.all([1, 2, 3].map((i) => job.submit('fors', [i]).done)));
    assert.deepEqual(results.map((r) => r[0]), [0, 0, 0]);
    assert.deepEqual(fake.ran.map((run) => run.args[0]), [1, 2, 3], 'one at a time, each to its end');
    pool.close();
  });

  test('closing before the workers are ready fails what was waiting', async () => {
    const pool = new WorkerPool(2, noModule, fakeWorkers({ neverReady: true }).spawn);
    const pending = pool.within(undefined, (job) => job.submit('verify', []).done);
    await new Promise((resolve) => setTimeout(resolve, 20));
    pool.close();
    await assert.rejects(pending, /closed/);
    await assert.rejects(pool.within(undefined, async () => 1), /closed/);
  });

  test('refuses sizes that are not whole numbers from 1', () => {
    for (const size of [0, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      assert.throws(() => new WorkerPool(size, noModule, fakeWorkers().spawn), RangeError);
    }
  });

  test('an abort reports its reason as an Error, before and during an operation', async () => {
    const pool = new WorkerPool(1, noModule, fakeWorkers({ neverReady: true }).spawn);
    const before = new AbortController();
    before.abort('changed plans');
    await assert.rejects(pool.within(before.signal, async () => 1), { message: 'aborted: changed plans' });
    const during = new AbortController();
    const pending = pool.within(during.signal, (job) => job.submit('verify', []).done);
    during.abort('later');
    await assert.rejects(pending, { message: 'aborted: later' });
    pool.close();
  });
});
