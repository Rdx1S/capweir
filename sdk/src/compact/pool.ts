// The workers behind the compact signer. Each runs one instance of the signer module (worker.ts): module Web
// Workers in browsers, worker threads in Node. Tasks wait in order and go to the next free worker. The tasks of one
// signature form a job, so that a failure or an abort drops the rest of them.
import { nodeProcess } from './node.ts';

export type Operation = 'plan' | 'fors' | 'xmss' | 'finish' | 'nodes' | 'keygen' | 'cache' | 'check' | 'verify';

export type WorkerMessage =
  | { kind: 'init'; module: WebAssembly.Module }
  | { kind: 'run'; id: number; op: Operation; args: unknown[] };

export type WorkerReply =
  | { kind: 'ready' }
  | { kind: 'init-failed'; error: string }
  | { kind: 'done'; id: number; result: Uint8Array }
  | { kind: 'failed'; id: number; error: string; fatal?: boolean };

/** A started worker, as the pool sees it. */
export interface Endpoint {
  post(message: WorkerMessage): void;
  terminate(): void;
  /** Node: whether the worker thread holds the process open; an idle one does not. */
  hold(busy: boolean): void;
  /** The location it was started from, when the caller gave one: named when it does not answer. */
  from?: string;
}

interface Task {
  job: Job;
  op: Operation;
  args: unknown[];
  /** Another computation of the same part: this task avoids the worker that ran it when another one is there. */
  twin?: Task;
  slot?: Slot;
  settle(error: Error | undefined, result?: Uint8Array): void;
}

interface Slot {
  state: 'starting' | 'idle' | 'busy' | 'stopped';
  endpoint?: Endpoint;
  task?: Task;
  id?: number;
  /** Runs out when a started worker has not said it is ready. */
  deadline?: ReturnType<typeof setTimeout>;
}

/** A queued operation. */
export interface Submitted {
  readonly done: Promise<Uint8Array>;
  readonly task: Task;
}

/** Starts a worker that sends its replies to `onReply`, and reports its death to `onFailure`. */
export type StartWorker = (onReply: (reply: WorkerReply) => void, onFailure: (error: Error) => void) => Promise<Endpoint>;

/**
 * How long workers started from a location the caller gave have to answer for the first time: far longer than
 * loading and starting one takes, though a machine under heavy load can come close.
 */
const START_TIMEOUT_MS = 30_000;

/** What to do when the signer's worker or module is not where the SDK's code expects it, as in a bundle. */
export const IN_A_BUNDLE = 'if a bundler built this, say where the signer’s files are with the worker and wasm options';

/** The error an aborted signal stands for: its reason, or an Error saying so. */
function abortError(signal: AbortSignal): Error {
  const reason: unknown = signal.reason;
  return reason instanceof Error ? reason : new Error(reason === undefined ? 'aborted' : `aborted: ${String(reason)}`);
}

/**
 * Starts the signer's workers from `location`, or from the worker next to this file.
 *
 * The default is the same expression both times, a `new URL` of the worker's name against `import.meta.url`, and
 * `import.meta.url` is used nowhere on its own: the expression is a pattern bundlers resolve when they build, the
 * bare value one that some of them replace with this file's path on the machine that built the bundle.
 */
export const workersAt = (location?: URL): StartWorker => async (onReply, onFailure) => {
  const from = location?.href;
  if (nodeProcess) {
    const { Worker } = nodeProcess.getBuiltinModule('node:worker_threads');
    const worker = new Worker(location ?? new URL('./worker.ts', import.meta.url));
    worker.on('message', onReply);
    worker.on('messageerror', () => onFailure(new Error('a signer worker sent a message that could not be read')));
    worker.on('error', (error: Error & { code?: string }) => {
      // In a bundle for Node the worker's file is not beside this code: say what to do, not only what is missing.
      const missing = location === undefined && (error.code === 'ERR_MODULE_NOT_FOUND' || /Cannot find module/.test(error.message));
      onFailure(missing ? new Error(`the signer's worker is not next to the SDK's code (${error.message}): ${IN_A_BUNDLE}`) : error);
    });
    worker.on('exit', (code) => onFailure(new Error(`a signer worker stopped (exit code ${code})`)));
    return {
      post: (message) => worker.postMessage(message),
      terminate: () => void worker.terminate(),
      hold: (busy) => (busy ? worker.ref() : worker.unref()),
      from,
    };
  }
  // Bundlers that follow this pattern build the worker as a chunk of its own; it has to stay spelled out like this.
  const worker = location
    ? new Worker(location, { type: 'module' })
    : new Worker(new URL('./worker.ts', import.meta.url), { type: 'module' });
  worker.onmessage = (event: MessageEvent<WorkerReply>) => onReply(event.data);
  worker.onerror = (event) => {
    event.preventDefault();
    onFailure(new Error(event.message || (from ? `a signer worker failed to load from ${from}` : `a signer worker failed to load: ${IN_A_BUNDLE}`)));
  };
  worker.onmessageerror = () => onFailure(new Error('a signer worker sent a message that could not be read'));
  return { post: (message) => worker.postMessage(message), terminate: () => worker.terminate(), hold: () => {}, from };
};

/** The tasks of one operation of the signer, such as one signature. */
export class Job {
  readonly #open = new Set<Task>();
  readonly #enqueue: (task: Task) => void;
  readonly #forget: (job: Job) => void;
  #cancelled: Error | undefined;

  constructor(enqueue: (task: Task) => void, forget: (job: Job) => void) {
    this.#enqueue = enqueue;
    this.#forget = forget;
  }

  /** Queues an operation. With `twin`, it runs on another worker than the twin did, when there is one. */
  submit(op: Operation, args: unknown[], twin?: Submitted): Submitted {
    let settle: Task['settle'] = () => {};
    const done = new Promise<Uint8Array>((resolve, reject) => {
      settle = (error, result) => {
        if (!this.#open.delete(task)) return;
        if (error) reject(error);
        else resolve(result ?? new Uint8Array(0));
      };
    });
    done.catch(() => {}); // a cancelled task's rejection is reported by whoever awaits the job, not as unhandled
    const task: Task = { job: this, op, args, twin: twin?.task, settle: (error, result) => settle(error, result) };
    this.#open.add(task);
    if (this.#cancelled) task.settle(this.#cancelled);
    else this.#enqueue(task);
    return { done, task };
  }

  /** Rejects every unfinished task with `reason` and drops the queued ones. A running task finishes unread. */
  cancel(reason: Error): void {
    if (this.#cancelled) return;
    this.#cancelled = reason;
    this.#forget(this);
    for (const task of [...this.#open]) task.settle(reason);
  }
}

export class WorkerPool {
  readonly size: number;
  readonly #load: () => Promise<WebAssembly.Module>;
  readonly #spawn: StartWorker;
  readonly #startTimeoutMs: number;
  readonly #slots = new Set<Slot>();
  #module: Promise<WebAssembly.Module> | undefined;
  #queue: Task[] = [];
  #nextId = 1;
  #closed = false;
  /** Why the last worker failed to start. No new worker starts during this operation, unless one does start. */
  #broken: Error | undefined;
  /** Whether a worker has ever answered. Then the script they start from is the signer's, and a slow start is only slow. */
  #answered = false;

  constructor(
    size: number,
    load: () => Promise<WebAssembly.Module>,
    spawn: StartWorker = workersAt(),
    startTimeoutMs = START_TIMEOUT_MS,
  ) {
    if (!Number.isInteger(size) || size < 1) throw new RangeError(`a pool needs a whole number of workers, got ${size}`);
    this.size = size;
    this.#load = load;
    this.#spawn = spawn;
    this.#startTimeoutMs = startTimeoutMs;
  }

  /** Runs `body` with a job that is cancelled when `body` fails, when `signal` aborts, and when `body` ends. */
  async within<T>(signal: AbortSignal | undefined, body: (job: Job) => Promise<T>): Promise<T> {
    if (this.#closed) throw new Error('the signer is closed');
    if (signal?.aborted) throw abortError(signal);
    this.#broken = undefined; // a new operation tries again to start the workers that failed to start
    const job = new Job(
      (task) => this.#enqueue(task),
      (cancelled) => {
        this.#queue = this.#queue.filter((task) => task.job !== cancelled);
      },
    );
    const abort = () => job.cancel(signal ? abortError(signal) : new Error('aborted'));
    signal?.addEventListener('abort', abort, { once: true });
    try {
      return await body(job);
    } catch (err) {
      job.cancel(err instanceof Error ? err : new Error(String(err)));
      throw err;
    } finally {
      signal?.removeEventListener('abort', abort);
      job.cancel(new Error('the operation has ended'));
    }
  }

  /** Stops every worker; whatever is unfinished fails. */
  close(): void {
    if (this.#closed) return;
    this.#closed = true;
    const reason = new Error('the signer was closed');
    for (const task of this.#queue) task.settle(reason);
    this.#queue = [];
    for (const slot of [...this.#slots]) {
      slot.task?.settle(reason);
      this.#stop(slot);
    }
  }

  #enqueue(task: Task): void {
    if (this.#closed) return task.settle(new Error('the signer is closed'));
    if (this.#live().length === 0) this.#broken = undefined; // nothing is running: try starting workers again
    this.#queue.push(task);
    this.#dispatch();
  }

  #live(): Slot[] {
    return [...this.#slots].filter((slot) => slot.state !== 'stopped');
  }

  #dispatch(): void {
    const live = this.#live();
    for (const slot of live) {
      if (slot.state !== 'idle' || this.#queue.length === 0) continue;
      const index = this.#queue.findIndex((task) => live.length < 2 || task.twin?.slot !== slot);
      if (index < 0) continue;
      const [task] = this.#queue.splice(index, 1);
      const id = this.#nextId++;
      slot.state = 'busy';
      slot.task = task;
      slot.id = id;
      task.slot = slot;
      slot.endpoint?.hold(true);
      slot.endpoint?.post({ kind: 'run', id, op: task.op, args: task.args });
    }
    let starting = live.filter((slot) => slot.state === 'starting').length;
    for (let alive = live.length; !this.#broken && alive < this.size && this.#queue.length > starting; alive++) {
      this.#start();
      starting++;
    }
  }

  #start(): void {
    const slot: Slot = { state: 'starting' };
    this.#slots.add(slot);
    this.#module ??= this.#load().catch((err: unknown) => {
      this.#module = undefined; // a later call may succeed
      throw err;
    });
    const module = this.#module;
    module.catch(() => {}); // awaited below, after the worker starts: not an unhandled rejection meanwhile
    void (async () => {
      try {
        const endpoint = await this.#spawn(
          (reply) => this.#onReply(slot, reply),
          (error) => this.#onFailure(slot, error),
        );
        if (slot.state === 'stopped') return endpoint.terminate();
        slot.endpoint = endpoint;
        endpoint.hold(true);
        endpoint.post({ kind: 'init', module: await module });
        // A script that runs but is not the signer's worker never answers, and nothing else would end the wait. Only
        // a location the caller gave can be such a script, and only until a worker from it has answered: after
        // that, a worker that is slow to start is left to start.
        if (slot.state !== 'starting' || endpoint.from === undefined || this.#answered) return;
        slot.deadline = setTimeout(() => {
          const where = endpoint.from ? ` started from ${endpoint.from}` : '';
          const seconds = this.#startTimeoutMs / 1000;
          this.#onFailure(slot, new Error(`a signer worker${where} did not answer within ${seconds} s: is that script the SDK's worker?`));
        }, this.#startTimeoutMs);
      } catch (err) {
        this.#onFailure(slot, err instanceof Error ? err : new Error(String(err)));
      }
    })();
  }

  #onReply(slot: Slot, reply: WorkerReply): void {
    if (slot.state === 'stopped') return;
    if (reply.kind === 'ready') {
      if (slot.state !== 'starting') return; // only a worker being started gets ready
      if (!this.#answered) {
        this.#answered = true;
        for (const starting of this.#slots) clearTimeout(starting.deadline);
      }
      this.#broken = undefined;
      slot.state = 'idle';
      slot.endpoint?.hold(false);
      return this.#dispatch();
    }
    if (reply.kind === 'init-failed') {
      return this.#onFailure(slot, new Error(`the signer module did not start: ${reply.error}`));
    }
    if (reply.id !== slot.id || !slot.task) return;
    const task = slot.task;
    slot.state = 'idle';
    slot.task = undefined;
    slot.id = undefined;
    slot.endpoint?.hold(false);
    if (reply.kind === 'done') task.settle(undefined, reply.result);
    else task.settle(new Error(reply.error));
    if (reply.kind === 'failed' && reply.fatal) this.#stop(slot); // it lost its module: a new worker takes over
    this.#dispatch();
  }

  #onFailure(slot: Slot, error: Error): void {
    if (slot.state === 'stopped') return;
    const starting = slot.state === 'starting';
    slot.task?.settle(error);
    this.#stop(slot);
    if (starting) {
      this.#broken = error;
      if (this.#live().length === 0) {
        // No worker could start, so nothing queued would ever run.
        for (const task of this.#queue) task.settle(error);
        this.#queue = [];
      }
    }
    this.#dispatch();
  }

  #stop(slot: Slot): void {
    clearTimeout(slot.deadline);
    slot.state = 'stopped';
    this.#slots.delete(slot);
    slot.endpoint?.terminate();
  }
}
