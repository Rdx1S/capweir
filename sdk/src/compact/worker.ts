// A worker of the compact signer: one instance of the signer module, one operation at a time. pool.ts starts it as
// a module Web Worker in browsers and as a worker thread in Node; the messages are the same in both.
import { nodeProcess } from './node.ts';
import type { Operation, WorkerMessage, WorkerReply } from './pool.ts';
import { SignerWasm } from './wasm.ts';

let module: WebAssembly.Module | undefined;
let signer: SignerWasm | undefined;

type Bytes = Uint8Array;

function run(op: Operation, args: unknown[]): Uint8Array {
  if (!signer) throw new Error('the signer module is not loaded');
  const a = args as never[];
  switch (op) {
    case 'plan':
      return signer.plan(a[0] as Bytes, a[1] as Bytes, a[2] as Bytes | null, a[3] as Bytes, a[4] as number);
    case 'fors':
      return signer.forsPart(a[0] as Bytes, a[1] as number);
    case 'xmss':
      return signer.xmssPart(a[0] as Bytes);
    case 'finish':
      return signer.finish(
        a[0] as Bytes,
        a[1] as Bytes,
        a[2] as Bytes | null,
        a[3] as Bytes,
        a[4] as Bytes,
        a[5] as number,
        a[6] as boolean,
      );
    case 'nodes':
      return signer.cacheNodes(a[0] as Bytes, a[1] as Bytes, a[2] as number, a[3] as number);
    case 'keygen':
      return signer.keygenFinish(a[0] as Bytes, a[1] as Bytes);
    case 'cache':
      return signer.cacheFinish(a[0] as Bytes, a[1] as Bytes);
    case 'check':
      signer.checkCache(a[0] as Bytes, a[1] as Bytes);
      return new Uint8Array(0);
    case 'verify':
      return Uint8Array.of(signer.verify(a[0] as Bytes, a[1] as Bytes, a[2] as Bytes) ? 1 : 0);
  }
}

async function handle(message: WorkerMessage): Promise<WorkerReply> {
  if (message.kind === 'init') {
    try {
      module = message.module;
      signer = await SignerWasm.instantiate(module);
      return { kind: 'ready' };
    } catch (err) {
      return { kind: 'init-failed', error: err instanceof Error ? err.message : String(err) };
    }
  }
  try {
    return { kind: 'done', id: message.id, result: run(message.op, message.args) };
  } catch (err) {
    const error = err instanceof Error ? err.message : String(err);
    // A trap (out of memory, a bug) can leave the instance half-way through an operation: start a fresh one. If
    // that fails too, this worker is of no more use, and says so, so that the pool replaces it.
    if (err instanceof WebAssembly.RuntimeError || !signer) {
      signer = module ? await SignerWasm.instantiate(module).catch(() => undefined) : undefined;
      if (!signer) return { kind: 'failed', id: message.id, error, fatal: true };
    }
    return { kind: 'failed', id: message.id, error };
  }
}

const transfer = (reply: WorkerReply): ArrayBuffer[] => (reply.kind === 'done' ? [reply.result.buffer as ArrayBuffer] : []);

if (nodeProcess) {
  // No import() here: this file must need no top-level await, which a worker built as a classic script (Vite's
  // default) cannot have.
  const { parentPort } = nodeProcess.getBuiltinModule('node:worker_threads');
  const port = parentPort;
  if (!port) throw new Error('worker.ts runs as a worker thread of the compact signer');
  port.on('message', async (message: WorkerMessage) => {
    const reply = await handle(message);
    port.postMessage(reply, transfer(reply));
  });
} else {
  interface WorkerScope {
    onmessage: ((event: MessageEvent<WorkerMessage>) => void) | null;
    postMessage(message: WorkerReply, transfer: Transferable[]): void;
  }
  const scope = self as unknown as WorkerScope;
  scope.onmessage = async (event) => {
    const reply = await handle(event.data);
    scope.postMessage(reply, transfer(reply));
  };
}
