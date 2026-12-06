// Node, when this runs in it: there the workers are worker threads and the signer module is read from a file.
// Reached through globalThis and getBuiltinModule, never a bare `process` or an import of 'node:…': a bundler
// building for a browser adds a polyfill for the first and tries to resolve the second.
const candidate: NodeJS.Process | undefined = globalThis.process;

/** Node's `process`, or undefined anywhere else. */
export const nodeProcess: NodeJS.Process | undefined =
  typeof candidate?.versions?.node === 'string' ? candidate : undefined;
