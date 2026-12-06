# Compatibility tests

The SDK as another project gets it. `npm pack` in `sdk/` builds a package of JavaScript and declarations; these
tests unpack that tarball into the `node_modules` of a small project, then use it from Node, build it with each
bundler and run it in real browsers. Wherever the signer runs, it signs the native signer's PQOwner vector and has
to reproduce it byte for byte, so a worker or a signer module that did not arrive cannot pass.

```sh
(cd sdk && npm install)   # the package is built with the SDK's compiler
cd compat && npm install
npm run browsers          # once: Playwright's builds of Firefox and WebKit, about 200 MB
npm test                  # about two minutes
```

Chrome is the one installed on the machine (`CHROME_PATH` chooses another). A browser that is not there is skipped.

## What is tested

| Used from | Tested version | Settings the project needs |
| --- | --- | --- |
| Node.js, from `node_modules` (`import` and `require`) | 22.18, 24.23, 26.4 | none |
| A page without a bundler | | an import map entry for `pq-vault-sdk/compact` |
| Vite, build and dev server | 8.4 | none |
| webpack | 5.113 | none |
| Rspack | 2.3 | none |
| Parcel | 2.16 | none |
| Next.js, with Turbopack and with webpack | 16.5 | none |
| esbuild, for a browser or for Node | 0.28 | the signer's `worker` and `wasm` options |

Chrome 158 runs every row. Firefox 159 and WebKit 27.2 run three of them, one for each way the worker starts: the
page without a bundler (a module worker that imports its parts), the Vite build (one script, started as a module)
and the webpack build (started as a classic script). A signature takes about 4 s in Chrome, 5 s in Firefox and
6.5 s in WebKit on a 10-core laptop; WebKit reports at most 8 cores.

The package's declarations are also checked in a project that has no Node types (`app/types.ts`), and each
browser build is searched for paths of the machine that built it: a bundler writes a file's own path wherever code
reads `import.meta.url` on its own, which the SDK never does.

## esbuild, and bundles for Node

Most bundlers follow `new Worker(new URL(..., import.meta.url))` and `new URL(..., import.meta.url)`, and ship the
signer's worker and its WebAssembly module on their own. esbuild follows neither, and in a bundle made for Node
the worker is never next to the SDK's code. There the worker is a second entry point of the build, the module a
file, and the signer is told where both are:

```sh
esbuild main=src/main.ts signer-worker=pq-vault-sdk/worker --bundle --format=esm --outdir=dist --loader:.wasm=file
```

```ts
import wasm from 'pq-vault-sdk/slh-dsa-sha2-128-24.wasm';
import { createCompactPQSigner } from 'pq-vault-sdk';

const signer = createCompactPQSigner({
  wasm: new URL(wasm, import.meta.url),
  worker: new URL('./signer-worker.js', import.meta.url),
});
```

Without the options the first operation fails and says what to do: in a browser with the module's location that
answered 404, in Node with the file that is not next to the bundle. `app/main.esbuild.ts` and
`app/node.bundled.mjs` are the tested forms of the above.

A webpack bundle for Node ships the module but no worker that runs, and fails the same way (tested). There, give
the `worker` option as above, or leave the package out of the bundle (`externals`, or `serverExternalPackages` in
Next.js), which is the usual way for a server and needs nothing else.

A location given in `worker` is used as it is: one with no script fails the operation, and so does a script that
is not the SDK's worker, after 30 s if it never answers.

## Not covered

- Safari itself. WebKit here is Playwright's build of the engine; Safari can be driven only after its owner
  allows remote automation.
- Passkeys outside Chrome. The SDK's passkey tests use Chrome's virtual authenticator, which the automation of the
  other two browsers does not offer.
- A server bundle of webpack or Next.js that signs: only the error above is tested for them.
- Mobile browsers, Bun and Deno.
