# Keeper: refills, alerts and relaying for Capweir vaults

The keeper is the service that keeps a vault running day to day. One process watches any number of vaults on one
chain:

- **Refills.** It tops agents' pockets up as soon as a refill is worth a transaction, and wakes up right after a
  window ends. That is what makes short windows practical: with an hourly cap of 1/24 of a daily budget, a
  compromised agent can take at most 1/12 of a day's budget in one burst, instead of two days' worth.
- **Alerts.** It reports freezes, escape-hatch and recovery starts, budget changes, owner, module and guard
  changes, and problems that no event shows: a pending migration or recovery to the backup key (with reminders
  until its delay ends), an escape hatch that can
  no longer run, ECDSA owners who can meet the threshold without the post-quantum key, a vault that cannot fund its
  pockets, a failing refill, its own gas running low. Each pass also
  compares the vault's state (owners, threshold, modules, guards, fallback handler, pockets, brakes) with what the
  events said, so a change whose event was lost to a reorganization or a provider's gap is still reported.
- **Relaying.** It submits freeze, escape-hatch and recovery signatures for keys that cannot send transactions, such as the
  post-quantum key, after simulating them: an invalid, expired or repeated signature costs it nothing.

It holds no authority over the vaults. `refill` is permissionless and its amount is fixed on chain, and relayed
signatures authorize themselves, so the keeper's key only pays for gas. A stolen keeper key cannot move the vault's
funds; a stopped or compromised keeper means pockets stop refilling and alerts stop coming (see
[Security](#security)).

## Run it

Node.js 22.18 or newer.

```sh
npm install
cp keeper.example.json keeper.json   # fill in the module and vault addresses
cp .env.example .env                 # KEEPER_PRIVATE_KEY, the RPC URL, webhook URLs
npm run status                       # what the keeper sees, without changing anything
npm start                            # refill, watch and serve /health and /relay until stopped
```

Without `KEEPER_PRIVATE_KEY` the keeper only watches: it alerts but neither refills nor relays. `npm run once`
makes a single pass and exits, for cron or a first look; `--json` prints alerts as JSON lines for a log pipeline.

A vault the keeper sees for the first time, on its first run or added to the config later, is reported as it
stands, not replayed: one summary, plus whatever is wrong right now (a pending migration, frozen pockets, an unarmed
escape hatch, a module or guard besides Capweir's). From then on each vault has its own cursor in
`keeper-state.json`, and a restarted keeper reports what happened while it was down, once. If the RPC answers from a
node that lags behind blocks already processed, the pass waits instead of comparing old state with newer events.

## Configuration

`keeper.json`; any string may use `${NAME}` for an environment variable, which is how secrets stay in `.env`.

| Setting | Default | Meaning |
|---|---|---|
| `rpcUrl`, `chainId` | required | The chain. The keeper refuses an RPC that serves another chain. |
| `pocketModule`, `escapeHatch` | required | The module deployments the vaults use. |
| `pqGuard` | none | The PQGuard deployment, for vaults with several ECDSA owners: a guard at this address is Capweir's own, not reported as a stranger's. The keeper checks at startup that it reads the configured escape hatch. |
| `safes` | required | `{ address, label, pockets, fromBlock }` per vault. A pocket is `"label"` (its id is `keccak256(label)`, as in the demo), a 32-byte id, or `{ id or label, minRefill }`. |
| `refill.minRefill` | `"25%"` | Smallest refill worth a transaction: a share of the cap (`"25%"`) or token units (`"0.5"`). |
| `refill.enabled` | `true` | Set to `false` to watch without refilling. |
| `fromBlock` | none | For a vault seen for the first time (or `safes[].fromBlock` for one): read its events from this block, silently, to learn pockets missing from the config. |
| `pollSeconds` | `10` | Time between passes (at most a day), shortened when a pocket's window is about to reset. |
| `confirmations` | `0` | Blocks to stay behind the head. Use 2 or more on chains that reorganize, such as Ethereum. |
| `logChunk` | `2000` | Blocks per `eth_getLogs` request; halved automatically when a provider refuses the range. |
| `minKeeperBalance` | `"0.001"` | Warn when the keeper's own ETH falls below this. |
| `alerts.webhooks` | none | `{ url, format, minSeverity, chatId }`: `format` is `json`, `slack`, `discord` or `telegram` (with `chatId`), `minSeverity` defaults to `warn`. |
| `alerts.reminders` | `["12h","6h","3h","1h","15m"]` | When to remind about a pending escape-hatch migration or recovery. |
| `http` | off | `{ listen, requestsPerMinute, trustProxy }`: default `127.0.0.1:8402`, 30 relay requests a minute per client (per /64 for IPv6); `trustProxy` takes the client from `X-Forwarded-For`. |
| `nativeSymbol` | `"ETH"` | The native coin's symbol, for pockets that hold it. |
| `stateFile`, `explorer` | `keeper-state.json`, none | Where the keeper keeps its place; a block explorer for links in alerts. |

## Alerts

Every alert goes to the console. Webhooks receive what is at or above their `minSeverity`, so the default sends
warnings and critical alerts and keeps routine refills on the console.

| Severity | Alerts |
|---|---|
| critical | escape hatch started (`Initiated`), a migration found pending, reminders before it can run, `Executed`; a recovery to the backup key started (`RecoveryInitiated`), found pending, reminders before it can run, `RecoveryExecuted`; owners added or removed, threshold changed, an unknown module enabled, a transaction or module guard or the fallback handler changed (the handler answers signature checks made in the vault's name); the escape hatch cannot run (module disabled, not configured, PQOwner no longer an owner); a vault that cannot be read; the keeper failing three passes in a row |
| warn | owners besides the PQOwner who can meet the threshold on their own while PQGuard is not installed, or while a fallback handler or another module acts around it (`ecdsa-quorum`: a quantum attacker who derives their keys controls the vault), PQGuard installed; on a first look, a fallback handler (it signs for the vault with any threshold of owners); freezes and unfreezes of the vault or a pocket, a freeze nonce bumped without a freeze (pre-signed brakes stop working), pockets created or changed, guardians added or removed, escape hatch reconfigured or cancelled, a backup key named, changed or removed, a recovery cancelled, Capweir modules enabled or disabled; on a first look, other modules or guards; a vault holding less than one window of its pockets' caps, a failing refill, a pocket whose token cannot be read, PocketModule disabled, a configured pocket missing on chain, the keeper's gas running low |
| info | refills, pocket removals, problems that cleared, a migration or recovery that lapsed unexecuted, the first look's summary |

Problems are reported once when they start and once when they clear, never on every pass, and a problem about a
pocket or token the keeper no longer watches is cleared. A repeated freeze, which anyone holding a guardian's
signature can replay until the next unfreeze, is reported once. Each webhook delivers in order, critical alerts
first, waits out rate limits (`Retry-After`), and puts a burst of alerts into one chat message.

## Pulling the brake with the post-quantum key

A guardian freezes every pocket of a vault with an EIP-712 signature over `Freeze(safe, freezeNonce, deadline)`. A
PQOwner guardian signs it with the SLH-DSA key, offline:

```ts
import { freezeDigest, signForPQOwner } from 'pq-vault-sdk'; // sdk/ in this repository

// chainId, the PocketModule address, the vault, its freeze nonce (`npm run status` shows it) and a deadline
const hash = freezeDigest({ chainId, module: pocketModule, safe, nonce, deadline });
const signature = signForPQOwner(secretKey, { chainId, pqOwner, hash });
```

For a SLH-DSA-SHA2-128-24 key, sign `pqOwnerDigest({ chainId, pqOwner, hash })` with `tools/slh-dsa` instead.
Compute the digest on the offline machine from these fields; never sign a bare hash handed over by an online
machine, because a hash labelled "freeze" could be an escape-hatch start.

Then hand the signature to the keeper, over HTTP or from the command line:

```sh
curl -H 'content-type: application/json' http://127.0.0.1:8402/relay/freeze \
  -d '{"safe":"0x…","guardian":"<PQOwner>","deadline":"1798761600","signature":"0x…"}'
node src/cli.ts relay-freeze --safe 0x… --guardian <PQOwner> --deadline 1798761600 --signature @freeze.sig
```

`relay-initiate` and `/relay/initiate` take `{safe, deadline, signature}` for the escape hatch, signed over
`initiateDigest`. `relay-recover` and `/relay/recover` take the same fields for a recovery, signed by the backup key
on its offline machine as above, with `recoverDigest({ chainId, module: escapeHatch, safe, nonce, deadline })` (the
recovery nonce is in `npm run status`) and the backup's own PQOwner address in `signForPQOwner`. Answers: `sent` with the transaction, `already-frozen` or `already-pending` (nothing sent),
`rejected` with the revert reason from the simulation (nothing sent), or `pending` (HTTP 202) when the transaction
is not mined even at raised fees; asking again reports on that transaction instead of sending another. Requests are
simulated before they join the transaction queue, so bad ones never delay a good one, and identical requests in
flight share one answer. A migration or recovery that lapsed unexecuted no longer counts as pending, so a new start is
relayed; the keeper judges that by the latest block's time, so right at the lapse ask again after the next block.

A freeze signature stays valid until the vault's next unfreeze or its deadline. It can therefore be signed ahead of
time with a far deadline and kept ready: pulling the brake is then one request, without unlocking the offline key.
Anyone who obtains it can freeze the vault, which only removes power; unfreezing needs both keys and invalidates it.

## Security

- **The key.** Use a fresh key with a little ETH, never an owner's key. Stolen, it can spend that ETH and send
  refills, which anyone may send anyway.
- **Silence is the risk.** A keeper that is down, partitioned or compromised stops refills and alerts; it cannot
  move funds beyond what a refill moves, unfreeze, cancel a migration or change a vault. Point an external uptime
  monitor at `/health` (200 while passes complete and the webhooks take alerts, 503 otherwise), and for important
  vaults run a second, watch-only keeper elsewhere.
- **The HTTP endpoint** listens on loopback by default. It relays only for the vaults in the config, simulates
  first and skips repeats, so abuse costs the keeper RPC calls rather than gas. If you expose it, put it behind TLS,
  and behind a reverse proxy set `trustProxy` so that clients are told apart.
- **One process per state file.** `run`, `once` and the relay commands take a lock beside the state file, so two
  keepers never alert twice or race for the key's nonces. While `npm start` runs, relay through its HTTP endpoint.
- **Stuck transactions.** A transaction not mined in two minutes is re-sent at 1.5x the fees, up to three times,
  keeping the gas limit set when it was first sent (the estimate plus 20%). If it is still not mined, the next
  transaction takes over its nonce at higher fees, unless it was a brake, which is re-sent first: a refill can never
  push a freeze out. Fees are EIP-1559 (Ethereum and the main L2s); a brake starts at twice the estimate.

## Limits

- One chain per process.
- Pockets cannot be listed on chain: name them in the config, or set `fromBlock` on the first run to learn them.
- The keeper never freezes anything on its own. Alerts call a human, and a pre-signed brake makes the human fast.
- Research prototype, not audited.

## Tests

```sh
npm test   # needs anvil and `forge build` in contracts/
```

The chain tests run the keeper against the real contracts on anvil: Safe v1.4.1, both modules, and a PQOwner whose
SLH-DSA signatures come from the SDK. They cover refills and their thresholds, relayed freezes, escape-hatch
starts and recoveries to the backup key (including corrupted, replayed and wrong-key signatures), reminders, restarts and interrupted first scans, vaults added
later, repeated freezes, a lagging RPC and a reorganization, vault shortfalls, a token that reverts, owner, module
and fallback-handler changes, ECDSA owners who can meet the threshold alone and PQGuard's installation and removal, a transaction that is not mined (re-sent at higher fees), webhook ordering and rate
limits, and the HTTP endpoint. The ABIs in `src/abi.ts` are checked against the compiled contracts.

`test/daemon.test.ts` runs the keeper as an operator does: `node src/cli.ts run` in its own process, against a
chain that mines a block a second, alerting a webhook. It checks refills at window resets, a freeze and an
escape-hatch start relayed over HTTP, an RPC outage (alerted after three failed passes, then the recovery), a
`kill -9` with changes made while the keeper is down (reported once after the restart, the stale lock taken over),
and a clean exit on SIGTERM. `KEEPER_E2E_VERBOSE=1 node --test test/daemon.test.ts` prints what the webhook and the
console received.
