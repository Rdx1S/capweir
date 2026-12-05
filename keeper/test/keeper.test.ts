import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { after, before, describe, test } from 'node:test';
import { type Address, type Hex, parseEther } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { type Alert, MemoryNotifier } from '../src/alerts.ts';
import { Keeper } from '../src/keeper.ts';
import { startHttpServer } from '../src/server.ts';
import { statusReport } from '../src/status.ts';
import { type Chain, deploy, skipChain, startAnvil } from './helpers.ts';

const CAP = parseEther('100');
const HOUR = 3600;
const kinds = (alerts: Alert[]) => alerts.map((a) => a.kind);
const randomAddress = () => privateKeyToAccount(generatePrivateKey()).address;

describe('keeper on a local chain', { skip: skipChain }, () => {
  let anvil: { rpcUrl: string; stop: () => void } | undefined;
  let chain: Chain;

  before(async () => {
    anvil = await startAnvil();
    chain = await deploy(anvil.rpcUrl);
  });
  after(() => anvil?.stop());

  /** A fresh vault holding `fund` tokens, one pocket for an agent, and a keeper with its own gas account. */
  async function setup(
    opts: { fund?: bigint; extra?: Record<string, unknown>; receiptTimeoutMs?: number; backup?: boolean } = {},
  ) {
    const safe = await chain.createVault({ backup: opts.backup });
    await chain.mint(safe, opts.fund ?? parseEther('1000'));
    const agent = await chain.account();
    const id = await chain.setPocket(safe, 'research-agent', agent.address, CAP, HOUR);
    const payer = await chain.account();
    const notifier = new MemoryNotifier();
    const config = chain.config(safe, opts.extra);
    const start = () =>
      Keeper.create(config, { notifier, privateKey: payer.key, pollingInterval: 50, receiptTimeoutMs: opts.receiptTimeoutMs });
    const keeper = await start();
    return { safe, agent, id, payer, notifier, keeper, config, start };
  }

  /** Relays a PQ freeze of `safe` from an account of our own, as any relayer could. */
  async function freezeDirectly(safe: Address): Promise<void> {
    const deadline = (await chain.now()) + 86_400n;
    const relayer = await chain.account();
    const signature = await chain.freezeSignature(safe, deadline);
    await chain.sendAs(relayer.key, chain.pocketModule, chain.pocketCall('freezeBySig', [safe, chain.pqOwner, deadline, signature]));
  }

  test('tops a pocket up to its cap, once per window, and skips refills below minRefill', async () => {
    const { keeper, agent, notifier, payer } = await setup();
    let report = await keeper.tick();
    assert.deepEqual(report.refills.map((r) => r.amount), [CAP]);
    assert.equal(await chain.balance(agent.address), CAP);
    assert.deepEqual(kinds(notifier.take()), ['watching', 'ecdsa-quorum']);

    // A full pocket needs nothing; the keeper's own refill comes back as an event, reported once.
    const sent = await chain.transactionCount(payer.address);
    report = await keeper.tick();
    assert.equal(report.refills.length, 0);
    const refilled = notifier.take();
    assert.deepEqual(kinds(refilled), ['Refilled']);
    assert.match(refilled[0].message, /treasury: pocket research-agent topped up with 100 E20M/);

    // The agent spends 10: this window's allowance is used up, and in the next one 10 is below the 25% default.
    await chain.spend(agent.key, parseEther('10'));
    assert.equal((await keeper.tick()).refills.length, 0);
    await chain.advance(HOUR + 1);
    assert.equal((await keeper.tick()).refills.length, 0);
    assert.equal(await chain.transactionCount(payer.address), sent);

    // At 40 spent a refill is worth a transaction, and it opens a new window.
    await chain.spend(agent.key, parseEther('30'));
    report = await keeper.tick();
    assert.deepEqual(report.refills.map((r) => r.amount), [parseEther('40')]);
    assert.equal(await chain.balance(agent.address), CAP);
    assert.deepEqual(notifier.take(), []);
  });

  test('relays a post-quantum freeze once, reports it and stops refilling', async () => {
    const { keeper, notifier, payer, safe, agent } = await setup();
    await keeper.tick();
    notifier.take();
    const deadline = (await chain.now()) + 86_400n;
    const signature = await chain.freezeSignature(safe, deadline);
    const freeze = (sig: Hex) => keeper.relayFreeze({ safe, guardian: chain.pqOwner, deadline, signature: sig });
    const sent = await chain.transactionCount(payer.address);

    // A corrupted signature fails the simulation and costs nothing; so does an unwatched Safe.
    const corrupted = `${signature.slice(0, -2)}${signature.endsWith('00') ? '01' : '00'}` as Hex;
    assert.deepEqual(await freeze(corrupted), { status: 'rejected', reason: 'InvalidSignature()' });
    assert.deepEqual(
      await keeper.relayFreeze({ safe: randomAddress(), guardian: chain.pqOwner, deadline, signature }),
      { status: 'rejected', reason: 'this keeper does not watch that Safe' },
    );
    assert.equal(await chain.transactionCount(payer.address), sent);

    assert.equal((await freeze(signature)).status, 'sent');
    // A replay would only repeat the freeze and burn gas: the keeper does not send it.
    assert.deepEqual(await freeze(signature), { status: 'already-frozen' });
    assert.equal(await chain.transactionCount(payer.address), sent + 1);

    await chain.spend(agent.key, parseEther('50'));
    await chain.advance(HOUR + 1); // a refill would be due now, but the vault is frozen
    const report = await keeper.tick();
    assert.equal(report.refills.length, 0);
    const alerts = notifier.take();
    assert.deepEqual(kinds(alerts), ['Refilled', 'SafeFrozen']);
    assert.equal(alerts[1].severity, 'warn');
    assert.match(alerts[1].message, /every pocket frozen by the post-quantum key \(PQOwner 0x/);

    // Unfreezing bumps the freeze nonce, so the old signature is dead.
    await chain.execSafe(safe, chain.pocketModule, chain.pocketCall('unfreeze', []));
    assert.deepEqual(await freeze(signature), { status: 'rejected', reason: 'InvalidSignature()' });
    const after = await keeper.tick();
    assert.deepEqual(kinds(notifier.take()), ['SafeUnfrozen']);
    assert.deepEqual(after.refills.map((r) => r.amount), [parseEther('50')]);
  });

  test('relays an escape-hatch start, raises it as critical, reminds and reports the cancel', async () => {
    const { keeper, notifier, safe } = await setup();
    await keeper.tick();
    notifier.take();
    const deadline = (await chain.now()) + 3600n;
    const signature = await chain.initiateSignature(safe, deadline);
    assert.equal((await keeper.relayInitiate({ safe, deadline, signature })).status, 'sent');
    assert.equal((await keeper.relayInitiate({ safe, deadline, signature })).status, 'already-pending');

    await keeper.tick();
    let alerts = notifier.take().filter((a) => a.kind !== 'Refilled');
    assert.deepEqual(kinds(alerts), ['Initiated']); // not reported a second time by the state check
    assert.equal(alerts[0].severity, 'critical');
    assert.match(alerts[0].message, /ESCAPE HATCH STARTED\. From .* \(in (1d|23h 59m)\) anyone can remove every owner/);

    // 13 hours later the 12-hour reminder is due, once.
    await chain.advance(13 * HOUR);
    await keeper.tick();
    alerts = notifier.take();
    assert.deepEqual(kinds(alerts), ['migration-reminder']);
    assert.match(alerts[0].message, /(11h|10h 59m) left before anyone can execute the pending escape-hatch migration/);
    await keeper.tick();
    assert.deepEqual(notifier.take(), []);

    await chain.execSafe(safe, chain.escapeHatch, chain.hatchCall('cancel'));
    await keeper.tick();
    assert.deepEqual(kinds(notifier.take()), ['Cancelled']);
  });

  test('relays a recovery to the backup key, raises it as critical, reminds, and reports the cancel and the swap', async () => {
    const { keeper, notifier, safe } = await setup({ backup: true });
    await keeper.tick();
    const first = notifier.take();
    assert.match(first.find((a) => a.kind === 'watching')?.message ?? '', /, backup key 0x[0-9a-fA-F]{4}…[0-9a-fA-F]{4}, /);
    assert.match(await statusReport(keeper, await keeper.status()), /backup key {4}0x[0-9a-fA-F]{40} · nonce \d+/);

    const deadline = (await chain.now()) + 3600n;
    const signature = await chain.recoverSignature(safe, deadline);
    // The PQOwner's own key cannot start a recovery, and the backup's signature is not an escape-hatch start.
    const primary = await chain.initiateSignature(safe, deadline);
    assert.deepEqual(await keeper.relayRecover({ safe, deadline, signature: primary }), { status: 'rejected', reason: 'InvalidSignature()' });
    assert.deepEqual(await keeper.relayInitiate({ safe, deadline, signature }), { status: 'rejected', reason: 'InvalidSignature()' });
    assert.equal((await keeper.relayRecover({ safe, deadline, signature })).status, 'sent');
    assert.equal((await keeper.relayRecover({ safe, deadline, signature })).status, 'already-pending');

    await keeper.tick();
    let alerts = notifier.take().filter((a) => a.kind !== 'Refilled');
    assert.deepEqual(kinds(alerts), ['RecoveryInitiated']); // not reported a second time by the state check
    assert.equal(alerts[0].severity, 'critical');
    assert.match(alerts[0].message, /RECOVERY STARTED\. From .* \(in (1d|23h 59m)\) anyone can make the backup key 0x.* the PQOwner/);
    assert.match(await statusReport(keeper, await keeper.status()), /RECOVERY PENDING: anyone can make it the PQOwner from /);

    // 13 hours later the 12-hour reminder is due, once.
    await chain.advance(13 * HOUR);
    await keeper.tick();
    alerts = notifier.take();
    assert.deepEqual(kinds(alerts), ['recovery-reminder']);
    assert.match(alerts[0].message, /(11h|10h 59m) left before anyone can execute the pending recovery to the backup key/);
    await keeper.tick();
    assert.deepEqual(notifier.take(), []);

    // The owner cancels it with the Safe; the backup starts again, and this time nobody stops it.
    await chain.execSafe(safe, chain.escapeHatch, chain.hatchCall('cancelRecovery'));
    await keeper.tick();
    assert.deepEqual(kinds(notifier.take()), ['RecoveryCancelled']);
    const again = (await chain.now()) + 3600n;
    assert.equal((await keeper.relayRecover({ safe, deadline: again, signature: await chain.recoverSignature(safe, again) })).status, 'sent');
    await chain.advance(86_400);
    const anyone = await chain.account();
    await chain.sendAs(anyone.key, chain.escapeHatch, chain.hatchCall('executeRecovery', [safe]));
    await keeper.tick();
    alerts = notifier.take().filter((a) => a.kind !== 'Refilled');
    // The second start and its execution came between two passes: both are reported, then the owner swap.
    assert.deepEqual(kinds(alerts), ['RecoveryInitiated', 'RecoveryExecuted', 'RemovedOwner', 'AddedOwner']);
    assert.match(alerts[0].message, /RECOVERY STARTED\. From .* \(already\) anyone can make/);
    const swap = alerts[1];
    assert.equal(swap.severity, 'critical');
    assert.match(swap.message, /recovery executed: the backup key 0x.* replaced the PQOwner 0x.*\. Name a new backup/);
    const status = await keeper.status();
    const lower = (addresses: readonly Address[]) => addresses.map((a) => a.toLowerCase());
    assert.equal(status.safes[0].hatch.pqOwner.toLowerCase(), chain.backupOwner.toLowerCase());
    assert.equal(status.safes[0].hatch.backup, '0x0000000000000000000000000000000000000000');
    assert.ok(lower(status.safes[0].owners).includes(chain.backupOwner.toLowerCase()));
    assert.ok(!lower(status.safes[0].owners).includes(chain.pqOwner.toLowerCase()));
    await keeper.tick();
    assert.deepEqual(notifier.take().filter((a) => a.kind !== 'Refilled'), [], 'the state check agrees with the events');
  });

  test('a migration and a recovery not executed in time are reported as lapsed, once, and never as pending again', async () => {
    const { keeper, notifier, safe, config } = await setup({ backup: true });
    await keeper.tick();
    notifier.take();
    const deadline = (await chain.now()) + 3600n;
    assert.equal((await keeper.relayRecover({ safe, deadline, signature: await chain.recoverSignature(safe, deadline) })).status, 'sent');
    assert.equal((await keeper.relayInitiate({ safe, deadline, signature: await chain.initiateSignature(safe, deadline) })).status, 'sent');
    await keeper.tick();
    assert.deepEqual(kinds(notifier.take().filter((a) => a.kind !== 'Refilled')), ['RecoveryInitiated', 'Initiated']);

    // Nobody executes either: a day to readiness, a day to run, then they lapse.
    await chain.advance(2 * 86_400 + 60);
    await keeper.tick();
    const lapsed = notifier.take().filter((a) => a.kind !== 'Refilled');
    assert.deepEqual(kinds(lapsed).sort(), ['migration-lapsed', 'recovery-lapsed']);
    for (const alert of lapsed) {
      assert.equal(alert.severity, 'info');
      assert.match(alert.message, /was not executed by .* and has lapsed: nobody can execute it any more/);
    }
    await keeper.tick();
    assert.deepEqual(notifier.take().filter((a) => a.kind !== 'Refilled'), []);
    const status = await statusReport(keeper, await keeper.status());
    assert.match(status, /MIGRATION LAPSED at /);
    assert.match(status, /RECOVERY LAPSED at /);


    // A keeper that looks for the first time reports them as lapsed, not as pending.
    const fresh = new MemoryNotifier();
    const other = await Keeper.create({ ...config, stateFile: `${config.stateFile}.fresh` }, { notifier: fresh, pollingInterval: 50 });
    await other.tick();
    const first = kinds(fresh.take());
    assert.ok(first.includes('migration-lapsed') && first.includes('recovery-lapsed'), first.join(', '));
    assert.ok(!first.includes('migration-pending') && !first.includes('recovery-pending'), first.join(', '));

    // Lapsed starts count as none, as on chain: the keeper relays new ones.
    const again = (await chain.now()) + 3600n;
    assert.equal((await keeper.relayRecover({ safe, deadline: again, signature: await chain.recoverSignature(safe, again) })).status, 'sent');
    assert.equal((await keeper.relayInitiate({ safe, deadline: again, signature: await chain.initiateSignature(safe, again) })).status, 'sent');
    await keeper.tick();
    assert.deepEqual(kinds(notifier.take().filter((a) => a.kind !== 'Refilled')), ['RecoveryInitiated', 'Initiated']);
  });

  test('a first look reports a pending recovery; a restarted keeper reports a backup change it missed', async () => {
    const safe = await chain.createVault({ backup: true });
    const deadline = (await chain.now()) + 3600n;
    const relayer = await chain.account();
    await chain.sendAs(relayer.key, chain.escapeHatch, chain.hatchCall('initiateRecovery', [safe, deadline, await chain.recoverSignature(safe, deadline)]));
    const config = chain.config(safe, { safes: [{ address: safe, label: 'treasury' }] });
    const notifier = new MemoryNotifier();
    const start = () => Keeper.create(config, { notifier, pollingInterval: 50 });
    await (await start()).tick();
    const first = notifier.take();
    assert.deepEqual(kinds(first), ['recovery-pending', 'watching', 'ecdsa-quorum']);
    assert.equal(first[0].severity, 'critical');

    // While no keeper runs, the owner names no backup any more (which also clears the pending recovery). The
    // restarted keeper reports both from the events, and its state check adds nothing.
    await chain.execSafe(safe, chain.escapeHatch, chain.hatchCall('setBackup', ['0x0000000000000000000000000000000000000000']));
    const keeper = await start();
    await keeper.tick();
    assert.deepEqual(kinds(notifier.take()), ['RecoveryCancelled', 'BackupSet']);
    await keeper.tick();
    assert.deepEqual(notifier.take(), []);
  });

  test('a first run reports the current state and learns pockets; a restarted keeper reports what it missed, once', async () => {
    const safe = await chain.createVault();
    await chain.mint(safe, parseEther('1000'));
    const fromBlock = Number(await chain.client.getBlockNumber());
    const agent = await chain.account();
    const id = await chain.setPocket(safe, 'trading-agent', agent.address, CAP, HOUR);
    // Before any keeper runs, the agent quarantines itself and someone starts the escape hatch.
    await chain.sendAs(agent.key, chain.pocketModule, chain.pocketCall('freezePocket', [safe, id]));
    const deadline = (await chain.now()) + 3600n;
    const relayer = await chain.account();
    const initiation = chain.hatchCall('initiate', [safe, deadline, await chain.initiateSignature(safe, deadline)]);
    await chain.sendAs(relayer.key, chain.escapeHatch, initiation);

    // The config lists no pockets: the keeper learns this one from its PocketSet event.
    const config = chain.config(safe, { safes: [{ address: safe, label: 'treasury' }], fromBlock });
    const notifier = new MemoryNotifier();
    const payer = await chain.account();
    const start = () => Keeper.create(config, { notifier, privateKey: payer.key, pollingInterval: 50 });
    let keeper = await start();
    let report = await keeper.tick();
    assert.equal(report.refills.length, 0);
    const first = notifier.take();
    assert.deepEqual(kinds(first), ['migration-pending', 'pocket-frozen', 'watching', 'ecdsa-quorum']); // history itself is not replayed
    assert.equal(first[0].severity, 'critical');
    const status = await keeper.status();
    assert.deepEqual(status.safes[0].pockets.map((p) => [p.id, p.configured, p.frozen]), [[id, false, true]]);

    // While no keeper runs, the owner unfreezes the pocket. The next keeper reports it and refills.
    await chain.execSafe(safe, chain.pocketModule, chain.pocketCall('unfreezePocket', [id]));
    keeper = await start();
    report = await keeper.tick();
    assert.deepEqual(kinds(notifier.take()), ['PocketUnfrozen']);
    assert.deepEqual(report.refills.map((r) => r.amount), [CAP]);
    await keeper.tick();
    assert.deepEqual(kinds(notifier.take()), ['Refilled']);
  });

  test('reports a vault that cannot fund its pocket and a failing refill once, then their recovery', async () => {
    const { keeper, notifier, safe } = await setup({ fund: parseEther('50') });
    let report = await keeper.tick();
    assert.equal(report.refills.length, 0);
    let alerts = notifier.take();
    assert.deepEqual(kinds(alerts), ['watching', 'ecdsa-quorum', 'vault-low', 'refill-failing']);
    assert.match(alerts[2].message, /the vault holds 50 E20M, less than one window of its pockets' caps \(100 E20M\)/);
    assert.match(alerts[3].message, /refilling pocket research-agent fails: TransferFailed\(\)\. Does the vault still hold enough E20M\?/);

    await keeper.tick();
    assert.deepEqual(notifier.take(), []);

    await chain.mint(safe, parseEther('200'));
    report = await keeper.tick();
    assert.equal(report.refills.length, 1);
    alerts = notifier.take();
    assert.deepEqual(kinds(alerts), ['resolved', 'resolved']);
    assert.ok(alerts.every((a) => a.severity === 'info'));
  });

  test('warns while ECDSA owners can meet the threshold alone, until PQGuard makes the PQ signature mandatory', async () => {
    const { keeper, notifier, safe } = await setup();
    await keeper.tick();
    const [warning] = notifier.take().filter((a) => a.kind === 'ecdsa-quorum');
    assert.equal(warning.severity, 'warn');
    assert.match(
      warning.message,
      /1 owner other than the PQOwner can meet the threshold of 1 without the post-quantum key \(PQGuard is not installed\)/,
    );

    // The owner installs PQGuard: the keeper knows it, and the warning clears.
    await chain.execSafe(safe, safe, chain.safeCall('setGuard', [chain.pqGuard]));
    await keeper.tick();
    let alerts = notifier.take().filter((a) => a.kind !== 'Refilled');
    assert.deepEqual(kinds(alerts), ['ChangedGuard', 'resolved']);
    assert.equal(alerts[0].severity, 'warn');
    assert.match(alerts[0].message, /PQGuard installed: every Safe transaction now needs the post-quantum signature/);
    assert.match(await statusReport(keeper, await keeper.status()), /guard {9}0x[0-9a-fA-F]{40} \(PQGuard\)/);

    // The ECDSA key alone can no longer transact, so removing the guard takes the post-quantum key.
    await assert.rejects(chain.execSafe(safe, safe, chain.safeCall('setGuard', ['0x0000000000000000000000000000000000000000'])));
    await chain.execSafe(safe, safe, chain.safeCall('setGuard', ['0x0000000000000000000000000000000000000000']), { asPq: true });
    await keeper.tick();
    alerts = notifier.take().filter((a) => a.kind !== 'Refilled');
    assert.deepEqual(kinds(alerts), ['ChangedGuard', 'ecdsa-quorum']);
    assert.equal(alerts[0].severity, 'critical');
    assert.match(alerts[0].message, /transaction guard removed \(it was PQGuard\)/);
  });

  test('keeps warning while a fallback handler signs around PQGuard, and checks pqGuard at startup', async () => {
    const { keeper, notifier, safe } = await setup();
    // A handler set before the guard: Safe's handlers sign for the vault (ERC-1271) with any threshold of owners.
    await chain.execSafe(safe, safe, chain.safeCall('setFallbackHandler', [chain.token]));
    await chain.execSafe(safe, safe, chain.safeCall('setGuard', [chain.pqGuard]));
    await keeper.tick();
    const first = notifier.take();
    assert.deepEqual(kinds(first), ['fallback-handler', 'watching', 'ecdsa-quorum']);
    assert.match(first[1].message, /PQGuard on/);
    assert.match(first[2].message, /the fallback handler 0x[0-9a-fA-F]{4}…[0-9a-fA-F]{4} signs for the vault/);

    // With the guard on, removing the handler takes the post-quantum key; then the warning clears.
    await chain.execSafe(safe, safe, chain.safeCall('setFallbackHandler', ['0x0000000000000000000000000000000000000000']), {
      asPq: true,
    });
    await keeper.tick();
    assert.deepEqual(kinds(notifier.take().filter((a) => a.kind !== 'Refilled')), ['ChangedFallbackHandler', 'resolved']);

    // A pqGuard that reads another escape hatch would let everything through: the keeper refuses to start.
    await assert.rejects(
      Keeper.create(chain.config(safe, { escapeHatch: chain.pocketModule }), { notifier: new MemoryNotifier() }),
      /config\.pqGuard: 0x[0-9a-fA-F]{40} is not a PQGuard for the escape hatch/,
    );
  });

  test('reports module and owner changes, and an escape hatch that can no longer run', async () => {
    const { keeper, notifier, safe } = await setup();
    await keeper.tick();
    notifier.take();

    const previous = await chain.previousModule(safe, chain.escapeHatch);
    await chain.execSafe(safe, safe, chain.safeCall('disableModule', [previous, chain.escapeHatch]));
    await keeper.tick();
    let alerts = notifier.take().filter((a) => a.kind !== 'Refilled');
    assert.deepEqual(kinds(alerts), ['DisabledModule', 'hatch-unarmed']);
    assert.equal(alerts[1].severity, 'critical');
    assert.match(alerts[1].message, /the escape hatch cannot run: EscapeHatchModule is not enabled on the Safe/);

    const newOwner = randomAddress();
    await chain.execSafe(safe, safe, chain.safeCall('enableModule', [chain.escapeHatch]));
    await chain.execSafe(safe, safe, chain.safeCall('addOwnerWithThreshold', [newOwner, 1n]));
    await keeper.tick();
    alerts = notifier.take();
    assert.deepEqual(kinds(alerts), ['EnabledModule', 'AddedOwner', 'resolved']);
    assert.deepEqual(alerts.map((a) => a.severity), ['warn', 'critical', 'info']);
    assert.match(alerts[1].message, new RegExp(`treasury: owner ${newOwner.slice(0, 6)}…${newOwner.slice(-4)} added\\.`));
  });

  test('repeated freezes are reported once, and a nonce bump that kills brake signatures is reported', async () => {
    const { keeper, notifier, safe, agent, id } = await setup();
    await keeper.tick();
    notifier.take();
    // The agent may freeze its own pocket again and again; a guardian's signature can be replayed until unfreeze.
    for (let i = 0; i < 3; i++) await chain.sendAs(agent.key, chain.pocketModule, chain.pocketCall('freezePocket', [safe, id]));
    await freezeDirectly(safe);
    await freezeDirectly(safe);
    await keeper.tick();
    assert.deepEqual(kinds(notifier.take().filter((a) => a.kind !== 'Refilled')), ['PocketFrozen', 'SafeFrozen']);

    await chain.execSafe(safe, chain.pocketModule, chain.pocketCall('unfreeze', []));
    await chain.execSafe(safe, chain.pocketModule, chain.pocketCall('unfreeze', []));
    await keeper.tick();
    const alerts = notifier.take();
    assert.deepEqual(kinds(alerts), ['SafeUnfrozen', 'SafeUnfrozen']);
    assert.match(alerts[0].message, /pockets unfrozen by a Safe transaction/);
    assert.match(alerts[1].message, /freeze nonce was bumped .* pre-signed brakes included, no longer work/);
  });

  test('a lagging RPC skips the pass instead of reporting false changes; a reorganization is reported', async () => {
    const { keeper, notifier, safe } = await setup();
    await keeper.tick();
    notifier.take();
    const snapshot = await chain.test.snapshot();
    await freezeDirectly(safe);
    await keeper.tick();
    assert.deepEqual(kinds(notifier.take().filter((a) => a.kind !== 'Refilled')), ['SafeFrozen']);

    // The chain goes back to before the freeze, as a lagging node's view would.
    await chain.test.revert({ id: snapshot });
    const lagging = await keeper.tick();
    assert.equal(lagging.skipped, true);
    assert.deepEqual(notifier.take(), []);

    // Once the chain is past the keeper's cursor without the freeze, the state shows it is gone.
    await chain.test.mine({ blocks: 5 });
    await keeper.tick();
    assert.deepEqual(kinds(notifier.take()), ['safe-unfrozen']);
  });

  test('an interrupted first scan resumes silently: history is not replayed as live alerts', async () => {
    const safe = await chain.createVault();
    await chain.mint(safe, parseEther('1000'));
    const before = await chain.client.getBlockNumber();
    const agent = await chain.account();
    const id = await chain.setPocket(safe, 'trading-agent', agent.address, CAP, HOUR);
    await chain.sendAs(agent.key, chain.pocketModule, chain.pocketCall('freezePocket', [safe, id]));
    const deadline = (await chain.now()) + 3600n;
    const relayer = await chain.account();
    const initiation = chain.hatchCall('initiate', [safe, deadline, await chain.initiateSignature(safe, deadline)]);
    await chain.sendAs(relayer.key, chain.escapeHatch, initiation);

    // A first run that stopped after scanning up to `before`: a cursor, and the vault not read yet.
    const config = chain.config(safe, { safes: [{ address: safe, label: 'treasury' }], fromBlock: 0 });
    writeFileSync(
      config.stateFile,
      JSON.stringify({ version: 1, chainId: 31337, safes: { [safe]: { cursor: before.toString(), discovered: [] } }, conditions: {} }),
    );
    const notifier = new MemoryNotifier();
    const keeper = await Keeper.create(config, { notifier, pollingInterval: 50 });
    await keeper.tick();
    assert.deepEqual(kinds(notifier.take()), ['migration-pending', 'pocket-frozen', 'watching', 'ecdsa-quorum']);
    assert.deepEqual((await keeper.status()).safes[0].pockets.map((p) => p.id), [id]);
  });

  test('a vault added to a running keeper is read silently first: no duplicate alerts, others unaffected', async () => {
    const { keeper, notifier, config } = await setup();
    await keeper.tick();
    notifier.take();

    const second = await chain.createVault();
    const before = await chain.client.getBlockNumber();
    await freezeDirectly(second);
    const both = { ...config, safes: [...config.safes, { address: second, label: 'second', pockets: [], fromBlock: before }] };
    const payer = await chain.account();
    const restarted = await Keeper.create(both, { notifier, privateKey: payer.key, pollingInterval: 50 });
    await restarted.tick();
    const alerts = notifier.take().filter((a) => a.kind !== 'Refilled');
    assert.deepEqual(kinds(alerts), ['safe-frozen', 'watching', 'ecdsa-quorum']);
    assert.ok(alerts.every((a) => a.safe === second));
  });

  test('a pocket whose token reverts is set aside; the rest of the vault is refilled', async () => {
    const { keeper, notifier, safe, agent } = await setup();
    // A PQOwner has code but no balanceOf: any read of it as a token reverts, as a paused token would.
    const broken = await chain.account();
    await chain.execSafe(safe, chain.pocketModule, chain.pocketCall('setPocket', [`0x${'bb'.repeat(32)}`, broken.address, chain.pqOwner, CAP, HOUR]));
    const config = { ...keeper.config, safes: [{ ...keeper.config.safes[0], pockets: [...keeper.config.safes[0].pockets, { id: `0x${'bb'.repeat(32)}` as Hex, label: 'broken' }] }] };
    const withBroken = await Keeper.create(config, { notifier, privateKey: (await chain.account()).key, pollingInterval: 50 });
    const report = await withBroken.tick();
    assert.deepEqual(report.refills.map((r) => r.amount), [CAP]);
    assert.equal(await chain.balance(agent.address), CAP);
    const alerts = notifier.take();
    assert.ok(kinds(alerts).includes('pocket-unreadable'));
    assert.match(alerts.find((a) => a.kind === 'pocket-unreadable')?.message ?? '', /pocket broken cannot be read/);
  });

  test('conditions about pockets no longer watched are resolved', async () => {
    const { notifier, safe, config } = await setup();
    const ghost = { ...config, safes: [{ ...config.safes[0], pockets: [...config.safes[0].pockets, { id: `0x${'ee'.repeat(32)}` as Hex, label: 'ghost' }] }] };
    const payer = await chain.account();
    await (await Keeper.create(ghost, { notifier, privateKey: payer.key, pollingInterval: 50 })).tick();
    assert.ok(kinds(notifier.take()).includes('pocket-missing'));

    await (await Keeper.create(config, { notifier, privateKey: payer.key, pollingInterval: 50 })).tick();
    const alerts = notifier.take().filter((a) => a.kind !== 'Refilled');
    assert.deepEqual(kinds(alerts), ['resolved']);
    assert.match(alerts[0].message, new RegExp(`treasury: no longer applies: .*pocket ghost`));
    assert.ok(safe);
  });

  test('a fallback handler change is critical, and changes the events missed are caught from the state', async () => {
    const { keeper, notifier, safe, config, start } = await setup();
    await keeper.tick();
    notifier.take();
    const handler = (await chain.account()).address;
    await chain.execSafe(safe, safe, chain.safeCall('setFallbackHandler', [handler]));
    await keeper.tick();
    let alerts = notifier.take().filter((a) => a.kind !== 'Refilled');
    assert.deepEqual(kinds(alerts), ['ChangedFallbackHandler']);
    assert.equal(alerts[0].severity, 'critical');

    // Pretend the keeper missed an AddedOwner event: its remembered owners lack one.
    const state = JSON.parse(readFileSync(config.stateFile, 'utf8'));
    state.safes[safe].observed.owners = state.safes[safe].observed.owners.slice(1);
    writeFileSync(config.stateFile, JSON.stringify(state));
    await (await start()).tick();
    alerts = notifier.take();
    assert.deepEqual(kinds(alerts), ['owners-changed']);
    assert.equal(alerts[0].severity, 'critical');
  });

  test('a transaction that is not mined is re-sent at higher fees, and a repeated request shares its answer', async () => {
    const { keeper, safe, payer } = await setup({ receiptTimeoutMs: 1000 });
    await keeper.tick();
    const deadline = (await chain.now()) + 86_400n;
    const request = { safe, guardian: chain.pqOwner, deadline, signature: await chain.freezeSignature(safe, deadline) };
    const nonce = await chain.transactionCount(payer.address);
    // An urgent send starts at twice the fee estimate; a re-send pays 1.5x that.
    const resent = ((await chain.client.estimateFeesPerGas()).maxFeePerGas * 2n * 3n) / 2n;
    const pooledFee = async () => {
      // anvil returns the pool unformatted: fees as hex strings
      const pool = (await chain.test.getTxpoolContent()).pending[payer.address] ?? {};
      return BigInt((Object.values(pool)[0] as { maxFeePerGas?: string | bigint } | undefined)?.maxFeePerGas ?? 0);
    };
    await chain.test.setAutomine(false);
    try {
      const first = keeper.relayFreeze(request);
      const second = keeper.relayFreeze(request);
      // Nothing is mined until the keeper has replaced its first send with a dearer one.
      for (let waited = 0; (await pooledFee()) < resent; waited += 50) {
        assert.ok(waited < 10_000, 'the keeper re-sends a transaction that is not mined');
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
      await chain.test.mine({ blocks: 1 });
      const [a, b] = await Promise.all([first, second]);
      assert.equal(a.status, 'sent', JSON.stringify(a, (_, v) => (typeof v === 'bigint' ? v.toString() : v)));
      assert.deepEqual(a, b);
      assert.equal(await chain.transactionCount(payer.address), nonce + 1); // one freeze, not two
      const mined = await chain.client.getTransaction({ hash: (a as { tx: Hex }).tx });
      assert.ok((mined.maxFeePerGas ?? 0n) >= resent, 'the dearer send is the one mined');
    } finally {
      await chain.test.setAutomine(true);
    }
  });

  test('serves /health and relays over HTTP, with input checks and a rate limit', async () => {
    const { keeper, safe } = await setup({ extra: { http: { listen: '127.0.0.1:0', requestsPerMinute: 6 } } });
    assert.ok(keeper.config.http);
    const server = await startHttpServer(keeper, keeper.config.http, () => {});
    try {
      const post = (path: string, body: string, type = 'application/json') =>
        fetch(`${server.url}${path}`, { method: 'POST', headers: { 'content-type': type }, body });
      assert.equal((await fetch(`${server.url}/health`)).status, 503); // no tick yet
      await keeper.tick();
      const health = await fetch(`${server.url}/health`);
      assert.equal(health.status, 200);
      assert.equal((await health.json()).keeper, keeper.address);

      assert.equal((await post('/relay/freeze', '{}', 'text/plain')).status, 415);
      assert.equal((await post('/relay/freeze', '{not json')).status, 400);
      const missing = await post('/relay/freeze', JSON.stringify({ safe, guardian: chain.pqOwner, deadline: 1 }));
      assert.equal(missing.status, 400);
      assert.match((await missing.json()).error, /signature must be 0x-prefixed hex bytes/);

      const deadline = (await chain.now()) + 3600n;
      const signature = await chain.freezeSignature(safe, deadline);
      const body = JSON.stringify({ safe, guardian: chain.pqOwner, deadline: deadline.toString(), signature });
      const sent = await post('/relay/freeze', body);
      assert.equal(sent.status, 200);
      assert.equal((await sent.json()).status, 'sent');
      assert.deepEqual(await (await post('/relay/freeze', body)).json(), { status: 'already-frozen' });
      // /relay/initiate is exercised by the daemon test; recovery starts take the same checks.
      const unwatched = await post('/relay/recover', JSON.stringify({ safe: randomAddress(), deadline: '1', signature: '0x01' }));
      assert.equal(unwatched.status, 422);
      assert.deepEqual(await unwatched.json(), { status: 'rejected', reason: 'this keeper does not watch that Safe' });
      assert.equal((await post('/relay/freeze', body)).status, 429); // the seventh request this minute
      assert.equal((await fetch(`${server.url}/elsewhere`)).status, 404);
    } finally {
      await server.close();
    }
  });
});
