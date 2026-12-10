import assert from 'node:assert/strict';
import test from 'node:test';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { DEFAULT_POLICY as policy, inspectDesk, matchAt } from '../src/custody/docket.js';
import { recheckMinute } from '../src/service/recheck.js';
import { movementLedger } from '../src/service/ledger.js';
import { openWitness, sealWitness } from '../src/storage/witness.js';
import { fingerprint, WireFault } from '../src/wire/bytes.js';
import { credentialFor, decodeEvent, encodeEvent, parseEvent } from '../src/wire/event.js';
import { inspectRegister, packRegister } from '../src/wire/register.js';
import { linked } from '../examples/fixtures.js';
import type { Collect, Counted, Dispatch, Event, Found, Receive, RequestSlip, Sealed } from '../src/wire/event.js';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const cli = (...args: string[]) => spawnSync(process.execPath, [join(repoRoot, 'dist', 'src', 'main.js'), ...args], { encoding: 'utf8' });
const fault = (kind: string) => (error: unknown): boolean => error instanceof WireFault && error.kind === kind;

// --- Closing-minute chain fixtures -------------------------------------------------

const foundPouch: Found = {
  id: 'found-pouch', item: 'pouch', kind: 'found', minute: 10, counter: 'foyer',
  family: 'bag', color: 'gray', marks: ['铜扣', 'blue stripe', 'round tab'],
};
const sealPouch: Sealed = { id: 'seal-pouch', item: 'pouch', kind: 'sealed', minute: 12, counter: 'foyer', seal: 'seal-f' };
const shipPouch: Dispatch = {
  id: 'ship-pouch', item: 'pouch', kind: 'dispatch', minute: 12, from: 'foyer', to: 'gallery',
  seal: 'seal-f', until: 132,
};
const arrivePouch: Receive = {
  id: 'arrive-pouch', item: 'pouch', kind: 'receive', minute: 12, counter: 'gallery',
  dispatch: 'ship-pouch', seal: 'seal-f',
};
const countPouch: Counted = { id: 'count-pouch', item: 'pouch', kind: 'count', minute: 12, counter: 'gallery', seal: 'seal-f', sight: 'seen' };
const claimPouch: RequestSlip = {
  id: 'claim-pouch', item: 'pouch', kind: 'request', minute: 13, counter: 'gallery',
  family: 'bag', color: 'gray', marks: ['铜扣', 'blue stripe'],
};

/** Two machines/books: the front-desk book carries seal+dispatch, the counter book receipt+count. */
function closeChainPackets(): { desk: Buffer; counter: Buffer } {
  const desk = packRegister('foyer', 'close-desk', [
    foundPouch,
    linked(sealPouch, foundPouch),
    linked(shipPouch, linked(sealPouch, foundPouch)),
  ]);
  // The credential of the sealed record must bind its actual encoded bytes.
  const sealedLinked = linked(sealPouch, foundPouch);
  const shipLinked = linked(shipPouch, sealedLinked);
  const counter = packRegister('gallery', 'close-counter', [
    linked(arrivePouch, shipLinked),
    linked(countPouch, linked(arrivePouch, shipLinked)),
  ]);
  return { desk, counter };
}

// --- Requirement: credential wire format ------------------------------------------

test('the predecessor credential roundtrips and stays bound to the record bytes', () => {
  const chained = linked(shipPouch, linked(sealPouch, foundPouch));
  const raw = encodeEvent(chained);
  const decoded = decodeEvent(raw);
  assert.deepEqual(decoded, chained);
  assert.deepEqual(encodeEvent(decoded), raw);
  assert.equal(decoded.prev?.id, 'seal-pouch');
  assert.equal(decoded.prev?.digest, fingerprint(encodeEvent(sealedLinked())));
  assert.throws(() => parseEvent({ ...chained, prev: { id: 'seal-pouch' } }), fault('schema'));
  assert.throws(() => parseEvent({ ...chained, prev: { id: 'seal-pouch', digest: 'nope' } }), fault('value'));
  assert.throws(() => parseEvent({ ...chained, prev: { id: 'SEAL', digest: 'a'.repeat(64) } }), fault('value'));
});

function sealedLinked() {
  return linked(sealPouch, foundPouch);
}

test('records without a dependency trailer decode exactly like old equipment bytes', () => {
  const legacyShape = encodeEvent(sealPouch).subarray(0, -1); // new encoder appends the 0 flag byte
  assert.deepEqual(decodeEvent(legacyShape), sealPouch);
  assert.equal(decodeEvent(legacyShape).prev, undefined);
  const chainedRaw = encodeEvent(linked(arrivePouch, shipPouch));
  assert.ok(chainedRaw.length > encodeEvent(arrivePouch).length);
});

test('pack accepts an id-only predecessor shorthand and binds its batch-local digest', () => {
  const book = packRegister('foyer', 'shorthand', [
    sealPouch,
    { ...shipPouch, prev: 'seal-pouch' } as unknown as Event,
  ]);
  const records = inspectRegister(book).records;
  assert.equal(records[1]!.status, 'usable');
  if (records[1]!.status !== 'usable') {
    throw new Error('expected usable dispatch');
  }
  assert.deepEqual(records[1]!.event.prev, {
    id: 'seal-pouch',
    digest: fingerprint(encodeEvent(sealPouch)),
  });
  assert.throws(
    () => packRegister('foyer', 'shorthand-missing', [{ ...shipPouch, prev: 'ghost-event' } as unknown as Event[]]),
    fault('value'),
  );
  // The strict codec still rejects a string credential.
  assert.throws(() => encodeEvent({ ...shipPouch, prev: 'seal-pouch' } as unknown as Event), fault('schema'));
});

// --- Requirement: same-minute handover becomes visible via actual order -----------

test('a credential chain makes the one-minute handover and receipt effective', () => {
  const { desk, counter } = closeChainPackets();
  const review = recheckMinute([desk, counter], policy, 12);
  assert.equal(review.summary.credentialChains, 1);
  assert.equal(review.summary.conflictGroups, 0);
  assert.equal(review.summary.effectiveHandovers, 1);
  assert.equal(review.summary.effectiveArrivals, 1);
  const chain = review.chains[0]!;
  assert.equal(chain.item, 'pouch');
  assert.equal(chain.disposition, 'credential-chain');
  assert.deepEqual(chain.order, ['seal-pouch', 'ship-pouch', 'arrive-pouch', 'count-pouch']);
  assert.deepEqual(chain.events.map(event => [event.id, event.status]), [
    ['seal-pouch', 'accepted'],
    ['ship-pouch', 'accepted'],
    ['arrive-pouch', 'accepted'],
    ['count-pouch', 'accepted'],
  ]);
  assert.equal(chain.handover?.effective, true);
  assert.equal(chain.handover?.receipt?.id, 'arrive-pouch');
  assert.equal(chain.handover?.count?.sight, 'seen');

  const docket = inspectDesk([desk, counter], policy, 12);
  const caseRow = docket.cases[0]!;
  assert.equal(caseRow.phase, 'held');
  assert.equal(caseRow.counter, 'gallery');
  assert.deepEqual(caseRow.history.map(row => row.kind), ['found', 'sealed', 'dispatch', 'receive', 'count']);
  assert.deepEqual(docket.intakeIssues, []);

  const movement = movementLedger([desk, counter], policy, 'gallery', 1, 12);
  assert.equal(movement.transfers.length, 1);
  assert.equal(movement.transfers[0]!.state, 'arrived');
  assert.equal(movement.transfers[0]!.receipt?.minute, 12);
  assert.deepEqual(movement.totals, { arrived: 1, traveling: 0, overdue: 0, incoming: 1, outgoing: 0 });
});

test('swapping the two incoming books leaves the review and docket conclusions identical', () => {
  const { desk, counter } = closeChainPackets();
  const forward = recheckMinute([desk, counter], policy, 12);
  const swapped = recheckMinute([counter, desk], policy, 12);
  assert.deepEqual(swapped, forward);
  const deskForward = inspectDesk([desk, counter], policy, 12);
  const deskSwapped = inspectDesk([counter, desk], policy, 12);
  assert.deepEqual(deskSwapped, deskForward);
  assert.equal(forward.proof, swapped.proof);
});

// --- Requirement: old equipment keeps the original rule ---------------------------

test('old-style same-minute records without credentials still produce the time-conflict rule', () => {
  const otherFound: Found = { ...foundPouch, item: 'umbrella', id: 'found-umbrella', minute: 12 };
  const alternateSeal: Sealed = { ...sealPouch, id: 'alternate-seal' };
  const oldBook = packRegister('foyer', 'close-time', [foundPouch, sealPouch, alternateSeal, otherFound]);

  const review = recheckMinute([oldBook], policy, 15);
  assert.equal(review.summary.conflictGroups, 1);
  assert.equal(review.summary.credentialChains, 0);
  const group = review.chains[0]!;
  assert.equal(group.disposition, 'time-conflict');
  assert.deepEqual(group.order, ['alternate-seal', 'seal-pouch']);
  assert.deepEqual(group.events.map(event => event.id), ['alternate-seal', 'seal-pouch']);
  assert.deepEqual(review.issues.map(issue => [issue.reason, issue.event]), [
    ['time-conflict', 'seal-pouch'],
    ['time-conflict', 'alternate-seal'],
  ]);

  const docket = inspectDesk([oldBook], policy, 15);
  assert.deepEqual(docket.cases.map(row => [row.item, row.phase]), [['pouch', 'unsealed'], ['umbrella', 'unsealed']]);
  assert.equal(docket.inventory.foyer?.unsealed, 2);
});

test('a dangling or mismatched credential is reported and the group fails closed', () => {
  const badDispatch: Dispatch & { prev: { id: string; digest: string } } = {
    ...shipPouch,
    id: 'ship-bad',
    prev: { id: 'seal-pouch', digest: 'a'.repeat(64) },
  };
  const book = packRegister('foyer', 'broken-chain', [foundPouch, sealPouch, badDispatch]);
  const review = recheckMinute([book], policy, 12);
  const broken = review.issues.filter(issue => issue.reason === 'chain-broken');
  assert.equal(broken.length, 1);
  assert.equal(broken[0]!.event, 'ship-bad');
  assert.equal(review.chains[0]!.disposition, 'time-conflict');
  assert.ok(review.issues.filter(issue => issue.reason === 'time-conflict').length === 2);
  const docket = inspectDesk([book], policy, 12);
  assert.equal(docket.cases[0]!.phase, 'unsealed');
  assert.equal(docket.cases[0]!.counter, 'foyer');
});

// --- Requirement: seal destination dispute names blocked businesses ----------------

function disputePackets(): Buffer[] {
  const sealX: Sealed = { id: 'seal-x', item: 'pouch', kind: 'sealed', minute: 12, counter: 'foyer', seal: 'seal-x' };
  const sealXChain = linked(sealX, foundPouch);
  const shipA: Dispatch = { ...shipPouch, id: 'ship-a', seal: 'seal-x', to: 'gallery', until: 132 };
  const shipAChain = linked(shipA, sealXChain);
  const shipB: Dispatch = {
    ...shipPouch, id: 'ship-b', seal: 'seal-x', from: 'foyer', to: 'museum', until: 132,
  };
  const shipBChain = linked(shipB, sealXChain);
  const arriveA: Receive = { ...arrivePouch, id: 'arrive-a', dispatch: 'ship-a', seal: 'seal-x' };
  const arriveAChain = linked(arriveA, shipAChain);
  const countA: Counted = { ...countPouch, id: 'count-a', seal: 'seal-x' };
  const countAChain = linked(countA, arriveAChain);
  const arriveB: Receive = {
    ...arrivePouch, id: 'arrive-b', counter: 'museum', dispatch: 'ship-b', seal: 'seal-x',
  };
  const arriveBChain = linked(arriveB, shipBChain);
  const countB: Counted = { ...countPouch, id: 'count-b', counter: 'museum', seal: 'seal-x' };
  const countBChain = linked(countB, arriveBChain);

  const foundU: Found = { id: 'found-u', item: 'umbrella', kind: 'found', minute: 11, counter: 'foyer', family: 'umbrella', color: 'black', marks: ['hook'] };
  const sealU: Sealed = { id: 'seal-u', item: 'umbrella', kind: 'sealed', minute: 12, counter: 'foyer', seal: 'seal-u' };
  const sealUChain = linked(sealU, foundU);
  const shipU: Dispatch = { id: 'ship-u', item: 'umbrella', kind: 'dispatch', minute: 12, from: 'foyer', to: 'gallery', seal: 'seal-u', until: 132 };
  const shipUChain = linked(shipU, sealUChain);
  const arriveU: Receive = { id: 'arrive-u', item: 'umbrella', kind: 'receive', minute: 12, counter: 'gallery', dispatch: 'ship-u', seal: 'seal-u' };
  const arriveUChain = linked(arriveU, shipUChain);
  const countU: Counted = { id: 'count-u', item: 'umbrella', kind: 'count', minute: 12, counter: 'gallery', seal: 'seal-u', sight: 'seen' };
  const countUChain = linked(countU, arriveUChain);

  const pA = packRegister('foyer', 'machine-a', [foundPouch, sealXChain, shipAChain]);
  const pB = packRegister('foyer', 'machine-b', [shipBChain]);
  const pG = packRegister('gallery', 'counter-g', [arriveAChain, countAChain, arriveUChain, countUChain]);
  const pM = packRegister('museum', 'counter-m', [arriveBChain, countBChain]);
  const pD = packRegister('foyer', 'umbrella-desk', [foundU, sealUChain, shipUChain]);
  return [pA, pB, pG, pM, pD];
}

test('a same-seal destination dispute pinpoints blocked records and spares another item arrival', () => {
  const inputs = disputePackets();
  const review = recheckMinute(inputs, policy, 12);
  assert.equal(review.summary.disputedSeals, 1);
  assert.equal(review.summary.blockedBusinesses, 3);
  assert.equal(review.summary.effectiveArrivals, 2);
  assert.equal(review.summary.unaffectedArrivals, 1);

  const dispute = review.disputes[0]!;
  assert.equal(dispute.seal, 'seal-x');
  assert.deepEqual(dispute.destinations, ['gallery', 'museum']);
  assert.equal(dispute.adoptedDispatch, 'ship-a');
  assert.deepEqual(dispute.claims.map(claim => [claim.dispatch, claim.to, claim.accepted]), [
    ['ship-a', 'gallery', true],
    ['ship-b', 'museum', false],
  ]);
  assert.deepEqual(dispute.blockedEventIds, ['arrive-b', 'count-b', 'ship-b']);
  const blockedById = new Map(dispute.blocked.map(row => [row.event, row]));
  assert.equal(blockedById.get('ship-b')?.via, 'dispatch-claim');
  assert.match(blockedById.get('ship-b')!.reason, /different destination|current custody/);
  assert.equal(blockedById.get('arrive-b')?.via, 'receipt-reference');
  assert.match(blockedById.get('arrive-b')!.reason, /pending dispatch/);
  assert.equal(blockedById.get('count-b')?.via, 'credential-chain');
  assert.match(blockedById.get('count-b')!.reason, /recorded custody/);

  const umbrellaArrival = review.unaffectedArrivals[0]!;
  assert.equal(umbrellaArrival.id, 'arrive-u');
  assert.equal(umbrellaArrival.item, 'umbrella');
  assert.equal(umbrellaArrival.counter, 'gallery');
  assert.equal(umbrellaArrival.status, 'accepted');
  assert.deepEqual(review.arrivals.map(arrival => [arrival.id, arrival.item, arrival.status]), [
    ['arrive-a', 'pouch', 'accepted'],
    ['arrive-b', 'pouch', 'refused'],
    ['arrive-u', 'umbrella', 'accepted'],
  ]);

  const docket = inspectDesk(inputs, policy, 12);
  assert.deepEqual(docket.cases.map(row => [row.item, row.phase, row.counter]), [
    ['pouch', 'held', 'gallery'],
    ['umbrella', 'held', 'gallery'],
  ]);
  assert.deepEqual(docket.refused.map(row => row.id), ['ship-b', 'arrive-b', 'count-b']);
  assert.deepEqual(docket.intakeIssues, []);

  // Any permutation of the incoming books yields the same review.
  const reversed = recheckMinute([...inputs].reverse(), policy, 12);
  assert.deepEqual(reversed, review);
  const swappedClaims = recheckMinute([inputs[1]!, inputs[0]!, ...inputs.slice(2)], policy, 12);
  assert.deepEqual(swappedClaims, review);
});

// --- Requirement: pickup proof re-checks which incoming books were adopted --------

test('the witness proof carries an adoption ledger recomputable from its originals', () => {
  const { desk, counter } = closeChainPackets();
  const report = matchAt([desk, counter, packRegister('gallery', 'claims', [claimPouch])], policy, 14, claimPouch.id);
  assert.equal(report.result, 'ready');
  const take: Collect = {
    id: 'take-pouch', item: 'pouch', kind: 'collect', minute: 14, counter: 'gallery',
    seal: 'seal-f', request: claimPouch.id, report: report.proof,
  };
  const claimBook = packRegister('gallery', 'claims', [claimPouch]);
  const releaseBook = packRegister('gallery', 'release', [linked(take, linked(countPouch, linked(arrivePouch, linked(shipPouch, linked(sealPouch, foundPouch)))))]);
  const inputs = [desk, counter, claimBook, releaseBook];

  const witness = sealWitness(inputs, { item: 'pouch', minute: 14, policy });
  const opened = openWitness(witness);
  assert.equal(opened.verified, true);
  assert.equal(opened.receipt.pickup, 'take-pouch');
  assert.deepEqual(opened.packetDigests, inputs.map(fingerprint));
  assert.deepEqual(opened.adoption.adoptedPacketDigests, inputs.map(fingerprint));
  assert.deepEqual(opened.adoption.adoptedEventIds, [
    'arrive-pouch', 'claim-pouch', 'count-pouch', 'found-pouch', 'seal-pouch', 'ship-pouch', 'take-pouch',
  ]);
  const deskBook = opened.adoption.packets[0]!;
  assert.equal(deskBook.counter, 'foyer');
  assert.deepEqual(deskBook.records.map(record => [record.eventId, record.disposition]), [
    ['found-pouch', 'adopted'],
    ['seal-pouch', 'adopted'],
    ['ship-pouch', 'adopted'],
  ]);
  const counterBook = opened.adoption.packets[1]!;
  assert.deepEqual(counterBook.records.map(record => [record.eventId, record.disposition]), [
    ['arrive-pouch', 'adopted'],
    ['count-pouch', 'adopted'],
  ]);

  // Re-opening the same proof through the CLI verify path returns the ledger too.
  const directory = mkdtempSync(join(tmpdir(), 'chain-wit-'));
  const witnessPath = join(directory, 'case.wit');
  writeFileSync(witnessPath, witness);
  const verified = cli('verify', witnessPath);
  assert.equal(verified.status, 0, verified.stderr);
  const viaCli = JSON.parse(verified.stdout) as typeof opened;
  assert.equal(viaCli.verified, true);
  assert.deepEqual(viaCli.adoption.adoptedEventIds, opened.adoption.adoptedEventIds);
});

// --- Requirement: documented CLI contract for JSON books --------------------------

test('CLI packs credentialed JSON and rechecks identically under swapped arguments', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'chain-cli-'));
  const policyPath = join(directory, 'policy.json');
  await writeFile(policyPath, JSON.stringify(policy));
  const deskEvents = [
    foundPouch,
    linked(sealPouch, foundPouch),
    linked(shipPouch, linked(sealPouch, foundPouch)),
  ];
  const sealedLinked = linked(sealPouch, foundPouch);
  const shipLinked = linked(shipPouch, sealedLinked);
  const counterEvents = [
    linked(arrivePouch, shipLinked),
    linked(countPouch, linked(arrivePouch, shipLinked)),
  ];
  const deskJson = join(directory, 'desk.json');
  const counterJson = join(directory, 'counter.json');
  await writeFile(deskJson, JSON.stringify(deskEvents));
  await writeFile(counterJson, JSON.stringify(counterEvents));
  const deskBin = join(directory, 'desk.bin');
  const counterBin = join(directory, 'counter.bin');
  const packDesk = cli('pack', 'foyer', 'close-desk', deskJson, deskBin);
  assert.equal(packDesk.status, 0, packDesk.stderr);
  const packCounter = cli('pack', 'gallery', 'close-counter', counterJson, counterBin);
  assert.equal(packCounter.status, 0, packCounter.stderr);

  const inspect = cli('inspect', deskBin);
  assert.equal(inspect.status, 0, inspect.stderr);
  const inspected = JSON.parse(inspect.stdout);
  const dispatchRecord = inspected.records[2]!;
  assert.equal(dispatchRecord.status, 'usable');
  assert.equal(dispatchRecord.event.prev.id, 'seal-pouch');
  assert.equal(dispatchRecord.event.prev.digest, fingerprint(encodeEvent(sealedLinked)));

  const first = cli('recheck', '12', policyPath, deskBin, counterBin);
  assert.equal(first.status, 0, first.stderr);
  const swapped = cli('recheck', '12', policyPath, counterBin, deskBin);
  assert.equal(swapped.status, 0, swapped.stderr);
  const a = JSON.parse(first.stdout);
  const b = JSON.parse(swapped.stdout);
  assert.equal(a.summary.effectiveHandovers, 1);
  assert.equal(a.proof, b.proof);
  assert.deepEqual(b.chains[0].order, ['seal-pouch', 'ship-pouch', 'arrive-pouch', 'count-pouch']);

  // The review alias is accepted with the same argument layout.
  const alias = cli('review', '12', policyPath, deskBin, counterBin);
  assert.equal(alias.status, 0, alias.stderr);
  assert.equal(JSON.parse(alias.stdout).proof, a.proof);
});
