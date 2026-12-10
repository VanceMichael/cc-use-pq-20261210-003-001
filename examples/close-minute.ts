import assert from 'node:assert/strict';
import { DEFAULT_POLICY, matchAt } from '../src/custody/docket.js';
import { recheckMinute } from '../src/service/recheck.js';
import { openWitness, sealWitness } from '../src/storage/witness.js';
import { packRegister } from '../src/wire/register.js';
import { linked } from './fixtures.js';
import type { Collect, Counted, Dispatch, Found, Receive, RequestSlip, Sealed } from '../src/wire/event.js';

// 闭馆一分钟内的有效交接：前台封存 -> 发运 -> 接收柜台到柜 -> 盘点。
// 新设备的每笔记录都带上一笔业务凭据（id + 记录摘要），两册分属两台登记机。
const policy = DEFAULT_POLICY;

const found: Found = {
  id: 'found-pouch', item: 'pouch', kind: 'found', minute: 10, counter: 'foyer',
  family: 'bag', color: 'gray', marks: ['铜扣', 'blue stripe', 'round tab'],
};
const sealed: Sealed = { id: 'seal-pouch', item: 'pouch', kind: 'sealed', minute: 12, counter: 'foyer', seal: 'seal-f' };
const dispatched: Dispatch = {
  id: 'ship-pouch', item: 'pouch', kind: 'dispatch', minute: 12, from: 'foyer', to: 'gallery',
  seal: 'seal-f', until: 132,
};
const received: Receive = {
  id: 'arrive-pouch', item: 'pouch', kind: 'receive', minute: 12, counter: 'gallery',
  dispatch: 'ship-pouch', seal: 'seal-f',
};
const counted: Counted = { id: 'count-pouch', item: 'pouch', kind: 'count', minute: 12, counter: 'gallery', seal: 'seal-f', sight: 'seen' };
const claim: RequestSlip = {
  id: 'claim-pouch', item: 'pouch', kind: 'request', minute: 13, counter: 'gallery',
  family: 'bag', color: 'gray', marks: ['铜扣', 'blue stripe'],
};

const sealedChain = linked(sealed, found);
const dispatchChain = linked(dispatched, sealedChain);
const receiveChain = linked(received, dispatchChain);
const countChain = linked(counted, receiveChain);

const deskBook = packRegister('foyer', 'close-desk', [found, sealedChain, dispatchChain]);
const counterBook = packRegister('gallery', 'close-counter', [receiveChain, countChain]);

// 交换两个来件的导入顺序，复查结论（含证明摘要）必须一致。
const first = recheckMinute([deskBook, counterBook], policy, 12);
const swapped = recheckMinute([counterBook, deskBook], policy, 12);
assert.deepEqual(swapped, first);
assert.equal(first.summary.effectiveHandovers, 1);
assert.equal(first.chains[0]?.order.join('>'), 'seal-pouch>ship-pouch>arrive-pouch>count-pouch');
assert.equal(first.handovers[0]?.effective, true);

// 争议场景：两册同时对封签 seal-x 声称不同去向，另一件物品的到柜记录不得被丢弃。
const sealX: Sealed = { id: 'seal-x', item: 'pouch', kind: 'sealed', minute: 12, counter: 'foyer', seal: 'seal-x' };
const sealXChain = linked(sealX, found);
const shipA = linked({ ...dispatched, id: 'ship-a', seal: 'seal-x', to: 'gallery' }, sealXChain);
const shipB = linked({ ...dispatched, id: 'ship-b', seal: 'seal-x', to: 'museum' }, sealXChain);
const arriveA = linked({ ...received, id: 'arrive-a', dispatch: 'ship-a', seal: 'seal-x' }, shipA);
const countA = linked({ ...counted, id: 'count-a', seal: 'seal-x' }, arriveA);
const arriveB = linked({ ...received, id: 'arrive-b', counter: 'museum', dispatch: 'ship-b', seal: 'seal-x' }, shipB);
const countB = linked({ ...counted, id: 'count-b', counter: 'museum', seal: 'seal-x' }, arriveB);

const umbrellaFound: Found = { id: 'found-umbrella', item: 'umbrella', kind: 'found', minute: 11, counter: 'foyer', family: 'umbrella', color: 'black', marks: ['hook'] };
const umbrellaSeal: Sealed = { id: 'seal-u', item: 'umbrella', kind: 'sealed', minute: 12, counter: 'foyer', seal: 'seal-u' };
const umbrellaShip: Dispatch = { id: 'ship-u', item: 'umbrella', kind: 'dispatch', minute: 12, from: 'foyer', to: 'gallery', seal: 'seal-u', until: 132 };
const umbrellaArrive: Receive = { id: 'arrive-u', item: 'umbrella', kind: 'receive', minute: 12, counter: 'gallery', dispatch: 'ship-u', seal: 'seal-u' };
const umbrellaCount: Counted = { id: 'count-u', item: 'umbrella', kind: 'count', minute: 12, counter: 'gallery', seal: 'seal-u', sight: 'seen' };
const uSeal = linked(umbrellaSeal, umbrellaFound);
const uShip = linked(umbrellaShip, uSeal);
const uArrive = linked(umbrellaArrive, uShip);
const uCount = linked(umbrellaCount, uArrive);

const disputeBooks = [
  packRegister('foyer', 'machine-a', [found, sealXChain, shipA]),
  packRegister('foyer', 'machine-b', [shipB]),
  packRegister('gallery', 'counter-g', [arriveA, countA, uArrive, uCount]),
  packRegister('museum', 'counter-m', [arriveB, countB]),
  packRegister('foyer', 'umbrella-desk', [umbrellaFound, uSeal, uShip]),
];
const disputeReview = recheckMinute(disputeBooks, policy, 12);
assert.equal(disputeReview.disputes[0]?.seal, 'seal-x');
assert.deepEqual(disputeReview.disputes[0]?.blockedEventIds, ['arrive-b', 'count-b', 'ship-b']);
assert.equal(disputeReview.unaffectedArrivals[0]?.id, 'arrive-u');
assert.deepEqual(recheckMinute([...disputeBooks].reverse(), policy, 12), disputeReview);

// 领取证明：接收人用证明内嵌的原始来件离线重放，并核对当时采用了哪些册与记录。
const claimBook = packRegister('gallery', 'claims', [claim]);
const match = matchAt([deskBook, counterBook, claimBook], policy, 14, claim.id);
assert.equal(match.result, 'ready');
const pickup: Collect = {
  id: 'take-pouch', item: 'pouch', kind: 'collect', minute: 14, counter: 'gallery',
  seal: 'seal-f', request: claim.id, report: match.proof,
};
const releaseBook = packRegister('gallery', 'release', [linked(pickup, countChain)]);
const witness = sealWitness([deskBook, counterBook, claimBook, releaseBook], { item: 'pouch', minute: 14, policy });
const opened = openWitness(witness);
assert.equal(opened.verified, true);
assert.equal(opened.receipt.pickup, 'take-pouch');
assert.deepEqual(opened.adoption.adoptedEventIds, [
  'arrive-pouch', 'claim-pouch', 'count-pouch', 'found-pouch', 'seal-pouch', 'ship-pouch', 'take-pouch',
]);

console.log(JSON.stringify({
  sameMinuteHandover: {
    order: first.chains[0]?.order,
    effective: first.handovers[0]?.effective,
    proof: first.proof,
    swappedProofEqual: swapped.proof === first.proof,
  },
  sealDispute: {
    seal: disputeReview.disputes[0]?.seal,
    destinations: disputeReview.disputes[0]?.destinations,
    adoptedDispatch: disputeReview.disputes[0]?.adoptedDispatch,
    blocked: disputeReview.disputes[0]?.blocked.map(row => ({ event: row.event, via: row.via, reason: row.reason })),
    sparedArrival: disputeReview.unaffectedArrivals.map(row => ({ id: row.id, item: row.item, counter: row.counter })),
  },
  pickupProof: {
    pickup: opened.receipt.pickup,
    verified: opened.verified,
    adoptedPackets: opened.adoption.adoptedPacketDigests.length,
    adoptedEvents: opened.adoption.adoptedEventIds,
  },
}, null, 2));
