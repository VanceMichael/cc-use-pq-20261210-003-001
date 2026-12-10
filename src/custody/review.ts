import { fingerprint, integer, stable } from '../wire/bytes.js';
import { MAX_MINUTE, type Dispatch, type Event, type PrevCredential } from '../wire/event.js';
import { inspectRegister } from '../wire/register.js';
import { phase, replay, type Desk, type Policy } from './case.js';
import {
  assemble,
  type Entry,
  type Intake,
  type Issue,
  type MinuteGroup,
  type Origin,
} from './intake.js';

export type OutcomeStatus = 'accepted' | 'refused' | 'quarantined' | 'admitted';

export interface EventOutcome {
  id: string;
  kind: Event['kind'];
  item: string;
  minute: number;
  prev: PrevCredential | null;
  status: OutcomeStatus;
  reason?: string;
  origin: Origin;
}

export interface ChainReview {
  item: string;
  minute: number;
  disposition: MinuteGroup['disposition'];
  order: string[];
  events: EventOutcome[];
  links: MinuteGroup['links'];
  handover: HandoverFinding | null;
}

export interface ReceiptFinding {
  id: string;
  minute: number;
  counter: string;
  status: OutcomeStatus;
  reason?: string;
}

export interface CountFinding {
  id: string;
  minute: number;
  sight: 'seen' | 'absent';
  status: OutcomeStatus;
  reason?: string;
}

export interface HandoverFinding {
  dispatch: string;
  item: string;
  seal: string;
  from: string;
  to: string;
  minute: number;
  deadline: number;
  dispatchStatus: OutcomeStatus;
  dispatchReason?: string;
  receipt: ReceiptFinding | null;
  count: CountFinding | null;
  /** The dispatch and a matching receipt both took effect. */
  effective: boolean;
  phase: string;
  counter: string | null;
}

export interface ArrivalFinding {
  id: string;
  item: string;
  minute: number;
  counter: string;
  dispatch: string;
  seal: string;
  status: OutcomeStatus;
  reason?: string;
  origin: Origin;
}

export interface BlockedBusiness {
  event: string;
  kind: string;
  item: string;
  minute: number;
  via: 'dispatch-claim' | 'receipt-reference' | 'credential-chain';
  status: OutcomeStatus | 'blocked';
  reason: string;
}

export interface DisputeClaim {
  dispatch: string;
  item: string;
  seal: string;
  from: string;
  to: string;
  minute: number;
  origin: Origin;
  /** Credential path from the chain root to this dispatch. */
  chain: string[];
  accepted: boolean;
  reason?: string;
}

export interface SealDispute {
  seal: string;
  minute: number;
  destinations: string[];
  claims: DisputeClaim[];
  adoptedDispatch: string | null;
  blocked: BlockedBusiness[];
  blockedEventIds: string[];
  detail: string;
}

export interface MinuteReview {
  minute: number;
  summary: {
    chainGroups: number;
    credentialChains: number;
    conflictGroups: number;
    handovers: number;
    effectiveHandovers: number;
    arrivals: number;
    effectiveArrivals: number;
    disputedSeals: number;
    blockedBusinesses: number;
    unaffectedArrivals: number;
  };
  chains: ChainReview[];
  handovers: HandoverFinding[];
  arrivals: ArrivalFinding[];
  disputes: SealDispute[];
  unaffectedArrivals: ArrivalFinding[];
  issues: Issue[];
  packetDigests: string[];
  proof: string;
}

interface AdoptionRequest {
  item: string;
  minute: number;
  policy: Policy;
}

export interface RecordAdoption {
  ordinal: number;
  at: number;
  length: number;
  status: 'usable' | 'damaged';
  eventId: string | null;
  kind: string | null;
  item: string | null;
  minute: number | null;
  disposition: 'adopted' | 'refused' | 'quarantined' | 'accepted-other' | 'damaged';
  reason?: string;
}

export interface PacketAdoption {
  packetDigest: string;
  counter: string | null;
  packet: string | null;
  parseError: { kind: string; reason: string; offset: number } | null;
  records: RecordAdoption[];
}

export interface AdoptionReport {
  item: string;
  minute: number;
  packets: PacketAdoption[];
  adoptedPacketDigests: string[];
  adoptedEventIds: string[];
}

function compareText(a: string, b: string): number {
  return a < b ? -1 : a === b ? 0 : 1;
}

function buildOutcomeMaps(intake: Intake, desk: Desk) {
  const acceptedIds = new Set<string>();
  for (const state of desk.cases.values()) {
    for (const entry of state.evidence) {
      acceptedIds.add(entry.event.id);
    }
  }
  const refusalById = new Map(desk.refusals.map(refusal => [refusal.id, refusal]));
  const entryById = new Map(intake.entries.map(entry => [entry.event.id, entry]));
  const issuesByEvent = new Map<string, Issue[]>();
  for (const issue of intake.issues) {
    if (!issue.event) {
      continue;
    }
    const list = issuesByEvent.get(issue.event) ?? [];
    list.push(issue);
    issuesByEvent.set(issue.event, list);
  }
  return { acceptedIds, refusalById, entryById, issuesByEvent };
}

function outcomeFor(
  id: string,
  maps: ReturnType<typeof buildOutcomeMaps>,
): { status: OutcomeStatus; reason?: string } {
  const refusal = maps.refusalById.get(id);
  if (refusal) {
    return { status: 'refused', reason: refusal.reason };
  }
  if (maps.acceptedIds.has(id)) {
    return { status: 'accepted' };
  }
  const issues = maps.issuesByEvent.get(id);
  if (issues && issues.length > 0) {
    return {
      status: 'quarantined',
      reason: issues.map(issue => `${issue.reason}: ${issue.detail}`).join(' | '),
    };
  }
  if (maps.entryById.has(id)) {
    return { status: 'admitted' };
  }
  return { status: 'admitted' };
}

/** All unique records at or before the review minute, including quarantined groups. */
function entriesUpTo(intake: Intake, minute: number): Entry[] {
  const byId = new Map<string, Entry>();
  for (const entry of intake.entries) {
    if (entry.event.minute <= minute) {
      byId.set(entry.event.id, entry);
    }
  }
  for (const group of intake.minuteGroups) {
    if (group.minute > minute) {
      continue;
    }
    for (const entry of group.entries) {
      if (entry.event.minute <= minute) {
        byId.set(entry.event.id, entry);
      }
    }
  }
  return [...byId.values()];
}

function chainPathTo(dispatchId: string, entryById: Map<string, Entry>): string[] {
  const path: string[] = [dispatchId];
  let current = entryById.get(dispatchId)?.event.prev;
  const seen = new Set<string>([dispatchId]);
  while (current) {
    if (seen.has(current.id)) {
      break;
    }
    seen.add(current.id);
    path.unshift(current.id);
    current = entryById.get(current.id)?.event.prev;
  }
  return path;
}

/**
 * Reconstruct the same-minute relationships, verify handover effectiveness and
 * pin down exactly which businesses a seal-destination dispute blocks. The
 * document is a pure function of the admitted intake and deterministic replay,
 * so swapping packet import order cannot change it.
 */
export function analyzeReview(intake: Intake, desk: Desk, minute: number): MinuteReview {
  integer(minute, 'review minute', 1, MAX_MINUTE);
  const maps = buildOutcomeMaps(intake, desk);
  const scopedEntries = entriesUpTo(intake, minute);
  const scopedEntryById = new Map(scopedEntries.map(entry => [entry.event.id, entry]));

  const chains: ChainReview[] = intake.minuteGroups
    .filter(group => group.minute <= minute)
    .sort((a, b) => a.minute - b.minute || compareText(a.item, b.item))
    .map(group => {
      const orderedEntries = group.order
        .map(id => group.entries.find(entry => entry.event.id === id))
        .filter((entry): entry is Entry => entry !== undefined);
      const events: EventOutcome[] = orderedEntries.map(entry => {
        const outcome = outcomeFor(entry.event.id, maps);
        return {
          id: entry.event.id,
          kind: entry.event.kind,
          item: entry.event.item,
          minute: entry.event.minute,
          prev: entry.event.prev ?? null,
          status: outcome.status,
          ...(outcome.reason ? { reason: outcome.reason } : {}),
          origin: entry.origin,
        };
      });
      const firstDispatch = orderedEntries.find(entry => entry.event.kind === 'dispatch');
      const handover = firstDispatch && firstDispatch.event.kind === 'dispatch'
        ? buildHandover(group.item, group.minute, intake, desk, maps, firstDispatch.event)
        : null;
      return {
        item: group.item,
        minute: group.minute,
        disposition: group.disposition,
        order: group.order,
        events,
        links: group.links,
        handover,
      };
    });

  const handovers: HandoverFinding[] = [];
  for (const entry of intake.entries) {
    const event = entry.event;
    if (event.kind !== 'dispatch' || event.minute > minute) {
      continue;
    }
    const finding = buildHandover(event.item, event.minute, intake, desk, maps, event);
    if (finding) {
      handovers.push(finding);
    }
  }
  handovers.sort((a, b) => a.minute - b.minute || compareText(a.dispatch, b.dispatch));

  const arrivals: ArrivalFinding[] = scopedEntries
    .filter((entry): entry is Entry & { event: Extract<Event, { kind: 'receive' }> } => entry.event.kind === 'receive')
    .map(entry => {
      const outcome = outcomeFor(entry.event.id, maps);
      return {
        id: entry.event.id,
        item: entry.event.item,
        minute: entry.event.minute,
        counter: entry.event.counter,
        dispatch: entry.event.dispatch,
        seal: entry.event.seal,
        status: outcome.status,
        ...(outcome.reason ? { reason: outcome.reason } : {}),
        origin: entry.origin,
      };
    })
    .sort((a, b) => a.minute - b.minute || compareText(a.id, b.id));

  const disputes = buildDisputes(minute, intake, maps, scopedEntries, scopedEntryById);
  const disputedItems = new Set(disputes.flatMap(dispute => dispute.claims.map(claim => claim.item)));
  const unaffectedArrivals = arrivals.filter(
    arrival => arrival.status === 'accepted' && !disputedItems.has(arrival.item),
  );

  const blockedEventIds = [...new Set(disputes.flatMap(dispute => dispute.blockedEventIds))].sort(compareText);
  const document = {
    minute,
    summary: {
      chainGroups: chains.length,
      credentialChains: chains.filter(chain => chain.disposition === 'credential-chain').length,
      conflictGroups: chains.filter(chain => chain.disposition === 'time-conflict').length,
      handovers: handovers.length,
      effectiveHandovers: handovers.filter(handover => handover.effective).length,
      arrivals: arrivals.length,
      effectiveArrivals: arrivals.filter(arrival => arrival.status === 'accepted').length,
      disputedSeals: disputes.length,
      blockedBusinesses: blockedEventIds.length,
      unaffectedArrivals: unaffectedArrivals.length,
    },
    chains,
    handovers,
    arrivals,
    disputes,
    unaffectedArrivals,
    issues: intake.issues,
    packetDigests: intake.packetDigests,
  };
  const proof = fingerprint(Buffer.from(stable(document)));
  return { ...document, proof };
}

function buildHandover(
  item: string,
  minute: number,
  intake: Intake,
  desk: Desk,
  maps: ReturnType<typeof buildOutcomeMaps>,
  forced?: Dispatch,
): HandoverFinding | null {
  const dispatch = forced ?? intake.entries.find(entry => {
    const event = entry.event;
    return event.kind === 'dispatch' && event.item === item && event.minute === minute;
  })?.event;
  if (!dispatch || dispatch.kind !== 'dispatch') {
    return null;
  }
  const dispatchOutcome = outcomeFor(dispatch.id, maps);

  const receiptEntries = intake.entries.filter(
    entry => entry.event.kind === 'receive' && entry.event.dispatch === dispatch.id && entry.event.minute <= minute,
  );
  const acceptedReceipt = receiptEntries.find(entry => maps.acceptedIds.has(entry.event.id));
  const receiptEntry = acceptedReceipt ?? receiptEntries[0];
  let receipt: ReceiptFinding | null = null;
  if (receiptEntry && receiptEntry.event.kind === 'receive') {
    const outcome = outcomeFor(receiptEntry.event.id, maps);
    receipt = {
      id: receiptEntry.event.id,
      minute: receiptEntry.event.minute,
      counter: receiptEntry.event.counter,
      status: outcome.status,
      ...(outcome.reason ? { reason: outcome.reason } : {}),
    };
  }

  const countEntry = intake.entries
    .filter(entry => {
      const event = entry.event;
      return event.kind === 'count' && event.item === item && event.seal === dispatch.seal && event.minute <= minute;
    })
    .sort((a, b) => b.event.minute - a.event.minute || compareText(b.event.id, a.event.id))[0];
  let count: CountFinding | null = null;
  if (countEntry && countEntry.event.kind === 'count') {
    const outcome = outcomeFor(countEntry.event.id, maps);
    count = {
      id: countEntry.event.id,
      minute: countEntry.event.minute,
      sight: countEntry.event.sight,
      status: outcome.status,
      ...(outcome.reason ? { reason: outcome.reason } : {}),
    };
  }

  const state = desk.cases.get(item);
  return {
    dispatch: dispatch.id,
    item,
    seal: dispatch.seal,
    from: dispatch.from,
    to: dispatch.to,
    minute: dispatch.minute,
    deadline: dispatch.until,
    dispatchStatus: dispatchOutcome.status,
    ...(dispatchOutcome.reason ? { dispatchReason: dispatchOutcome.reason } : {}),
    receipt,
    count,
    effective: dispatchOutcome.status === 'accepted' && receipt?.status === 'accepted',
    phase: state ? phase(state, minute) : 'unsealed',
    counter: state?.place ?? null,
  };
}

function buildDisputes(
  minute: number,
  intake: Intake,
  maps: ReturnType<typeof buildOutcomeMaps>,
  scopedEntries: Entry[],
  scopedEntryById: Map<string, Entry>,
): SealDispute[] {
  const dispatches = scopedEntries.filter((entry): entry is Entry & { event: Dispatch } =>
    entry.event.kind === 'dispatch' && entry.event.minute <= minute,
  );
  const bySeal = new Map<string, (Entry & { event: Dispatch })[]>();
  for (const entry of dispatches) {
    const list = bySeal.get(entry.event.seal) ?? [];
    list.push(entry);
    bySeal.set(entry.event.seal, list);
  }

  const successorEdges = new Map<string, Set<string>>();
  for (const entry of scopedEntries) {
    const previous = entry.event.prev;
    if (!previous) {
      continue;
    }
    const targets = successorEdges.get(previous.id) ?? new Set<string>();
    targets.add(entry.event.id);
    successorEdges.set(previous.id, targets);
  }
  const receiveByDispatch = new Map<string, Entry[]>();
  for (const entry of scopedEntries) {
    if (entry.event.kind !== 'receive') {
      continue;
    }
    const list = receiveByDispatch.get(entry.event.dispatch) ?? [];
    list.push(entry);
    receiveByDispatch.set(entry.event.dispatch, list);
  }

  const disputes: SealDispute[] = [];
  for (const [seal, claims] of [...bySeal.entries()].sort((a, b) => compareText(a[0], b[0]))) {
    const destinations = [...new Set(claims.map(claim => claim.event.to))].sort(compareText);
    if (destinations.length < 2) {
      continue;
    }
    const sortedClaims = [...claims].sort((a, b) => a.event.minute - b.event.minute || compareText(a.event.id, b.event.id));
    const claimViews: DisputeClaim[] = sortedClaims.map(claim => {
      const outcome = outcomeFor(claim.event.id, maps);
      return {
        dispatch: claim.event.id,
        item: claim.event.item,
        seal,
        from: claim.event.from,
        to: claim.event.to,
        minute: claim.event.minute,
        origin: claim.origin,
        chain: chainPathTo(claim.event.id, maps.entryById),
        accepted: outcome.status === 'accepted',
        ...(outcome.reason ? { reason: outcome.reason } : {}),
      };
    });
    const adopted = claimViews.find(claim => claim.accepted)?.dispatch ?? null;

    // Trace every business record that depends on each non-adopted claim.
    const blockedById = new Map<string, BlockedBusiness>();
    const markBlocked = (id: string, via: BlockedBusiness['via'], fallbackReason: string) => {
      const entry = maps.entryById.get(id) ?? scopedEntryById.get(id);
      const outcome = outcomeFor(id, maps);
      const reason = outcome.reason ?? fallbackReason;
      if (blockedById.has(id)) {
        return;
      }
      blockedById.set(id, {
        event: id,
        kind: entry?.event.kind ?? 'unknown',
        item: entry?.event.item ?? claims.find(claim => claim.event.id === id)?.event.item ?? 'unknown',
        minute: entry?.event.minute ?? claims[0]!.event.minute,
        via,
        status: outcome.status === 'accepted' ? 'blocked' : outcome.status,
        reason,
      });
    };

    for (const claim of claimViews) {
      if (claim.dispatch === adopted) {
        continue;
      }
      markBlocked(claim.dispatch, 'dispatch-claim', 'two incoming records claim different destinations for the same seal');
      const visited = new Set<string>([claim.dispatch]);
      const queue = [claim.dispatch];
      while (queue.length > 0) {
        const current = queue.shift()!;
        for (const receipt of receiveByDispatch.get(current) ?? []) {
          if (!visited.has(receipt.event.id)) {
            visited.add(receipt.event.id);
            markBlocked(receipt.event.id, 'receipt-reference', 'receipt references a dispatch rejected by the seal dispute');
            queue.push(receipt.event.id);
          }
        }
        for (const successor of successorEdges.get(current) ?? []) {
          if (!visited.has(successor)) {
            visited.add(successor);
            markBlocked(successor, 'credential-chain', 'record is chained after a dispatch blocked by the seal dispute');
            queue.push(successor);
          }
        }
      }
    }

    const blocked = [...blockedById.values()].sort(
      (a, b) => a.minute - b.minute || compareText(a.event, b.event),
    );
    const earliestMinute = Math.min(...claimViews.map(claim => claim.minute));
    disputes.push({
      seal,
      minute: earliestMinute,
      destinations,
      claims: claimViews,
      adoptedDispatch: adopted,
      blocked,
      blockedEventIds: blocked.map(row => row.event),
      detail: `seal ${seal} is claimed for different destinations (${destinations.join(', ')}) by ${claimViews.length} incoming dispatches; the dispute blocks ${blocked.length} business record(s)`,
    });
  }
  return disputes.sort((a, b) => compareText(a.seal, b.seal));
}

/**
 * Run the full minute recheck over raw packet buffers: assemble, replay at the
 * review minute and analyze. The policy is expected to already be validated.
 */
export function reviewMinute(inputs: readonly Buffer[], policy: Policy, minute: number): MinuteReview {
  integer(minute, 'review minute', 1, MAX_MINUTE);
  const intake = assemble(inputs);
  const desk = replay(intake, policy, minute);
  return analyzeReview(intake, desk, minute);
}

/**
 * Per-packet adoption ledger for a pickup proof: which original packets were
 * embedded, which records they carried, and which records formed the witnessed
 * case (or were refused/quarantined). Recomputed offline from the proof's
 * embedded originals.
 */
export function adoptionReport(packets: readonly Buffer[], request: AdoptionRequest): AdoptionReport {
  const intake = assemble(packets);
  const desk = replay(intake, request.policy, request.minute);
  const state = desk.cases.get(request.item);
  const adoptedIds = new Set<string>(state?.evidence.map(entry => entry.event.id) ?? []);
  if (state?.collected?.request) {
    adoptedIds.add(state.collected.request);
  }
  const refusalById = new Map(desk.refusals.map(refusal => [refusal.id, refusal]));
  const issuesByEvent = new Map<string, Issue[]>();
  for (const issue of intake.issues) {
    if (!issue.event) {
      continue;
    }
    const list = issuesByEvent.get(issue.event) ?? [];
    list.push(issue);
    issuesByEvent.set(issue.event, list);
  }
  const admittedIds = new Set(intake.entries.map(entry => entry.event.id));

  const packetReports: PacketAdoption[] = packets.map(raw => {
    const packetDigest = fingerprint(raw);
    let inspection: ReturnType<typeof inspectRegister> | null = null;
    let parseError: PacketAdoption['parseError'] = null;
    try {
      inspection = inspectRegister(raw);
    } catch (error) {
      if (error instanceof Error && 'kind' in error && 'offset' in error) {
        const fault = error as { kind: string; message: string; offset: number };
        parseError = { kind: fault.kind, reason: fault.message, offset: fault.offset };
      } else {
        throw error;
      }
    }
    if (!inspection) {
      return { packetDigest, counter: null, packet: null, parseError, records: [] };
    }
    const records: RecordAdoption[] = inspection.records.map(record => {
      if (record.status === 'damaged') {
        return {
          ordinal: record.ordinal,
          at: record.at,
          length: record.length,
          status: 'damaged',
          eventId: null,
          kind: null,
          item: null,
          minute: null,
          disposition: 'damaged',
          reason: record.fault.reason,
        };
      }
      const event = record.event;
      let disposition: RecordAdoption['disposition'];
      let reason: string | undefined;
      if (adoptedIds.has(event.id)) {
        disposition = 'adopted';
      } else {
        const refusal = refusalById.get(event.id);
        const issues = issuesByEvent.get(event.id);
        if (refusal) {
          disposition = 'refused';
          reason = refusal.reason;
        } else if (issues && issues.length > 0) {
          disposition = 'quarantined';
          reason = issues.map(issue => issue.reason).join(',');
        } else if (admittedIds.has(event.id)) {
          disposition = 'accepted-other';
        } else {
          disposition = 'quarantined';
        }
      }
      return {
        ordinal: record.ordinal,
        at: record.at,
        length: record.length,
        status: 'usable',
        eventId: event.id,
        kind: event.kind,
        item: event.item,
        minute: event.minute,
        disposition,
        ...(reason ? { reason } : {}),
      };
    });
    return { packetDigest, counter: inspection.counter, packet: inspection.packet, parseError, records };
  });

  return {
    item: request.item,
    minute: request.minute,
    packets: packetReports,
    adoptedPacketDigests: packetReports
      .filter(packet => packet.records.some(record => record.disposition === 'adopted'))
      .map(packet => packet.packetDigest),
    adoptedEventIds: [...adoptedIds].sort(compareText),
  };
}
