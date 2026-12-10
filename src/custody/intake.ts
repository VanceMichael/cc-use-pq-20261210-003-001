import { fingerprint, requireWire, WireFault } from '../wire/bytes.js';
import type { Event } from '../wire/event.js';
import { inspectRegister, type InspectedRecord } from '../wire/register.js';

export const MAX_PACKETS = 32;
export const MAX_INTAKE_BYTES = 2 * 1024 * 1024;
export const MAX_ADMITTED_EVENTS = 2400;

export interface Origin {
  counter: string;
  packet: string;
  packetDigest: string;
  ordinal: number;
  byteOffset: number;
  eventDigest: string;
}

export interface Entry {
  event: Event;
  origin: Origin;
}

export interface Issue {
  reason:
    | 'invalid-packet'
    | 'packet-reused'
    | 'record-damaged'
    | 'wrong-counter'
    | 'event-reused'
    | 'time-conflict'
    | 'chain-broken';
  packetDigest: string;
  packet?: string;
  counter?: string;
  ordinal?: number;
  event?: string;
  item?: string;
  detail: string;
  at?: number;
}

/** One verified or unverified predecessor credential carried by a same-minute group. */
export interface ChainLinkInfo {
  /** Event id of the record carrying the credential. */
  toId: string;
  /** Event id claimed as the predecessor (may differ from the digest target). */
  fromId: string | null;
  /** Credential digest presented on the carrying record. */
  digest: string;
  valid: boolean;
  scope: 'same-minute' | 'earlier-minute' | 'cross-item' | 'later-minute' | 'unresolved';
  detail?: string;
}

/**
 * A group of distinct records for one item at one synthetic minute.
 * `credential-chain` groups are ordered by the predecessor credentials;
 * `time-conflict` groups contain records whose order cannot be evidenced and
 * are quarantined under the original rule.
 */
export interface MinuteGroup {
  item: string;
  minute: number;
  disposition: 'credential-chain' | 'time-conflict';
  eventIds: string[];
  order: string[];
  links: ChainLinkInfo[];
  /** The distinct records belonging to this group, in pre-resolution grouping order. */
  entries: Entry[];
}

export interface Intake {
  entries: Entry[];
  issues: Issue[];
  packetDigests: string[];
  exactRetries: number;
  repeatedEvents: number;
  minuteGroups: MinuteGroup[];
}

function issuer(event: Event): string {
  return event.kind === 'dispatch' ? event.from : event.counter;
}

function index<K,V>(items: V[], key: (item: V) => K): Map<K,V[]> {
  const map = new Map<K,V[]>();
  for (const item of items) {
    const label = key(item);
    const group = map.get(label);
    if (group) {
      group.push(item);
    } else {
      map.set(label, [item]);
    }
  }
  return map;
}

function originOf(
  counter: string,
  packet: string,
  packetDigest: string,
  record: InspectedRecord,
): Origin {
  return {
    counter,
    packet,
    packetDigest,
    ordinal: record.ordinal,
    byteOffset: record.at,
    eventDigest: record.actual,
  };
}

function quarantine(entry: Entry, reason: Issue['reason'], detail: string): Issue {
  const { origin, event } = entry;
  return {
    reason,
    packetDigest: origin.packetDigest,
    packet: origin.packet,
    counter: origin.counter,
    ordinal: origin.ordinal,
    at: origin.byteOffset,
    event: event.id,
    item: event.item,
    detail,
  };
}

type Packet = ReturnType<typeof inspectRegister> & { packetDigest: string };

function parsePackets(inputs: readonly Buffer[], issues: Issue[]): {
  parsed: Packet[];
  packetDigests: string[];
  exactRetries: number;
} {
  const distinct = new Map<string, Buffer>();
  for (const raw of inputs) {
    distinct.set(fingerprint(raw), raw);
  }
  const packetDigests = [...distinct.keys()].sort();
  const parsed: Packet[] = [];
  for (const packetDigest of packetDigests) {
    const raw = distinct.get(packetDigest)!;
    try {
      parsed.push({ ...inspectRegister(raw), packetDigest });
    } catch (error) {
      if (!(error instanceof WireFault)) {
        throw error;
      }
      issues.push({ reason: 'invalid-packet', packetDigest, at: error.offset, detail: error.message });
    }
  }
  return { parsed, packetDigests, exactRetries: inputs.length - distinct.size };
}

function entriesOf(packets: Packet[], issues: Issue[]): Entry[] {
  const accepted: Entry[] = [];
  for (const batch of index(packets, packet => `${packet.counter}/${packet.packet}`).values()) {
    if (batch.length !== 1) {
      for (const packet of batch) {
        issues.push({
          reason: 'packet-reused',
          packetDigest: packet.packetDigest,
          packet: packet.packet,
          counter: packet.counter,
          detail: 'one counter reused a packet number for different bytes',
        });
      }
      continue;
    }
    const { counter, packet, packetDigest, records } = batch[0]!;
    for (const record of records) {
      if (record.status === 'damaged') {
        issues.push({
          reason: 'record-damaged',
          packetDigest,
          packet,
          counter,
          ordinal: record.ordinal,
          at: record.fault.offset,
          detail: record.fault.reason,
        });
        continue;
      }
      const entry = { event: record.event, origin: originOf(counter, packet, packetDigest, record) };
      if (issuer(record.event) !== counter) {
        issues.push(quarantine(entry, 'wrong-counter', 'record was issued at a different counter'));
      } else {
        accepted.push(entry);
      }
    }
  }
  return accepted;
}

function compareIds(a: string, b: string): number {
  return a < b ? -1 : a === b ? 0 : 1;
}

interface GroupDecision {
  disposition: MinuteGroup['disposition'];
  ordered: Entry[];
  meta: MinuteGroup;
}

/**
 * Resolve one item/minute group. Credential links give the actual before/after
 * order inside the minute. A group stays on the original time-conflict rule when
 * its records are not tied together by verifiable credentials or the links cycle.
 */
function resolveMinuteGroup(
  group: Entry[],
  linksByCarrier: Map<string, ChainLinkInfo>,
): GroupDecision {
  const item = group[0]!.event.item;
  const minute = group[0]!.event.minute;
  const ids = new Set(group.map(entry => entry.event.id));
  const byId = new Map(group.map(entry => [entry.event.id, entry]));
  const adjacency = new Map<string, string[]>();
  const indegree = new Map<string, number>();
  for (const entry of group) {
    adjacency.set(entry.event.id, []);
    indegree.set(entry.event.id, 0);
  }

  const links: ChainLinkInfo[] = [];
  let resolvable = true;
  for (const entry of group) {
    const link = linksByCarrier.get(entry.event.id);
    if (!link) {
      continue;
    }
    links.push(link);
    if (!link.valid) {
      resolvable = false;
      continue;
    }
    if (link.scope === 'same-minute' && link.fromId && ids.has(link.fromId)) {
      adjacency.get(link.fromId)!.push(entry.event.id);
      indegree.set(entry.event.id, (indegree.get(entry.event.id) ?? 0) + 1);
    } else if (link.scope === 'earlier-minute') {
      // The minute boundary already orders this predecessor first.
    } else {
      // Cross-item or a predecessor recorded at a later minute cannot order
      // this group.
      resolvable = false;
    }
  }

  // Every record must belong to the credential graph: it either carries a link
  // or is a root referenced by another record's credential. An isolated record
  // would invent an order the evidence does not support.
  const referencedRoots = new Set<string>();
  for (const [from, targets] of adjacency) {
    if (targets.length > 0) {
      referencedRoots.add(from);
    }
  }
  for (const entry of group) {
    const carriesLink = linksByCarrier.has(entry.event.id);
    if (!carriesLink && !referencedRoots.has(entry.event.id)) {
      resolvable = false;
    }
  }

  let ordered: Entry[] = [];
  if (resolvable) {
    const queue = group
      .filter(entry => (indegree.get(entry.event.id) ?? 0) === 0)
      .map(entry => entry.event.id)
      .sort(compareIds);
    const remaining = new Map(indegree);
    const orderIds: string[] = [];
    while (queue.length > 0) {
      const id = queue.shift()!;
      orderIds.push(id);
      ordered.push(byId.get(id)!);
      for (const target of adjacency.get(id) ?? []) {
        remaining.set(target, (remaining.get(target) ?? 1) - 1);
        if (remaining.get(target) === 0) {
          queue.push(target);
        }
      }
      queue.sort(compareIds);
    }
    if (orderIds.length !== group.length) {
      resolvable = false; // credential cycle
      ordered = [];
    }
  }

  const meta: MinuteGroup = {
    item,
    minute,
    disposition: resolvable ? 'credential-chain' : 'time-conflict',
    eventIds: group.map(entry => entry.event.id).sort(compareIds),
    order: resolvable ? ordered.map(entry => entry.event.id) : group.map(entry => entry.event.id).sort(compareIds),
    links,
    entries: group,
  };
  return { disposition: meta.disposition, ordered, meta };
}

function resolveEvents(entries: Entry[], issues: Issue[]): {
  ordered: Entry[];
  repeatedEvents: number;
  minuteGroups: MinuteGroup[];
} {
  const unique: Entry[] = [];
  let repeatedEvents = 0;
  for (const group of index(entries, entry => entry.event.id).values()) {
    const first = group[0]!;
    if (group.some(entry => entry.origin.eventDigest !== first.origin.eventDigest)) {
      for (const entry of group) {
        issues.push(quarantine(entry, 'event-reused', 'identical event number has conflicting record bytes'));
      }
    } else {
      unique.push(first);
      repeatedEvents += group.length - 1;
    }
  }

  const byId = new Map(unique.map(entry => [entry.event.id, entry]));
  const byDigest = new Map(unique.map(entry => [entry.origin.eventDigest, entry]));

  // Verify every carried predecessor credential against the admitted records.
  const linksByCarrier = new Map<string, ChainLinkInfo>();
  for (const entry of unique) {
    const credential = entry.event.prev;
    if (!credential) {
      continue;
    }
    const claimed = byDigest.get(credential.digest);
    let link: ChainLinkInfo;
    if (claimed && claimed.event.id === credential.id) {
      const scope: ChainLinkInfo['scope'] =
        claimed.event.item !== entry.event.item
          ? 'cross-item'
          : claimed.event.minute === entry.event.minute
            ? 'same-minute'
            : claimed.event.minute < entry.event.minute
              ? 'earlier-minute'
              : 'later-minute';
      link = { toId: entry.event.id, fromId: credential.id, digest: credential.digest, valid: true, scope };
    } else {
      const sameId = byId.get(credential.id);
      const detail = sameId
        ? 'previous credential digest does not match the record with that event id'
        : 'previous credential does not match any admitted business record';
      link = { toId: entry.event.id, fromId: credential.id, digest: credential.digest, valid: false, scope: 'unresolved', detail };
      issues.push(quarantine(entry, 'chain-broken', detail));
    }
    linksByCarrier.set(entry.event.id, link);
  }

  const minuteGroups: MinuteGroup[] = [];
  const admitted: Entry[] = [];
  for (const group of index(unique, entry => `${entry.event.item}/${entry.event.minute}`).values()) {
    if (group.length === 1) {
      admitted.push(group[0]!);
      continue;
    }
    const decision = resolveMinuteGroup(group, linksByCarrier);
    minuteGroups.push(decision.meta);
    if (decision.disposition === 'time-conflict') {
      for (const entry of group) {
        issues.push(quarantine(entry, 'time-conflict', 'events for this item lack a unique order at the same minute'));
      }
    } else {
      admitted.push(...decision.ordered);
    }
  }

  // Global replay order: minute ascending, and within a minute follow the
  // credential edges with event-id tie-breaking. Packet import order never
  // influences this ordering.
  const byMinute = index(admitted, entry => entry.event.minute);
  const ordered: Entry[] = [];
  for (const minute of [...byMinute.keys()].sort((left, right) => left - right)) {
    const bucket = byMinute.get(minute)!;
    const bucketIds = new Set(bucket.map(entry => entry.event.id));
    const adjacency = new Map<string, string[]>();
    const indegree = new Map<string, number>();
    for (const entry of bucket) {
      adjacency.set(entry.event.id, []);
      indegree.set(entry.event.id, 0);
    }
    for (const entry of bucket) {
      const link = linksByCarrier.get(entry.event.id);
      if (link?.valid && link.scope === 'same-minute' && link.fromId && bucketIds.has(link.fromId)) {
        adjacency.get(link.fromId)!.push(entry.event.id);
        indegree.set(entry.event.id, (indegree.get(entry.event.id) ?? 0) + 1);
      }
    }
    const queue = bucket
      .filter(entry => (indegree.get(entry.event.id) ?? 0) === 0)
      .map(entry => entry.event.id)
      .sort(compareIds);
    const byBucketId = new Map(bucket.map(entry => [entry.event.id, entry]));
    const remaining = new Map(indegree);
    while (queue.length > 0) {
      const id = queue.shift()!;
      ordered.push(byBucketId.get(id)!);
      for (const target of adjacency.get(id) ?? []) {
        remaining.set(target, (remaining.get(target) ?? 1) - 1);
        if (remaining.get(target) === 0) {
          queue.push(target);
        }
      }
      queue.sort(compareIds);
    }
  }
  return { ordered, repeatedEvents, minuteGroups };
}

export function assemble(inputs: readonly Buffer[]): Intake {
  requireWire(inputs.length >= 1 && inputs.length <= MAX_PACKETS, 'limit', 'register packet count out of range');
  const total = inputs.reduce((size, raw) => size + raw.length, 0);
  requireWire(total <= MAX_INTAKE_BYTES, 'limit', 'intake byte budget exceeded');
  const issues: Issue[] = [];
  const { parsed, packetDigests, exactRetries } = parsePackets(inputs, issues);
  const entries = entriesOf(parsed, issues);
  requireWire(entries.length <= MAX_ADMITTED_EVENTS, 'limit', 'admitted event budget exceeded');
  const { ordered, repeatedEvents, minuteGroups } = resolveEvents(entries, issues);
  return { entries: ordered, issues, packetDigests, exactRetries, repeatedEvents, minuteGroups };
}
