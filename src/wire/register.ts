import { fingerprint, identifier, matchesSum, Reader, requireWire, sum, WireFault, Writer } from './bytes.js';
import { decodeEvent, encodeEvent, type Event, MAX_EVENT_BYTES } from './event.js';

export const MAX_EVENTS = 240;
export const MAX_REGISTER_BYTES = 166_400;
const FIXED_ENTRY_BYTES = 38;

interface Entry {
  bytes: number;
  at: number;
  digest: Buffer;
  ordinal: number;
}

interface RecordHead {
  ordinal: number;
  at: number;
  length: number;
  declared: string;
  actual: string;
}

export type InspectedRecord =
  | (RecordHead & { status: 'usable'; event: Event })
  | (RecordHead & { status: 'damaged'; fault: { kind: string; reason: string; offset: number } });

export interface Inspection {
  counter: string;
  packet: string;
  records: InspectedRecord[];
  length: number;
}

/**
 * Prepare a pack batch. The canonical wire credential is `{ id, digest }`.
 * For convenience in JSON books whose predecessor sits in the same batch, a
 * bare predecessor event id (or `{ id }` without digest) is accepted and its
 * credential digest is bound to the predecessor's canonical encoded bytes.
 * The strict event codec itself only accepts the complete credential.
 */
function prepareEventBatch(entries: unknown[]): Buffer[] {
  const prepared = entries.map(entry => {
    if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
      const copy = { ...(entry as Record<string, unknown>) };
      const prev = copy.prev;
      if (typeof prev === 'string' && /^[a-z][a-z0-9-]{0,31}$/.test(prev)) {
        copy.prev = { id: prev };
      } else if (prev && typeof prev === 'object' && !Array.isArray(prev)) {
        const credential = prev as Record<string, unknown>;
        if (typeof credential.id === 'string' && typeof credential.digest !== 'string') {
          copy.prev = { id: credential.id };
        }
      }
      return copy;
    }
    return entry;
  });
  const indexById = new Map<string, number>();
  prepared.forEach((entry, index) => {
    if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
      const id = (entry as Record<string, unknown>).id;
      if (typeof id === 'string') {
        indexById.set(id, index);
      }
    }
  });
  const encoded: (Buffer | undefined)[] = new Array<Buffer | undefined>(prepared.length);
  const encodeAt = (index: number, visiting: Set<number>): Buffer => {
    const cached = encoded[index];
    if (cached) {
      return cached;
    }
    requireWire(!visiting.has(index), 'schema', 'dependency cycle inside the event batch');
    visiting.add(index);
    const record = prepared[index];
    if (record && typeof record === 'object' && !Array.isArray(record)) {
      const prev = (record as Record<string, unknown>).prev;
      if (prev && typeof prev === 'object' && !Array.isArray(prev)) {
        const credential = prev as Record<string, unknown>;
        if (typeof credential.digest !== 'string') {
          requireWire(typeof credential.id === 'string', 'schema', 'previous credential needs an event id');
          const target = indexById.get(credential.id);
          requireWire(
            target !== undefined,
            'value',
            `previous credential ${credential.id} has no digest and no matching record in this packet`,
          );
          const targetBytes = encodeAt(target, visiting);
          (record as Record<string, unknown>).prev = { id: credential.id, digest: fingerprint(targetBytes) };
        }
      }
    }
    const bytes = encodeEvent(record);
    encoded[index] = bytes;
    return bytes;
  };
  return prepared.map((_, index) => encodeAt(index, new Set<number>()));
}

export function packRegister(counter: string, packet: string, entries: unknown[]): Buffer {
  requireWire(Array.isArray(entries) && entries.length >= 1 && entries.length <= MAX_EVENTS, 'limit', 'packet event count out of range');
  const data = prepareEventBatch(entries);
  const table = new Writer(MAX_EVENTS * FIXED_ENTRY_BYTES);
  let offset = 0;
  for (const event of data) {
    table.u32(offset, 'event offset').u16(event.length, 'event size').bytes(sum(event));
    offset += event.length;
  }
  const header = new Writer(MAX_REGISTER_BYTES)
    .bytes(Buffer.from('LFR1'))
    .string(identifier(counter, 'counter'), 32, 'counter')
    .string(identifier(packet, 'packet name'), 32, 'packet')
    .u16(data.length, 'event count')
    .u32(offset, 'payload length')
    .bytes(table.finish())
    .finish();
  const packetWriter = new Writer(MAX_REGISTER_BYTES).bytes(header).bytes(sum(header));
  for (const event of data) {
    packetWriter.bytes(event);
  }
  return packetWriter.finish();
}

function readDirectory(reader: Reader, records: number, length: number): Entry[] {
  const out: Entry[] = [];
  let next = 0;
  for (let ordinal = 1; ordinal <= records; ordinal++) {
    const position = reader.absoluteOffset;
    const at = reader.u32('record offset');
    const bytes = reader.u16('record length');
    const digest = reader.bytes(32, 'record digest');
    requireWire(at === next, 'framing', 'directory contains a gap, overlap or reordered record', position);
    requireWire(bytes >= 1 && bytes <= MAX_EVENT_BYTES, 'limit', 'record length out of range', position + 4);
    requireWire(bytes <= length - next, 'framing', 'record extends beyond the packet body', position);
    next += bytes;
    out.push({ bytes, at, digest, ordinal });
  }
  requireWire(next === length, 'framing', 'directory does not span the full body', reader.absoluteOffset);
  return out;
}

export function inspectRegister(raw: Buffer): Inspection {
  requireWire(raw.length <= MAX_REGISTER_BYTES, 'limit', 'packet byte budget exceeded');
  const reader = new Reader(raw);
  reader.magic('LFR1');
  const counter = identifier(reader.string(32, 'counter'), 'counter');
  const packet = identifier(reader.string(32, 'packet'), 'packet');
  const count = reader.u16('event count');
  requireWire(count > 0 && count <= MAX_EVENTS, 'limit', 'packet event count out of range', reader.absoluteOffset - 2);
  const length = reader.u32('payload length');
  requireWire(length <= count * MAX_EVENT_BYTES, 'limit', 'declared body byte budget exceeded', reader.absoluteOffset - 4);
  const entries = readDirectory(reader, count, length);
  const header = raw.subarray(0, reader.offset);
  const checksum = reader.bytes(32, 'directory digest');
  requireWire(matchesSum(header, checksum), 'integrity', 'packet directory failed its checksum', header.length);
  const bodyStart = reader.offset;
  const body = reader.bytes(length, 'packet body');
  reader.finish();
  const records = entries.map((entry): InspectedRecord => {
    const piece = body.subarray(entry.at, entry.at + entry.bytes);
    const at = bodyStart + entry.at;
    const actual = fingerprint(piece);
    const head = { ordinal: entry.ordinal, at, length: entry.bytes, declared: entry.digest.toString('hex'), actual };
    try {
      requireWire(actual === head.declared, 'integrity', 'record digest does not match the directory', at);
      return { ...head, status: 'usable', event: decodeEvent(piece, at) };
    } catch (error) {
      if (!(error instanceof WireFault)) {
        throw error;
      }
      const offset = error.offset >= at && error.offset <= at + entry.bytes ? error.offset : at;
      return { ...head, status: 'damaged', fault: { kind: error.kind, reason: error.message, offset } };
    }
  });
  return { counter, packet, records, length: raw.length };
}
