import { digestText, fingerprint, identifier, integer, Reader, requireWire, text, Writer } from './bytes.js';

export interface PrevCredential {
  /** Event id of the immediately preceding business record the record depends on. */
  id: string;
  /** SHA-256 hex digest of that predecessor's canonical encoded record bytes. */
  digest: string;
}

interface Header {
  id: string;
  item: string;
  minute: number;
  /**
   * Credential of the previous business record in the same custody chain.
   * Absent on records emitted by older registration equipment; those keep the
   * original same-minute ordering rules.
   */
  prev?: PrevCredential;
}

export interface Found extends Header {
  kind: 'found';
  counter: string;
  family: string;
  color: string;
  marks: string[];
}

export interface Sealed extends Header {
  kind: 'sealed';
  counter: string;
  seal: string;
}

export interface Dispatch extends Header {
  kind: 'dispatch';
  from: string;
  to: string;
  seal: string;
  until: number;
}

export interface Receive extends Header {
  kind: 'receive';
  dispatch: string;
  counter: string;
  seal: string;
}

export interface RequestSlip extends Header {
  kind: 'request';
  counter: string;
  family: string;
  color: string;
  marks: string[];
}

export interface Collect extends Header {
  kind: 'collect';
  counter: string;
  seal: string;
  request: string;
  report: string;
}

export interface Counted extends Header {
  kind: 'count';
  counter: string;
  seal: string;
  sight: 'seen' | 'absent';
}

export type Event = Found | Sealed | Dispatch | Receive | RequestSlip | Collect | Counted;
export const MAX_EVENT_BYTES = 640;
export const MAX_MINUTE = 2 ** 32 - 1;
export const MAX_MARKS = 6;
const tags = { found: 10, sealed: 11, dispatch: 20, receive: 21, request: 30, collect: 31, count: 40 } as const;

function boundedObject(value: unknown): Record<string, unknown> {
  requireWire(value && typeof value === 'object' && !Array.isArray(value), 'schema', 'event must be an object');
  return value as Record<string, unknown>;
}

function only(record: Record<string, unknown>, specific: string[]): void {
  const allowed = new Set(['id', 'item', 'minute', 'kind', 'prev', ...specific]);
  requireWire(Object.keys(record).every(key => allowed.has(key)), 'schema', 'event has an unknown field');
}

function parsePrev(value: unknown): PrevCredential | undefined {
  if (value === undefined) {
    return undefined;
  }
  requireWire(value && typeof value === 'object' && !Array.isArray(value), 'schema', 'previous credential must be an object');
  const credential = value as Record<string, unknown>;
  requireWire(
    Object.keys(credential).length === 2 && 'id' in credential && 'digest' in credential,
    'schema',
    'previous credential needs exactly id and digest',
  );
  return {
    id: identifier(credential.id, 'previous event id'),
    digest: digestText(credential.digest, 'previous credential digest'),
  };
}

/** Build the verifiable credential a new-style record carries for its predecessor. */
export function credentialFor(previous: Event): PrevCredential {
  return { id: previous.id, digest: fingerprint(encodeEvent(previous)) };
}

function marks(value: unknown): string[] {
  requireWire(Array.isArray(value) && value.length >= 1 && value.length <= MAX_MARKS, 'limit', 'one to six marks are required');
  const checked = value.map(mark => text(mark, 44, 'description mark'));
  requireWire(checked.every(mark => mark === mark.trim()) && new Set(checked).size === checked.length, 'value', 'marks must be unique and trimmed');
  return checked;
}

export function parseEvent(value: unknown): Event {
  const raw = boundedObject(value);
  const prev = parsePrev(raw.prev);
  const head: Header = {
    id: identifier(raw.id, 'event id'),
    item: identifier(raw.item, 'item'),
    minute: integer(raw.minute, 'minute', 1, MAX_MINUTE),
    ...(prev ? { prev } : {}),
  };
  const stringId = (key: string) => identifier(raw[key], key);
  const counter = () => stringId('counter');
  const seal = () => stringId('seal');
  switch (raw.kind) {
    case 'found':
    case 'request':
      only(raw, ['counter', 'family', 'color', 'marks']);
      return {
        ...head,
        kind: raw.kind,
        counter: counter(),
        family: stringId('family'),
        color: stringId('color'),
        marks: marks(raw.marks),
      };
    case 'sealed':
      only(raw, ['counter', 'seal']);
      return { ...head, kind: raw.kind, counter: counter(), seal: seal() };
    case 'dispatch': {
      only(raw, ['from', 'to', 'seal', 'until']);
      const from = stringId('from');
      const to = stringId('to');
      requireWire(from !== to, 'value', 'dispatch needs two different counters');
      return {
        ...head,
        kind: raw.kind,
        from,
        to,
        seal: seal(),
        until: integer(raw.until, 'receiving deadline', head.minute + 1, MAX_MINUTE),
      };
    }
    case 'receive':
      only(raw, ['counter', 'dispatch', 'seal']);
      return { ...head, kind: raw.kind, counter: counter(), dispatch: stringId('dispatch'), seal: seal() };
    case 'collect':
      only(raw, ['counter', 'seal', 'request', 'report']);
      return {
        ...head,
        kind: raw.kind,
        counter: counter(),
        seal: seal(),
        request: stringId('request'),
        report: digestText(raw.report, 'match report'),
      };
    case 'count':
      only(raw, ['counter', 'seal', 'sight']);
      requireWire(raw.sight === 'seen' || raw.sight === 'absent', 'value', 'invalid count result');
      return { ...head, kind: raw.kind, counter: counter(), seal: seal(), sight: raw.sight };
    default:
      requireWire(false, 'schema', 'unknown event type');
  }
}

function encodeMarks(writer: Writer, values: string[]): void {
  writer.u8(values.length, 'mark count');
  for (const mark of values) {
    writer.string(mark, 44, 'mark');
  }
}

export function encodeEvent(input: unknown): Buffer {
  const event = parseEvent(input);
  const writer = new Writer(MAX_EVENT_BYTES);
  const id = (value: string, label: string) => writer.string(value, 32, label);
  writer.u8(tags[event.kind], 'event type').string(event.id, 32, 'event id').string(event.item, 32, 'item').u32(event.minute, 'minute');
  switch (event.kind) {
    case 'found':
    case 'request':
      id(event.counter, 'counter');
      id(event.family, 'family');
      id(event.color, 'color');
      encodeMarks(writer, event.marks);
      break;
    case 'sealed':
      id(event.counter, 'counter');
      id(event.seal, 'seal');
      break;
    case 'dispatch':
      id(event.from, 'dispatch counter');
      id(event.to, 'receiving counter');
      id(event.seal, 'seal');
      writer.u32(event.until, 'receiving deadline');
      break;
    case 'receive':
      id(event.counter, 'counter');
      id(event.dispatch, 'dispatch event');
      id(event.seal, 'seal');
      break;
    case 'collect':
      id(event.counter, 'counter');
      id(event.seal, 'seal');
      id(event.request, 'request event');
      writer.bytes(Buffer.from(event.report, 'hex'));
      break;
    case 'count':
      id(event.counter, 'counter');
      id(event.seal, 'seal');
      writer.u8(event.sight === 'seen' ? 1 : 0, 'sight');
      break;
  }
  // Extension trailer. Records from the old equipment end after the kind body;
  // the new encoder always emits the dependency flag so the two formats are
  // distinguishable without a packet-level version change.
  if (event.prev) {
    writer.u8(1, 'dependency flag');
    writer.string(event.prev.id, 32, 'previous event id');
    writer.bytes(Buffer.from(event.prev.digest, 'hex'));
  } else {
    writer.u8(0, 'dependency flag');
  }
  return writer.finish();
}

function decodeMarks(reader: Reader): string[] {
  const count = reader.u8('mark count');
  requireWire(count > 0 && count <= MAX_MARKS, 'limit', 'mark count out of range', reader.absoluteOffset - 1);
  const out: string[] = [];
  for (let n = 0; n < count; n++) {
    out.push(reader.string(44, 'mark'));
  }
  return out;
}

export function decodeEvent(raw: Buffer, origin = 0): Event {
  requireWire(raw.length <= MAX_EVENT_BYTES, 'limit', 'event byte budget exceeded', origin);
  const reader = new Reader(raw, origin);
  const tag = reader.u8('event type');
  requireWire(Object.values(tags).some(value => value === tag), 'schema', 'unknown event type', origin);
  const id = (label: string) => reader.string(32, label);
  const header = { id: id('event id'), item: id('item'), minute: reader.u32('minute') };
  let fields: Record<string, unknown>;
  switch (tag) {
    case tags.found:
    case tags.request:
      fields = {
        kind: tag === tags.found ? 'found' : 'request',
        counter: id('counter'),
        family: id('family'),
        color: id('color'),
        marks: decodeMarks(reader),
      };
      break;
    case tags.sealed:
      fields = { kind: 'sealed', counter: id('counter'), seal: id('seal') };
      break;
    case tags.dispatch:
      fields = {
        kind: 'dispatch',
        from: id('dispatch counter'),
        to: id('receiving counter'),
        seal: id('seal'),
        until: reader.u32('receiving deadline'),
      };
      break;
    case tags.receive:
      fields = { kind: 'receive', counter: id('counter'), dispatch: id('dispatch event'), seal: id('seal') };
      break;
    case tags.collect:
      fields = {
        kind: 'collect',
        counter: id('counter'),
        seal: id('seal'),
        request: id('request event'),
        report: reader.bytes(32, 'match report').toString('hex'),
      };
      break;
    default: {
      const counter = id('counter');
      const seal = id('seal');
      const sight = reader.u8('count sight');
      requireWire(sight < 2, 'schema', 'unknown count value', reader.absoluteOffset - 1);
      fields = { kind: 'count', counter, seal, sight: sight === 1 ? 'seen' : 'absent' };
    }
  }
  if (reader.remaining > 0) {
    const flag = reader.u8('dependency flag');
    requireWire(flag === 0 || flag === 1, 'schema', 'unknown dependency flag', reader.absoluteOffset - 1);
    if (flag === 1) {
      const previousId = id('previous event id');
      const previousDigest = reader.bytes(32, 'previous credential').toString('hex');
      fields = { ...fields, prev: { id: previousId, digest: previousDigest } };
    }
  }
  reader.finish();
  return parseEvent({ ...header, ...fields });
}
