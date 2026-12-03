/**
 * SMPP v3.4 PDU codec: header, the mandatory body of every PDU and the TLVs,
 * to and from plain objects that use the spec's field names.
 *
 * Decoding is strict: malformed input throws an {@link SmppError} that names
 * the field, the offset and the command_status a peer would reply with.
 * For a never-throwing, annotated view of broken captures use `smpp-pdu/inspect`.
 */

import { COMMAND_IDS, isResponse } from "./constants.js";
import { SmppError, type ErrorHeader } from "./errors.js";
import { readUintBE } from "./hex.js";
import { cOctetBytes, decodeTlvs, encodeTlvs, latin1, type Tlv, type TlvsInput } from "./tlv.js";

// ---------------------------------------------------------------------------
// Body layouts (v3.4 §4). A number is a C-Octet String with that maximum size
// including the NULL; "u8" and "u32" are Integers; the rest are compound.

type Kind = number | "u8" | "u32" | "sm" | "dests" | "unsuccess";
type Layout = readonly (readonly [string, Kind])[];

const addr = (prefix: string, max = 21): Layout => [
  [`${prefix}_ton`, "u8"],
  [`${prefix}_npi`, "u8"],
  [prefix === "dest_addr" ? "destination_addr" : prefix, max],
];

const BIND: Layout = [
  ["system_id", 16], ["password", 9], ["system_type", 13], ["interface_version", "u8"],
  ["addr_ton", "u8"], ["addr_npi", "u8"], ["address_range", 41],
];
const SYSTEM_ID: Layout = [["system_id", 16]];
const MESSAGE_ID: Layout = [["message_id", 65]];
const MESSAGE_TAIL: Layout = [
  ["esm_class", "u8"], ["protocol_id", "u8"], ["priority_flag", "u8"],
  ["schedule_delivery_time", 17], ["validity_period", 17], ["registered_delivery", "u8"],
  ["replace_if_present_flag", "u8"], ["data_coding", "u8"], ["sm_default_msg_id", "u8"],
  ["short_message", "sm"],
];
const SUBMIT: Layout = [["service_type", 6], ...addr("source_addr"), ...addr("dest_addr"), ...MESSAGE_TAIL];
const EMPTY: Layout = [];

/** Mandatory body of each PDU, by command_id. */
const LAYOUTS: Record<number, Layout> = {
  0x00000001: BIND, // bind_receiver §4.1.3
  0x00000002: BIND, // bind_transmitter §4.1.1
  0x00000009: BIND, // bind_transceiver §4.1.5
  0x80000001: SYSTEM_ID,
  0x80000002: SYSTEM_ID,
  0x80000009: SYSTEM_ID,
  0x0000000b: [["system_id", 16], ["password", 9]], // outbind §4.1.7
  0x00000006: EMPTY, // unbind §4.2.1
  0x80000006: EMPTY,
  0x80000000: EMPTY, // generic_nack §4.3.1
  0x00000004: SUBMIT, // submit_sm §4.4.1
  0x80000004: MESSAGE_ID,
  0x00000021: [["service_type", 6], ...addr("source_addr"), ["dest_address", "dests"], ...MESSAGE_TAIL], // submit_multi §4.5.1
  0x80000021: [["message_id", 65], ["unsuccess_sme", "unsuccess"]], // §4.5.2
  0x00000005: SUBMIT, // deliver_sm §4.6.1
  0x80000005: MESSAGE_ID,
  0x00000103: [ // data_sm §4.7.1
    ["service_type", 6], ...addr("source_addr", 65), ...addr("dest_addr", 65),
    ["esm_class", "u8"], ["registered_delivery", "u8"], ["data_coding", "u8"],
  ],
  0x80000103: MESSAGE_ID,
  0x00000003: [["message_id", 65], ...addr("source_addr")], // query_sm §4.8.1
  0x80000003: [["message_id", 65], ["final_date", 17], ["message_state", "u8"], ["error_code", "u8"]],
  0x00000008: [["service_type", 6], ["message_id", 65], ...addr("source_addr"), ...addr("dest_addr")], // cancel_sm §4.9.1
  0x80000008: EMPTY,
  0x00000007: [ // replace_sm §4.10.1
    ["message_id", 65], ...addr("source_addr"), ["schedule_delivery_time", 17], ["validity_period", 17],
    ["registered_delivery", "u8"], ["sm_default_msg_id", "u8"], ["short_message", "sm"],
  ],
  0x80000007: EMPTY,
  0x00000015: EMPTY, // enquire_link §4.11.1
  0x80000015: EMPTY,
  0x00000102: [...addr("source_addr", 65), ...addr("esme_addr", 65)], // alert_notification §4.12.1
};

// ---------------------------------------------------------------------------
// Types

interface Head<C extends string> {
  command: C;
  command_id: number;
  command_status: number;
  sequence_number: number;
}

export interface BindBody {
  system_id: string;
  password: string;
  system_type: string;
  interface_version: number;
  addr_ton: number;
  addr_npi: number;
  address_range: string;
}

export interface MessageFields {
  esm_class: number;
  protocol_id: number;
  priority_flag: number;
  schedule_delivery_time: string;
  validity_period: string;
  registered_delivery: number;
  replace_if_present_flag: number;
  data_coding: number;
  sm_default_msg_id: number;
  /** The user data; sm_length is derived from it. */
  short_message: Uint8Array;
}

export interface SourceAddress {
  source_addr_ton: number;
  source_addr_npi: number;
  source_addr: string;
}

export interface DestAddress {
  dest_addr_ton: number;
  dest_addr_npi: number;
  destination_addr: string;
}

export interface SubmitBody extends SourceAddress, DestAddress, MessageFields {
  service_type: string;
}

/** One submit_multi destination (v3.4 §4.5.1.1): an SME address (dest_flag 1) or a distribution list (dest_flag 2). */
export type MultiDestination =
  | ({ dest_flag: 1 } & DestAddress)
  | { dest_flag: 2; dl_name: string };

export interface SubmitMultiBody extends SourceAddress, MessageFields {
  service_type: string;
  dest_address: MultiDestination[];
}

/** One destination submit_multi_resp reports as failed (v3.4 §4.5.2.1). */
export interface UnsuccessSme extends DestAddress {
  error_status_code: number;
}

export interface DataSmBody {
  service_type: string;
  source_addr_ton: number;
  source_addr_npi: number;
  source_addr: string;
  dest_addr_ton: number;
  dest_addr_npi: number;
  destination_addr: string;
  esm_class: number;
  registered_delivery: number;
  data_coding: number;
}

export interface ReplaceBody extends SourceAddress {
  message_id: string;
  schedule_delivery_time: string;
  validity_period: string;
  registered_delivery: number;
  sm_default_msg_id: number;
  short_message: Uint8Array;
}

/**
 * Body fields per command name. Response fields are optional because a
 * response with a non-zero command_status is normally sent header only.
 */
export interface PduBodies {
  bind_receiver: BindBody;
  bind_transmitter: BindBody;
  bind_transceiver: BindBody;
  bind_receiver_resp: { system_id?: string };
  bind_transmitter_resp: { system_id?: string };
  bind_transceiver_resp: { system_id?: string };
  outbind: { system_id: string; password: string };
  unbind: {};
  unbind_resp: {};
  generic_nack: {};
  submit_sm: SubmitBody;
  submit_sm_resp: { message_id?: string };
  submit_multi: SubmitMultiBody;
  submit_multi_resp: { message_id?: string; unsuccess_sme?: UnsuccessSme[] };
  deliver_sm: SubmitBody;
  deliver_sm_resp: { message_id?: string };
  data_sm: DataSmBody;
  data_sm_resp: { message_id?: string };
  query_sm: SourceAddress & { message_id: string };
  query_sm_resp: { message_id?: string; final_date?: string; message_state?: number; error_code?: number };
  cancel_sm: SourceAddress & DestAddress & { service_type: string; message_id: string };
  cancel_sm_resp: {};
  replace_sm: ReplaceBody;
  replace_sm_resp: {};
  enquire_link: {};
  enquire_link_resp: {};
  alert_notification: SourceAddress & { esme_addr_ton: number; esme_addr_npi: number; esme_addr: string };
}

/** The v5.0 broadcast PDUs: named and framed, with the body kept as raw octets. */
export type RawCommandName =
  | "broadcast_sm"
  | "broadcast_sm_resp"
  | "query_broadcast_sm"
  | "query_broadcast_sm_resp"
  | "cancel_broadcast_sm"
  | "cancel_broadcast_sm_resp";

export type CommandName = keyof PduBodies;

/** A decoded PDU: header, mandatory body fields by spec name, and TLVs. */
export type Pdu<C extends CommandName = CommandName> =
  | { [K in C]: Head<K> & PduBodies[K] & { tlvs: Tlv[] } }[C]
  | (Head<RawCommandName> & { body: Uint8Array; tlvs: Tlv[] });

/**
 * A PDU to encode. Give `command` (or `command_id`) and `sequence_number`;
 * body fields that are left out are sent empty (strings) or as 0 (integers).
 */
export type PduInput =
  | {
      [K in CommandName]: {
        command: K;
        command_id?: number;
        command_status?: number;
        sequence_number: number;
        tlvs?: TlvsInput;
      } & Partial<PduBodies[K]>;
    }[CommandName]
  | {
      command: RawCommandName;
      command_id?: number;
      command_status?: number;
      sequence_number: number;
      body?: Uint8Array;
    };

/** The 16-octet PDU header (v3.4 §3.2). */
export interface PduHeader {
  command_length: number;
  command_id: number;
  command_status: number;
  sequence_number: number;
}

// ---------------------------------------------------------------------------
// Command name lookup

let idsByName: Map<string, number> | undefined;

/** command_id for a command name, e.g. `commandId("submit_sm") === 0x00000004`. */
export function commandId(name: string): number {
  if (!idsByName) {
    idsByName = new Map();
    for (const [id, n] of Object.entries(COMMAND_IDS)) idsByName.set(n, Number(id));
  }
  const id = idsByName.get(name);
  if (id === undefined) throw new RangeError(`Unknown SMPP command "${name}"`);
  return id;
}

// ---------------------------------------------------------------------------
// Decoding

/** Read the 16-octet header at `offset`. Throws if fewer than 16 octets are there. */
export function readHeader(bytes: Uint8Array, offset = 0): PduHeader {
  if (bytes.length - offset < 16) {
    throw new SmppError(`Need 16 octets for a PDU header, got ${Math.max(0, bytes.length - offset)}`, 0x02, 0);
  }
  return {
    command_length: readUintBE(bytes, offset, 4),
    command_id: readUintBE(bytes, offset + 4, 4),
    command_status: readUintBE(bytes, offset + 8, 4),
    sequence_number: readUintBE(bytes, offset + 12, 4),
  };
}

/**
 * Split a byte stream (for example what has arrived on a TCP connection) into
 * whole PDUs on command_length. `rest` is the incomplete PDU at the end, if
 * any: keep it and prepend it to the next data that arrives.
 * Throws an {@link SmppError} (ESME_RINVCMDLEN) when a command_length is below 16.
 */
export function splitPdus(bytes: Uint8Array): { pdus: Uint8Array[]; rest: Uint8Array } {
  const pdus: Uint8Array[] = [];
  let pos = 0;
  while (bytes.length - pos >= 4) {
    const len = readUintBE(bytes, pos, 4);
    if (len < 16) throw new SmppError(`command_length ${len} at stream offset ${pos} is below the 16-octet header`, 0x02, pos);
    if (bytes.length - pos < len) break;
    pdus.push(bytes.subarray(pos, pos + len));
    pos += len;
  }
  return { pdus, rest: bytes.subarray(pos) };
}

class Cursor {
  p = 16;
  constructor(
    readonly b: Uint8Array,
    readonly h: ErrorHeader,
  ) {}

  fail(msg: string, status = 0x02): never {
    throw new SmppError(msg, status, this.p, this.h);
  }

  u8(name: string): number {
    if (this.p >= this.b.length) this.fail(`PDU ends before ${name}`);
    return this.b[this.p++];
  }

  u32(name: string): number {
    if (this.p + 4 > this.b.length) this.fail(`PDU ends before ${name}`);
    const v = readUintBE(this.b, this.p, 4);
    this.p += 4;
    return v;
  }

  cstr(name: string): string {
    const end = this.b.indexOf(0, this.p);
    if (end < 0) this.fail(this.p >= this.b.length ? `PDU ends before ${name}` : `${name} is not NULL-terminated`);
    const s = latin1(this.b.subarray(this.p, end));
    this.p = end + 1;
    return s;
  }

  bytes(name: string, n: number): Uint8Array {
    if (this.p + n > this.b.length) this.fail(`${name} needs ${n} octets but only ${this.b.length - this.p} are left`, 0x01);
    const v = this.b.slice(this.p, this.p + n);
    this.p += n;
    return v;
  }

  address(out: Record<string, unknown>): void {
    out.dest_addr_ton = this.u8("dest_addr_ton");
    out.dest_addr_npi = this.u8("dest_addr_npi");
    out.destination_addr = this.cstr("destination_addr");
  }
}

function readField(c: Cursor, out: Record<string, unknown>, name: string, kind: Kind): void {
  if (typeof kind === "number") out[name] = c.cstr(name);
  else if (kind === "u8") out[name] = c.u8(name);
  else if (kind === "u32") out[name] = c.u32(name);
  else if (kind === "sm") out.short_message = c.bytes("short_message", c.u8("sm_length"));
  else if (kind === "dests") {
    const n = c.u8("number_of_dests");
    const list: Record<string, unknown>[] = [];
    for (let i = 0; i < n; i++) {
      const flag = c.u8("dest_flag");
      if (flag === 1) {
        const d: Record<string, unknown> = { dest_flag: 1 };
        c.address(d);
        list.push(d);
      } else if (flag === 2) {
        list.push({ dest_flag: 2, dl_name: c.cstr("dl_name") });
      } else {
        c.p--;
        c.fail(`dest_address[${i}] has dest_flag ${flag}; it must be 1 (SME address) or 2 (distribution list)`, 0x40);
      }
    }
    out[name] = list;
  } else {
    const n = c.u8("no_unsuccess");
    const list: Record<string, unknown>[] = [];
    for (let i = 0; i < n; i++) {
      const u: Record<string, unknown> = {};
      c.address(u);
      u.error_status_code = c.u32("error_status_code");
      list.push(u);
    }
    out[name] = list;
  }
}

/**
 * Decode exactly one PDU. `bytes` must be the whole PDU: its length must equal
 * command_length (use {@link splitPdus} to cut a stream into PDUs).
 *
 * Throws an {@link SmppError} on malformed input: a short or inconsistent
 * header, a field that runs past the end, a C-Octet String with no NULL, an
 * sm_length that does not fit, a bad dest_flag, or a broken TLV.
 */
export function decodePdu(bytes: Uint8Array): Pdu {
  const h = readHeader(bytes);
  if (h.command_length !== bytes.length) {
    throw new SmppError(
      `command_length is ${h.command_length} but ${bytes.length} octets were given`,
      0x02,
      0,
      h,
    );
  }
  const name = COMMAND_IDS[h.command_id];
  if (!name) {
    throw new SmppError(`Unknown command_id 0x${h.command_id.toString(16).padStart(8, "0")}`, 0x03, 4, h);
  }
  const head = { command: name, ...h } as Record<string, unknown>;
  delete head.command_length;
  const layout = LAYOUTS[h.command_id];
  if (!layout) {
    // v5.0 broadcast family: framed and named, body kept raw.
    return { ...head, body: bytes.slice(16), tlvs: [] } as unknown as Pdu;
  }
  const c = new Cursor(bytes, h);
  // A response with no body (normal when command_status is an error).
  if (!(isResponse(h.command_id) && bytes.length === 16)) {
    for (const [field, kind] of layout) readField(c, head, field, kind);
  }
  try {
    head.tlvs = decodeTlvs(bytes, c.p);
  } catch (e) {
    if (e instanceof SmppError) e.header = h;
    throw e;
  }
  return head as unknown as Pdu;
}

// ---------------------------------------------------------------------------
// Encoding

function u8(v: unknown, name: string): number {
  const n = v === undefined ? 0 : v;
  if (typeof n !== "number" || !Number.isInteger(n) || n < 0 || n > 0xff) {
    throw new RangeError(`${name} must be an integer from 0 to 255, got ${String(v)}`);
  }
  return n;
}

function u32(v: unknown, name: string): number[] {
  const n = v === undefined ? 0 : v;
  if (typeof n !== "number" || !Number.isInteger(n) || n < 0 || n > 0xffffffff) {
    throw new RangeError(`${name} must be an integer from 0 to 0xFFFFFFFF, got ${String(v)}`);
  }
  return [n >>> 24, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
}

function str(v: unknown, name: string, max: number): number[] {
  if (v !== undefined && typeof v !== "string") throw new TypeError(`${name} must be a string`);
  return cOctetBytes(v ?? "", name, max);
}

function writeAddress(out: number[], d: Record<string, unknown>): void {
  out.push(u8(d.dest_addr_ton, "dest_addr_ton"), u8(d.dest_addr_npi, "dest_addr_npi"));
  out.push(...str(d.destination_addr, "destination_addr", 21));
}

function writeField(out: number[], src: Record<string, unknown>, name: string, kind: Kind): void {
  const v = src[name];
  if (typeof kind === "number") out.push(...str(v, name, kind));
  else if (kind === "u8") out.push(u8(v, name));
  else if (kind === "u32") out.push(...u32(v, name));
  else if (kind === "sm") {
    const sm = (v ?? new Uint8Array(0)) as Uint8Array;
    if (!(sm instanceof Uint8Array)) throw new TypeError("short_message must be a Uint8Array");
    if (sm.length > 254) {
      throw new RangeError(`short_message is ${sm.length} octets; the maximum is 254 (send longer data in the message_payload TLV)`);
    }
    out.push(sm.length);
    for (const b of sm) out.push(b);
  } else if (kind === "dests") {
    const list = (v ?? []) as Record<string, unknown>[];
    if (list.length > 254) throw new RangeError("submit_multi allows at most 254 destinations");
    out.push(list.length);
    for (const d of list) {
      if (d.dest_flag === 2 || (d.dest_flag === undefined && "dl_name" in d)) {
        out.push(2, ...str(d.dl_name, "dl_name", 21));
      } else {
        out.push(1);
        writeAddress(out, d);
      }
    }
  } else {
    const list = (v ?? []) as Record<string, unknown>[];
    out.push(u8(list.length, "no_unsuccess"));
    for (const d of list) {
      writeAddress(out, d);
      out.push(...u32(d.error_status_code, "error_status_code"));
    }
  }
}

/**
 * Encode a PDU to octets. command_length and sm_length (and number_of_dests,
 * no_unsuccess) are computed. Throws a RangeError or TypeError on a value that
 * cannot be encoded (too long, out of range, wrong type).
 *
 * A response with a non-zero command_status and none of its body fields set is
 * sent header only, as v3.4 asks for submit_sm_resp and the other responses.
 */
export function encodePdu(pdu: PduInput): Uint8Array {
  const src = pdu as Record<string, unknown>;
  const id = typeof src.command_id === "number" ? src.command_id : commandId(String(src.command));
  if (src.command !== undefined && COMMAND_IDS[id] !== src.command) {
    throw new RangeError(`command "${String(src.command)}" does not match command_id 0x${id.toString(16)}`);
  }
  const body: number[] = [];
  const layout = LAYOUTS[id];
  if (!layout) {
    const raw = src.body;
    if (raw !== undefined && !(raw instanceof Uint8Array)) throw new TypeError("body must be a Uint8Array");
    if (!COMMAND_IDS[id]) throw new RangeError(`Unknown command_id 0x${id.toString(16)}`);
    if (raw) for (const b of raw) body.push(b);
  } else {
    const status = (src.command_status as number | undefined) ?? 0;
    const headerOnly = isResponse(id) && status !== 0 && layout.every(([f]) => src[f] === undefined);
    if (!headerOnly) for (const [field, kind] of layout) writeField(body, src, field, kind);
    for (const b of encodeTlvs(src.tlvs as TlvsInput | undefined)) body.push(b);
  }
  const total = 16 + body.length;
  const out = new Uint8Array(total);
  out.set(u32(total, "command_length"), 0);
  out.set(u32(id, "command_id"), 4);
  out.set(u32(src.command_status, "command_status"), 8);
  out.set(u32(src.sequence_number, "sequence_number"), 12);
  out.set(body, 16);
  return out;
}

/** Find a TLV in a decoded PDU by spec name or tag; returns its value or undefined. */
export function getTlv(pdu: { tlvs: Tlv[] }, nameOrTag: string | number): Tlv["value"] | undefined {
  const hit = pdu.tlvs.find((t) => (typeof nameOrTag === "number" ? t.tag === nameOrTag : t.name === nameOrTag));
  return hit?.value;
}
