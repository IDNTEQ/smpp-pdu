/**
 * Optional parameters (TLVs): value types, and encoding and decoding of a
 * TLV stream (SMPP v3.4 §3.2.4 and §5.3).
 */

import { TLV_TAGS } from "./constants.js";
import { SmppError } from "./errors.js";
import { readUintBE } from "./hex.js";

/** A decoded TLV value: a number for Integer TLVs, a string for C-Octet Strings, otherwise the octets. */
export type TlvValue = number | string | Uint8Array;

/** A decoded TLV. `name` is the spec name; it is absent for tags outside the standard list. */
export interface Tlv {
  tag: number;
  name?: string;
  value: TlvValue;
}

/** A TLV to encode, by tag number or by spec name. */
export interface TlvInput {
  tag: number | string;
  value: TlvValue;
}

/** TLVs to encode: a list (keeps order and allows unknown tags) or an object keyed by spec name. */
export type TlvsInput = TlvInput[] | Record<string, TlvValue | undefined>;

/**
 * Value type of each standard TLV (v3.4 §5.3.2, v5.0 §4.8.4):
 * 1, 2 or 4 = Integer of that many octets; 0 = C-Octet String;
 * a negative number = Octet String of exactly that many octets.
 * Tags not listed are variable-length Octet Strings (Uint8Array).
 */
export const TLV_TYPES: Record<number, number> = {
  0x0005: 1, // dest_addr_subunit
  0x0006: 1, // dest_network_type
  0x0007: 1, // dest_bearer_type
  0x0008: 2, // dest_telematics_id
  0x000d: 1, // source_addr_subunit
  0x000e: 1, // source_network_type
  0x000f: 1, // source_bearer_type
  0x0010: 1, // source_telematics_id
  0x0017: 4, // qos_time_to_live
  0x0019: 1, // payload_type
  0x001d: 0, // additional_status_info_text
  0x001e: 0, // receipted_message_id
  0x0030: 1, // ms_msg_wait_facilities
  0x0201: 1, // privacy_indicator
  0x0204: 2, // user_message_reference
  0x0205: 1, // user_response_code
  0x020a: 2, // source_port
  0x020b: 2, // destination_port
  0x020c: 2, // sar_msg_ref_num
  0x020d: 1, // language_indicator
  0x020e: 1, // sar_total_segments
  0x020f: 1, // sar_segment_seqnum
  0x0210: 1, // sc_interface_version
  0x0302: 1, // callback_num_pres_ind
  0x0304: 1, // number_of_messages
  0x0420: 1, // dpf_result
  0x0421: 1, // set_dpf
  0x0422: 1, // ms_availability_status
  0x0423: -3, // network_error_code: network type + 2-octet error code
  0x0425: 1, // delivery_failure_reason
  0x0426: 1, // more_messages_to_send
  0x0427: 1, // message_state
  0x0428: 1, // congestion_state (v5.0)
  0x0501: 1, // ussd_service_op
  0x1201: 1, // display_time
  0x1203: 2, // sms_signal
  0x1204: 1, // ms_validity
  0x1380: 1, // its_reply_type
  0x1383: -2, // its_session_info
};

let byName: Map<string, number> | undefined;

/** Tag number for a TLV spec name (or the number itself). Throws on an unknown name. */
export function tlvTag(nameOrTag: number | string): number {
  if (typeof nameOrTag === "number") return nameOrTag;
  if (!byName) {
    byName = new Map();
    for (const [tag, name] of Object.entries(TLV_TAGS)) byName.set(name, Number(tag));
  }
  const tag = byName.get(nameOrTag);
  if (tag === undefined) throw new RangeError(`Unknown TLV name "${nameOrTag}"`);
  return tag;
}

function latin1Bytes(s: string, what: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c > 0xff || c === 0) throw new RangeError(`${what}: character ${JSON.stringify(s[i])} cannot be sent in a C-Octet String`);
    out.push(c);
  }
  return out;
}

/** Octets of a C-Octet String: the text and its NULL terminator. */
export function cOctetBytes(s: string, what: string, max?: number): number[] {
  const out = latin1Bytes(s, what);
  if (max && out.length > max - 1) throw new RangeError(`${what} is ${out.length} octets; the maximum is ${max - 1} plus the NULL`);
  out.push(0);
  return out;
}

export function latin1(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return s;
}

/** Encode one TLV value for a tag into octets. */
export function encodeTlvValue(tag: number, value: TlvValue): number[] {
  const type = TLV_TYPES[tag];
  const what = `TLV ${TLV_TAGS[tag] ?? "0x" + tag.toString(16).padStart(4, "0")}`;
  if (value instanceof Uint8Array) {
    if (type !== undefined && type < 0 && value.length !== -type) {
      throw new RangeError(`${what} must be ${-type} octets, got ${value.length}`);
    }
    return Array.from(value);
  }
  if (typeof value === "string") {
    if (type !== 0 && type !== undefined) throw new TypeError(`${what} takes ${type > 0 ? "a number" : "octets"}, not a string`);
    return type === 0 ? cOctetBytes(value, what) : latin1Bytes(value, what);
  }
  if (type === undefined || type <= 0) throw new TypeError(`${what} takes ${type === 0 ? "a string" : "octets"}, not a number`);
  const max = 2 ** (8 * type);
  if (!Number.isInteger(value) || value < 0 || value >= max) {
    throw new RangeError(`${what} must be an integer from 0 to ${max - 1}, got ${value}`);
  }
  const out: number[] = [];
  for (let i = type - 1; i >= 0; i--) out.push(Math.floor(value / 256 ** i) & 0xff);
  return out;
}

/** Encode TLVs into octets (tag, length, value per TLV). */
export function encodeTlvs(tlvs: TlvsInput | undefined): number[] {
  if (!tlvs) return [];
  const list: TlvInput[] = Array.isArray(tlvs)
    ? tlvs
    : Object.entries(tlvs)
        .filter((e): e is [string, TlvValue] => e[1] !== undefined)
        .map(([tag, value]) => ({ tag, value }));
  const out: number[] = [];
  for (const t of list) {
    const tag = tlvTag(t.tag);
    if (!Number.isInteger(tag) || tag < 0 || tag > 0xffff) throw new RangeError(`TLV tag ${tag} is not a 16-bit value`);
    const val = encodeTlvValue(tag, t.value);
    if (val.length > 0xffff) throw new RangeError(`TLV 0x${tag.toString(16)} value is ${val.length} octets; the maximum is 65535`);
    out.push(tag >> 8, tag & 0xff, val.length >> 8, val.length & 0xff);
    for (const b of val) out.push(b);
  }
  return out;
}

/**
 * Decode a TLV stream that fills `bytes` from `start` to the end.
 * Throws an {@link SmppError} on a TLV that does not fit (ESME_RINVOPTPARSTREAM)
 * or a standard TLV with the wrong length (ESME_RINVPARLEN).
 */
export function decodeTlvs(bytes: Uint8Array, start = 0): Tlv[] {
  const out: Tlv[] = [];
  let p = start;
  while (p < bytes.length) {
    if (bytes.length - p < 4) {
      throw new SmppError(`${bytes.length - p} octet(s) at offset ${p} are too few for a TLV header`, 0xc0, p);
    }
    const tag = readUintBE(bytes, p, 2);
    const len = readUintBE(bytes, p + 2, 2);
    const name = TLV_TAGS[tag];
    const label = name ?? `0x${tag.toString(16).padStart(4, "0")}`;
    if (p + 4 + len > bytes.length) {
      throw new SmppError(`TLV ${label} at offset ${p} declares ${len} octets but only ${bytes.length - p - 4} follow`, 0xc0, p);
    }
    const val = bytes.slice(p + 4, p + 4 + len);
    const type = TLV_TYPES[tag];
    let value: TlvValue = val;
    if (type !== undefined && type !== 0 && len !== Math.abs(type)) {
      throw new SmppError(`TLV ${label} at offset ${p} has length ${len}; it must be ${Math.abs(type)}`, 0xc2, p);
    }
    if (type !== undefined && type > 0) value = readUintBE(val, 0, type);
    else if (type === 0) value = latin1(len && val[len - 1] === 0 ? val.subarray(0, len - 1) : val);
    out.push(name ? { tag, name, value } : { tag, value });
    p += 4 + len;
  }
  return out;
}
