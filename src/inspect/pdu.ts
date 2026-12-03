/**
 * Annotated SMPP v3.4 + v5.0 PDU decoder, for inspecting captures and logs.
 *
 * Real byte-level parsing: frames a stream on command_length, decodes the
 * 16-byte header, then the mandatory body per command_id, then the TLV stream.
 * Every field carries a byte offset (from the start of the pasted stream) and
 * a length so the UI can hover-highlight between the hex pane and the decoded
 * table. Never throws on malformed input — it stops at the first field that is
 * not there and reports it, because broken PDUs are exactly what people paste.
 * Missing bytes are never shown as zero-valued fields.
 */

import { readUintBE, toHex } from "../hex.js";
import { decodeDcs, type DcsInfo } from "../text/dcs.js";
import {
  COMMAND_IDS,
  isResponse,
  lookupStatus,
  TON,
  NPI,
  esmMessageType,
  tlvName,
  MESSAGE_STATE,
  USSD_SERVICE_OPS,
} from "../constants.js";
import { decodeEsmClass, decodeRegisteredDelivery, describePort, DLR_STAT } from "./explain.js";
import { decodeGsm7, unpack7bit, septetsToString } from "../text/gsm7.js";

export type FieldFlag = "error" | "warn" | "info" | "ok";

export interface Field {
  name: string;
  /** Offset from the start of the whole decoded stream. */
  offset: number;
  length: number;
  raw: string;
  value: string;
  note?: string;
  spec?: string;
  flag?: FieldFlag;
  children?: Field[];
}

export interface ConcatInfo {
  ref: number;
  total: number;
  seq: number;
  source: "udh" | "sar";
}

export interface DecodedPdu {
  index: number;
  offset: number;
  commandLength: number;
  commandId: number;
  commandName: string;
  commandStatus: number;
  statusName: string;
  statusMeaning: string;
  sequenceNumber: number;
  isResponse: boolean;
  fields: Field[];
  errors: string[];
  warnings: string[];
  truncated: boolean;
  concat?: ConcatInfo;
  decodedText?: string;
  sourceAddr?: string;
  destAddr?: string;
  rawHex: string;
}

export interface ConcatGroup {
  ref: number;
  total: number;
  /** Where the segment numbers came from: a UDH or the sar_* TLVs. */
  source: "udh" | "sar";
  sourceAddr: string;
  destAddr: string;
  /** Distinct segment numbers seen, ascending. */
  present: number[];
  missing: number[];
  /** Segment numbers that arrived more than once (first copy is used). */
  duplicates: number[];
  /** True when a repeated segment carried different text from the first copy. */
  conflict: boolean;
  reassembled?: string;
  complete: boolean;
}

export interface DecodeResult {
  pdus: DecodedPdu[];
  concatGroups: ConcatGroup[];
  errors: string[];
}

/** Charset choices for the message text. "auto" follows data_coding. */
export const CHARSET_OVERRIDES = [
  "auto",
  "GSM 7-bit",
  "GSM 7-bit (packed)",
  "IA5/ASCII",
  "Latin-1",
  "ISO-8859-5",
  "ISO-8859-8",
  "UCS-2",
  "hex",
] as const;
export type CharsetOverride = (typeof CHARSET_OVERRIDES)[number];

export interface DecodeOptions {
  /** Decode message text with this charset instead of the one data_coding names. */
  charset?: CharsetOverride;
}

/** Thrown when a mandatory field starts at or after the end of the PDU. */
class MissingField extends Error {
  constructor(
    public field: string,
    public at: number,
  ) {
    super(`PDU ends before ${field}`);
  }
}

/** Cursor reader over one PDU that emits {@link Field}s with stream offsets. */
class Reader {
  pos = 0;
  constructor(
    public bytes: Uint8Array,
    public base: number, // offset of this PDU within the whole stream
  ) {}

  get remaining(): number {
    return Math.max(0, this.bytes.length - this.pos);
  }

  private need(name: string, n: number): void {
    if (this.remaining < n) throw new MissingField(name, this.base + this.pos);
  }

  u8(name: string, decode?: (v: number) => string, spec?: string): Field {
    this.need(name, 1);
    const offset = this.pos;
    const v = this.bytes[offset];
    this.pos += 1;
    return {
      name,
      offset: this.base + offset,
      length: 1,
      raw: toHex([v]),
      value: decode ? decode(v) : `0x${toHex([v])} (${v})`,
      spec,
    };
  }

  u32(name: string, decode?: (v: number) => string, spec?: string): Field {
    this.need(name, 4);
    const offset = this.pos;
    const v = readUintBE(this.bytes, offset, 4);
    this.pos += 4;
    return {
      name,
      offset: this.base + offset,
      length: 4,
      raw: toHex(this.bytes.subarray(offset, offset + 4)),
      value: decode ? decode(v) : String(v),
      spec,
    };
  }

  /** C-Octet String: NULL-terminated. Returns field + string value. */
  cOctet(name: string, max: number, spec?: string): { field: Field; str: string } {
    this.need(name, 1);
    const start = this.pos;
    let end = start;
    while (end < this.bytes.length && this.bytes[end] !== 0x00) end++;
    const strBytes = this.bytes.subarray(start, end);
    const includesNull = end < this.bytes.length;
    const consumed = includesNull ? end - start + 1 : end - start;
    this.pos = start + consumed;
    const str = latin1(strBytes);
    const field: Field = {
      name,
      offset: this.base + start,
      length: consumed,
      raw: toHex(this.bytes.subarray(start, start + consumed)),
      value: str === "" ? "(empty)" : str,
      spec,
    };
    if (!includesNull) {
      field.flag = "error";
      field.note = "Not NULL-terminated (ran to the end of the PDU).";
    } else if (max && strBytes.length > max - 1) {
      field.flag = "warn";
      field.note = `Exceeds spec max of ${max} octets incl. NULL.`;
    }
    return { field, str };
  }

  /** Read raw octets; a short read gives a truncated field, never a negative length. */
  octets(name: string, len: number, spec?: string): { field: Field; slice: Uint8Array } {
    const start = this.pos;
    const actual = Math.min(len, this.remaining);
    const slice = this.bytes.subarray(start, start + actual);
    this.pos = start + actual;
    const field: Field = {
      name,
      offset: this.base + start,
      length: actual,
      raw: toHex(slice),
      value: actual === 0 ? "(none)" : `${actual} octets`,
      spec,
    };
    if (actual < len) {
      field.flag = "error";
      field.note = `Truncated: expected ${len} octets, only ${actual} present.`;
    }
    return { field, slice };
  }
}

/** ISO-8859-1: each octet is the code point of the same value. */
function latin1(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return s;
}

const tonDecode = (v: number) => `${v}: ${TON[v] ?? "reserved"}`;
const npiDecode = (v: number) => `${v}: ${NPI[v] ?? "reserved"}`;
const hex4 = (tag: number) => `0x${tag.toString(16).padStart(4, "0")}`;

interface TlvHit {
  val: Uint8Array;
  /** Stream offset of the first value octet. */
  valOffset: number;
  field: Field;
  /** False when the value is truncated or has the wrong size for its tag. */
  ok: boolean;
}

/** Value sizes fixed by the spec for the TLVs this decoder interprets. */
const TLV_FIXED_LEN: Record<number, number> = {
  0x0204: 2, // user_message_reference
  0x020a: 2, // source_port
  0x020b: 2, // destination_port
  0x020c: 2, // sar_msg_ref_num
  0x020e: 1, // sar_total_segments
  0x020f: 1, // sar_segment_seqnum
  0x0423: 3, // network_error_code
  0x0427: 1, // message_state
  0x0501: 1, // ussd_service_op
};

/** Parse the TLV stream from the current reader position to end of PDU. */
function parseTlvs(r: Reader): { fields: Field[]; byTag: Map<number, TlvHit> } {
  const fields: Field[] = [];
  const byTag = new Map<number, TlvHit>();
  while (r.remaining >= 4) {
    const tagOff = r.pos;
    const tag = readUintBE(r.bytes, tagOff, 2);
    const len = readUintBE(r.bytes, tagOff + 2, 2);
    const valStart = tagOff + 4;
    const actual = Math.min(len, r.bytes.length - valStart);
    const val = r.bytes.subarray(valStart, valStart + actual);
    r.pos = valStart + actual;
    const info = tlvName(tag);
    const expected = TLV_FIXED_LEN[tag];
    const truncated = actual < len;
    const wrongSize = !truncated && expected !== undefined && val.length !== expected;
    const field: Field = {
      name: `TLV ${info.name} (${hex4(tag)})`,
      offset: r.base + tagOff,
      length: 4 + actual,
      raw: toHex(r.bytes.subarray(tagOff, valStart + actual)),
      value: wrongSize
        ? `invalid length ${val.length} (this TLV is ${expected} octet${expected === 1 ? "" : "s"})`
        : truncated
          ? (val.length ? toHex(val, { group: true }) : "(empty)")
          : renderTlvValue(tag, val),
      children: [
        {
          name: "tag",
          offset: r.base + tagOff,
          length: 2,
          raw: toHex(r.bytes.subarray(tagOff, tagOff + 2)),
          value: hex4(tag),
        },
        {
          name: "length",
          offset: r.base + tagOff + 2,
          length: 2,
          raw: toHex(r.bytes.subarray(tagOff + 2, tagOff + 4)),
          value: String(len),
        },
        {
          name: "value",
          offset: r.base + valStart,
          length: actual,
          raw: toHex(val),
          value: val.length ? toHex(val, { group: true }) : "(empty)",
        },
      ],
    };
    if (!info.known) {
      field.flag = "info";
      field.note = info.vendor
        ? "Tag is in the SMSC vendor-specific range (0x1400-0x3FFF); shown as raw bytes."
        : "Tag is not in the standard SMPP v3.4 / v5.0 list; shown as raw bytes.";
    }
    if (truncated) {
      field.flag = "error";
      field.note = `Truncated TLV: declared length ${len}, only ${actual} present.`;
    } else if (wrongSize) {
      field.flag = "error";
      field.note = `Invalid parameter length for ${info.name}.`;
    }
    if (byTag.has(tag)) {
      if (!field.flag) field.flag = "warn";
      field.note = `${field.note ? field.note + " " : ""}Duplicate TLV; the first occurrence is used.`;
    } else {
      byTag.set(tag, { val, valOffset: r.base + valStart, field, ok: !truncated && !wrongSize });
    }
    fields.push(field);
  }
  if (r.remaining > 0) {
    fields.push({
      name: "trailing bytes",
      offset: r.base + r.pos,
      length: r.remaining,
      raw: toHex(r.bytes.subarray(r.pos)),
      value: `${r.remaining} leftover octet(s), not a complete TLV`,
      flag: "warn",
    });
    r.pos = r.bytes.length;
  }
  return { fields, byTag };
}

function renderTlvValue(tag: number, val: Uint8Array): string {
  switch (tag) {
    case 0x001e: // receipted_message_id (C-Octet)
    case 0x001d: // additional_status_info_text
      return latin1(val).replace(/\0+$/, "");
    case 0x0427: // message_state
      return `${val[0]}: ${MESSAGE_STATE[val[0]] ?? "reserved"}`;
    case 0x0423: // network_error_code (3 octets: type + 2)
      return `type ${val[0]}, error 0x${toHex(val.subarray(1, 3))}`;
    case 0x020c: // sar_msg_ref_num (2)
    case 0x0204: // user_message_reference
      return String(readUintBE(val, 0, 2));
    case 0x020e: // sar_total_segments (1)
    case 0x020f: // sar_segment_seqnum (1)
      return String(val[0]);
    case 0x020a: // source_port (2)
    case 0x020b: // destination_port (2)
      return `port ${describePort(readUintBE(val, 0, 2))}`;
    case 0x0424: // message_payload
      return `${val.length} octet payload`;
    case 0x0501: { // ussd_service_op
      const v = val[0];
      const label = USSD_SERVICE_OPS[v] ?? (v >= 32 ? "vendor-specific USSD operation" : "reserved");
      return `${v}: ${label}`;
    }
    default:
      // Integer TLVs (v3.4 §5.3.2) shown as numbers; anything else as hex.
      if (INTEGER_TLVS.has(tag) && (val.length === 1 || val.length === 2 || val.length === 4)) {
        return String(readUintBE(val, 0, val.length));
      }
      return val.length ? toHex(val, { group: true }) : "(empty)";
  }
}

/** TLVs whose value is an Integer in SMPP v3.4 §5.3.2 / v5.0 §4.8.4. */
const INTEGER_TLVS = new Set([
  0x0005, 0x0006, 0x0007, 0x0008, 0x000d, 0x000e, 0x000f, 0x0010, 0x0017, 0x0019, 0x0030,
  0x0201, 0x0205, 0x020d, 0x0210, 0x0302, 0x0304, 0x0420, 0x0421, 0x0422, 0x0425, 0x0426,
  0x0428, 0x1201, 0x1203, 0x1204, 0x1380,
]);

/**
 * Read a TON / NPI / address triple, pushing each field as it is read so the
 * fields that are present still show when the PDU ends part-way through.
 */
function decodeAddressTriple(
  r: Reader,
  out: Field[],
  prefix: string,
  spec: string,
  max = 21,
): string {
  out.push(r.u8(`${prefix}_ton`, tonDecode, spec));
  out.push(r.u8(`${prefix}_npi`, npiDecode, spec));
  // The spec names the destination triple dest_addr_ton, dest_addr_npi,
  // destination_addr (v3.4 §4.4.1).
  const addr = r.cOctet(prefix === "dest_addr" ? "destination_addr" : prefix, max, spec);
  out.push(addr.field);
  return addr.str;

}

interface UdhResult {
  fields: Field[];
  concat?: ConcatInfo;
  headerLen: number;
  error?: string;
  /** National language shift table ids named by the UDH (TS 23.040 IEI 0x24/0x25). */
  languageShift: number[];
}

/** Decode a User Data Header from the front of a message payload. */
function parseUdh(payload: Uint8Array, base: number): UdhResult {
  const udhl = payload[0];
  const total = udhl + 1;
  const fields: Field[] = [];
  const languageShift: number[] = [];
  let concat: ConcatInfo | undefined;
  const udhlField: Field = {
    name: "UDHL",
    offset: base,
    length: 1,
    raw: toHex([udhl]),
    value: `${udhl} octet header`,
  };
  fields.push(udhlField);
  if (total > payload.length) {
    const error = `UDHL says the header is ${udhl} octets but only ${payload.length - 1} follow.`;
    udhlField.flag = "error";
    udhlField.note = error;
    return { fields, headerLen: payload.length, error, languageShift };
  }

  let error: string | undefined;
  let p = 1;
  while (p < total) {
    if (p + 2 > total) {
      error = `Information element at UDH offset ${p} is cut off by the UDH length.`;
      break;
    }
    const iei = payload[p];
    const ielen = payload[p + 1];
    const dataStart = p + 2;
    if (dataStart + ielen > total) {
      error = `Information element 0x${toHex([iei])} declares ${ielen} octets, which runs past the ${udhl}-octet UDH.`;
      fields.push({
        name: `IEI 0x${toHex([iei]).toLowerCase()}`,
        offset: base + p,
        length: total - p,
        raw: toHex(payload.subarray(p, total)),
        value: "malformed information element",
        flag: "error",
        note: error,
      });
      break;
    }
    const data = payload.subarray(dataStart, dataStart + ielen);
    const field: Field = {
      name: `IEI 0x${toHex([iei]).toLowerCase()}`,
      offset: base + p,
      length: 2 + ielen,
      raw: toHex(payload.subarray(p, dataStart + ielen)),
      value: toHex(data, { group: true }),
    };
    if (iei === 0x00 || iei === 0x08) {
      const wide = iei === 0x08;
      field.name = wide ? "Concatenation (16-bit ref)" : "Concatenation (8-bit ref)";
      if (ielen !== (wide ? 4 : 3)) {
        field.flag = "error";
        field.note = `Concatenation element must be ${wide ? 4 : 3} octets, found ${ielen}.`;
      } else {
        const ref = wide ? (data[0] << 8) | data[1] : data[0];
        const parts = data[wide ? 2 : 1];
        const seq = data[wide ? 3 : 2];
        field.value = `ref ${ref}, part ${seq}/${parts}`;
        if (parts === 0 || seq === 0 || seq > parts) {
          field.flag = "warn";
          field.note = "Part number is outside 1..total; not used for reassembly.";
        } else {
          concat = { ref, total: parts, seq, source: "udh" };
        }
      }
    } else if (iei === 0x04 || iei === 0x05) {
      field.name = iei === 0x04 ? "Application port (8-bit)" : "Application port (16-bit)";
      const wide = iei === 0x05;
      if (ielen === (wide ? 4 : 2)) {
        const dst = wide ? (data[0] << 8) | data[1] : data[0];
        const src = wide ? (data[2] << 8) | data[3] : data[1];
        field.value = `destination port ${describePort(dst)}; originator port ${describePort(src)}`;
      }
    } else if (iei === 0x24 || iei === 0x25) {
      field.name = iei === 0x24 ? "National language single shift" : "National language locking shift";
      if (ielen === 1) {
        languageShift.push(data[0]);
        field.value = `language table ${data[0]}`;
      }
    }
    fields.push(field);
    p = dataStart + ielen;
  }
  if (error) concat = undefined;
  return { fields, concat, headerLen: total, error, languageShift };
}

interface TextResult {
  text: string;
  problems: string[];
}

/** Convert message octets to text in the named charset. */
function decodeText(payload: Uint8Array, charset: string): TextResult {
  const problems: string[] = [];
  switch (charset) {
    case "UCS-2": {
      const even = payload.length - (payload.length % 2);
      if (even !== payload.length) {
        problems.push(`UCS-2 text has an odd number of octets (${payload.length}); the last octet is left out.`);
      }
      let text = "";
      for (let i = 0; i < even; i += 2) text += String.fromCharCode((payload[i] << 8) | payload[i + 1]);
      return { text, problems };
    }
    case "Latin-1":
      return { text: latin1(payload), problems };
    case "IA5/ASCII": {
      let text = "";
      let bad = 0;
      for (const b of payload) {
        if (b < 0x80) text += String.fromCharCode(b);
        else {
          text += "�";
          bad++;
        }
      }
      if (bad) problems.push(`${bad} octet(s) above 0x7F are not ASCII; shown as �.`);
      return { text, problems };
    }
    case "ISO-8859-5":
    case "ISO-8859-8":
      try {
        return { text: new TextDecoder(charset.toLowerCase()).decode(payload), problems };
      } catch {
        problems.push(`${charset} is not available in this browser; text shown as hex.`);
        return { text: toHex(payload, { group: true }), problems };
      }
    case "GSM 7-bit":
    case "SMSC default": {
      // Over SMPP, GSM 7-bit is normally unpacked (one septet per octet).
      const high = payload.filter((b) => b >= 0x80).length;
      if (high) {
        problems.push(
          `${high} octet(s) above 0x7F cannot be unpacked GSM 7-bit septets; the text may be packed or in another charset.`,
        );
      }
      return { text: decodeGsm7(payload, { packed: false }), problems };
    }
    case "GSM 7-bit (packed)":
      return { text: decodeGsm7(payload, { packed: true }), problems };
    default:
      return { text: toHex(payload, { group: true }), problems };
  }
}

interface MessageResult {
  fields: Field[];
  text: string;
  concat?: ConcatInfo;
  errors: string[];
  warnings: string[];
}

/** Decode a message payload (short_message or message_payload TLV) to text. */
function decodeMessage(
  slice: Uint8Array,
  dcs: DcsInfo | null,
  udhi: boolean,
  base: number,
  opts: DecodeOptions,
): MessageResult {
  const fields: Field[] = [];
  const errors: string[] = [];
  const warnings: string[] = [];
  let payload = slice;
  let concat: ConcatInfo | undefined;
  let udhLen = 0;
  let languageShift: number[] = [];
  if (udhi && slice.length > 0) {
    const udh = parseUdh(slice, base);
    fields.push({
      name: "User Data Header",
      offset: base,
      length: udh.headerLen,
      raw: toHex(slice.subarray(0, udh.headerLen)),
      value: udh.error ? "malformed UDH" : "UDH present (esm_class UDHI bit set)",
      flag: udh.error ? "error" : undefined,
      note: udh.error,
      children: udh.fields,
    });
    if (udh.error) errors.push(`Malformed User Data Header: ${udh.error}`);
    concat = udh.concat;
    udhLen = udh.headerLen;
    languageShift = udh.languageShift;
    payload = slice.subarray(udh.headerLen);
  }

  const override = opts.charset && opts.charset !== "auto" ? opts.charset : undefined;
  const charset = override ?? (dcs ? dcs.charset : "SMSC default");
  const notes: string[] = [];
  let fillNote: string | undefined;
  let decoded: TextResult;
  if (charset === "GSM 7-bit (packed)" && udhLen > 0) {
    // TS 23.040 §9.2.3.24: packed user data is one septet stream that includes
    // the UDH; fill bits after the UDH make the text start on a septet
    // boundary. Unpack the whole stream and skip the septets the UDH covers.
    const headerSeptets = Math.ceil((udhLen * 8) / 7);
    const fill = headerSeptets * 7 - udhLen * 8;
    const septets = unpack7bit(slice).slice(headerSeptets);
    decoded = { text: septetsToString(septets), problems: [] };
    fillNote = `${fill} fill bit${fill === 1 ? "" : "s"} after the ${udhLen}-octet UDH skipped (TS 23.040 §9.2.3.24)`;
  } else {
    decoded = decodeText(payload, charset);
  }
  warnings.push(...decoded.problems);

  if (override) notes.push(`Decoded as ${override} (charset override)`);
  else if (!dcs) notes.push("Decoded as the SMSC default alphabet: this PDU has no data_coding field, so the coding of the original message applies");
  else notes.push(`Decoded as ${charset}`);
  if (dcs?.note && !override) notes.push(dcs.note);
  if (fillNote) notes.push(fillNote);
  if (charset === "GSM 7-bit (packed)") {
    notes.push("Packed septets carry no character count: a final @ may be padding");
  }
  if (languageShift.length > 0 && /GSM|SMSC default/.test(charset)) {
    const w = `The UDH selects national language shift table ${languageShift.join(", ")} (TS 23.038 §6.2.1.2). Only the default GSM alphabet is implemented here, so some characters may be shown wrongly.`;
    warnings.push(w);
  }

  fields.push({
    name: "message text",
    offset: base + udhLen,
    length: payload.length,
    raw: toHex(payload),
    value: decoded.text || "(empty)",
    note: notes.join(". ").replace(/\.\./g, "."),
    flag: decoded.problems.length ? "warn" : undefined,
  });
  return { fields, text: decoded.text, concat, errors, warnings };
}

const RECEIPT_KEYS = ["id", "sub", "dlvrd", "submit date", "done date", "stat", "err"];

/**
 * Parse a v3.4 Appendix B delivery-receipt text into named fields.
 *
 * The keys come in a fixed order (id, sub, dlvrd, submit date, done date,
 * stat, err, text) and are matched without regard to case. Everything after
 * the first `text:` is the message excerpt and is never searched for keys; a
 * key that repeats, or appears out of order, is treated as part of a value.
 */
export function parseDeliveryReceipt(text: string): Field[] | null {
  const textAt = text.search(/(?:^|\s)text:/i);
  const head = textAt >= 0 ? text.slice(0, textAt) : text;
  const tail = textAt >= 0 ? text.slice(textAt).replace(/^\s*text:/i, "") : undefined;

  const found: { key: string; keyStart: number; valueStart: number }[] = [];
  const re = /(?:^|\s)(id|submit date|sub|dlvrd|done date|stat|err):/gi;
  let lastOrder = -1;
  let m: RegExpExecArray | null;
  while ((m = re.exec(head)) !== null) {
    const key = m[1].toLowerCase();
    const order = RECEIPT_KEYS.indexOf(key);
    if (order <= lastOrder) continue; // repeated or out of order: not a key
    lastOrder = order;
    found.push({ key, keyStart: m.index, valueStart: m.index + m[0].length });
  }
  if (!found.some((f) => f.key === "id") || !found.some((f) => f.key === "stat")) return null;

  const fields: Field[] = found.map((f, i) => {
    const end = i + 1 < found.length ? found[i + 1].keyStart : head.length;
    const value = head.slice(f.valueStart, end).trim();
    const field: Field = { name: f.key, offset: 0, length: 0, raw: "", value };
    if (f.key === "stat") {
      const info = DLR_STAT[value.toUpperCase()];
      field.note = info ? `${value}: ${info}` : `${value}: non-standard stat value`;
      field.flag = info ? "ok" : "warn";
    }
    return field;
  });
  if (tail !== undefined) {
    fields.push({ name: "text", offset: 0, length: 0, raw: "", value: tail.replace(/^ /, "") });
  }
  return fields;
}

interface MessageContext {
  commandId: number;
  esm: number;
  /** null when the PDU has no data_coding field (replace_sm). */
  dcs: DcsInfo | null;
  sm?: { field: Field; slice: Uint8Array };
  tlvs: Map<number, TlvHit>;
  opts: DecodeOptions;
}

/**
 * Decode the user data of a message PDU from short_message or, when that is
 * empty, the message_payload TLV; then pick up concatenation info (UDH or
 * sar_* TLVs) and a delivery receipt if the PDU carries one.
 */
function finishMessage(pdu: DecodedPdu, ctx: MessageContext): void {
  const udhi = (ctx.esm & 0x40) !== 0;
  const payloadTlv = ctx.tlvs.get(0x0424);
  const smLen = ctx.sm?.slice.length ?? 0;

  if (payloadTlv && smLen > 0) {
    pdu.warnings.push("Both short_message and message_payload present (spec-invalid; seen in the wild). The text shown is from short_message.");
  }

  let parent: Field | undefined;
  let slice: Uint8Array | undefined;
  let base = 0;
  if (ctx.sm && (smLen > 0 || !payloadTlv)) {
    parent = ctx.sm.field;
    slice = ctx.sm.slice;
    base = ctx.sm.field.offset;
  } else if (payloadTlv) {
    parent = payloadTlv.field;
    slice = payloadTlv.val;
    base = payloadTlv.valOffset;
  }

  let text = "";
  if (parent && slice) {
    const msg = decodeMessage(slice, ctx.dcs, udhi, base, ctx.opts);
    parent.children = [...(parent.children ?? []), ...msg.fields];
    pdu.errors.push(...msg.errors);
    pdu.warnings.push(...msg.warnings);
    pdu.decodedText = msg.text;
    text = msg.text;
    if (msg.concat) pdu.concat = msg.concat;
  }

  // sar_* concatenation (alternative to a UDH): all three TLVs are needed.
  const sarRef = ctx.tlvs.get(0x020c);
  const sarTotal = ctx.tlvs.get(0x020e);
  const sarSeq = ctx.tlvs.get(0x020f);
  if (sarRef || sarTotal || sarSeq) {
    if (!sarRef || !sarTotal || !sarSeq) {
      pdu.warnings.push("Incomplete sar_* set: sar_msg_ref_num, sar_total_segments and sar_segment_seqnum must all be present. Not used for reassembly.");
    } else if (!sarRef.ok || !sarTotal.ok || !sarSeq.ok) {
      pdu.warnings.push("A sar_* TLV has an invalid length. Not used for reassembly.");
    } else {
      const total = sarTotal.val[0];
      const seq = sarSeq.val[0];
      if (total === 0 || seq === 0 || seq > total) {
        pdu.warnings.push(`sar_segment_seqnum ${seq} is outside 1..${total}. Not used for reassembly.`);
      } else if (!pdu.concat) {
        pdu.concat = { ref: readUintBE(sarRef.val, 0, 2), total, seq, source: "sar" };
      }
    }
  }

  // Delivery receipt: deliver_sm (or SMSC→ESME data_sm) with message type 1.
  const isDelivery = ctx.commandId === 0x00000005 || ctx.commandId === 0x00000103;
  if (isDelivery && esmMessageType(ctx.esm) === 1 && text && parent) {
    const dlr = parseDeliveryReceipt(text);
    if (dlr) {
      pdu.fields.push({
        name: "delivery receipt (parsed)",
        offset: base,
        length: slice?.length ?? 0,
        raw: "",
        value: "v3.4 Appendix B receipt",
        flag: "info",
        children: dlr,
      });
    }
  }
}

function bitChildren(parent: Field, lines: string[]): Field[] {
  return lines.map((s) => ({ name: "bits", offset: parent.offset, length: 1, raw: parent.raw, value: s }));
}

/**
 * submit_multi destination list (v3.4 §4.5.1.1): number_of_dests, then per
 * destination a dest_flag (1 = SME address, 2 = distribution list name) and
 * the address or list name. Returns the destinations, comma-separated.
 */
function decodeDestList(r: Reader, pdu: DecodedPdu, spec: string): string {
  const nField = r.u8("number_of_dests", (v) => String(v), spec);
  const n = parseInt(nField.raw, 16);
  if (n === 0) {
    nField.flag = "warn";
    nField.note = "At least one destination is required.";
  }
  pdu.fields.push(nField);
  const names: string[] = [];
  for (let i = 1; i <= n; i++) {
    const start = r.pos;
    const children: Field[] = [];
    const entry: Field = { name: `dest_address[${i}]`, offset: r.base + start, length: 0, raw: "", value: "", spec, children };
    pdu.fields.push(entry);
    try {
      const flagField = r.u8(
        "dest_flag",
        (v) => (v === 1 ? "1: SME address" : v === 2 ? "2: distribution list name" : `${v}: invalid (must be 1 or 2)`),
        spec,
      );
      children.push(flagField);
      const flag = r.bytes[start];
      if (flag === 1) {
        const addr = decodeAddressTriple(r, children, "dest_addr", spec);
        entry.value = `SME address ${addr || "(empty)"}`;
        names.push(addr);
      } else if (flag === 2) {
        const dl = r.cOctet("dl_name", 21, spec);
        children.push(dl.field);
        entry.value = `distribution list "${dl.str}"`;
        names.push(`list:${dl.str}`);
      } else {
        flagField.flag = "error";
        entry.flag = "error";
        entry.value = "invalid dest_flag";
        throw new Error(`dest_address[${i}] has dest_flag ${flag}, which is neither 1 (SME address) nor 2 (distribution list); the rest of the PDU cannot be located.`);
      }
    } finally {
      entry.length = r.pos - start;
      entry.raw = toHex(r.bytes.subarray(start, r.pos));
    }
  }
  return names.join(", ");
}

/** Decode the mandatory body for a submit/deliver/replace-style message PDU. */
function decodeMessageBody(r: Reader, commandId: number, pdu: DecodedPdu, opts: DecodeOptions): void {
  const isReplace = commandId === 0x00000007;
  const isMulti = commandId === 0x00000021;
  const spec = isReplace
    ? "v3.4 §4.10"
    : isMulti
      ? "v3.4 §4.5.1"
      : commandId === 0x00000005
        ? "v3.4 §4.6"
        : "v3.4 §4.4";

  if (!isReplace) {
    pdu.fields.push(r.cOctet("service_type", 6, spec).field);
    pdu.sourceAddr = decodeAddressTriple(r, pdu.fields, "source_addr", spec);
    pdu.destAddr = isMulti ? decodeDestList(r, pdu, spec) : decodeAddressTriple(r, pdu.fields, "dest_addr", spec);
  } else {
    pdu.fields.push(r.cOctet("message_id", 65, spec).field);
    pdu.sourceAddr = decodeAddressTriple(r, pdu.fields, "source_addr", spec);
  }

  let esm = 0;
  if (!isReplace) {
    const esmField = r.u8("esm_class", (v) => `0x${toHex([v])}`, spec);
    esm = parseInt(esmField.raw, 16);
    esmField.children = bitChildren(esmField, decodeEsmClass(esm));
    pdu.fields.push(esmField);
    pdu.fields.push(r.u8("protocol_id", undefined, spec));
    pdu.fields.push(r.u8("priority_flag", undefined, spec));
  }

  pdu.fields.push(r.cOctet("schedule_delivery_time", 17, spec).field);
  pdu.fields.push(r.cOctet("validity_period", 17, spec).field);

  const rdField = r.u8("registered_delivery", (v) => `0x${toHex([v])}`, spec);
  rdField.children = bitChildren(rdField, decodeRegisteredDelivery(parseInt(rdField.raw, 16)));
  pdu.fields.push(rdField);

  if (!isReplace) pdu.fields.push(r.u8("replace_if_present_flag", undefined, spec));

  let dcs: DcsInfo | null = null;
  if (!isReplace) {
    const dcsField = r.u8("data_coding", undefined, spec);
    const dcsByte = parseInt(dcsField.raw, 16);
    dcs = decodeDcs(dcsByte);
    dcsField.value = `0x${dcsField.raw}: ${dcs.charset}`;
    dcsField.note = dcs.note;
    if (dcsByte === 0x00) dcsField.flag = "info";
    if (dcs.charset === "Reserved") dcsField.flag = "warn";
    pdu.fields.push(dcsField);
  }

  pdu.fields.push(r.u8("sm_default_msg_id", undefined, spec));

  const smLenField = r.u8("sm_length", undefined, spec);
  const smLen = parseInt(smLenField.raw, 16);
  if (smLen === 255) {
    smLenField.flag = "warn";
    smLenField.note = "255 is over the SMPP v3.4 maximum of 254 octets; v5.0 allows 255.";
  }
  pdu.fields.push(smLenField);

  const { field: smField, slice } = r.octets("short_message", smLen, spec);
  if (slice.length !== smLen) {
    smField.note = `sm_length says ${smLen} but only ${slice.length} octets present.`;
    pdu.errors.push(`sm_length mismatch (declared ${smLen}, got ${slice.length}).`);
  }
  pdu.fields.push(smField);

  // TLVs (message_payload, receipted_message_id, sar_*, etc.).
  const { fields: tlvFields, byTag } = parseTlvs(r);
  pdu.fields.push(...tlvFields);

  if (isReplace && smLen > 0 && (!opts.charset || opts.charset === "auto")) {
    pdu.warnings.push("replace_sm has no data_coding field: the text is shown in the SMSC default alphabet, but the coding of the original message applies. Use the charset override if it looks wrong.");
  }
  finishMessage(pdu, { commandId, esm, dcs, sm: { field: smField, slice }, tlvs: byTag, opts });
}

/** Decode one PDU from a framed byte slice. */
function decodePdu(bytes: Uint8Array, base: number, index: number, opts: DecodeOptions): DecodedPdu {
  const have = (n: number) => bytes.length >= n;
  const commandLength = have(4) ? readUintBE(bytes, 0, 4) : 0;
  const commandId = have(8) ? readUintBE(bytes, 4, 4) : 0;
  const commandStatus = have(12) ? readUintBE(bytes, 8, 4) : 0;
  const sequenceNumber = have(16) ? readUintBE(bytes, 12, 4) : 0;
  const status = have(12) ? lookupStatus(commandStatus) : { name: "(no command_status)", meaning: "" };
  const commandName = !have(8)
    ? "incomplete header"
    : (COMMAND_IDS[commandId] ?? `unknown (0x${commandId.toString(16).padStart(8, "0")})`);

  const pdu: DecodedPdu = {
    index,
    offset: base,
    commandLength,
    commandId,
    commandName,
    commandStatus,
    statusName: status.name,
    statusMeaning: status.meaning,
    sequenceNumber,
    isResponse: have(8) && isResponse(commandId),
    fields: [],
    errors: [],
    warnings: [],
    truncated: bytes.length < commandLength || !have(16),
    rawHex: toHex(bytes, { group: true }),
  };

  // Header fields: only the ones whose four octets are all present.
  if (have(4)) {
    pdu.fields.push({
      name: "command_length", offset: base, length: 4,
      raw: toHex(bytes.subarray(0, 4)), value: `${commandLength} octets`, spec: "v3.4 §3.2",
    });
  }
  if (have(8)) {
    pdu.fields.push({
      name: "command_id", offset: base + 4, length: 4,
      raw: toHex(bytes.subarray(4, 8)),
      value: `0x${commandId.toString(16).padStart(8, "0")}: ${commandName}`, spec: "v3.4 §5.1.2",
      flag: COMMAND_IDS[commandId] ? undefined : "warn",
    });
  }
  if (have(12)) {
    pdu.fields.push({
      name: "command_status", offset: base + 8, length: 4,
      raw: toHex(bytes.subarray(8, 12)),
      value: `0x${commandStatus.toString(16).padStart(8, "0")}: ${status.name}: ${status.meaning}`,
      spec: "v3.4 §5.1.3",
      flag: commandStatus === 0 ? "ok" : "error",
      note: status.hint,
    });
  }
  if (have(16)) {
    const seqField: Field = {
      name: "sequence_number", offset: base + 12, length: 4,
      raw: toHex(bytes.subarray(12, 16)), value: String(sequenceNumber), spec: "v3.4 §5.1.4",
    };
    const nackWithoutSeq = commandId === 0x80000000 && sequenceNumber === 0;
    if ((sequenceNumber === 0 && !nackWithoutSeq) || sequenceNumber > 0x7fffffff) {
      seqField.flag = "warn";
      seqField.note = "Outside the allowed range 0x00000001-0x7FFFFFFF.";
    }
    pdu.fields.push(seqField);
  }

  if (!have(16)) {
    pdu.errors.push(`Incomplete header: only ${bytes.length} of 16 octets present. Fields that are missing are not shown.`);
    return pdu;
  }
  if (bytes.length < commandLength) {
    pdu.errors.push(`Truncated: command_length ${commandLength} exceeds ${bytes.length} available octets.`);
  }
  if (commandLength < 16) {
    pdu.errors.push(`command_length ${commandLength} is smaller than the 16-octet header.`);
  }

  // Body. Reader starts after the header.
  const r = new Reader(bytes, base);
  r.pos = 16;
  try {
    decodeBody(r, commandId, commandStatus, pdu, opts);
  } catch (e) {
    if (e instanceof MissingField) {
      pdu.truncated = true;
      pdu.errors.push(`PDU ends at offset ${e.at} before the mandatory field ${e.field}; it and the fields after it are missing.`);
    } else {
      pdu.errors.push(`Body decode error: ${(e as Error).message}`);
    }
  }
  return pdu;
}

function decodeBody(r: Reader, commandId: number, status: number, pdu: DecodedPdu, opts: DecodeOptions): void {
  // A response may be sent header-only, most often when command_status is an
  // error. With no body octets there is nothing to decode — and nothing to invent.
  if (isResponse(commandId) && r.remaining === 0) {
    if (status !== 0) pdu.fields.push({
      name: "body", offset: r.base + r.pos, length: 0, raw: "",
      value: "(none: error response sent as header only)", flag: "info",
    });
    return;
  }

  switch (commandId) {
    case 0x00000001: // bind_receiver
    case 0x00000002: // bind_transmitter
    case 0x00000009: { // bind_transceiver
      const spec = "v3.4 §4.1";
      pdu.fields.push(r.cOctet("system_id", 16, spec).field);
      pdu.fields.push(r.cOctet("password", 9, spec).field);
      pdu.fields.push(r.cOctet("system_type", 13, spec).field);
      pdu.fields.push(r.u8("interface_version", (v) => `0x${toHex([v])}${v === 0x34 ? " (v3.4)" : v === 0x50 ? " (v5.0)" : ""}`, spec));
      pdu.fields.push(r.u8("addr_ton", tonDecode, spec));
      pdu.fields.push(r.u8("addr_npi", npiDecode, spec));
      pdu.fields.push(r.cOctet("address_range", 41, spec).field);
      break;
    }
    case 0x80000001:
    case 0x80000002:
    case 0x80000009: { // bind_*_resp
      pdu.fields.push(r.cOctet("system_id", 16, "v3.4 §4.1.2").field);
      pdu.fields.push(...parseTlvs(r).fields);
      break;
    }
    case 0x0000000b: { // outbind
      pdu.fields.push(r.cOctet("system_id", 16, "v3.4 §4.1.7").field);
      pdu.fields.push(r.cOctet("password", 9, "v3.4 §4.1.7").field);
      break;
    }
    case 0x00000004: // submit_sm
    case 0x00000005: // deliver_sm
    case 0x00000007: // replace_sm
      decodeMessageBody(r, commandId, pdu, opts);
      break;
    case 0x80000004: // submit_sm_resp
    case 0x80000103: { // data_sm_resp
      pdu.fields.push(r.cOctet("message_id", 65, "v3.4 §4.4.2").field);
      pdu.fields.push(...parseTlvs(r).fields);
      break;
    }
    case 0x80000005: { // deliver_sm_resp
      pdu.fields.push(r.cOctet("message_id", 65, "v3.4 §4.6.2").field);
      pdu.fields.push(...parseTlvs(r).fields);
      break;
    }
    case 0x00000103: { // data_sm — addresses are up to 65 octets here
      const spec = "v3.4 §4.7.1";
      pdu.fields.push(r.cOctet("service_type", 6, spec).field);
      pdu.sourceAddr = decodeAddressTriple(r, pdu.fields, "source_addr", spec, 65);
      pdu.destAddr = decodeAddressTriple(r, pdu.fields, "dest_addr", spec, 65);
      const esmF = r.u8("esm_class", (v) => `0x${toHex([v])}`, spec);
      const esm = parseInt(esmF.raw, 16);
      esmF.children = bitChildren(esmF, decodeEsmClass(esm));
      pdu.fields.push(esmF);
      const rdF = r.u8("registered_delivery", (v) => `0x${toHex([v])}`, spec);
      rdF.children = bitChildren(rdF, decodeRegisteredDelivery(parseInt(rdF.raw, 16)));
      pdu.fields.push(rdF);
      const dcsF = r.u8("data_coding", undefined, spec);
      const dcs = decodeDcs(parseInt(dcsF.raw, 16));
      dcsF.value = `0x${dcsF.raw}: ${dcs.charset}`;
      dcsF.note = dcs.note;
      pdu.fields.push(dcsF);
      const { fields, byTag } = parseTlvs(r);
      pdu.fields.push(...fields);
      finishMessage(pdu, { commandId, esm, dcs, tlvs: byTag, opts });
      break;
    }
    case 0x00000003: { // query_sm
      const spec = "v3.4 §4.8.1";
      pdu.fields.push(r.cOctet("message_id", 65, spec).field);
      decodeAddressTriple(r, pdu.fields, "source_addr", spec);
      break;
    }
    case 0x80000003: { // query_sm_resp
      const spec = "v3.4 §4.8.2";
      pdu.fields.push(r.cOctet("message_id", 65, spec).field);
      pdu.fields.push(r.cOctet("final_date", 17, spec).field);
      pdu.fields.push(r.u8("message_state", (v) => `${v}: ${MESSAGE_STATE[v] ?? "reserved"}`, spec));
      pdu.fields.push(r.u8("error_code", undefined, spec));
      break;
    }
    case 0x00000008: { // cancel_sm
      const spec = "v3.4 §4.9.1";
      pdu.fields.push(r.cOctet("service_type", 6, spec).field);
      pdu.fields.push(r.cOctet("message_id", 65, spec).field);
      decodeAddressTriple(r, pdu.fields, "source_addr", spec);
      decodeAddressTriple(r, pdu.fields, "dest_addr", spec);
      break;
    }
    case 0x00000102: { // alert_notification — addresses are up to 65 octets
      const spec = "v3.4 §4.12.1";
      decodeAddressTriple(r, pdu.fields, "source_addr", spec, 65);
      decodeAddressTriple(r, pdu.fields, "esme_addr", spec, 65);
      pdu.fields.push(...parseTlvs(r).fields);
      break;
    }
    case 0x00000021: // submit_multi
      decodeMessageBody(r, commandId, pdu, opts);
      break;
    case 0x80000021: { // submit_multi_resp
      const spec = "v3.4 §4.5.2";
      pdu.fields.push(r.cOctet("message_id", 65, spec).field);
      const nField = r.u8("no_unsuccess", (v) => String(v), spec);
      const n = parseInt(nField.raw, 16);
      if (n > 0) nField.note = `${n} destination(s) could not be submitted; see unsuccess_sme below.`;
      pdu.fields.push(nField);
      for (let i = 1; i <= n; i++) {
        const start = r.pos;
        const children: Field[] = [];
        const entry: Field = { name: `unsuccess_sme[${i}]`, offset: r.base + start, length: 0, raw: "", value: "", spec, children };
        pdu.fields.push(entry);
        try {
          const addr = decodeAddressTriple(r, children, "dest_addr", spec);
          const status = r.u32("error_status_code", (v) => {
            const info = lookupStatus(v);
            return `0x${v.toString(16).padStart(8, "0")}: ${info.name}: ${info.meaning}`;
          }, spec);
          const code = readUintBE(r.bytes, r.pos - 4, 4);
          status.flag = code === 0 ? "ok" : "error";
          status.note = lookupStatus(code).hint;
          children.push(status);
          entry.value = `${addr || "(empty)"}: ${lookupStatus(code).name}`;
          entry.flag = "warn";
        } finally {
          entry.length = r.pos - start;
          entry.raw = toHex(r.bytes.subarray(start, r.pos));
        }
      }
      pdu.fields.push(...parseTlvs(r).fields);
      break;
    }
    case 0x00000006: // unbind
    case 0x80000006: // unbind_resp
    case 0x00000015: // enquire_link
    case 0x80000015: // enquire_link_resp
    case 0x80000000: // generic_nack
    case 0x80000007: // replace_sm_resp
    case 0x80000008: // cancel_sm_resp
      if (r.remaining > 0) {
        pdu.fields.push({
          name: "unexpected body", offset: r.base + r.pos, length: r.remaining,
          raw: toHex(r.bytes.subarray(r.pos)), value: "This PDU should have an empty body.", flag: "warn",
        });
      }
      break;
    case 0x00000111: // broadcast_sm (v5.0)
    case 0x00000112: // query_broadcast_sm
    case 0x00000113: // cancel_broadcast_sm
    case 0x80000111:
    case 0x80000112:
    case 0x80000113: {
      // The mandatory fields are not decoded, so the start of the TLV stream is
      // unknown: the whole body stays raw rather than being guessed at as TLVs.
      pdu.fields.push({
        name: "v5.0 broadcast body",
        offset: r.base + r.pos,
        length: r.remaining,
        raw: toHex(r.bytes.subarray(r.pos)),
        value: `${r.remaining} octets. Header decoded; broadcast body shown raw, not decoded (v5.0).`,
        flag: "info",
      });
      break;
    }
    default:
      if (r.remaining > 0) {
        pdu.fields.push({
          name: "undecoded body", offset: r.base + r.pos, length: r.remaining,
          raw: toHex(r.bytes.subarray(r.pos)), value: `${r.remaining} octets`, flag: "warn",
        });
      }
  }
}

/**
 * Group concatenation segments across a decoded stream. Segments belong
 * together only when the reference, the total, the source and destination
 * addresses and the mechanism (UDH or sar_*) all match.
 */
function buildConcatGroups(pdus: DecodedPdu[]): ConcatGroup[] {
  const map = new Map<string, DecodedPdu[]>();
  for (const p of pdus) {
    if (!p.concat) continue;
    const key = JSON.stringify([p.concat.source, p.concat.ref, p.concat.total, p.sourceAddr ?? "", p.destAddr ?? ""]);
    if (!map.has(key)) map.set(key, []);
    map.get(key)!.push(p);
  }
  const groups: ConcatGroup[] = [];
  for (const [, parts] of map) {
    const first = parts[0];
    const total = first.concat!.total;
    const bySeq = new Map<number, DecodedPdu>();
    const duplicates = new Set<number>();
    let conflict = false;
    for (const p of parts) {
      const seq = p.concat!.seq;
      const seen = bySeq.get(seq);
      if (seen) {
        duplicates.add(seq);
        if ((seen.decodedText ?? "") !== (p.decodedText ?? "")) conflict = true;
      } else {
        bySeq.set(seq, p);
      }
    }
    const present = [...bySeq.keys()].sort((a, b) => a - b);
    const missing: number[] = [];
    for (let i = 1; i <= total; i++) if (!bySeq.has(i)) missing.push(i);
    const complete = missing.length === 0;
    groups.push({
      ref: first.concat!.ref,
      total,
      source: first.concat!.source,
      sourceAddr: first.sourceAddr ?? "",
      destAddr: first.destAddr ?? "",
      present,
      missing,
      duplicates: [...duplicates].sort((a, b) => a - b),
      conflict,
      reassembled: complete ? present.map((s) => bySeq.get(s)!.decodedText ?? "").join("") : undefined,
      complete,
    });
  }
  return groups;
}

/** Most PDUs decoded from one paste; anything after that is reported, not dropped silently. */
export const MAX_PDUS = 1000;

/** Public entry point: decode a possibly-multi-PDU byte stream. */
export function decodeStream(bytes: Uint8Array, opts: DecodeOptions = {}): DecodeResult {
  const pdus: DecodedPdu[] = [];
  const errors: string[] = [];
  let pos = 0;
  let index = 0;
  while (pos < bytes.length) {
    const left = bytes.length - pos;
    if (index >= MAX_PDUS) {
      errors.push(`Stopped after ${MAX_PDUS} PDUs: ${left} octet(s) from offset ${pos} were not decoded.`);
      break;
    }
    if (left < 4) {
      errors.push(`${left} stray octet(s) at offset ${pos} after the last PDU: too few for a command_length.`);
      break;
    }
    const len = readUintBE(bytes, pos, 4);
    if (len < 16) {
      errors.push(`PDU #${index + 1} at offset ${pos}: command_length ${len} < 16; stopping frame walk.`);
      // Decode the remainder as one PDU so the user sees something.
      pdus.push(decodePdu(bytes.subarray(pos), pos, index, opts));
      break;
    }
    const end = Math.min(pos + len, bytes.length);
    pdus.push(decodePdu(bytes.subarray(pos, end), pos, index, opts));
    pos = end;
    index++;
  }
  if (bytes.length === 0) errors.push("No bytes to decode.");
  return { pdus, concatGroups: buildConcatGroups(pdus), errors };
}
