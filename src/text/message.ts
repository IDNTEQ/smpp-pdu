/**
 * Message text over SMPP: encode text for short_message, decode it back by
 * data_coding, read the text (and UDH) out of a decoded PDU, and split a long
 * text into concatenated parts.
 */

import { decodeDcs } from "./dcs.js";
import { decodeGsm7, encodeGsm7, pack7bit, padCr, septetsToString, stringToSeptets, unpackGsm7 } from "./gsm7.js";
import { smsSegments } from "./segments.js";
import { buildUdh, concatElement, parseUdh, type Udh } from "./udh.js";

/** UCS-2 / UTF-16 big-endian, two octets per UTF-16 code unit (TS 23.038 §6.2.3). */
export function encodeUcs2(text: string): Uint8Array {
  const out = new Uint8Array(text.length * 2);
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    out[2 * i] = c >> 8;
    out[2 * i + 1] = c & 0xff;
  }
  return out;
}

/** Decode UCS-2 / UTF-16 big-endian. Throws a RangeError on an odd number of octets. */
export function decodeUcs2(bytes: Uint8Array): string {
  if (bytes.length % 2) throw new RangeError(`UCS-2 text has an odd number of octets (${bytes.length})`);
  let s = "";
  for (let i = 0; i < bytes.length; i += 2) s += String.fromCharCode((bytes[i] << 8) | bytes[i + 1]);
  return s;
}

export type TextEncoding = "gsm7" | "ucs2" | "latin1";

export interface EncodedText {
  encoding: TextEncoding;
  /** The SMPP data_coding value for these octets (v3.4 §5.2.19). */
  data_coding: number;
  bytes: Uint8Array;
}

/**
 * Encode text for short_message or message_payload. With `encoding` left out
 * the text is sent in GSM 7-bit (data_coding 0x00) when every character is in
 * the GSM alphabet, otherwise in UCS-2 (0x08). `latin1` gives data_coding 0x03.
 * GSM 7-bit is one septet per octet unless `packed` is set.
 */
export function encodeText(text: string, opts: { encoding?: TextEncoding; packed?: boolean } = {}): EncodedText {
  const encoding = opts.encoding ?? (stringToSeptets(text) ? "gsm7" : "ucs2");
  if (encoding === "gsm7") return { encoding, data_coding: 0x00, bytes: encodeGsm7(text, { packed: opts.packed }) };
  if (encoding === "ucs2") return { encoding, data_coding: 0x08, bytes: encodeUcs2(text) };
  const bytes = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c > 0xff) throw new RangeError(`"${text[i]}" is not in Latin-1`);
    bytes[i] = c;
  }
  return { encoding, data_coding: 0x03, bytes };
}

/**
 * Decode user-data octets (without a UDH) as text, by data_coding.
 * GSM 7-bit is read one septet per octet unless `packed` is set.
 * Throws a RangeError for codings that are not text (8-bit binary, the
 * Japanese and Korean sets, pictograms) or for odd-length UCS-2.
 */
export function decodeText(bytes: Uint8Array, dataCoding: number, opts: { packed?: boolean } = {}): string {
  const charset = decodeDcs(dataCoding).charset;
  switch (charset) {
    case "SMSC default":
    case "GSM 7-bit":
      return opts.packed ? septetsToString(unpackGsm7(bytes)) : decodeGsm7(bytes);
    case "UCS-2":
      return decodeUcs2(bytes);
    case "IA5/ASCII":
    case "Latin-1": {
      let s = "";
      for (const b of bytes) s += String.fromCharCode(b);
      return s;
    }
    case "ISO-8859-5":
    case "ISO-8859-8":
      return new TextDecoder(charset.toLowerCase()).decode(bytes);
    default:
      throw new RangeError(`data_coding 0x${(dataCoding & 0xff).toString(16).padStart(2, "0")} (${charset}) is not decoded to text`);
  }
}

/** The message fields of a decoded submit_sm, deliver_sm, data_sm or replace_sm. */
export interface MessageSource {
  short_message?: Uint8Array;
  data_coding?: number;
  esm_class?: number;
  /** Decoded TLVs (a list), or TLVs keyed by name as {@link splitMessage} gives them. */
  tlvs?: { tag: number; value: unknown }[] | Record<string, unknown>;
}

const TLV_NAMES: Record<number, string> = {
  0x0424: "message_payload",
  0x020c: "sar_msg_ref_num",
  0x020e: "sar_total_segments",
  0x020f: "sar_segment_seqnum",
};

export interface MessageText {
  text: string;
  /** The UDH, when esm_class has the UDHI bit (0x40) set. */
  udh?: Udh;
  /**
   * Concatenation info from the UDH or, failing that, the sar_* TLVs
   * (sar_msg_ref_num, sar_total_segments, sar_segment_seqnum).
   */
  concat?: { ref: number; total: number; seq: number; source: "udh" | "sar" };
}

/**
 * Read the text of a decoded message PDU: short_message, or the
 * message_payload TLV when short_message is empty; the UDH when the UDHI bit
 * is set; and the concatenation info. replace_sm has no data_coding: pass the
 * original message's value in `dataCoding`, otherwise 0x00 is assumed.
 */
export function readMessage(pdu: MessageSource, opts: { packed?: boolean; dataCoding?: number } = {}): MessageText {
  const tlvs = pdu.tlvs;
  const tlv = (tag: number) =>
    Array.isArray(tlvs) ? tlvs.find((t) => t.tag === tag)?.value : tlvs?.[TLV_NAMES[tag]];
  const payload = tlv(0x0424);
  const data =
    pdu.short_message && pdu.short_message.length > 0
      ? pdu.short_message
      : payload instanceof Uint8Array
        ? payload
        : new Uint8Array(0);
  const dcs = opts.dataCoding ?? pdu.data_coding ?? 0;
  const result: MessageText = { text: "" };
  let body = data;
  if (((pdu.esm_class ?? 0) & 0x40) !== 0) {
    const udh = parseUdh(data);
    result.udh = udh;
    if (udh.concat) result.concat = { ref: udh.concat.ref, total: udh.concat.total, seq: udh.concat.seq, source: "udh" };
    const charset = decodeDcs(dcs).charset;
    if (opts.packed && (charset === "GSM 7-bit" || charset === "SMSC default")) {
      // TS 23.040 §9.2.3.24: packed user data is one septet stream that includes
      // the UDH, with fill bits so the text starts on a septet boundary.
      const headerSeptets = Math.ceil((udh.length * 8) / 7);
      result.text = septetsToString(unpackGsm7(data).slice(headerSeptets));
      return withSar(result, tlv);
    }
    body = data.subarray(udh.length);
  }
  result.text = decodeText(body, dcs, opts);
  return withSar(result, tlv);
}

function withSar(result: MessageText, tlv: (tag: number) => unknown): MessageText {
  const ref = tlv(0x020c);
  const total = tlv(0x020e);
  const seq = tlv(0x020f);
  if (!result.concat && typeof ref === "number" && typeof total === "number" && typeof seq === "number") {
    if (total > 0 && seq > 0 && seq <= total) result.concat = { ref, total, seq, source: "sar" };
  }
  return result;
}

export interface SplitOptions {
  /** GSM 7-bit when the text allows it, else UCS-2 (the default), or force one. */
  encoding?: "gsm7" | "ucs2";
  /** Mark the parts with a UDH concatenation element (default) or with the sar_* TLVs. */
  concat?: "udh" | "sar";
  /** Concatenation reference. Defaults to a random value; give one to control it. */
  ref?: number;
  /** 16-bit reference (UDH IEI 0x08, 7 octets; 152 septets or 66 UCS-2 characters per part). */
  ref16?: boolean;
  /** Pack GSM 7-bit septets (with fill bits after a UDH). Over SMPP septets are normally unpacked. */
  packed?: boolean;
}

/** One part of a split message: spread it into a submit_sm or deliver_sm. */
export interface MessagePart {
  esm_class: number;
  data_coding: number;
  short_message: Uint8Array;
  /** sar_* TLVs when `concat: "sar"` is used on a multi-part message. */
  tlvs?: { sar_msg_ref_num: number; sar_total_segments: number; sar_segment_seqnum: number };
}

/**
 * Split text into SMS-sized parts, ready for submit_sm.
 *
 * A text that fits one SMS (160 GSM septets or 70 UCS-2 characters) is one
 * part with no UDH. Longer text is split at 153 septets or 67 characters per
 * part (152 / 66 with `ref16`), leaving room for the concatenation UDH
 * (TS 23.040 §9.2.3.24.1); an escape sequence or surrogate pair is never split.
 * With `concat: "sar"` the parts carry no UDH; the sar_* TLVs tell the SMSC to
 * add it, so the same part sizes apply.
 */
export function splitMessage(text: string, opts: SplitOptions = {}): MessagePart[] {
  const seg = smsSegments(text, {
    ref16: opts.ref16,
    encoding: opts.encoding === "gsm7" ? "GSM-7" : opts.encoding === "ucs2" ? "UCS-2" : undefined,
  });
  const gsm = seg.encoding === "GSM-7";
  const dataCoding = gsm ? 0x00 : 0x08;
  const encode = (t: string) => (gsm ? encodeGsm7(t, { packed: opts.packed }) : encodeUcs2(t));
  const total = seg.parts.length;
  if (total === 1) return [{ esm_class: 0x00, data_coding: dataCoding, short_message: encode(seg.parts[0].text) }];
  if (total > 255) throw new RangeError(`The text needs ${total} parts; at most 255 can be concatenated`);

  const ref = opts.ref ?? Math.floor(Math.random() * (opts.ref16 || opts.concat === "sar" ? 0x10000 : 0x100));
  return seg.parts.map((part, i) => {
    if (opts.concat === "sar") {
      if (!Number.isInteger(ref) || ref < 0 || ref > 0xffff) throw new RangeError(`sar_msg_ref_num must be 0..65535, got ${ref}`);
      return {
        esm_class: 0x00,
        data_coding: dataCoding,
        short_message: encode(part.text),
        tlvs: { sar_msg_ref_num: ref, sar_total_segments: total, sar_segment_seqnum: i + 1 },
      };
    }
    const udh = buildUdh([concatElement(ref, total, i + 1, opts.ref16)]);
    let sm: Uint8Array;
    if (gsm && opts.packed) {
      // Pack the UDH and the text as one septet stream: the UDH octets take
      // the first ceil(udhLen*8/7) septets and the rest are fill bits.
      const headerSeptets = Math.ceil((udh.length * 8) / 7);
      const septets = new Array<number>(headerSeptets).fill(0).concat(stringToSeptets(part.text)!);
      sm = pack7bit(padCr(septets));
      sm.set(udh, 0);
    } else {
      const body = encode(part.text);
      sm = new Uint8Array(udh.length + body.length);
      sm.set(udh, 0);
      sm.set(body, udh.length);
    }
    return { esm_class: 0x40, data_coding: dataCoding, short_message: sm };
  });
}
