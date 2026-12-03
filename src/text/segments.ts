/**
 * SMS segment calculator: which alphabet a text needs, how many parts it is
 * sent in, where each part ends and how much room is left.
 *
 * Rules (3GPP TS 23.038 and TS 23.040):
 *  - User data is at most 140 octets (TS 23.040 §9.2.3.16, §9.2.3.24).
 *  - GSM 7-bit default alphabet (TS 23.038 §6.2.1): 140 octets = 160 septets.
 *    Characters from the extension table (§6.2.1.1) are ESC (0x1B) plus one
 *    septet, so they cost 2.
 *  - Any character outside both tables means the whole message is sent as
 *    UCS-2 (TS 23.038 §6.2.3): 2 octets per UTF-16 code unit, 70 per part.
 *    A character outside the Basic Multilingual Plane (most emoji) is a
 *    UTF-16 surrogate pair and costs 2 units.
 *  - A concatenated message carries a UDH in every part (TS 23.040
 *    §9.2.3.24.1 and §9.2.3.24.8): 6 octets with an 8-bit reference
 *    (UDHL + IEI 00 + length + 3 octets), 7 octets with a 16-bit one (IEI 08).
 *    GSM 7-bit: (140 - 6) * 8 / 7 = 153 septets, or 152 with 7 octets
 *    (fill bits pad the UDH to a septet boundary). UCS-2: 67 or 66 units.
 *  - An escape and the septet after it must stay in the same part, and so must
 *    the two halves of a surrogate pair; otherwise the receiver shows the wrong
 *    character. The splitter moves the whole character to the next part.
 */

import { stringToSeptets } from "./gsm7.js";

export type SmsEncoding = "GSM-7" | "UCS-2";

/** How one character is coded. */
export type CharKind =
  /** In the GSM 7-bit basic table: 1 septet. */
  | "basic"
  /** In the GSM 7-bit extension table: ESC + 1 septet = 2. */
  | "ext"
  /** Not in GSM 7-bit: forces UCS-2. */
  | "ucs2";

export interface SmsChar {
  ch: string;
  kind: CharKind;
  /** Cost in the chosen encoding: septets (GSM-7) or UTF-16 code units (UCS-2). */
  units: number;
  /** Index of the part this character is sent in (0-based). */
  part: number;
}

export interface SmsPart {
  /** Text of this part. */
  text: string;
  /** Septets or UTF-16 units used. */
  units: number;
  /** Capacity of this part in the same units. */
  max: number;
}

export interface SmsResult {
  encoding: SmsEncoding;
  /** "septets" for GSM-7, "UTF-16 units" for UCS-2. */
  unit: "septets" | "UTF-16 units";
  chars: SmsChar[];
  parts: SmsPart[];
  /** Total cost of the text, before splitting. */
  totalUnits: number;
  /** Units left in the last part. */
  remaining: number;
  /** Per-part capacity: single-part limit, or the concatenated limit. */
  perPart: number;
  /** Octets of UDH in each part (0 for a single part). */
  udhOctets: number;
  /** Distinct characters that force UCS-2, in order of first appearance. */
  forcing: string[];
  /** Distinct extension-table characters (each costs 2 septets in GSM-7). */
  extension: string[];
  /** The SMPP data_coding value for this text (§5.2.19): 0x00 default alphabet or 0x08 UCS-2. */
  dataCoding: number;
}

export interface SmsOptions {
  /** Use the 16-bit concatenation reference (7-octet UDH) instead of 8-bit (6 octets). */
  ref16?: boolean;
  /**
   * Force an encoding instead of choosing GSM-7 when every character allows it.
   * Forcing GSM-7 on text that needs UCS-2 throws a RangeError.
   */
  encoding?: SmsEncoding;
}

const LIMITS = {
  "GSM-7": { single: 160, udh6: 153, udh7: 152 },
  "UCS-2": { single: 70, udh6: 67, udh7: 66 },
} as const;

const cache = new Map<string, CharKind>();

/** Classify one character (a code point) against the GSM 7-bit tables. */
export function charKind(ch: string): CharKind {
  let k = cache.get(ch);
  if (k) return k;
  const s = stringToSeptets(ch);
  k = s === null ? "ucs2" : s.length === 2 ? "ext" : "basic";
  cache.set(ch, k);
  return k;
}

/** Split a text into SMS parts and report the encoding, limits and room left. */
export function smsSegments(text: string, opts: SmsOptions = {}): SmsResult {
  const cps = Array.from(text);
  const kinds = cps.map(charKind);
  const needsUcs2 = kinds.includes("ucs2");
  if (opts.encoding === "GSM-7" && needsUcs2) {
    throw new RangeError(`"${cps[kinds.indexOf("ucs2")]}" is not in the GSM 7-bit default alphabet; use UCS-2`);
  }
  const encoding: SmsEncoding = opts.encoding ?? (needsUcs2 ? "UCS-2" : "GSM-7");
  const cost = (ch: string, kind: CharKind) =>
    encoding === "GSM-7" ? (kind === "ext" ? 2 : 1) : ch.length; // UTF-16 code units

  const chars: SmsChar[] = cps.map((ch, i) => ({ ch, kind: kinds[i], units: cost(ch, kinds[i]), part: 0 }));
  const totalUnits = chars.reduce((n, c) => n + c.units, 0);

  const lim = LIMITS[encoding];
  const multi = totalUnits > lim.single;
  const perPart = multi ? (opts.ref16 ? lim.udh7 : lim.udh6) : lim.single;

  const parts: SmsPart[] = [];
  let cur: SmsPart = { text: "", units: 0, max: perPart };
  for (const c of chars) {
    // A character is never split across parts (escape pair, surrogate pair).
    if (cur.units + c.units > perPart) {
      parts.push(cur);
      cur = { text: "", units: 0, max: perPart };
    }
    c.part = parts.length;
    cur.text += c.ch;
    cur.units += c.units;
  }
  parts.push(cur);

  const uniq = (k: CharKind) => [...new Set(chars.filter((c) => c.kind === k).map((c) => c.ch))];
  return {
    encoding,
    unit: encoding === "GSM-7" ? "septets" : "UTF-16 units",
    chars,
    parts,
    totalUnits,
    remaining: perPart - cur.units,
    perPart,
    udhOctets: multi ? (opts.ref16 ? 7 : 6) : 0,
    forcing: uniq("ucs2"),
    extension: uniq("ext"),
    dataCoding: encoding === "GSM-7" ? 0x00 : 0x08,
  };
}

/**
 * Look-alike characters that word processors and phones insert, with a GSM
 * 7-bit replacement. Only used to suggest a change; the text is never altered
 * without the user asking.
 */
export const LOOKALIKES: Record<string, string> = {
  "\u2018": "'", "\u2019": "'", "\u201A": "'", "\u201B": "'", "\u2032": "'",
  "\u201C": "\"", "\u201D": "\"", "\u201E": "\"", "\u2033": "\"", "\u2013": "-",
  "\u2014": "-", "\u2212": "-", "\u2010": "-", "\u2011": "-", "\u2022": "-",
  "\u2026": "...", "\u00A0": " ", "\u2002": " ", "\u2003": " ", "\u2009": " ",
  "\u202F": " ",
};

/** The look-alike replacements present in a text, and the text with them applied. */
export function gsmLookalikes(text: string): { found: [string, string][]; replaced: string } {
  const found = new Map<string, string>();
  let replaced = "";
  for (const ch of text) {
    const r = LOOKALIKES[ch];
    if (r !== undefined) {
      found.set(ch, r);
      replaced += r;
    } else {
      replaced += ch;
    }
  }
  return { found: [...found], replaced };
}
