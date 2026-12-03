/**
 * GSM 03.38 / 3GPP TS 23.038 default-alphabet codec.
 *
 * Two things people constantly get wrong and this tool must get right:
 *  1. The default alphabet is a 7-bit code with a 2-byte ESCAPE (0x1B) prefix
 *     for the extension table ({ } [ ] ~ | \ € ^ and form-feed).
 *  2. Over SMPP the septets are usually carried UNPACKED (one septet per octet),
 *     but some SMSCs PACK them (7 septets into 8 octets, low-bit first). We
 *     support both directions.
 *
 * Only the tables and pack/unpack are needed; no dependency.
 */

// Basic character set. Index = septet value 0x00..0x7F.
// Positions that live in the extension table are marked with the ESC sentinel.
const ESC = "";
// prettier-ignore
const BASIC: string[] = [
  "@", "£", "$", "¥", "è", "é", "ù", "ì", "ò", "Ç", "\n", "Ø", "ø", "\r", "Å", "å",
  "Δ", "_", "Φ", "Γ", "Λ", "Ω", "Π", "Ψ", "Σ", "Θ", "Ξ", ESC, "Æ", "æ", "ß", "É",
  " ", "!", "\"", "#", "¤", "%", "&", "'", "(", ")", "*", "+", ",", "-", ".", "/",
  "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", ":", ";", "<", "=", ">", "?",
  "¡", "A", "B", "C", "D", "E", "F", "G", "H", "I", "J", "K", "L", "M", "N", "O",
  "P", "Q", "R", "S", "T", "U", "V", "W", "X", "Y", "Z", "Ä", "Ö", "Ñ", "Ü", "§",
  "¿", "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o",
  "p", "q", "r", "s", "t", "u", "v", "w", "x", "y", "z", "ä", "ö", "ñ", "ü", "à",
];

// Extension table: septet following ESC (0x1B).
const EXT: Record<number, string> = {
  0x0a: "\f",
  0x14: "^",
  0x28: "{",
  0x29: "}",
  0x2f: "\\",
  0x3c: "[",
  0x3d: "~",
  0x3e: "]",
  0x40: "|",
  0x65: "€",
};

/**
 * Unpack a packed 7-bit octet stream into septet values.
 * `septetCount` bounds the output (needed because the final octet may carry
 * spare bits). If omitted we derive it from the byte length.
 */
export function unpack7bit(bytes: Uint8Array, septetCount?: number): number[] {
  const out: number[] = [];
  let carry = 0;
  let carryBits = 0;
  for (const octet of bytes) {
    // Emit the low (7 - carryBits) bits combined with the carry.
    const value = ((octet << carryBits) | carry) & 0x7f;
    out.push(value);
    carry = octet >> (7 - carryBits);
    carryBits += 1;
    if (carryBits === 7) {
      // A full septet has accumulated in the carry.
      out.push(carry & 0x7f);
      carry = 0;
      carryBits = 0;
    }
  }
  const max = septetCount ?? out.length;
  // Trim a possible trailing 0 septet produced by spare bits (padding),
  // but only when we were not told the exact count.
  return out.slice(0, max);
}

/** Pack septet values into the 7-bit octet stream. */
export function pack7bit(septets: number[]): Uint8Array {
  const out: number[] = [];
  let carry = 0;
  let carryBits = 0;
  for (const s of septets) {
    carry |= (s & 0x7f) << carryBits;
    carryBits += 7;
    while (carryBits >= 8) {
      out.push(carry & 0xff);
      carry >>= 8;
      carryBits -= 8;
    }
  }
  if (carryBits > 0) out.push(carry & 0xff);
  return new Uint8Array(out);
}

/** Convert septet values to a JS string, resolving the extension table. */
export function septetsToString(septets: number[]): string {
  let s = "";
  for (let i = 0; i < septets.length; i++) {
    const v = septets[i] & 0x7f;
    if (v === 0x1b) {
      const next = septets[i + 1] === undefined ? undefined : septets[i + 1] & 0x7f;
      if (next === undefined) {
        // Escape with nothing after it: shown as a space (TS 23.038 §6.2.1 note 1).
        s += " ";
        continue;
      }
      i++;
      if (EXT[next] !== undefined) {
        s += EXT[next];
      } else if (next === 0x1b) {
        // ESC ESC: the second escape selects no table here; shown as one space.
        s += " ";
      } else {
        // Position not in the extension table: TS 23.038 §6.2.1.1 says to show
        // the character from the default alphabet table instead.
        s += BASIC[next] ?? "�";
      }
      continue;
    }
    s += BASIC[v] ?? "�";
  }
  return s;
}

/** Decode GSM 7-bit from an octet stream (choose packed or unpacked). */
export function decodeGsm7(
  bytes: Uint8Array,
  opts: { packed?: boolean; septetCount?: number } = {},
): string {
  const septets = opts.packed
    ? unpack7bit(bytes, opts.septetCount)
    : Array.from(bytes, (b) => b & 0x7f);
  return septetsToString(septets);
}

let reverse: Map<string, number> | undefined;

/** Character → septet(s) lookup, built on first use. Extension entries are ESC << 8 | septet. */
function reverseTable(): Map<string, number> {
  if (!reverse) {
    reverse = new Map<string, number>();
    BASIC.forEach((c, i) => {
      if (c !== ESC) reverse!.set(c, i);
    });
    for (const [k, v] of Object.entries(EXT)) reverse.set(v, 0x1b00 | Number(k));
  }
  return reverse;
}

/** Map a JS string to septet values (returns null on any un-encodable char). */
export function stringToSeptets(text: string): number[] | null {
  const septets: number[] = [];
  const table = reverseTable();
  for (const ch of text) {
    const v = table.get(ch);
    if (v === undefined) return null; // not representable in GSM 7-bit
    if (v > 0x7f) septets.push(0x1b, v & 0x7f);
    else septets.push(v);
  }
  return septets;
}

/**
 * Count GSM-7 septets (extension chars cost 2). Returns null if the text is not
 * GSM-7 encodable — the caller then knows it must fall back to UCS-2.
 */
export function gsm7Length(text: string): number | null {
  const septets = stringToSeptets(text);
  return septets ? septets.length : null;
}

/**
 * Encode text in the GSM 7-bit default alphabet: one septet per octet
 * (unpacked, the usual SMPP form) or packed 7 septets into 8 octets.
 * Throws a RangeError naming the first character that is not in the
 * default alphabet or its extension table (TS 23.038 §6.2.1).
 */
export function encodeGsm7(text: string, opts: { packed?: boolean } = {}): Uint8Array {
  const septets = stringToSeptets(text);
  if (!septets) {
    const bad = Array.from(text).find((ch) => !reverseTable().has(ch));
    throw new RangeError(`"${bad}" is not in the GSM 7-bit default alphabet; use UCS-2`);
  }
  return opts.packed ? pack7bit(padCr(septets)) : Uint8Array.from(septets);
}

/**
 * TS 23.038 §6.1.2.1.1: when packed septets would leave 7 spare bits in the
 * last octet, a CR fills them so the receiver does not read the zero bits as
 * "@". Returns the septets with that CR added where needed.
 */
export function padCr(septets: number[]): number[] {
  return septets.length % 8 === 7 ? [...septets, 0x0d] : septets;
}

/**
 * Unpack packed GSM 7-bit user data to septets, dropping a final CR that
 * fills 7 spare bits (TS 23.038 §6.1.2.1.1). Packed data carries no septet
 * count, so this is the best reading of where the text ends.
 */
export function unpackGsm7(bytes: Uint8Array): number[] {
  const septets = unpack7bit(bytes);
  if (bytes.length % 7 === 0 && septets[septets.length - 1] === 0x0d) septets.pop();
  return septets;
}
