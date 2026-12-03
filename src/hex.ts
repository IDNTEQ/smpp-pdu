/**
 * Hex / byte helpers shared by every telco parser.
 *
 * The decoders accept the messy, real-world hex that engineers actually paste:
 * spaces, newlines, tabs, `0x` prefixes, colons, mixed case, Wireshark hex
 * dumps and tcpdump `-X` blocks (which carry a leading offset column and a
 * trailing ASCII gutter that must be stripped).
 *
 * Input is tokenised: a token is used only if it is hex from start to end.
 * Anything else (a label, a stray word) is left out as a whole and reported in
 * `warnings`, so letters a-f inside ordinary text never turn into payload.
 */

/** Result of a tolerant hex clean, with notes about what was changed. */
export interface HexCleanResult {
  bytes: Uint8Array;
  /** Harmless normalisation that happened (prefixes, dump columns). */
  notes: string[];
  /** Input that was left out or cut: the decode may not be what was meant. */
  warnings: string[];
  /** Byte offset where each pasted hex dump starts (several dumps = several packets); [0] otherwise. */
  blockStarts: number[];
  /** Number of non-hex pieces of text that were left out. */
  ignoredCount: number;
}

interface DumpBlock {
  /** Hex columns of each line, in order. */
  lines: string[];
}

interface Dump {
  blocks: DumpBlock[];
  /** Lines that are not part of the dump (e.g. tcpdump's packet header lines). */
  skipped: number;
}

const DUMP_LINE = /^\s*(?:0x)?([0-9a-f]{4,8})(:\s*|\s{2,})(.*)$/i;

/**
 * Recognise an offset-prefixed hex dump and return its hex columns.
 *
 * tcpdump -X:  `0x0000:  0000 0021 0000 0004 ...  ...!....`
 * Wireshark:   `0000   00 00 00 21 00 00 00 04  00 00 ...   ...!....`
 *
 * Offsets must start at 0 and increase. An offset of 0 again starts a new
 * block (several packets pasted one after another). Lines without an offset are
 * allowed between blocks only when they are text, such as tcpdump's
 * `12:00:00.000 IP a > b` header line; a line of bare hex means this is not a
 * dump. Otherwise the text is not treated as a dump.
 */
function parseDump(input: string): Dump | null {
  const lines = input.split(/\r?\n/).filter((l) => l.trim() !== "");
  if (lines.length === 0) return null;
  const blocks: DumpBlock[] = [];
  let lastOffset = -1;
  let skipped = 0;
  for (const line of lines) {
    const m = line.match(DUMP_LINE);
    if (!m) {
      // A line of hex without an offset could be payload: not a dump.
      if (/^[\s0-9a-fx:,]*$/i.test(line)) return null;
      skipped++;
      lastOffset = -1;
      continue;
    }
    const offset = parseInt(m[1], 16);
    if (offset === 0) {
      blocks.push({ lines: [] });
    } else if (blocks.length === 0 || lastOffset < 0 || offset <= lastOffset) {
      return null;
    }
    lastOffset = offset;
    const withColon = m[2].startsWith(":");
    // tcpdump separates the ASCII gutter with 2+ spaces. Wireshark uses 2
    // spaces mid-line between the 8th and 9th byte and 3+ before the gutter.
    const hexPart = m[3].split(withColon ? /\s{2,}/ : /\s{3,}/)[0] ?? "";
    blocks[blocks.length - 1].lines.push(hexPart);
  }
  if (blocks.length === 0) return null;
  return { blocks, skipped };
}

interface Tokens {
  hex: string;
  ignored: string[];
  had0x: boolean;
}

/** Keep the tokens that are hex from start to end; report the rest. */
function tokenise(input: string): Tokens {
  // `\x00` escapes and bracket/quote characters act as separators.
  const text = input.replace(/\\x/gi, " ").replace(/[\[\](){}<>"'`]/g, " ");
  const ignored: string[] = [];
  let had0x = false;
  let hex = "";
  for (const rawToken of text.split(/[\s,:;|.\-_]+/)) {
    if (!rawToken) continue;
    let token = rawToken;
    if (/^0x/i.test(token)) {
      had0x = true;
      token = token.slice(2);
      if (!token) continue;
    }
    if (/^[0-9a-fA-F]+$/.test(token)) hex += token;
    else ignored.push(rawToken);
  }
  return { hex, ignored, had0x };
}

/**
 * Clean arbitrary user input into bytes. Never throws; text that is not hex is
 * left out and reported in `warnings` rather than partly converted.
 */
export function cleanHex(input: string): HexCleanResult {
  const notes: string[] = [];
  const warnings: string[] = [];
  // Permalink payloads and other callers may hand over a non-string.
  const text = typeof input === "string" ? input : "";

  const dump = parseDump(text);
  const parts = dump ? dump.blocks.map((b) => b.lines.join("\n")) : [text];
  if (dump) {
    notes.push(
      dump.blocks.length > 1
        ? `Stripped hex-dump offset and ASCII columns (${dump.blocks.length} dumps).`
        : "Stripped hex-dump offset and ASCII columns.",
    );
    if (dump.skipped) notes.push(`Left out ${dump.skipped} line(s) without an offset between dumps.`);
  }

  const ignored: string[] = [];
  let had0x = false;
  let hex = "";
  const blockStarts: number[] = [];
  for (const part of parts) {
    const t = tokenise(part);
    blockStarts.push(Math.floor(hex.length / 2));
    hex += t.hex;
    ignored.push(...t.ignored);
    had0x ||= t.had0x;
  }
  if (had0x) notes.push("Stripped 0x prefixes.");
  if (ignored.length > 0) {
    const shown = ignored.slice(0, 5).map((t) => `"${t.length > 16 ? t.slice(0, 16) + "…" : t}"`).join(", ");
    warnings.push(
      `Left out ${ignored.length} piece(s) of text that are not hex: ${shown}${ignored.length > 5 ? ", …" : ""}.`,
    );
  }

  if (hex.length % 2 !== 0) {
    warnings.push(`Odd number of hex digits (${hex.length}); dropped the trailing nibble.`);
    hex = hex.slice(0, -1);
  }

  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
  }
  return { bytes, notes, warnings, blockStarts: blockStarts.filter((s) => s < bytes.length || s === 0), ignoredCount: ignored.length };
}

/**
 * Strict base64 / base64url decode (padding optional, whitespace ignored).
 * Returns null when the text is not base64.
 */
export function decodeBase64(input: string): Uint8Array | null {
  if (typeof input !== "string") return null;
  const s = input.replace(/\s+/g, "");
  if (!s || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(s)) return null;
  if (/[+/]/.test(s) && /[-_]/.test(s)) return null; // mixed alphabets
  const body = s.replace(/=+$/, "").replace(/-/g, "+").replace(/_/g, "/");
  if (body.length % 4 === 1) return null;
  if (s.includes("=") && s.length % 4 !== 0) return null;
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const out: number[] = [];
  let acc = 0;
  let bits = 0;
  for (const ch of body) {
    acc = (acc << 6) | alphabet.indexOf(ch);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 0xff);
    }
  }
  return new Uint8Array(out);
}

/** Format bytes as an uppercase hex string, optionally space-grouped. */
export function toHex(
  bytes: Uint8Array | number[],
  opts: { group?: boolean; upper?: boolean } = {},
): string {
  const { group = false, upper = true } = opts;
  const arr = Array.from(bytes, (b) => {
    const h = (b & 0xff).toString(16).padStart(2, "0");
    return upper ? h.toUpperCase() : h;
  });
  return group ? arr.join(" ") : arr.join("");
}

/**
 * Big-endian read of `len` bytes as an unsigned integer. Throws a RangeError
 * when the read would run past the end, so missing bytes never read as zero.
 */
export function readUintBE(
  bytes: Uint8Array,
  offset: number,
  len: number,
): number {
  if (offset < 0 || offset + len > bytes.length) {
    throw new RangeError(`read of ${len} octet(s) at offset ${offset} runs past the end (${bytes.length} octets)`);
  }
  let v = 0;
  for (let i = 0; i < len; i++) {
    v = v * 256 + bytes[offset + i];
  }
  return v >>> 0;
}

/** Decode a slice as printable ASCII, rendering non-printables as `.`. */
export function toAsciiDots(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) {
    s += b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : ".";
  }
  return s;
}
