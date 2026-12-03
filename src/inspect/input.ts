/**
 * Turn what people paste into the SMPP bytes to decode.
 *
 * Besides plain hex (see cleanHex) this accepts:
 *  - a whole captured frame: Wireshark "Copy as Hex Dump" / "Copy as Hex
 *    Stream" of the frame, or tcpdump -X / -xx output. The link layer
 *    (Ethernet II with optional 802.1Q tags, Linux cooked capture v1/v2, BSD
 *    loopback, or none), the IPv4/IPv6 header and the TCP header are skipped
 *    and the TCP payload is decoded as SMPP. Several dumps pasted one after
 *    another are read as consecutive TCP segments.
 *  - base64 / base64url, as found in some logs and JSON APIs.
 *
 * A frame is only assumed when the headers are consistent and the TCP payload
 * starts with a plausible SMPP header, so a plain SMPP stream is never
 * mistaken for a frame.
 */

import { cleanHex, decodeBase64, readUintBE } from "../hex.js";
import { COMMAND_IDS } from "../constants.js";

export interface SmppInput {
  /** The SMPP bytes to decode (the TCP payload when a frame was found). */
  bytes: Uint8Array;
  notes: string[];
  warnings: string[];
  /** Set when the input was a captured frame (or several). */
  frame?: FrameInfo;
  /** True when the input was read as base64. */
  base64?: boolean;
}

export interface FrameInfo {
  /** Layers that were skipped, e.g. "Ethernet/IPv4/TCP". */
  layers: string;
  /** Offset of the SMPP data within the first frame. */
  offset: number;
  src: string;
  dst: string;
  /** Number of frames read. */
  frames: number;
}

/** Most SMPP PDUs are small; this only rules out values that cannot be a header. */
const MAX_PLAUSIBLE_LENGTH = 0x100000;

/** True when the bytes start with a header that looks like SMPP (length >= 16, known command_id). */
export function looksLikeSmpp(bytes: Uint8Array, at = 0): boolean {
  if (bytes.length - at < 8) return false;
  const len = readUintBE(bytes, at, 4);
  const id = readUintBE(bytes, at + 4, 4);
  return len >= 16 && len <= MAX_PLAUSIBLE_LENGTH && COMMAND_IDS[id] !== undefined;
}

interface Segment {
  layers: string[];
  payloadStart: number;
  payloadEnd: number;
  src: string;
  dst: string;
}

function ipv4(b: Uint8Array, at: number): string {
  return `${b[at]}.${b[at + 1]}.${b[at + 2]}.${b[at + 3]}`;
}

function ipv6(b: Uint8Array, at: number): string {
  const groups: string[] = [];
  for (let i = 0; i < 16; i += 2) groups.push(((b[at + i] << 8) | b[at + i + 1]).toString(16));
  // Compress the longest run of zero groups (RFC 5952).
  let best = -1, bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (groups[i] !== "0") { i++; continue; }
    let j = i;
    while (j < 8 && groups[j] === "0") j++;
    if (j - i > bestLen && j - i > 1) { best = i; bestLen = j - i; }
    i = j;
  }
  if (best < 0) return `[${groups.join(":")}]`;
  return `[${groups.slice(0, best).join(":")}::${groups.slice(best + bestLen).join(":")}]`;
}

/** Parse TCP at `at` (payload ends at `end`). */
function tcp(b: Uint8Array, at: number, end: number, layers: string[], srcIp: string, dstIp: string): Segment | null {
  if (end - at < 20 || end > b.length) return null;
  const dataOffset = (b[at + 12] >> 4) * 4;
  if (dataOffset < 20 || at + dataOffset > end) return null;
  const sport = readUintBE(b, at, 2);
  const dport = readUintBE(b, at + 2, 2);
  return {
    layers: [...layers, "TCP"],
    payloadStart: at + dataOffset,
    payloadEnd: end,
    src: `${srcIp}:${sport}`,
    dst: `${dstIp}:${dport}`,
  };
}

/** Parse an IP packet at `at`; only TCP is accepted. */
function ip(b: Uint8Array, at: number, layers: string[]): Segment | null {
  if (at >= b.length) return null;
  const version = b[at] >> 4;
  if (version === 4) {
    if (b.length - at < 20) return null;
    const ihl = (b[at] & 0x0f) * 4;
    const total = readUintBE(b, at + 2, 2);
    const fragOffset = readUintBE(b, at + 6, 2) & 0x1fff;
    if (ihl < 20 || total < ihl + 20 || b[at + 9] !== 6 || fragOffset !== 0) return null;
    // Captures may cut the frame short; the IP total length bounds the payload
    // (anything after it is Ethernet padding).
    const end = Math.min(at + total, b.length);
    return tcp(b, at + ihl, end, [...layers, "IPv4"], ipv4(b, at + 12), ipv4(b, at + 16));
  }
  if (version === 6) {
    if (b.length - at < 40 || b[at + 6] !== 6) return null;
    const end = Math.min(at + 40 + readUintBE(b, at + 4, 2), b.length);
    return tcp(b, at + 40, end, [...layers, "IPv6"], ipv6(b, at + 8), ipv6(b, at + 24));
  }
  return null;
}

const ETH_IPV4 = 0x0800;
const ETH_IPV6 = 0x86dd;

/** Try each link layer in turn; return the first that leads to TCP. */
function findTcp(b: Uint8Array): Segment | null {
  const candidates: (() => Segment | null)[] = [
    // Ethernet II, with up to two 802.1Q / 802.1ad tags.
    () => {
      let at = 12;
      let tags = 0;
      while (b.length >= at + 2 && [0x8100, 0x88a8].includes(readUintBE(b, at, 2)) && tags < 2) {
        at += 4;
        tags++;
      }
      if (b.length < at + 2) return null;
      const type = readUintBE(b, at, 2);
      if (type !== ETH_IPV4 && type !== ETH_IPV6) return null;
      const seg = ip(b, at + 2, [tags ? "Ethernet/802.1Q" : "Ethernet"]);
      return seg && (b[at + 2] >> 4) === (type === ETH_IPV4 ? 4 : 6) ? seg : null;
    },
    // Linux cooked capture v1 (SLL): protocol type at octets 14-15.
    () => {
      if (b.length < 16 || readUintBE(b, 0, 2) > 4) return null;
      const type = readUintBE(b, 14, 2);
      return type === ETH_IPV4 || type === ETH_IPV6 ? ip(b, 16, ["Linux cooked (SLL)"]) : null;
    },
    // Linux cooked capture v2 (SLL2): protocol type at octets 0-1, reserved 2-3.
    () => {
      if (b.length < 20 || readUintBE(b, 2, 2) !== 0) return null;
      const type = readUintBE(b, 0, 2);
      return type === ETH_IPV4 || type === ETH_IPV6 ? ip(b, 20, ["Linux cooked (SLL2)"]) : null;
    },
    // BSD loopback / null: 4-octet address family, host byte order.
    () => {
      if (b.length < 4) return null;
      const le = b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24);
      const be = readUintBE(b, 0, 4);
      const family = le === 2 || le === 24 || le === 28 || le === 30 ? le : be;
      return [2, 24, 28, 30].includes(family) ? ip(b, 4, ["Loopback"]) : null;
    },
    // Raw IP, no link layer.
    () => ip(b, 0, []),
  ];
  for (const c of candidates) {
    const seg = c();
    if (seg) return seg;
  }
  return null;
}

/**
 * Read one frame or several consecutive frames (one per hex dump). Returns
 * null unless every block is a TCP segment and the payload starts with SMPP.
 */
function readFrames(bytes: Uint8Array, blockStarts: number[]): { bytes: Uint8Array; frame: FrameInfo; emptyFrames: number } | null {
  const starts = [...new Set(blockStarts)].filter((s) => s < bytes.length).sort((a, b) => a - b);
  if (starts.length === 0) starts.push(0);
  const payloads: Uint8Array[] = [];
  let first: Segment | null = null;
  let emptyFrames = 0;
  for (let i = 0; i < starts.length; i++) {
    const block = bytes.subarray(starts[i], i + 1 < starts.length ? starts[i + 1] : bytes.length);
    const seg = findTcp(block);
    if (!seg) return null;
    const payload = block.subarray(seg.payloadStart, seg.payloadEnd);
    if (payload.length === 0) {
      emptyFrames++;
      continue;
    }
    if (!first) {
      if (!looksLikeSmpp(payload)) return null;
      first = seg;
    }
    payloads.push(payload);
  }
  if (!first) return null;
  const total = payloads.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let pos = 0;
  for (const p of payloads) {
    out.set(p, pos);
    pos += p.length;
  }
  return {
    bytes: out,
    frame: {
      layers: first.layers.join("/"),
      offset: first.payloadStart,
      src: first.src,
      dst: first.dst,
      frames: payloads.length,
    },
    emptyFrames,
  };
}

/** Clean pasted text (hex, a captured frame, or base64) into SMPP bytes. */
export function readSmppInput(input: string): SmppInput {
  const hex = cleanHex(input);
  let bytes = hex.bytes;
  let blockStarts = hex.blockStarts;
  const notes = [...hex.notes];
  let warnings = [...hex.warnings];
  let base64 = false;

  // Not hex: try base64 (only kept when it yields SMPP or a frame with SMPP).
  if (hex.ignoredCount > 0 && typeof input === "string") {
    const b = decodeBase64(input);
    if (b && b.length >= 16 && (looksLikeSmpp(b) || readFrames(b, [0]))) {
      bytes = b;
      blockStarts = [0];
      notes.length = 0;
      warnings = [];
      notes.push("Input read as base64.");
      base64 = true;
    }
  }

  if (!looksLikeSmpp(bytes)) {
    const f = readFrames(bytes, blockStarts);
    if (f) {
      const { layers, offset, src, dst, frames } = f.frame;
      notes.push(
        frames > 1
          ? `${layers} headers skipped in ${frames} frames; their TCP payloads are decoded as one SMPP stream (SMPP starts at offset ${offset} of the first frame, TCP ${src} → ${dst}). Offsets below count from the start of the SMPP data.`
          : `${layers} headers skipped: SMPP starts at offset ${offset} of the frame (TCP ${src} → ${dst}). Offsets below count from the start of the SMPP data.`,
      );
      if (f.emptyFrames) notes.push(`${f.emptyFrames} frame(s) without TCP payload (e.g. a bare ACK) left out.`);
      return { bytes: f.bytes, notes, warnings, frame: f.frame, base64 };
    }
  }
  return { bytes, notes, warnings, base64 };
}
