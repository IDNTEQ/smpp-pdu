/**
 * User Data Header (3GPP TS 23.040 §9.2.3.24): parse and build.
 *
 * The UDH sits at the front of the user data when the UDHI bit is set
 * (esm_class 0x40 over SMPP). It is the UDH length octet (UDHL) followed by
 * information elements, each an IEI, a length and the data.
 */

/** One information element. */
export interface UdhElement {
  iei: number;
  data: Uint8Array;
}

/** Concatenation info from IEI 0x00 (8-bit reference) or 0x08 (16-bit reference). */
export interface UdhConcat {
  ref: number;
  total: number;
  seq: number;
  ref16: boolean;
}

/** A parsed UDH. */
export interface Udh {
  /** Octets the UDH takes, including the UDHL octet. */
  length: number;
  elements: UdhElement[];
  /** Set when a valid concatenation element is present. */
  concat?: UdhConcat;
  /** Set when an application port element (IEI 0x04 or 0x05) is present. */
  ports?: { destination: number; originator: number };
}

/**
 * Parse the UDH at the front of `userData`. Throws a RangeError when the UDHL
 * or an element length runs past the data, or a concatenation element has the
 * wrong size or a part number outside 1..total.
 */
export function parseUdh(userData: Uint8Array): Udh {
  if (userData.length === 0) throw new RangeError("No user data: there is no UDH length octet");
  const udhl = userData[0];
  const end = 1 + udhl;
  if (end > userData.length) {
    throw new RangeError(`UDHL says the header is ${udhl} octets but only ${userData.length - 1} follow`);
  }
  const udh: Udh = { length: end, elements: [] };
  let p = 1;
  while (p < end) {
    if (p + 2 > end) throw new RangeError(`Information element at UDH offset ${p} is cut off by the UDH length`);
    const iei = userData[p];
    const len = userData[p + 1];
    if (p + 2 + len > end) {
      throw new RangeError(`Information element 0x${iei.toString(16).padStart(2, "0")} declares ${len} octets, which runs past the ${udhl}-octet UDH`);
    }
    const data = userData.slice(p + 2, p + 2 + len);
    udh.elements.push({ iei, data });
    if (iei === 0x00 || iei === 0x08) {
      // §9.2.3.24.1 (8-bit reference) and §9.2.3.24.8 (16-bit reference).
      const ref16 = iei === 0x08;
      if (len !== (ref16 ? 4 : 3)) throw new RangeError(`Concatenation element 0x0${iei} must be ${ref16 ? 4 : 3} octets, found ${len}`);
      const ref = ref16 ? (data[0] << 8) | data[1] : data[0];
      const total = data[ref16 ? 2 : 1];
      const seq = data[ref16 ? 3 : 2];
      if (total === 0 || seq === 0 || seq > total) {
        throw new RangeError(`Concatenation part ${seq} of ${total} is outside 1..total`);
      }
      udh.concat = { ref, total, seq, ref16 };
    } else if ((iei === 0x04 && len === 2) || (iei === 0x05 && len === 4)) {
      // §9.2.3.24.3 (8-bit ports) and §9.2.3.24.4 (16-bit ports).
      udh.ports =
        iei === 0x04
          ? { destination: data[0], originator: data[1] }
          : { destination: (data[0] << 8) | data[1], originator: (data[2] << 8) | data[3] };
    }
    p += 2 + len;
  }
  return udh;
}

/** Build a UDH (UDHL octet plus the elements). Throws if it would exceed 140 octets. */
export function buildUdh(elements: UdhElement[]): Uint8Array {
  const body: number[] = [];
  for (const e of elements) {
    if (e.data.length > 0xff) throw new RangeError(`Information element 0x${e.iei.toString(16)} is longer than 255 octets`);
    body.push(e.iei & 0xff, e.data.length, ...e.data);
  }
  if (body.length > 139) throw new RangeError(`A UDH of ${body.length + 1} octets does not fit the 140-octet user data`);
  return Uint8Array.from([body.length, ...body]);
}

/**
 * Concatenation element (TS 23.040 §9.2.3.24.1, or §9.2.3.24.8 with `ref16`).
 * `seq` counts from 1.
 */
export function concatElement(ref: number, total: number, seq: number, ref16 = false): UdhElement {
  const maxRef = ref16 ? 0xffff : 0xff;
  if (!Number.isInteger(ref) || ref < 0 || ref > maxRef) throw new RangeError(`Concatenation reference must be 0..${maxRef}, got ${ref}`);
  if (!Number.isInteger(total) || total < 1 || total > 255) throw new RangeError(`Concatenation total must be 1..255, got ${total}`);
  if (!Number.isInteger(seq) || seq < 1 || seq > total) throw new RangeError(`Concatenation part must be 1..${total}, got ${seq}`);
  return ref16
    ? { iei: 0x08, data: Uint8Array.of(ref >> 8, ref & 0xff, total, seq) }
    : { iei: 0x00, data: Uint8Array.of(ref, total, seq) };
}

/** Application port addressing element: 16-bit (IEI 0x05, §9.2.3.24.4) or 8-bit (IEI 0x04, §9.2.3.24.3). */
export function portElement(destination: number, originator: number, wide = true): UdhElement {
  const max = wide ? 0xffff : 0xff;
  for (const p of [destination, originator]) {
    if (!Number.isInteger(p) || p < 0 || p > max) throw new RangeError(`Port must be 0..${max}, got ${p}`);
  }
  return wide
    ? { iei: 0x05, data: Uint8Array.of(destination >> 8, destination & 0xff, originator >> 8, originator & 0xff) }
    : { iei: 0x04, data: Uint8Array.of(destination, originator) };
}
