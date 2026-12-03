// smpp-pdu/text: GSM 7-bit (3GPP TS 23.038), UCS-2, UDH (3GPP TS 23.040
// §9.2.3.24) and message splitting.
import { describe, expect, test } from "vitest";

import { decodePdu, encodePdu, toHex } from "../src/index.js";
import {
  buildUdh,
  concatElement,
  decodeGsm7,
  decodeText,
  decodeUcs2,
  encodeGsm7,
  encodeText,
  encodeUcs2,
  gsm7Length,
  pack7bit,
  parseUdh,
  portElement,
  readMessage,
  splitMessage,
  stringToSeptets,
  unpack7bit,
} from "../src/text/index.js";

const H = (hex: string): Uint8Array =>
  Uint8Array.from(hex.replace(/\s/g, "").match(/../g) ?? [], (b) => parseInt(b, 16));

describe("GSM 7-bit default alphabet (TS 23.038 §6.2.1)", () => {
  test("basic table positions", () => {
    // §6.2.1 table: @ = 0x00, £ = 0x01, $ = 0x02, Δ = 0x10, ¡ = 0x40, ¿ = 0x60, à = 0x7F.
    expect(stringToSeptets("@£$Δ¡¿à")).toEqual([0x00, 0x01, 0x02, 0x10, 0x40, 0x60, 0x7f]);
  });

  test("extension table: ESC (0x1B) + one septet (§6.2.1.1)", () => {
    expect(stringToSeptets("€")).toEqual([0x1b, 0x65]);
    expect(stringToSeptets("{}[]~|\\^\f")).toEqual([
      0x1b, 0x28, 0x1b, 0x29, 0x1b, 0x3c, 0x1b, 0x3e, 0x1b, 0x3d, 0x1b, 0x40, 0x1b, 0x2f, 0x1b, 0x14, 0x1b, 0x0a,
    ]);
    expect(gsm7Length("Price: 10€")).toBe(11);
    expect(gsm7Length("Olá")).toBeNull();
  });

  test("packing: 8 septets fill 7 octets, low bits first (§6.1.2.1.1)", () => {
    expect(toHex(encodeGsm7("Hello", { packed: true }))).toBe("C8329BFD06");
    expect(toHex(encodeGsm7("hellohello", { packed: true }))).toBe("E8329BFD4697D9EC37");
    expect(decodeGsm7(H("E8329BFD4697D9EC37"), { packed: true, septetCount: 10 })).toBe("hellohello");
    // 8 characters pack into exactly 7 octets with no spare bits.
    const eight = encodeGsm7("abcdefgh", { packed: true });
    expect(eight.length).toBe(7);
    expect(decodeGsm7(eight, { packed: true })).toBe("abcdefgh");
  });

  test("7 spare bits are filled with CR, not read back as @ (§6.1.2.1.1)", () => {
    const seven = encodeGsm7("1234567", { packed: true });
    expect(toHex(seven)).toBe(toHex(pack7bit([...stringToSeptets("1234567")!, 0x0d])));
    expect(decodeText(seven, 0x00, { packed: true })).toBe("1234567");
    expect(decodeGsm7(seven, { packed: true })).toBe("1234567\r");
  });

  test("unpacked is one septet per octet, as SMPP usually carries it", () => {
    expect(toHex(encodeGsm7("Hi€"))).toBe("48691B65");
    expect(decodeGsm7(H("48691B65"))).toBe("Hi€");
  });

  test("characters outside the alphabet are refused, naming the character", () => {
    expect(() => encodeGsm7("Привет")).toThrow(/"П" is not in the GSM 7-bit default alphabet/);
  });

  test("pack and unpack are inverse for every septet value", () => {
    const all = Array.from({ length: 128 }, (_, i) => i);
    expect(unpack7bit(pack7bit(all), 128)).toEqual(all);
  });
});

describe("UCS-2 and data_coding", () => {
  test("UCS-2 is UTF-16 big-endian; characters outside the BMP are surrogate pairs (TS 23.038 §6.2.3)", () => {
    expect(toHex(encodeUcs2("Hi"))).toBe("00480069");
    expect(toHex(encodeUcs2("😀"))).toBe("D83DDE00");
    expect(decodeUcs2(H("D83DDE00"))).toBe("😀");
    expect(() => decodeUcs2(H("004800"))).toThrow(/odd/);
  });

  test("encodeText picks GSM 7-bit when it can, UCS-2 otherwise (SMPP v3.4 §5.2.19)", () => {
    expect(encodeText("Hello")).toMatchObject({ encoding: "gsm7", data_coding: 0x00 });
    expect(encodeText("Olá")).toMatchObject({ encoding: "ucs2", data_coding: 0x08 });
    expect(encodeText("Olá", { encoding: "latin1" })).toMatchObject({ data_coding: 0x03, bytes: H("4F6CE1") });
    expect(() => encodeText("€", { encoding: "latin1" })).toThrow(RangeError);
  });

  test("decodeText follows data_coding", () => {
    expect(decodeText(H("48656C6C6F"), 0x00)).toBe("Hello");
    expect(decodeText(H("4F6CE1"), 0x03)).toBe("Olá");
    expect(decodeText(H("004F006C00E1"), 0x08)).toBe("Olá");
    expect(decodeText(H("C8329BFD06"), 0xf0, { packed: true })).toBe("Hello"); // TS 23.038 §4 group 1111, class 0
    expect(() => decodeText(H("0102"), 0x04)).toThrow(/8-bit binary/);
  });
});

describe("User Data Header (TS 23.040 §9.2.3.24)", () => {
  test("concatenation, 8-bit reference (§9.2.3.24.1)", () => {
    const udh = buildUdh([concatElement(0xcc, 3, 1)]);
    expect(toHex(udh)).toBe("050003CC0301");
    expect(parseUdh(udh)).toEqual({
      length: 6,
      elements: [{ iei: 0, data: H("CC0301") }],
      concat: { ref: 0xcc, total: 3, seq: 1, ref16: false },
    });
  });

  test("concatenation, 16-bit reference (§9.2.3.24.8)", () => {
    const udh = buildUdh([concatElement(0x1234, 2, 2, true)]);
    expect(toHex(udh)).toBe("06080412340202");
    expect(parseUdh(udh).concat).toEqual({ ref: 0x1234, total: 2, seq: 2, ref16: true });
  });

  test("application ports (§9.2.3.24.4) next to concatenation", () => {
    const udh = buildUdh([portElement(2948, 9200), concatElement(1, 2, 1)]);
    expect(toHex(udh)).toBe("0B05040B8423F0000301" + "0201");
    expect(parseUdh(udh)).toMatchObject({ ports: { destination: 2948, originator: 9200 }, concat: { ref: 1, total: 2, seq: 1 } });
  });

  test("malformed headers are refused", () => {
    expect(() => parseUdh(H("0A0003"))).toThrow(/UDHL says the header is 10 octets/);
    expect(() => parseUdh(H("0400050102"))).toThrow(/runs past/);
    expect(() => parseUdh(H("050003010003"))).toThrow(/outside 1\.\.total/);
    expect(() => parseUdh(H("0400020102"))).toThrow(/must be 3 octets/);
    expect(() => concatElement(256, 2, 1)).toThrow(RangeError);
  });
});

describe("splitMessage", () => {
  const a = (n: number) => "a".repeat(n);

  test("160 GSM septets are one part with no UDH", () => {
    const parts = splitMessage(a(160));
    expect(parts).toHaveLength(1);
    expect(parts[0]).toMatchObject({ esm_class: 0x00, data_coding: 0x00 });
    expect(parts[0].short_message.length).toBe(160);
  });

  test("161 septets are 153 + 8 behind a 6-octet UDH (TS 23.040 §9.2.3.24.1)", () => {
    const parts = splitMessage(a(161), { ref: 7 });
    expect(parts.map((p) => p.short_message.length)).toEqual([6 + 153, 6 + 8]);
    expect(parts.map((p) => toHex(p.short_message.subarray(0, 6)))).toEqual(["050003070201", "050003070202"]);
    expect(parts.every((p) => p.esm_class === 0x40)).toBe(true);
  });

  test("UCS-2: 70 characters in one part, then 67 per part", () => {
    expect(splitMessage("ж".repeat(70))).toHaveLength(1);
    const parts = splitMessage("ж".repeat(71), { ref: 1 });
    expect(parts.map((p) => p.short_message.length)).toEqual([6 + 134, 6 + 8]);
    expect(parts[0].data_coding).toBe(0x08);
  });

  test("16-bit reference: 152 septets per part", () => {
    const parts = splitMessage(a(161), { ref: 0x0102, ref16: true });
    expect(parts.map((p) => p.short_message.length)).toEqual([7 + 152, 7 + 9]);
  });

  test("an escape sequence is never split across parts", () => {
    const text = a(152) + "€" + a(10);
    const parts = splitMessage(text, { ref: 3 });
    expect(parts[0].short_message.length).toBe(6 + 152);
    expect(toHex(parts[1].short_message.subarray(6, 8))).toBe("1B65");
  });

  test("packed septets after a UDH start on a septet boundary (fill bits, §9.2.3.24)", () => {
    const parts = splitMessage(a(161), { ref: 9, packed: true });
    // 6 UDH octets + 1 fill bit = 7 septets, then 153 septets: 160 septets = 140 octets.
    expect(parts[0].short_message.length).toBe(140);
    const text = parts.map((p) => readMessage(p, { packed: true }).text).join("");
    expect(text).toBe(a(161));
  });

  test("sar_* TLVs instead of a UDH", () => {
    const parts = splitMessage(a(200), { concat: "sar", ref: 0x4242 });
    expect(parts).toHaveLength(2);
    expect(parts[1]).toMatchObject({
      esm_class: 0x00,
      tlvs: { sar_msg_ref_num: 0x4242, sar_total_segments: 2, sar_segment_seqnum: 2 },
    });
    expect(parts[0].short_message.length).toBe(153);
  });

  test("forced encodings", () => {
    expect(splitMessage("Hello", { encoding: "ucs2" })[0]).toMatchObject({ data_coding: 0x08, short_message: encodeUcs2("Hello") });
    expect(() => splitMessage("Olá", { encoding: "gsm7" })).toThrow(/"á"/);
  });

  test("parts go through submit_sm and come back as the same text", () => {
    const text = "Long text with € and {braces} ".repeat(12);
    for (const concat of ["udh", "sar"] as const) {
      const parts = splitMessage(text, { ref: 77, concat });
      const back = parts.map((part, i) => {
        const pdu = decodePdu(encodePdu({ command: "submit_sm", sequence_number: i + 1, destination_addr: "447700900123", ...part }));
        return readMessage(pdu as never);
      });
      expect(back.map((m) => m.concat)).toEqual(parts.map((_, i) => ({ ref: 77, total: parts.length, seq: i + 1, source: concat })));
      expect(back.map((m) => m.text).join("")).toBe(text);
    }
  });
});

describe("readMessage", () => {
  test("reads message_payload when short_message is empty", () => {
    const pdu = { short_message: new Uint8Array(0), data_coding: 0x08, esm_class: 0, tlvs: [{ tag: 0x0424, value: encodeUcs2("Olá") }] };
    expect(readMessage(pdu)).toEqual({ text: "Olá" });
  });

  test("replace_sm has no data_coding: the caller can name it", () => {
    expect(readMessage({ short_message: encodeUcs2("Hi") }, { dataCoding: 0x08 }).text).toBe("Hi");
  });
});
