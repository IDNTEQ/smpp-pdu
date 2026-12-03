import { test } from "vitest";
import assert from "node:assert/strict";
import { smsSegments, charKind, gsmLookalikes } from "../src/text/segments.js";

const a = (n: number) => "a".repeat(n);

test("short GSM 7-bit text: one part, room left", () => {
  const r = smsSegments("Hello");
  assert.equal(r.encoding, "GSM-7");
  assert.equal(r.totalUnits, 5);
  assert.equal(r.parts.length, 1);
  assert.equal(r.remaining, 155);
  assert.equal(r.udhOctets, 0);
  assert.equal(r.dataCoding, 0x00);
});

test("160 septets fit one part; 161 need two of 153 (TS 23.040 §9.2.3.24.1)", () => {
  assert.equal(smsSegments(a(160)).parts.length, 1);
  const r = smsSegments(a(161));
  assert.equal(r.parts.length, 2);
  assert.deepEqual(r.parts.map((p) => p.units), [153, 8]);
  assert.equal(r.perPart, 153);
  assert.equal(r.udhOctets, 6);
  assert.equal(r.remaining, 145);
});

test("16-bit reference UDH (7 octets): 152 septets per part", () => {
  const r = smsSegments(a(161), { ref16: true });
  assert.deepEqual(r.parts.map((p) => p.units), [152, 9]);
  assert.equal(r.udhOctets, 7);
});

test("extension-table characters cost two septets", () => {
  const r = smsSegments("{}[]~|\\^€");
  assert.equal(r.encoding, "GSM-7");
  assert.equal(r.totalUnits, 18);
  assert.deepEqual(r.extension, ["{", "}", "[", "]", "~", "|", "\\", "^", "€"]);
  assert.equal(charKind("€"), "ext");
  assert.equal(charKind("é"), "basic");
});

test("an escape pair is never split: 152 a + € + 152 a is 3 parts, not 2", () => {
  const r = smsSegments(a(152) + "€" + a(152));
  assert.equal(r.totalUnits, 306); // would fit 2 × 153 if the pair could be split
  assert.equal(r.parts.length, 3);
  assert.deepEqual(r.parts.map((p) => p.units), [152, 153, 1]);
  assert.equal(r.parts[1].text[0], "€");
});

test("one character outside GSM 7-bit switches the whole text to UCS-2 and is named", () => {
  const r = smsSegments("Café Ñandú ü");
  assert.equal(r.encoding, "UCS-2");
  assert.deepEqual(r.forcing, ["ú"]);
  assert.equal(r.totalUnits, 12);
  assert.equal(r.remaining, 58);
  assert.equal(r.dataCoding, 0x08);
});

test("70 UCS-2 units fit one part; 71 need two of 67, or 66 with a 16-bit reference", () => {
  assert.equal(smsSegments("ж".repeat(70)).parts.length, 1);
  assert.deepEqual(smsSegments("ж".repeat(71)).parts.map((p) => p.units), [67, 4]);
  assert.deepEqual(smsSegments("ж".repeat(71), { ref16: true }).parts.map((p) => p.units), [66, 5]);
});

test("emoji are outside GSM 7-bit and cost two UTF-16 units (a surrogate pair)", () => {
  const r = smsSegments("Hi 😀");
  assert.equal(r.encoding, "UCS-2");
  assert.deepEqual(r.forcing, ["😀"]);
  assert.equal(r.totalUnits, 5);
  assert.equal(r.chars.at(-1)!.units, 2);
});

test("a surrogate pair is not split across parts", () => {
  const r = smsSegments("ж".repeat(66) + "😀" + "ж");
  assert.equal(r.totalUnits, 69);
  // 69 ≤ 70 fits one part
  assert.equal(r.parts.length, 1);
  const r2 = smsSegments("ж".repeat(66) + "😀" + "ж".repeat(5));
  assert.deepEqual(r2.parts.map((p) => p.units), [66, 7]);
  assert.equal(Array.from(r2.parts[1].text)[0], "😀");
});

test("every character is assigned the part it is sent in", () => {
  const r = smsSegments(a(161));
  assert.equal(r.chars[152].part, 0);
  assert.equal(r.chars[153].part, 1);
});

test("empty text", () => {
  const r = smsSegments("");
  assert.equal(r.parts.length, 1);
  assert.equal(r.totalUnits, 0);
  assert.equal(r.remaining, 160);
});

test("look-alike punctuation can be replaced to get back to GSM 7-bit", () => {
  const { found, replaced } = gsmLookalikes("It’s “fine” – ok…");
  assert.equal(replaced, "It's \"fine\" - ok...");
  assert.equal(found.length, 5);
  assert.equal(smsSegments(replaced).encoding, "GSM-7");
});
