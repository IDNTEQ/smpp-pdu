// Annotated decoder (smpp-pdu/inspect): regression tests carried over from
// the TelcoBench SMPP PDU decoder. Spec references:
// SMPP v3.4 Issue 1.2, SMPP v5.0, 3GPP TS 23.038 and TS 23.040.
import { test } from "vitest";
import assert from "node:assert/strict";

import { decodeStream, parseDeliveryReceipt, MAX_PDUS, type Field } from "../src/inspect/pdu.js";
import { decodeDcs } from "../src/text/dcs.js";
import { decodeEsmClass, decodeRegisteredDelivery } from "../src/inspect/explain.js";
import { lookupStatus, tlvName, USSD_SERVICE_OPS } from "../src/constants.js";
import { decodeGsm7, septetsToString } from "../src/text/gsm7.js";
import { cleanHex, readUintBE } from "../src/hex.js";

// --- PDU builders (in memory only) -------------------------------------------

const H = (hex: string): number[] => [...Buffer.from(hex.replace(/\s/g, ""), "hex")];
const C = (text: string): number[] => [...Buffer.from(text, "latin1"), 0];
const A = (text: string): number[] => [1, 1, ...C(text)];

function P(id: number, body: number[] = [], status = 0, sequence = 1): Uint8Array {
  const b = Buffer.alloc(16 + body.length);
  b.writeUInt32BE(b.length, 0);
  b.writeUInt32BE(id >>> 0, 4);
  b.writeUInt32BE(status, 8);
  b.writeUInt32BE(sequence >>> 0, 12);
  b.set(body, 16);
  return new Uint8Array(b);
}

interface MsgOpts {
  id?: number;
  esm?: number;
  dcs?: number;
  tlv?: string;
  source?: string;
  destination?: string;
}

/** submit_sm / deliver_sm with the given short_message (hex) and TLVs (hex). */
function M(hex = "", { id = 4, esm = 0, dcs = 0, tlv = "", source = "1", destination = "2" }: MsgOpts = {}): Uint8Array {
  const payload = H(hex);
  return P(id, [
    0, ...A(source), ...A(destination),
    esm, 0, 0, 0, 0, 0, 0, dcs, 0,
    payload.length, ...payload, ...H(tlv),
  ]);
}

const cat = (...parts: Uint8Array[]) => new Uint8Array(Buffer.concat(parts));
const one = (bytes: Uint8Array) => decodeStream(bytes).pdus[0];

function flat(fields: Field[], acc: Field[] = []): Field[] {
  for (const f of fields) {
    acc.push(f);
    if (f.children) flat(f.children, acc);
  }
  return acc;
}
const field = (fields: Field[], name: string) => flat(fields).find((f) => f.name === name);

/** One segment of a concatenated message: UDH 05 00 03 <ref> 02 <seq> + one letter. */
const seg = (seq: number, letter: string, o: MsgOpts = {}, ref = 7) =>
  M(`050003${ref.toString(16).padStart(2, "0")}02${seq.toString(16).padStart(2, "0")}${letter.charCodeAt(0).toString(16)}`, { esm: 0x40, ...o });

// --- B1 / B9: concatenation ---------------------------------------------------

test("B1: a concat group carries the fields the panel renders (source, addresses)", () => {
  const { concatGroups } = decodeStream(cat(seg(1, "A"), seg(2, "B")));
  assert.equal(concatGroups.length, 1);
  const g = concatGroups[0];
  // The panel calls g.source.toUpperCase(); it used to throw on undefined.
  assert.equal(g.source.toUpperCase(), "UDH");
  assert.equal(g.sourceAddr, "1");
  assert.equal(g.destAddr, "2");
  assert.equal(g.complete, true);
  assert.equal(g.reassembled, "AB");
});

test("B9: a repeated segment is not repeated in the reassembled text", () => {
  const g = decodeStream(cat(seg(1, "A"), seg(1, "A"), seg(2, "B"))).concatGroups[0];
  assert.deepEqual(g.present, [1, 2]);
  assert.deepEqual(g.duplicates, [1]);
  assert.equal(g.conflict, false);
  assert.equal(g.reassembled, "AB");
});

test("B9: a repeated segment with different text is reported as a conflict", () => {
  const g = decodeStream(cat(seg(1, "A"), seg(1, "X"), seg(2, "B"))).concatGroups[0];
  assert.equal(g.conflict, true);
  assert.equal(g.reassembled, "AB", "first copy wins");
});

test("B9: same reference to different destinations is two messages, both incomplete", () => {
  const { concatGroups } = decodeStream(cat(seg(1, "A", { destination: "2" }), seg(2, "B", { destination: "3" })));
  assert.equal(concatGroups.length, 2);
  assert.ok(concatGroups.every((g) => !g.complete && g.reassembled === undefined));
  assert.deepEqual(concatGroups.map((g) => g.missing), [[2], [1]]);
});

test("B9: same reference from different sources is two messages", () => {
  const { concatGroups } = decodeStream(cat(seg(1, "A", { source: "111" }), seg(2, "B", { source: "222" })));
  assert.equal(concatGroups.length, 2);
});

// --- B2: offsets --------------------------------------------------------------

test("B2: body field offsets of the second PDU count from the start of the paste", () => {
  const { pdus } = decodeStream(cat(P(0x15), M("41")));
  const second = pdus[1];
  assert.equal(second.offset, 16);
  assert.equal(field(second.fields, "command_length")!.offset, 16);
  assert.equal(field(second.fields, "service_type")!.offset, 32);
  // short_message "A" is the last octet of the paste.
  const sm = field(second.fields, "short_message")!;
  assert.equal(sm.offset, 16 + second.commandLength - 1);
  assert.equal(field(second.fields, "message text")!.offset, sm.offset);
});

test("B2: TLV offsets are stream offsets too", () => {
  const first = P(0x15);
  const msg = M("41", { tlv: "0427000102" });
  const { pdus } = decodeStream(cat(first, msg));
  const tlv = flat(pdus[1].fields).find((f) => /message_state/.test(f.name))!;
  assert.equal(tlv.offset, 16 + msg.length - 5);
  assert.equal(tlv.children![2].offset, 16 + msg.length - 1);
});

// --- B3: esm_class ------------------------------------------------------------

test("B3: esm_class message type is one value from bits 5-2 (v3.4 §5.2.12)", () => {
  const type = (esm: number) => decodeEsmClass(esm).find((s) => s.startsWith("Message type"))!;
  assert.match(type(0x00), /Default message type/);
  assert.match(type(0x04), /SMSC delivery receipt/);
  assert.match(type(0x08), /SME delivery acknowledgement/);
  assert.match(type(0x10), /SME manual\/user acknowledgement/);
  assert.match(type(0x18), /conversation abort/);
  assert.match(type(0x20), /intermediate delivery notification/);
  // Reserved values: 3, 5, 7 and anything above 8.
  for (const esm of [0x0c, 0x14, 0x1c, 0x24, 0x3c]) assert.match(type(esm), /reserved value/);
});

test("B3: one message-type line only, and UDHI / reply path stay separate bits", () => {
  const lines = decodeEsmClass(0xc0 | 0x18 | 0x03);
  assert.equal(lines.filter((s) => s.startsWith("Message type")).length, 1);
  assert.ok(lines.some((s) => /UDHI/.test(s)));
  assert.ok(lines.some((s) => /Reply path/.test(s)));
  assert.match(lines[0], /store and forward mode/);
  assert.ok(!decodeEsmClass(0x04).some((s) => /UDHI|Reply path/.test(s)));
});

test("B3: a delivery receipt is recognised by message type 1, not by a shared bit", () => {
  const receipt = Buffer.from("id:1 sub:001 dlvrd:001 submit date:2611261200 done date:2611261201 stat:DELIVRD err:000 text:hi").toString("hex");
  assert.ok(field(one(M(receipt, { id: 5, esm: 0x04 })).fields, "delivery receipt (parsed)"));
  // 0x0C has bit 0x04 set but is a reserved message type, not a receipt.
  assert.equal(field(one(M(receipt, { id: 5, esm: 0x0c })).fields, "delivery receipt (parsed)"), undefined);
});

// --- B4: data_coding ----------------------------------------------------------

test("B4: data_coding 0x00-0x0F follows the SMPP table (v3.4 §5.2.19)", () => {
  const expected: Record<number, string> = {
    0x00: "SMSC default",
    0x01: "IA5/ASCII",
    0x02: "8-bit binary",
    0x03: "Latin-1",
    0x04: "8-bit binary",
    0x05: "JIS X 0208",
    0x06: "ISO-8859-5",
    0x07: "ISO-8859-8",
    0x08: "UCS-2",
    0x09: "Pictogram",
    0x0a: "ISO-2022-JP",
    0x0b: "Reserved",
    0x0c: "Reserved",
    0x0d: "JIS X 0212",
    0x0e: "KS C 5601",
    0x0f: "Reserved",
  };
  for (const [dcs, charset] of Object.entries(expected)) {
    assert.equal(decodeDcs(Number(dcs)).charset, charset, `data_coding 0x${Number(dcs).toString(16)}`);
  }
});

test("B4: values outside the SMPP table follow the TS 23.038 coding groups", () => {
  // General data coding with a class: 0x10 = GSM 7-bit class 0, 0x18 = UCS-2 class 0.
  assert.deepEqual([decodeDcs(0x10).charset, decodeDcs(0x10).messageClass], ["GSM 7-bit", 0]);
  assert.deepEqual([decodeDcs(0x18).charset, decodeDcs(0x18).messageClass], ["UCS-2", 0]);
  assert.deepEqual([decodeDcs(0x15).charset, decodeDcs(0x15).messageClass], ["8-bit binary", 1]);
  assert.match(decodeDcs(0x10).note!, /Reserved in the SMPP table/);
  // 0x80-0xBF: reserved coding groups.
  assert.equal(decodeDcs(0x80).charset, "Reserved");
  assert.equal(decodeDcs(0xbf).charset, "Reserved");
  // Message waiting groups: 0xC8 = discard, voicemail, active — not "Reserved".
  const mwi = decodeDcs(0xc8);
  assert.equal(mwi.charset, "GSM 7-bit");
  assert.match(mwi.note!, /message waiting indication \(discard message\): voicemail indication active/);
  assert.match(decodeDcs(0xd1).note!, /store message\): fax indication inactive/);
  assert.equal(decodeDcs(0xe0).charset, "UCS-2");
  // 0xF0-0xFF: message class control; bit 2 selects 8-bit data.
  assert.deepEqual([decodeDcs(0xf0).charset, decodeDcs(0xf0).messageClass], ["GSM 7-bit", 0]);
  assert.deepEqual([decodeDcs(0xf5).charset, decodeDcs(0xf5).messageClass], ["8-bit binary", 1]);
});

test("B4: Cyrillic (0x06) text is decoded as ISO-8859-5, not shown as binary", () => {
  // ISO-8859-5: 0xBF 0xE0 0xD8 0xD2 0xD5 0xE2 = "Привет"
  const p = one(M("BFE0D8D2D5E2", { dcs: 0x06 }));
  assert.equal(p.decodedText, "Привет");
});

// --- B6 / T-C22: delivery receipts -------------------------------------------

const receiptMap = (text: string) => Object.fromEntries((parseDeliveryReceipt(text) ?? []).map((f) => [f.name, f.value]));

test("B6: keys inside the text: part do not overwrite the real fields", () => {
  const r = receiptMap("id:1 sub:001 dlvrd:001 submit date:2611261200 done date:2611261201 stat:DELIVRD err:000 text:paid id:42");
  assert.equal(r.id, "1");
  assert.equal(r.stat, "DELIVRD");
  assert.equal(r.text, "paid id:42");
  const r2 = receiptMap("id:7 sub:001 dlvrd:000 submit date:2611261200 done date:2611261201 stat:UNDELIV err:011 text:Your id: 99 stat: ok");
  assert.equal(r2.id, "7");
  assert.equal(r2.stat, "UNDELIV");
  assert.equal(r2.err, "011");
  assert.equal(r2.text, "Your id: 99 stat: ok");
});

test("B6: all eight fields come out in the fixed Appendix B order", () => {
  const fields = parseDeliveryReceipt("id:0000012345 sub:001 dlvrd:001 submit date:2607161200 done date:2607161205 stat:DELIVRD err:000 text:Hello")!;
  assert.deepEqual(fields.map((f) => [f.name, f.value]), [
    ["id", "0000012345"],
    ["sub", "001"],
    ["dlvrd", "001"],
    ["submit date", "2607161200"],
    ["done date", "2607161205"],
    ["stat", "DELIVRD"],
    ["err", "000"],
    ["text", "Hello"],
  ]);
});

test("B6: a key that repeats before text: keeps its first value", () => {
  const r = receiptMap("id:1 stat:EXPIRED err:000 id:2 text:x");
  assert.equal(r.id, "1");
  assert.equal(r.stat, "EXPIRED");
});

test("T-C22: receipt keys are matched without regard to case", () => {
  const r = receiptMap("ID:1 STAT:DELIVRD");
  assert.deepEqual(r, { id: "1", stat: "DELIVRD" });
  const mixed = receiptMap("Id:9 Sub:001 Dlvrd:001 Submit Date:2611261200 Done Date:2611261201 Stat:DELIVRD Err:000 Text:ok");
  assert.equal(mixed["submit date"], "2611261200");
  assert.equal(mixed.text, "ok");
});

test("B6: text without id and stat is not a receipt", () => {
  assert.equal(parseDeliveryReceipt("Your paid: 3 status: fine"), null);
  assert.equal(parseDeliveryReceipt("text:id:1 stat:DELIVRD"), null);
});

// --- B7: SMPP v5.0 tables -----------------------------------------------------

test("B7: v5.0 command_status codes 0x100-0x112 are named (v5.0 Table 4-45)", () => {
  const names = [
    "ESME_RSERTYPUNAUTH", "ESME_RPROHIBITED", "ESME_RSERTYPUNAVAIL", "ESME_RSERTYPDENIED", "ESME_RINVDCS",
    "ESME_RINVSRCADDRSUBUNIT", "ESME_RINVDSTADDRSUBUNIT", "ESME_RINVBCASTFREQINT", "ESME_RINVBCASTALIAS_NAME",
    "ESME_RINVBCASTAREAFMT", "ESME_RINVNUMBCAST_AREAS", "ESME_RINVBCASTCNTTYPE", "ESME_RINVBCASTMSGCLASS",
    "ESME_RBCASTFAIL", "ESME_RBCASTQUERYFAIL", "ESME_RBCASTCANCELFAIL", "ESME_RINVBCAST_REP",
    "ESME_RINVBCASTSRVGRP", "ESME_RINVBCASTCHANIND",
  ];
  names.forEach((name, i) => assert.equal(lookupStatus(0x100 + i).name, name));
  assert.equal(lookupStatus(0x113).name, "Reserved");
  assert.equal(lookupStatus(0x400).name, "Vendor-specific");
  assert.equal(one(P(0x80000004, [], 0x100)).statusName, "ESME_RSERTYPUNAUTH");
});

test("B7: v5.0 TLV tags are named (v5.0 Table 4-60)", () => {
  const tags: Record<number, string> = {
    0x0600: "broadcast_channel_indicator",
    0x0601: "broadcast_content_type",
    0x0602: "broadcast_content_type_info",
    0x0603: "broadcast_message_class",
    0x0604: "broadcast_rep_num",
    0x0605: "broadcast_frequency_interval",
    0x0606: "broadcast_area_identifier",
    0x0607: "broadcast_error_status",
    0x0608: "broadcast_area_success",
    0x0609: "broadcast_end_time",
    0x060a: "broadcast_service_group",
    0x060b: "billing_identification",
    0x060d: "source_network_id",
    0x060e: "dest_network_id",
    0x060f: "source_node_id",
    0x0610: "dest_node_id",
    0x0611: "dest_addr_np_resolution",
    0x0612: "dest_addr_np_information",
    0x0613: "dest_addr_np_country",
    0x0428: "congestion_state",
  };
  for (const [tag, name] of Object.entries(tags)) {
    assert.deepEqual(tlvName(Number(tag)), { name, vendor: false, known: true });
  }
});

test("B7: an unlisted tag is 'unknown'; only 0x1400-0x3FFF is called vendor-specific", () => {
  assert.deepEqual(tlvName(0x060c), { name: "unknown", vendor: false, known: false });
  assert.deepEqual(tlvName(0x1400), { name: "vendor-specific", vendor: true, known: false });
  assert.deepEqual(tlvName(0x3fff), { name: "vendor-specific", vendor: true, known: false });
  assert.equal(tlvName(0x4000).vendor, false);
});

test("registered_delivery 0x03 is 'success only' in v5.0 and says it is reserved in v3.4", () => {
  assert.match(decodeRegisteredDelivery(0x03)[0], /success only \(SMPP v5\.0; reserved in v3\.4\)/);
  assert.match(decodeRegisteredDelivery(0x01)[0], /success or failure/);
  assert.match(decodeRegisteredDelivery(0x02)[0], /failure only/);
});

test("ussd_service_op: 18 is USSR confirm and 19 is USSN confirm (v3.4 §5.3.2.44)", () => {
  assert.deepEqual(USSD_SERVICE_OPS, {
    0: "PSSD indication", 1: "PSSR indication", 2: "USSR request", 3: "USSN request",
    16: "PSSD response", 17: "PSSR response", 18: "USSR confirm", 19: "USSN confirm",
  });
  const p = one(M("41", { id: 5, tlv: "0501000112" }));
  assert.match(flat(p.fields).find((f) => /ussd_service_op/.test(f.name))!.value, /^18: USSR confirm$/);
});

// --- B8: message_payload ------------------------------------------------------

test("B8: a UDH inside message_payload is parsed and feeds concatenation", () => {
  const p = one(M("", { esm: 0x40, tlv: "04240007 05000307020141" }));
  assert.equal(p.decodedText, "A");
  assert.deepEqual(p.concat, { ref: 7, total: 2, seq: 1, source: "udh" });
  const tlv = flat(p.fields).find((f) => /message_payload/.test(f.name))!;
  const udh = field([tlv], "User Data Header")!;
  assert.equal(udh.offset, tlv.offset + 4, "UDH starts at the first value octet");
  assert.equal(field([tlv], "message text")!.offset, tlv.offset + 4 + 6);
});

test("B8: a delivery receipt inside message_payload is parsed", () => {
  const text = "id:55 sub:001 dlvrd:001 submit date:2611261200 done date:2611261201 stat:DELIVRD err:000 text:hello";
  const hex = Buffer.from(text).toString("hex");
  const tlv = `0424${text.length.toString(16).padStart(4, "0")}${hex}`;
  const p = one(M("", { id: 5, esm: 0x04, tlv }));
  const parsed = field(p.fields, "delivery receipt (parsed)")!;
  assert.equal(parsed.children!.find((f) => f.name === "id")!.value, "55");
  assert.equal(parsed.children!.find((f) => f.name === "stat")!.flag, "ok");
});

test("B8: data_sm reads UDH and sar_* TLVs for concatenation", () => {
  const body = (tlv: string) => P(0x103, [0, ...A("1"), ...A("2"), 0x40, 0, 0, ...H(tlv)]);
  const udh = one(body("04240007 05000309020241"));
  assert.deepEqual(udh.concat, { ref: 9, total: 2, seq: 2, source: "udh" });
  const sar = one(P(0x103, [0, ...A("1"), ...A("2"), 0, 0, 0, ...H("0424000141 020C00020102 020E000103 020F000102")]));
  assert.deepEqual(sar.concat, { ref: 258, total: 3, seq: 2, source: "sar" });
});

test("short_message and message_payload together: flagged, text from short_message", () => {
  const p = one(M("41", { tlv: "0424000142" }));
  assert.equal(p.decodedText, "A");
  assert.ok(p.warnings.some((w) => /Both short_message and message_payload/.test(w)));
});

// --- B12: truncated PDUs ------------------------------------------------------

test("B12: a header-only submit_sm shows no invented fields and no negative length", () => {
  const p = one(P(4));
  assert.deepEqual(p.fields.map((f) => f.name), ["command_length", "command_id", "command_status", "sequence_number"]);
  assert.ok(p.errors.some((e) => /before the mandatory field service_type/.test(e)));
  assert.ok(p.truncated);
});

test("B12: a body cut mid-way stops at the first missing field", () => {
  // submit_sm cut after source_addr_ton.
  const p = one(P(4, [0, 1]));
  assert.equal(p.fields.at(-1)!.name, "source_addr_ton");
  assert.ok(p.errors.some((e) => /source_addr_npi/.test(e)));
  assert.ok(flat(p.fields).every((f) => f.length >= 0));
  assert.equal(p.decodedText, undefined);
});

test("B12: a short header shows only the header fields that are present", () => {
  const { pdus, errors } = decodeStream(new Uint8Array(H("00000010 00000004")));
  assert.equal(pdus.length, 1);
  assert.deepEqual(pdus[0].fields.map((f) => f.name), ["command_length", "command_id"]);
  assert.ok(pdus[0].errors.some((e) => /Incomplete header: only 8 of 16 octets/.test(e)));
  assert.notEqual(pdus[0].statusName, "ESME_ROK");
  assert.deepEqual(errors, []);
});

test("B12: sm_length longer than what is left gives a truncated field, not a negative one", () => {
  const p = one(P(4, [0, ...A("1"), ...A("2"), 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 0x41, 0x42]));
  const sm = field(p.fields, "short_message")!;
  assert.equal(sm.length, 2);
  assert.equal(sm.flag, "error");
  assert.ok(p.errors.some((e) => /sm_length mismatch \(declared 5, got 2\)/.test(e)));
});

test("readUintBE refuses to read past the end instead of returning zeros", () => {
  assert.equal(readUintBE(new Uint8Array([1, 2, 3]), 0, 3), 66051);
  assert.equal(readUintBE(new Uint8Array([0xff, 0xff, 0xff, 0xff]), 0, 4), 4294967295);
  assert.throws(() => readUintBE(new Uint8Array([1, 2]), 0, 4), RangeError);
});

test("T-C2: a failed query_sm_resp sent as header only shows no message_state", () => {
  const p = one(P(0x80000003, [], 0x0c));
  assert.equal(p.statusName, "ESME_RINVMSGID");
  assert.equal(field(p.fields, "message_state"), undefined);
  assert.equal(field(p.fields, "error_code"), undefined);
  assert.deepEqual(p.errors, []);
  // A successful one still decodes its body.
  const ok = one(P(0x80000003, [...C("id1"), 0, 2, 0]));
  assert.match(field(ok.fields, "message_state")!.value, /2: DELIVERED/);
});

// --- B13: address maximum -----------------------------------------------------

test("B13: data_sm and alert_notification addresses may be up to 65 octets", () => {
  const long = "1".repeat(30);
  const data = one(P(0x103, [0, ...A(long), ...A("2"), 0, 0, 0]));
  assert.equal(field(data.fields, "source_addr")!.flag, undefined);
  const alert = one(P(0x102, [...A(long), ...A(long)]));
  assert.equal(field(alert.fields, "esme_addr")!.flag, undefined);
  const tooLong = one(P(0x103, [0, ...A("1".repeat(65)), ...A("2"), 0, 0, 0]));
  assert.match(field(tooLong.fields, "source_addr")!.note!, /max of 65/);
  // submit_sm keeps the 21-octet limit.
  assert.match(field(one(M("41", { source: long })).fields, "source_addr")!.note!, /max of 21/);
});

// --- B14 / T-C16: framing -----------------------------------------------------

test("B14: 1-3 stray trailing octets are reported", () => {
  for (const stray of ["FF", "FF01", "FF0102"]) {
    const { pdus, errors } = decodeStream(cat(P(0x15), new Uint8Array(H(stray))));
    assert.equal(pdus.length, 1);
    assert.ok(errors.some((e) => new RegExp(`${stray.length / 2} stray octet\\(s\\) at offset 16`).test(e)), stray);
  }
  const alone = decodeStream(new Uint8Array(H("FF0102")));
  assert.equal(alone.pdus.length, 0);
  assert.equal(alone.errors.length, 1);
});

test("T-C16: PDUs past the limit are reported, not dropped silently", () => {
  const many = cat(...Array.from({ length: MAX_PDUS + 1 }, () => P(0x15)));
  const { pdus, errors } = decodeStream(many);
  assert.equal(pdus.length, MAX_PDUS);
  assert.ok(errors.some((e) => /Stopped after 1000 PDUs: 16 octet\(s\) from offset 16000 were not decoded/.test(e)));
  assert.deepEqual(decodeStream(cat(...Array.from({ length: MAX_PDUS }, () => P(0x15)))).errors, []);
});

test("T-C17: sequence_number outside 1..0x7FFFFFFF is flagged", () => {
  assert.equal(field(one(P(0x15, [], 0, 0xffffffff)).fields, "sequence_number")!.flag, "warn");
  assert.equal(field(one(P(0x15, [], 0, 0)).fields, "sequence_number")!.flag, "warn");
  assert.equal(field(one(P(0x15, [], 0, 0x7fffffff)).fields, "sequence_number")!.flag, undefined);
  // generic_nack may carry 0 when the original PDU could not be decoded.
  assert.equal(field(one(P(0x80000000, [], 3, 0)).fields, "sequence_number")!.flag, undefined);
});

test("T-C17: sm_length 255 is noted as over the v3.4 limit", () => {
  const p = one(M("41".repeat(255)));
  assert.match(field(p.fields, "sm_length")!.note!, /v3\.4 maximum of 254/);
  assert.equal(field(one(M("41".repeat(254))).fields, "sm_length")!.note, undefined);
});

// --- T-C1: broadcast ----------------------------------------------------------

test("T-C1: a v5.0 broadcast body stays raw and is not read as TLVs", () => {
  const p = one(P(0x111, H("0001010000000000000000")));
  const names = p.fields.map((f) => f.name);
  assert.deepEqual(names.slice(4), ["v5.0 broadcast body"]);
  assert.equal(p.fields[4].length, 11);
  assert.deepEqual(p.errors, []);
});

// --- T-C3: UDH bounds ---------------------------------------------------------

test("T-C3: an information element that does not fit the UDH is malformed", () => {
  const p = one(M("01000301020141", { esm: 0x40 }));
  assert.equal(p.concat, undefined);
  assert.ok(p.errors.some((e) => /Malformed User Data Header/.test(e)));
  assert.equal(decodeStream(M("01000301020141", { esm: 0x40 })).concatGroups.length, 0);
});

test("T-C3: a UDHL longer than the payload is malformed", () => {
  const p = one(M("FF41", { esm: 0x40 }));
  assert.ok(p.errors.some((e) => /UDHL says the header is 255 octets but only 1 follow/.test(e)));
  assert.equal(field(p.fields, "User Data Header")!.length, 2);
});

test("UDH: 16-bit reference and impossible part numbers", () => {
  assert.deepEqual(one(M("0608040102030141", { esm: 0x40 })).concat, { ref: 0x0102, total: 3, seq: 1, source: "udh" });
  // part 3 of 2 and part 0 are not used for reassembly.
  assert.equal(one(M("05000307020341", { esm: 0x40 })).concat, undefined);
  assert.equal(one(M("05000307020041", { esm: 0x40 })).concat, undefined);
});

// --- T-C4: TLV lengths and sar_* ---------------------------------------------

test("T-C4: wrong-length typed TLVs are errors and an incomplete sar set is not used", () => {
  const p = one(M("", { tlv: "04270000 020C000107 020E000102" }));
  const tlvs = flat(p.fields).filter((f) => f.name.startsWith("TLV "));
  assert.match(tlvs[0].value, /invalid length 0/);
  assert.equal(tlvs[0].flag, "error");
  assert.match(tlvs[1].value, /invalid length 1/);
  assert.ok(!flat(p.fields).some((f) => /undefined/.test(f.value)));
  assert.equal(p.concat, undefined);
  assert.ok(p.warnings.some((w) => /Incomplete sar_\* set/.test(w)));
});

test("T-C4: a complete sar set works; an out-of-range sequence does not", () => {
  const good = one(M("41", { tlv: "020C00020007 020E000102 020F000101" }));
  assert.deepEqual(good.concat, { ref: 7, total: 2, seq: 1, source: "sar" });
  const bad = one(M("41", { tlv: "020C00020007 020E000102 020F000103" }));
  assert.equal(bad.concat, undefined);
  assert.ok(bad.warnings.some((w) => /outside 1\.\.2/.test(w)));
});

test("TLV: a truncated value is an error and never thrown", () => {
  const p = one(M("41", { tlv: "020C000201" }));
  const tlv = flat(p.fields).find((f) => /sar_msg_ref_num/.test(f.name))!;
  assert.equal(tlv.flag, "error");
  assert.match(tlv.note!, /declared length 2, only 1 present/);
  assert.ok(!p.errors.some((e) => /Body decode error/.test(e)));
});

// --- T-C13 / T-C14 / T-C15 / B16: text decoding -------------------------------

test("T-C13: GSM escape handling follows TS 23.038 §6.2.1.1", () => {
  assert.equal(septetsToString([0x1b, 0x65]), "€");
  assert.equal(septetsToString([0x1b, 0x41]), "A", "unknown escape: the default-table character");
  assert.equal(septetsToString([0x1b, 0x1b]), " ", "ESC ESC: one space");
  assert.equal(septetsToString([0x41, 0x1b]), "A ", "trailing escape: a space");
  assert.equal(decodeGsm7(Uint8Array.from([0x1b, 0x41])), "A");
});

test("T-C13: a national language shift UDH is named and warned about", () => {
  const p = one(M("03240101547E726B1B6365", { esm: 0x40 }));
  assert.ok(field(p.fields, "National language single shift"));
  assert.ok(p.warnings.some((w) => /national language shift table 1/.test(w)));
});

test("T-C14: odd-length UCS-2 is flagged", () => {
  const p = one(M("004100", { dcs: 8 }));
  assert.equal(p.decodedText, "A");
  assert.ok(p.warnings.some((w) => /odd number of octets \(3\)/.test(w)));
  assert.equal(one(M("00410042", { dcs: 8 })).decodedText, "AB");
  // Surrogate pair survives: U+1F600.
  assert.equal(one(M("D83DDE00", { dcs: 8 })).decodedText, "\u{1F600}");
});

test("T-C14: ASCII and Latin-1 are not decoded as Windows-1252", () => {
  const latin = one(M("80E9", { dcs: 3 }));
  assert.equal(latin.decodedText, "\u0080é");
  const ascii = one(M("4180", { dcs: 1 }));
  assert.equal(ascii.decodedText, "A�");
  assert.ok(ascii.warnings.some((w) => /not ASCII/.test(w)));
});

test("T-C15: replace_sm text is labelled as an assumption", () => {
  const p = one(P(7, [...C("id"), ...A("1"), 0, 0, 0, 0, 2, 0, 65]));
  assert.equal(p.decodedText, "@A");
  assert.ok(p.warnings.some((w) => /replace_sm has no data_coding field/.test(w)));
  assert.match(field(p.fields, "message text")!.note!, /no data_coding field/);
});

test("B16: charset override and packed GSM 7-bit", () => {
  // "hello" packed: E8 32 9B FD 06
  const bytes = M("E8329BFD06");
  assert.notEqual(one(bytes).decodedText, "hello");
  assert.ok(one(bytes).warnings.some((w) => /above 0x7F/.test(w)));
  assert.equal(decodeStream(bytes, { charset: "GSM 7-bit (packed)" }).pdus[0].decodedText, "hello");
  // Override wins over data_coding.
  assert.equal(decodeStream(M("00410042"), { charset: "UCS-2" }).pdus[0].decodedText, "AB");
  assert.equal(decodeStream(M("4142", { dcs: 8 }), { charset: "hex" }).pdus[0].decodedText, "41 42");
  assert.match(field(decodeStream(M("4142"), { charset: "Latin-1" }).pdus[0].fields, "message text")!.note!, /charset override/);
  assert.equal(decodeStream(M("4142"), { charset: "auto" }).pdus[0].decodedText, "AB");
});

// --- B17: hex cleaner ---------------------------------------------------------

test("B17: tcpdump -X offsets and ASCII gutter are stripped, any case of 0x", () => {
  assert.deepEqual([...cleanHex("0X0000:  0010 0000  AB").bytes], [0x00, 0x10, 0x00, 0x00]);
  const dump = "0x0000:  0000 0010 0000 0015  ........\n0x0008:  0000 0000 0000 0009  ........";
  const r = cleanHex(dump);
  assert.equal(r.bytes.length, 16);
  assert.equal(decodeStream(r.bytes).pdus[0].commandName, "enquire_link");
  assert.ok(r.notes.some((n) => /offset/.test(n)));
});

test("B17: a Wireshark hex dump keeps only the byte columns", () => {
  const dump = [
    "0000   00 00 00 20 00 00 00 15  00 00 00 00 00 00 00 09   ... ............",
    "0010   de ad be ef 00 11 22 33  44 55 66 77 88 99 aa bb   ......\"3DUfw....",
  ].join("\n");
  const r = cleanHex(dump);
  assert.equal(r.bytes.length, 32);
  assert.equal(r.bytes[0], 0x00);
  assert.equal(r.bytes[3], 0x20);
  assert.equal(r.bytes[16], 0xde);
  assert.equal(r.bytes[31], 0xbb);
  assert.deepEqual(r.warnings, []);
});

test("B17: text that is not hex is left out whole and reported", () => {
  const r = cleanHex("GG12");
  assert.equal(r.bytes.length, 0);
  assert.ok(r.warnings.some((w) => /not hex: "GG12"/.test(w)));
  // The letters d, a, e in a label no longer become payload.
  const labelled = cleanHex("PDU data: 00 01");
  assert.deepEqual([...labelled.bytes], [0x00, 0x01]);
  assert.ok(labelled.warnings.some((w) => /"PDU", "data"/.test(w)));
});

test("B17: plain hex in the usual shapes still works, with no warnings", () => {
  for (const input of ["0x00 0x01 AB:cd\nEF", "0001abcdef", "00 01 AB CD EF", "00,01,ab,cd,ef", "\\x00\\x01\\xab\\xcd\\xef", "00-01-AB-CD-EF"]) {
    const r = cleanHex(input);
    assert.deepEqual([...r.bytes], [0x00, 0x01, 0xab, 0xcd, 0xef], input);
    assert.deepEqual(r.warnings, [], input);
  }
  assert.ok(cleanHex("ABC").warnings.some((w) => /Odd number of hex digits \(3\)/.test(w)));
  // Hex groups that merely look like an offset are not treated as a dump.
  assert.equal(cleanHex("0000 0021 0000 0004").bytes.length, 8);
});

test("destination address fields use the spec names (v3.4 §4.4.1)", () => {
  const names = one(M("41")).fields.map((f) => f.name);
  assert.deepEqual(names.slice(5, 11), ["source_addr_ton", "source_addr_npi", "source_addr", "dest_addr_ton", "dest_addr_npi", "destination_addr"]);
});
