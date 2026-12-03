import { test } from "vitest";
import assert from "node:assert/strict";

import { decodeStream } from "../src/inspect/pdu.js";
import { decodeGsm7, pack7bit, unpack7bit, stringToSeptets } from "../src/text/gsm7.js";
import { cleanHex } from "../src/hex.js";

// A real submit_sm: source "40404", dest "5551234", GSM7 "Hello", DLR requested.
const SUBMIT_SM =
  "00 00 00 32 00 00 00 04 00 00 00 00 00 00 00 01 " +
  "00 01 01 34 30 34 30 34 00 01 01 35 35 35 31 32 33 34 00 " +
  "00 00 00 00 00 01 00 00 00 05 48 65 6C 6C 6F";

test("SMPP: hex cleaner tolerates spaces and 0x", () => {
  const a = cleanHex("0x00 0x01 AB:cd\nEF").bytes;
  assert.deepEqual(Array.from(a), [0x00, 0x01, 0xab, 0xcd, 0xef]);
});

test("SMPP: decodes a real submit_sm PDU", () => {
  const { pdus } = decodeStream(cleanHex(SUBMIT_SM).bytes);
  assert.equal(pdus.length, 1);
  const p = pdus[0];
  assert.equal(p.commandName, "submit_sm");
  assert.equal(p.commandStatus, 0);
  assert.equal(p.statusName, "ESME_ROK");
  assert.equal(p.sequenceNumber, 1);
  const src = p.fields.find((f) => f.name === "source_addr");
  assert.equal(src?.value, "40404");
  assert.equal(p.decodedText, "Hello");
  // registered_delivery bit expansion present
  const rd = p.fields.find((f) => f.name === "registered_delivery");
  assert.ok(rd?.children && rd.children.length > 0);
});

test("SMPP: decodes a deliver_sm delivery receipt with TLVs", () => {
  const dlr =
    "00 00 00 AA 00 00 00 05 00 00 00 00 00 00 00 02 00 01 01 34 30 34 30 34 00 01 01 35 35 35 31 32 33 34 00 04 00 00 00 00 00 00 00 00 6A 69 64 3A 30 30 30 30 31 32 33 34 35 20 73 75 62 3A 30 30 31 20 64 6C 76 72 64 3A 30 30 31 20 73 75 62 6D 69 74 20 64 61 74 65 3A 32 36 30 37 31 36 31 32 30 30 20 64 6F 6E 65 20 64 61 74 65 3A 32 36 30 37 31 36 31 32 30 35 20 73 74 61 74 3A 44 45 4C 49 56 52 44 20 65 72 72 3A 30 30 30 20 74 65 78 74 3A 48 65 6C 6C 6F 00 1E 00 0A 30 30 30 30 31 32 33 34 35 00 04 27 00 01 02";
  const { pdus } = decodeStream(cleanHex(dlr).bytes);
  const p = pdus[0];
  assert.equal(p.commandName, "deliver_sm");
  assert.ok(!p.truncated, "well-formed DLR should not be truncated");
  assert.ok(p.decodedText?.includes("stat:DELIVRD"));
  // receipted_message_id + message_state TLVs decoded
  assert.ok(p.fields.some((f) => /receipted_message_id/.test(f.name)));
  assert.ok(p.fields.some((f) => /message_state/.test(f.name) && /DELIVERED/.test(f.value)));
  // delivery-receipt Appendix B parse present
  assert.ok(p.fields.some((f) => f.name === "delivery receipt (parsed)"));
});

test("SMPP: two PDUs framed in one stream", () => {
  const enquire = "00 00 00 10 00 00 00 15 00 00 00 00 00 00 00 09";
  const { pdus } = decodeStream(cleanHex(SUBMIT_SM + " " + enquire).bytes);
  assert.equal(pdus.length, 2);
  assert.equal(pdus[1].commandName, "enquire_link");
  assert.equal(pdus[1].sequenceNumber, 9);
});

test("SMPP: command_status error code carries a hint", () => {
  // bind_transmitter_resp with ESME_RINVPASWD (0x0000000E)
  const hex = "00 00 00 11 80 00 00 02 00 00 00 0E 00 00 00 01 00";
  const { pdus } = decodeStream(cleanHex(hex).bytes);
  assert.equal(pdus[0].statusName, "ESME_RINVPASWD");
  const statusField = pdus[0].fields.find((f) => f.name === "command_status");
  assert.ok(statusField?.note && /password/i.test(statusField.note));
});

test("SMPP: truncated PDU flagged, not thrown", () => {
  const { pdus } = decodeStream(cleanHex("00 00 00 50 00 00 00 04 00 00 00 00 00 00 00 01 00").bytes);
  assert.ok(pdus[0].truncated);
  assert.ok(pdus[0].errors.length > 0);
});

test("GSM 03.38: pack/unpack round-trips and decodes", () => {
  const septets = stringToSeptets("hello")!;
  const packed = pack7bit(septets);
  const back = unpack7bit(packed, septets.length);
  assert.deepEqual(back, septets);
  assert.equal(decodeGsm7(new Uint8Array([0x68, 0x65, 0x6c, 0x6c, 0x6f])), "hello");
});

