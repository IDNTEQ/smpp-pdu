// SMPP decoder: whole captured frames (B3), packed GSM 7-bit after a UDH (B4),
// submit_multi / submit_multi_resp (B5), port TLVs (B9) and base64 input (B11).
// Every PDU is written out byte by byte from the SMPP v3.4 field layouts.
import { test } from "vitest";
import assert from "node:assert/strict";

import { decodeStream, type Field } from "../src/inspect/pdu.js";
import { readSmppInput } from "../src/inspect/input.js";
import { cleanHex, decodeBase64 } from "../src/hex.js";

const H = (hex: string): Uint8Array => new Uint8Array(Buffer.from(hex.replace(/\s|\/\/[^\n]*/g, ""), "hex"));

function flat(fields: Field[], acc: Field[] = []): Field[] {
  for (const f of fields) {
    acc.push(f);
    if (f.children) flat(f.children, acc);
  }
  return acc;
}
const find = (fields: Field[], name: string) => flat(fields).find((f) => f.name === name);

// submit_sm "Hello" (v3.4 §4.4.1), 50 octets.
const SUBMIT_SM_HELLO = [
  "00000032", // command_length 50
  "00000004", // command_id submit_sm
  "00000000", // command_status
  "00000001", // sequence_number 1
  "00", // service_type ""
  "01 01 3430343034 00", // source_addr_ton 1, npi 1, "40404"
  "01 01 35353531323334 00", // dest_addr_ton 1, npi 1, "5551234"
  "00 00 00", // esm_class, protocol_id, priority_flag
  "00 00", // schedule_delivery_time "", validity_period ""
  "01 00 00 00", // registered_delivery 1, replace_if_present 0, data_coding 0, sm_default_msg_id 0
  "05 48656c6c6f", // sm_length 5, "Hello"
].join(" ");

// --- B3: a whole Ethernet/IPv4/TCP frame -------------------------------------

// Ethernet II (14): dst 00:1a:2b:3c:4d:5e, src 00:50:56:aa:bb:cc, EtherType 0x0800.
// IPv4 (20): 45 00, total length 0x005a (90), id 0x1c46, DF, TTL 64, proto 6, checksum 0x0a56, 10.0.0.1 → 10.0.0.2.
// TCP (20): 40000 → 2775, seq 1, ack 1, data offset 5 (0x50), PSH+ACK, window 0x2000.
// Then the 50-octet submit_sm. SMPP starts at offset 54.
const WIRESHARK_DUMP = [
  "0000   00 1a 2b 3c 4d 5e 00 50 56 aa bb cc 08 00 45 00   ..+<M^.PV.....E.",
  "0010   00 5a 1c 46 40 00 40 06 0a 56 0a 00 00 01 0a 00   .Z.F@.@..V......",
  "0020   00 02 9c 40 0a d7 00 00 00 01 00 00 00 01 50 18   ...@..........P.",
  "0030   20 00 00 00 00 00 00 00 00 32 00 00 00 04 00 00    ........2......",
  "0040   00 00 00 00 00 01 00 01 01 34 30 34 30 34 00 01   .........40404..",
  "0050   01 35 35 35 31 32 33 34 00 00 00 00 00 00 01 00   .5551234........",
  "0060   00 00 05 48 65 6c 6c 6f                           ...Hello",
].join("\n");

test("B3: a Wireshark hex dump of a whole frame decodes the SMPP in the TCP payload", () => {
  const input = readSmppInput(WIRESHARK_DUMP);
  assert.ok(input.frame);
  assert.equal(input.frame!.offset, 54);
  assert.equal(input.frame!.layers, "Ethernet/IPv4/TCP");
  assert.equal(input.frame!.src, "10.0.0.1:40000");
  assert.equal(input.frame!.dst, "10.0.0.2:2775");
  assert.ok(input.notes.some((n) => /SMPP starts at offset 54/.test(n)));
  assert.deepEqual([...input.bytes], [...H(SUBMIT_SM_HELLO)]);
  const { pdus, errors } = decodeStream(input.bytes);
  assert.deepEqual(errors, []);
  assert.equal(pdus.length, 1);
  assert.equal(pdus[0].commandName, "submit_sm");
  assert.equal(pdus[0].decodedText, "Hello");
});

test("B3: Wireshark 'Copy as Hex Stream' of the frame works too", () => {
  const stream = cleanHex(WIRESHARK_DUMP).bytes;
  const input = readSmppInput(Buffer.from(stream).toString("hex"));
  assert.equal(input.frame?.offset, 54);
  assert.equal(decodeStream(input.bytes).pdus[0].decodedText, "Hello");
});

test("B3: Ethernet padding after the IP total length is not read as SMPP", () => {
  // enquire_link in a 70-octet frame, then 4 octets of trailer.
  const enquire = "00000010 00000015 00000000 00000007";
  const ip = H("4500 0038 0001 4000 4006 0000 c0a80001 c0a80002");
  const frame = Buffer.concat([
    H("ffffffffffff 020000000001 0800"),
    ip,
    H("0ad7 9c40 00000001 00000001 5018 2000 0000 0000"),
    H(enquire),
    H("deadbeef"),
  ]);
  const input = readSmppInput(frame.toString("hex"));
  assert.equal(input.frame?.src, "192.168.0.1:2775");
  assert.deepEqual([...input.bytes], [...H(enquire)]);
});

test("B3: 802.1Q-tagged IPv6 frames and raw IPv4 packets are recognised", () => {
  const enquire = H("00000010 00000015 00000000 00000002");
  const tcp = H("9c40 0ad7 00000001 00000001 5018 2000 0000 0000");
  const v6 = Buffer.concat([
    H("001a2b3c4d5e 005056aabbcc 8100 0064 86dd"), // Ethernet + VLAN 100, IPv6
    H("60000000 0024 06 40"), // version 6, payload length 36, next header TCP, hop limit 64
    H("20010db8000000000000000000000001 20010db8000000000000000000000002"),
    tcp,
    enquire,
  ]);
  const a = readSmppInput(v6.toString("hex"));
  assert.equal(a.frame?.layers, "Ethernet/802.1Q/IPv6/TCP");
  assert.equal(a.frame?.src, "[2001:db8::1]:40000");
  assert.equal(decodeStream(a.bytes).pdus[0].commandName, "enquire_link");

  const raw = Buffer.concat([H("4500 0038 0001 4000 4006 0000 0a000001 0a000002"), tcp, enquire]);
  const b = readSmppInput(raw.toString("hex"));
  assert.equal(b.frame?.layers, "IPv4/TCP");
  assert.equal(decodeStream(b.bytes).pdus[0].commandName, "enquire_link");
});

test("B3: several tcpdump -X dumps are read as consecutive TCP segments", () => {
  const seg = (payload: string) => {
    const p = H(payload);
    const ip = H("4500 0000 0001 4000 4006 0000 0a000001 0a000002");
    ip.set([0, 40 + p.length].map((v) => v), 2);
    return Buffer.concat([ip, H("9c40 0ad7 00000001 00000001 5018 2000 0000 0000"), p]);
  };
  const dump = (b: Buffer) => {
    const lines: string[] = [];
    for (let off = 0; off < b.length; off += 16) {
      const row = b.subarray(off, off + 16);
      const words: string[] = [];
      for (let i = 0; i < row.length; i += 2) words.push(row.subarray(i, i + 2).toString("hex"));
      lines.push(`\t0x${off.toString(16).padStart(4, "0")}:  ${words.join(" ")}  ................`);
    }
    return lines.join("\n");
  };
  const text = [
    "12:00:00.000001 IP 10.0.0.1.40000 > 10.0.0.2.2775: Flags [P.], length 16",
    dump(seg("00000010 00000015 00000000 00000003")),
    "12:00:00.000002 IP 10.0.0.1.40000 > 10.0.0.2.2775: Flags [P.], length 16",
    dump(seg("00000010 00000015 00000000 00000004")),
  ].join("\n");
  const input = readSmppInput(text);
  assert.equal(input.frame?.frames, 2);
  assert.equal(input.frame?.layers, "IPv4/TCP");
  const { pdus } = decodeStream(input.bytes);
  assert.deepEqual(pdus.map((p) => p.sequenceNumber), [3, 4]);
});

test("B3: plain SMPP hex is never treated as a frame", () => {
  const input = readSmppInput(SUBMIT_SM_HELLO);
  assert.equal(input.frame, undefined);
  assert.deepEqual([...input.bytes], [...H(SUBMIT_SM_HELLO)]);
  // Random bytes that are neither a frame nor SMPP keep the old behaviour.
  const junk = "44 55 00 66 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff";
  const j = readSmppInput(junk);
  assert.equal(j.frame, undefined);
  assert.deepEqual([...j.bytes], [...cleanHex(junk).bytes]);
});

// --- B4: packed GSM 7-bit after a UDH ----------------------------------------

test("B4: packed GSM 7-bit after a 6-octet UDH honours the 1 fill bit", () => {
  // short_message: UDH 05 00 03 01 01 01 (UDHL 5, IEI 0 concat 8-bit, ref 1, 1 part, part 1),
  // then 1 fill bit and "Hello" as packed septets 48 65 6C 6C 6F → 90 65 36 FB 0D.
  const sm = "050003010101 906536fb0d";
  const pdu = H([
    "00000038", "00000004", "00000000", "00000001", // header, command_length 56
    "00", // service_type
    "01 01 3430343034 00", // source_addr
    "01 01 35353531323334 00", // dest_addr
    "40 00 00", // esm_class 0x40 (UDHI), protocol_id, priority_flag
    "00 00", // schedule_delivery_time, validity_period
    "00 00 00 00", // registered_delivery, replace_if_present, data_coding 0, sm_default_msg_id
    "0b", // sm_length 11
    sm,
  ].join(" "));
  assert.equal(pdu.length, 56);
  const { pdus } = decodeStream(pdu, { charset: "GSM 7-bit (packed)" });
  assert.equal(pdus[0].decodedText, "Hello");
  assert.match(find(pdus[0].fields, "message text")!.note!, /1 fill bit after the 6-octet UDH/);
});

// --- B5: submit_multi and submit_multi_resp ----------------------------------

test("B5: submit_multi decodes two SME destinations, a distribution list and the message", () => {
  const body = [
    "00", // service_type ""
    "01 01 3132333435 00", // source_addr_ton 1, npi 1, "12345"
    "03", // number_of_dests 3
    "01 01 01 343437373030393030313233 00", // dest_flag 1 (SME), ton 1, npi 1, "447700900123"
    "01 01 01 343437373030393030343536 00", // dest_flag 1 (SME), ton 1, npi 1, "447700900456"
    "02 667269656e6473 00", // dest_flag 2 (DL), dl_name "friends"
    "00 00 00", // esm_class, protocol_id, priority_flag
    "00 00", // schedule_delivery_time, validity_period
    "01 00 00 00", // registered_delivery 1, replace_if_present 0, data_coding 0, sm_default_msg_id 0
    "02 4869", // sm_length 2, "Hi"
  ].join(" ");
  const len = 16 + H(body).length;
  const pdu = H(`${len.toString(16).padStart(8, "0")} 00000021 00000000 00000005 ${body}`);
  assert.equal(len, 79);
  const p = decodeStream(pdu).pdus[0];
  assert.equal(p.commandName, "submit_multi");
  assert.deepEqual(p.errors, []);
  assert.deepEqual(p.warnings, []);
  assert.equal(find(p.fields, "number_of_dests")!.value, "3");
  assert.equal(find(p.fields, "dest_address[1]")!.value, "SME address 447700900123");
  assert.equal(find(p.fields, "dest_address[2]")!.value, "SME address 447700900456");
  assert.equal(find(p.fields, "dest_address[3]")!.value, 'distribution list "friends"');
  assert.equal(find(p.fields, "dest_address[3]")!.length, 9);
  assert.equal(find(p.fields, "dl_name")!.value, "friends");
  assert.equal(find(p.fields, "registered_delivery")!.value, "0x01");
  assert.equal(p.decodedText, "Hi");
  assert.equal(p.sourceAddr, "12345");
  assert.match(find(p.fields, "esm_class")!.spec!, /§4\.5\.1/);
});

test("B5: submit_multi with an invalid dest_flag stops with a clear error", () => {
  const body = "00 01 01 3100 01 07 01 01 3200";
  const pdu = H(`${(16 + H(body).length).toString(16).padStart(8, "0")} 00000021 00000000 00000001 ${body}`);
  const p = decodeStream(pdu).pdus[0];
  assert.ok(p.errors.some((e) => /dest_flag 7/.test(e)));
});

test("B5: submit_multi_resp lists the unsuccessful destination with its status", () => {
  const body = [
    "6d736731 00", // message_id "msg1"
    "01", // no_unsuccess 1
    "01 01 343437373030393030343536 00", // dest_addr_ton 1, npi 1, "447700900456"
    "0000000b", // error_status_code 0x0000000B ESME_RINVDSTADR
  ].join(" ");
  const len = 16 + H(body).length;
  const pdu = H(`${len.toString(16).padStart(8, "0")} 80000021 00000000 00000005 ${body}`);
  const p = decodeStream(pdu).pdus[0];
  assert.equal(p.commandName, "submit_multi_resp");
  assert.deepEqual(p.errors, []);
  assert.equal(find(p.fields, "message_id")!.value, "msg1");
  assert.equal(find(p.fields, "no_unsuccess")!.value, "1");
  assert.equal(find(p.fields, "unsuccess_sme[1]")!.value, "447700900456: ESME_RINVDSTADR");
  assert.match(find(p.fields, "error_status_code")!.value, /^0x0000000b: ESME_RINVDSTADR/);
  assert.ok(!flat(p.fields).some((f) => f.name === "undecoded body"));
});

// --- B9: port TLVs -------------------------------------------------------------

test("B9: destination_port and source_port TLVs show the port number", () => {
  const body = [
    "00", // service_type
    "01 01 3100", // source_addr "1"
    "01 01 3200", // dest_addr "2"
    "40 00 04", // esm_class 0x40, registered_delivery 0, data_coding 0x04 (8-bit)
    "020b 0002 0b84", // TLV destination_port 2948
    "020a 0002 23f0", // TLV source_port 9200
  ].join(" ");
  const pdu = H(`${(16 + H(body).length).toString(16).padStart(8, "0")} 00000103 00000000 00000001 ${body}`);
  const p = decodeStream(pdu).pdus[0];
  const dst = p.fields.find((f) => f.name.startsWith("TLV destination_port"))!;
  const src = p.fields.find((f) => f.name.startsWith("TLV source_port"))!;
  assert.match(dst.value, /^port 2948: WAP Push/);
  assert.match(src.value, /^port 9200: /);
  assert.equal(dst.flag, undefined);
});

test("B9: a UDH application port element shows both ports", () => {
  // UDH 06 05 04 0B84 23F0: 16-bit application port, dest 2948, originator 9200.
  const pdu = H([
    "0000002b", "00000004", "00000000", "00000001", // command_length 43
    "00 01 01 3100 01 01 3200", // service_type, source_addr "1", dest_addr "2"
    "40 00 00 00 00 00 00 04 00", // esm_class 0x40 ... data_coding 4
    "08 0605040b8423f0 00", // sm_length 8, UDH, one data octet
  ].join(" "));
  const p = decodeStream(pdu).pdus[0];
  assert.match(find(p.fields, "Application port (16-bit)")!.value, /destination port 2948.*originator port 9200/);
});

// --- B11: base64 input -----------------------------------------------------------

test("B11: base64 and base64url input are accepted when they hold SMPP", () => {
  // enquire_link: 00000010 00000015 00000000 00000001.
  const b64 = Buffer.from(H("00000010 00000015 00000000 00000001")).toString("base64");
  assert.equal(b64, "AAAAEAAAABUAAAAAAAAAAQ==");
  for (const text of [b64, b64.replace(/=+$/, ""), ` ${b64.slice(0, 10)}\n${b64.slice(10)} `]) {
    const input = readSmppInput(text);
    assert.equal(input.base64, true, text);
    assert.deepEqual(input.warnings, []);
    assert.ok(input.notes.includes("Input read as base64."));
    assert.equal(decodeStream(input.bytes).pdus[0].commandName, "enquire_link");
  }
  const url = Buffer.from(H(SUBMIT_SM_HELLO)).toString("base64url");
  assert.equal(decodeStream(readSmppInput(url).bytes).pdus[0].decodedText, "Hello");
  // A frame in base64 is found too.
  const frame64 = Buffer.from(cleanHex(WIRESHARK_DUMP).bytes).toString("base64");
  assert.equal(readSmppInput(frame64).frame?.offset, 54);
});

test("B11: text that is not SMPP in any form keeps the hex warnings", () => {
  const input = readSmppInput("hello world");
  assert.equal(input.base64, false);
  assert.ok(input.warnings.length > 0);
  assert.equal(decodeBase64("not base64!"), null);
  assert.deepEqual([...decodeBase64("abc")!], [0x69, 0xb7]);
  assert.equal(decodeBase64("a"), null);
});
