// Structured codec (smpp-pdu): spec vectors written out byte by byte from the
// SMPP v3.4 (Issue 1.2) field tables, encode -> decode round trips for every
// PDU, a cross-check against the independent annotated decoder, and the
// errors raised on malformed input. The v3.4 specification gives field tables
// rather than hex examples, so each vector cites the table it follows.
import { describe, expect, test } from "vitest";

import {
  COMMAND_IDS,
  SmppError,
  commandId,
  decodePdu,
  decodeTlvs,
  encodePdu,
  encodeTlvs,
  getTlv,
  readHeader,
  splitPdus,
  toHex,
  type PduInput,
} from "../src/index.js";
import { decodeStream } from "../src/inspect/pdu.js";

const H = (hex: string): Uint8Array => {
  const clean = hex.replace(/\/\/[^\n]*/g, "").replace(/\s/g, "");
  return Uint8Array.from(clean.match(/../g) ?? [], (b) => parseInt(b, 16));
};
const bytes = (...v: number[]) => Uint8Array.from(v);

/** Every PDU with every field set to a non-default value. */
const ALL: PduInput[] = [
  { command: "bind_transmitter", sequence_number: 1, system_id: "SMPP3TEST", password: "secret08", system_type: "SUBMIT1", interface_version: 0x34, addr_ton: 1, addr_npi: 1, address_range: "" },
  { command: "bind_receiver", sequence_number: 2, system_id: "rx", password: "pw", system_type: "", interface_version: 0x34, addr_ton: 2, addr_npi: 8, address_range: "^4479" },
  { command: "bind_transceiver", sequence_number: 3, system_id: "trx", password: "pw", system_type: "VMS", interface_version: 0x50, addr_ton: 0, addr_npi: 0, address_range: "" },
  { command: "bind_transmitter_resp", sequence_number: 1, system_id: "SMSC", tlvs: { sc_interface_version: 0x34 } },
  { command: "bind_receiver_resp", sequence_number: 2, system_id: "SMSC" },
  { command: "bind_transceiver_resp", sequence_number: 3, system_id: "SMSC", tlvs: [{ tag: 0x0210, value: 0x50 }] },
  { command: "outbind", sequence_number: 4, system_id: "SMSC", password: "pw" },
  { command: "unbind", sequence_number: 5 },
  { command: "unbind_resp", sequence_number: 5 },
  { command: "generic_nack", sequence_number: 6, command_status: 0x00000003 },
  {
    command: "submit_sm", sequence_number: 7, service_type: "CMT",
    source_addr_ton: 5, source_addr_npi: 0, source_addr: "IDNTEQ",
    dest_addr_ton: 1, dest_addr_npi: 1, destination_addr: "447700900123",
    esm_class: 0x40, protocol_id: 0, priority_flag: 1,
    schedule_delivery_time: "", validity_period: "000001000000000R",
    registered_delivery: 1, replace_if_present_flag: 0, data_coding: 0x08, sm_default_msg_id: 0,
    short_message: H("050003CC0201 00480069"),
    tlvs: { user_message_reference: 42, source_port: 9200, destination_port: 2948 },
  },
  { command: "submit_sm_resp", sequence_number: 7, message_id: "1a2b3c" },
  {
    command: "submit_multi", sequence_number: 8, service_type: "",
    source_addr_ton: 1, source_addr_npi: 1, source_addr: "4440",
    dest_address: [
      { dest_flag: 1, dest_addr_ton: 1, dest_addr_npi: 1, destination_addr: "447700900001" },
      { dest_flag: 2, dl_name: "staff" },
      { dest_flag: 1, dest_addr_ton: 2, dest_addr_npi: 8, destination_addr: "07700900002" },
    ],
    esm_class: 0, protocol_id: 0, priority_flag: 0, schedule_delivery_time: "", validity_period: "",
    registered_delivery: 0, replace_if_present_flag: 0, data_coding: 0, sm_default_msg_id: 0,
    short_message: H("48656c6c6f"),
  },
  {
    command: "submit_multi_resp", sequence_number: 8, message_id: "m-9",
    unsuccess_sme: [{ dest_addr_ton: 2, dest_addr_npi: 8, destination_addr: "07700900002", error_status_code: 0x0000000b }],
  },
  {
    command: "deliver_sm", sequence_number: 9, service_type: "",
    source_addr_ton: 1, source_addr_npi: 1, source_addr: "447700900123",
    dest_addr_ton: 0, dest_addr_npi: 0, destination_addr: "4440",
    esm_class: 0x04, protocol_id: 0, priority_flag: 0, schedule_delivery_time: "", validity_period: "",
    registered_delivery: 0, replace_if_present_flag: 0, data_coding: 0, sm_default_msg_id: 0,
    short_message: new Uint8Array(0),
    tlvs: [
      { tag: "receipted_message_id", value: "1a2b3c" },
      { tag: "message_state", value: 2 },
      { tag: "network_error_code", value: bytes(3, 0x00, 0x00) },
    ],
  },
  { command: "deliver_sm_resp", sequence_number: 9, message_id: "" },
  {
    command: "data_sm", sequence_number: 10, service_type: "WAP",
    source_addr_ton: 1, source_addr_npi: 1, source_addr: "4440",
    dest_addr_ton: 1, dest_addr_npi: 1, destination_addr: "447700900123",
    esm_class: 0, registered_delivery: 1, data_coding: 0x04,
    tlvs: { message_payload: bytes(1, 2, 3, 4), qos_time_to_live: 3600, more_messages_to_send: 0 },
  },
  { command: "data_sm_resp", sequence_number: 10, message_id: "d-1", tlvs: { delivery_failure_reason: 1 } },
  { command: "query_sm", sequence_number: 11, message_id: "1a2b3c", source_addr_ton: 1, source_addr_npi: 1, source_addr: "4440" },
  { command: "query_sm_resp", sequence_number: 11, message_id: "1a2b3c", final_date: "", message_state: 1, error_code: 0 },
  {
    command: "cancel_sm", sequence_number: 12, service_type: "", message_id: "1a2b3c",
    source_addr_ton: 1, source_addr_npi: 1, source_addr: "4440",
    dest_addr_ton: 1, dest_addr_npi: 1, destination_addr: "447700900123",
  },
  { command: "cancel_sm_resp", sequence_number: 12 },
  {
    command: "replace_sm", sequence_number: 13, message_id: "1a2b3c",
    source_addr_ton: 1, source_addr_npi: 1, source_addr: "4440",
    schedule_delivery_time: "", validity_period: "", registered_delivery: 1, sm_default_msg_id: 0,
    short_message: H("4e6577"),
  },
  { command: "replace_sm_resp", sequence_number: 13 },
  { command: "enquire_link", sequence_number: 14 },
  { command: "enquire_link_resp", sequence_number: 14 },
  {
    command: "alert_notification", sequence_number: 15,
    source_addr_ton: 1, source_addr_npi: 1, source_addr: "447700900123",
    esme_addr_ton: 0, esme_addr_npi: 0, esme_addr: "4440",
    tlvs: { ms_availability_status: 0 },
  },
  { command: "broadcast_sm", sequence_number: 16, body: bytes(0, 1, 2) },
  { command: "broadcast_sm_resp", sequence_number: 16, body: bytes(0x41, 0) },
  { command: "query_broadcast_sm", sequence_number: 17, body: bytes(0x41, 0, 0, 0, 0) },
  { command: "query_broadcast_sm_resp", sequence_number: 17, body: bytes(0x41, 0) },
  { command: "cancel_broadcast_sm", sequence_number: 18, body: bytes(0, 0x41, 0, 0, 0, 0) },
  { command: "cancel_broadcast_sm_resp", sequence_number: 18 },
];

/** What decodePdu returns for an input: defaults filled in, TLVs as a list. */
function expected(input: PduInput): Record<string, unknown> {
  const out: Record<string, unknown> = {
    command_id: commandId(input.command),
    command_status: 0,
    ...input,
  };
  if (input.command.includes("broadcast")) {
    out.body = ("body" in input && input.body) || new Uint8Array(0);
    out.tlvs = [];
    return out;
  }
  const tlvs = (input as { tlvs?: unknown }).tlvs;
  out.tlvs = tlvs ? decodeTlvs(Uint8Array.from(encodeTlvs(tlvs as never))) : [];
  return out;
}

describe("every SMPP PDU round-trips", () => {
  test("the fixtures cover every command_id the library names", () => {
    const covered = new Set(ALL.map((p) => p.command));
    expect([...covered].sort()).toEqual(Object.values(COMMAND_IDS).sort());
  });

  for (const input of ALL) {
    test(`${input.command}: encode -> decode -> encode`, () => {
      const wire = encodePdu(input);
      expect(readHeader(wire).command_length).toBe(wire.length);
      const pdu = decodePdu(wire);
      expect(pdu).toEqual(expected(input));
      expect(toHex(encodePdu(pdu as PduInput))).toBe(toHex(wire));
    });

    test(`${input.command}: the annotated decoder reads the encoded PDU without errors`, () => {
      const [p] = decodeStream(encodePdu(input)).pdus;
      expect(p.commandName).toBe(input.command);
      expect(p.errors).toEqual([]);
      expect(p.truncated).toBe(false);
    });
  }
});

describe("spec vectors (SMPP v3.4 Issue 1.2)", () => {
  test("enquire_link is a bare 16-octet header (§4.11.1, §3.2)", () => {
    const wire = H("00000010 00000015 00000000 00000001");
    expect(decodePdu(wire)).toEqual({
      command: "enquire_link", command_id: 0x15, command_status: 0, sequence_number: 1, tlvs: [],
    });
    expect(toHex(encodePdu({ command: "enquire_link", sequence_number: 1 }))).toBe(toHex(wire));
  });

  test("bind_transmitter follows Table 4-1 (§4.1.1)", () => {
    const wire = H(`
      0000002F 00000002 00000000 00000001  // header: 47 octets, bind_transmitter, seq 1
      534D50503354455354 00                // system_id "SMPP3TEST"
      7365637265743038 00                  // password "secret08"
      5355424D495431 00                    // system_type "SUBMIT1"
      34                                   // interface_version 0x34
      01 01                                // addr_ton 1, addr_npi 1
      00                                   // address_range ""
    `);
    expect(toHex(encodePdu(ALL[0]))).toBe(toHex(wire));
    expect(decodePdu(wire)).toMatchObject({ system_id: "SMPP3TEST", password: "secret08", interface_version: 0x34 });
  });

  test("submit_sm follows Table 4-10 (§4.4.1); sm_length is derived", () => {
    const wire = H(`
      00000032 00000004 00000000 00000001  // header: 50 octets, submit_sm, seq 1
      00                                   // service_type ""
      01 01 3430343034 00                  // source_addr_ton 1, npi 1, "40404"
      01 01 35353531323334 00              // dest_addr_ton 1, npi 1, "5551234"
      00 00 00                             // esm_class, protocol_id, priority_flag
      00 00                                // schedule_delivery_time "", validity_period ""
      01 00 00 00                          // registered_delivery 1, replace_if_present 0, data_coding 0, sm_default_msg_id 0
      05 48656C6C6F                        // sm_length 5, "Hello"
    `);
    const pdu = decodePdu(wire);
    expect(pdu).toMatchObject({
      command: "submit_sm", source_addr: "40404", destination_addr: "5551234", registered_delivery: 1,
    });
    expect(pdu.command === "submit_sm" && toHex(pdu.short_message)).toBe("48656C6C6F");
    expect(
      toHex(encodePdu({
        command: "submit_sm", sequence_number: 1,
        source_addr_ton: 1, source_addr_npi: 1, source_addr: "40404",
        dest_addr_ton: 1, dest_addr_npi: 1, destination_addr: "5551234",
        registered_delivery: 1, short_message: H("48656C6C6F"),
      })),
    ).toBe(toHex(wire));
  });

  test("submit_sm_resp with an error status is header only (§4.4.2)", () => {
    const wire = encodePdu({ command: "submit_sm_resp", sequence_number: 9, command_status: 0x58 });
    expect(toHex(wire)).toBe("0000001080000004000000580000000" + "9");
    expect(decodePdu(wire)).toEqual({
      command: "submit_sm_resp", command_id: 0x80000004, command_status: 0x58, sequence_number: 9, tlvs: [],
    });
  });

  test("a TLV is tag, length, value (§3.2.4); Integer TLVs are big-endian (§5.3.2)", () => {
    expect(toHex(Uint8Array.from(encodeTlvs({ sar_msg_ref_num: 0x1234, sar_total_segments: 3, sar_segment_seqnum: 1 }))))
      .toBe("020C00021234" + "020E000103" + "020F000101");
    expect(decodeTlvs(H("0427000102 001E000461626300"))).toEqual([
      { tag: 0x0427, name: "message_state", value: 2 },
      { tag: 0x001e, name: "receipted_message_id", value: "abc" },
    ]);
  });

  test("tags outside the standard list keep their octets and have no name", () => {
    expect(decodeTlvs(H("1401 0002 BEEF"))).toEqual([{ tag: 0x1401, value: H("BEEF") }]);
    expect(toHex(Uint8Array.from(encodeTlvs([{ tag: 0x1401, value: H("BEEF") }])))).toBe("14010002BEEF");
  });

  test("getTlv reads a TLV by name or tag", () => {
    const pdu = decodePdu(encodePdu(ALL[14]));
    expect(getTlv(pdu, "message_state")).toBe(2);
    expect(getTlv(pdu, 0x001e)).toBe("1a2b3c");
    expect(getTlv(pdu, "sar_msg_ref_num")).toBeUndefined();
  });
});

describe("splitPdus frames a stream on command_length", () => {
  test("whole PDUs out, the partial one kept", () => {
    const a = encodePdu({ command: "enquire_link", sequence_number: 1 });
    const b = encodePdu({ command: "submit_sm_resp", sequence_number: 2, message_id: "x" });
    const stream = new Uint8Array([...a, ...b, ...b.subarray(0, 5)]);
    const { pdus, rest } = splitPdus(stream);
    expect(pdus.map((p) => decodePdu(p).command)).toEqual(["enquire_link", "submit_sm_resp"]);
    expect(rest.length).toBe(5);
    expect(splitPdus(new Uint8Array(3)).rest.length).toBe(3);
  });

  test("a command_length below 16 is ESME_RINVCMDLEN", () => {
    expect(() => splitPdus(H("0000000F 00000015 00000000 00000001"))).toThrow(SmppError);
    try {
      splitPdus(H("00000008"));
    } catch (e) {
      expect((e as SmppError).status).toBe(0x02);
    }
  });
});

describe("malformed input throws an SmppError with a status to reply with", () => {
  const status = (wire: Uint8Array) => {
    try {
      decodePdu(wire);
    } catch (e) {
      expect(e).toBeInstanceOf(SmppError);
      return { status: (e as SmppError).status, message: (e as SmppError).message, seq: (e as SmppError).header?.sequence_number };
    }
    throw new Error("did not throw");
  };

  test("fewer than 16 octets", () => {
    expect(status(H("00000010 00000015"))).toMatchObject({ status: 0x02 });
  });

  test("command_length does not match the octets given", () => {
    expect(status(H("00000014 00000015 00000000 00000001"))).toMatchObject({ status: 0x02, message: /command_length is 20 but 16/ });
  });

  test("unknown command_id is ESME_RINVCMDID, with the sequence_number for the generic_nack", () => {
    expect(status(H("00000010 00000099 00000000 0000002A"))).toMatchObject({ status: 0x03, seq: 42 });
  });

  test("a body that ends before a mandatory field", () => {
    // submit_sm cut after source_addr.
    expect(status(H("00000016 00000004 00000000 00000001 00 0101 343000"))).toMatchObject({
      status: 0x02, message: "PDU ends before dest_addr_ton",
    });
  });

  test("a C-Octet String with no NULL", () => {
    expect(status(H("00000013 80000004 00000000 00000001 414243"))).toMatchObject({ message: "message_id is not NULL-terminated" });
  });

  test("sm_length longer than the data is ESME_RINVMSGLEN", () => {
    const ok = encodePdu({ command: "submit_sm", sequence_number: 1, short_message: H("4142") });
    const bad = ok.slice();
    bad[bad.length - 3] = 9; // sm_length 9, only 2 octets follow
    expect(status(bad)).toMatchObject({ status: 0x01 });
  });

  test("dest_flag other than 1 or 2 is ESME_RINVDESTFLAG", () => {
    const wire = encodePdu(ALL[12]);
    const at = wire.indexOf(0x01, 16 + 1 + 2 + 5); // first dest_flag after source_addr "4440"
    wire[at] = 3;
    expect(status(wire)).toMatchObject({ status: 0x40 });
  });

  test("a TLV that runs past the end is ESME_RINVOPTPARSTREAM", () => {
    const wire = encodePdu({ command: "data_sm_resp", sequence_number: 1, message_id: "a" });
    const bad = new Uint8Array([...wire, 0x04, 0x24, 0x00, 0x09, 0x01]);
    bad[3] = bad.length;
    expect(status(bad)).toMatchObject({ status: 0xc0, seq: 1 });
  });

  test("a standard TLV with the wrong length is ESME_RINVPARLEN", () => {
    const wire = encodePdu({ command: "data_sm_resp", sequence_number: 1, message_id: "a" });
    const bad = new Uint8Array([...wire, 0x04, 0x27, 0x00, 0x02, 0x00, 0x01]);
    bad[3] = bad.length;
    expect(status(bad)).toMatchObject({ status: 0xc2 });
  });
});

describe("encoding refuses values the wire cannot carry", () => {
  test("strings over the field maximum", () => {
    expect(() => encodePdu({ command: "bind_transmitter", sequence_number: 1, system_id: "x".repeat(16) })).toThrow(/system_id is 16 octets; the maximum is 15/);
    expect(() => encodePdu({ command: "bind_transmitter", sequence_number: 1, password: "€" })).toThrow(RangeError);
  });

  test("short_message over 254 octets", () => {
    expect(() => encodePdu({ command: "submit_sm", sequence_number: 1, short_message: new Uint8Array(255) })).toThrow(/message_payload/);
  });

  test("integers out of range and mistyped TLVs", () => {
    expect(() => encodePdu({ command: "submit_sm", sequence_number: 1, esm_class: 256 })).toThrow(RangeError);
    expect(() => encodePdu({ command: "enquire_link", sequence_number: -1 })).toThrow(RangeError);
    expect(() => encodePdu({ command: "submit_sm", sequence_number: 1, tlvs: { sar_msg_ref_num: 70000 } })).toThrow(RangeError);
    expect(() => encodePdu({ command: "submit_sm", sequence_number: 1, tlvs: { message_payload: 5 } })).toThrow(TypeError);
    expect(() => encodePdu({ command: "submit_sm", sequence_number: 1, tlvs: { no_such_tlv: 1 } })).toThrow(/Unknown TLV name/);
    expect(() => encodePdu({ command: "submit_sm", sequence_number: 1, tlvs: { network_error_code: bytes(1) } })).toThrow(/3 octets/);
  });

  test("command and command_id must agree", () => {
    expect(() => encodePdu({ command: "submit_sm", command_id: 5, sequence_number: 1 })).toThrow(/does not match/);
    expect(() => commandId("submit_xx")).toThrow(RangeError);
  });
});
