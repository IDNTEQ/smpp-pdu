# @idnteq/smpp-pdu

Encode and decode SMPP v3.4 PDUs in TypeScript or JavaScript. No dependencies and no Node `Buffer`: it works on `Uint8Array`, so the same code runs in Node, Deno, Bun and the browser.

It doesn't open sockets or manage sessions. You pass it the bytes from your own connection, test harness or packet capture.

- Every SMPP v3.4 PDU, both ways: header, mandatory body and optional TLVs, as plain objects with the spec's field names. SMPP v5.0 TLV and command_status names are included.
- Malformed input throws an `SmppError` with the field, the offset and the command_status to reply with (`ESME_RINVCMDLEN`, `ESME_RINVCMDID`, `ESME_RINVPARLEN`, ...).
- `splitPdus` cuts a TCP byte stream into whole PDUs using command_length.
- `@idnteq/smpp-pdu/text`: GSM 03.38 7-bit default alphabet with the extension table (packed and unpacked), UCS-2, data_coding, User Data Header parsing and building, and splitting long text into concatenated parts with a UDH or the `sar_*` TLVs.
- `@idnteq/smpp-pdu/inspect`: the annotated decoder used by the online [SMPP PDU decoder](https://telcobench.com/tools/smpp-pdu-decoder/). It doesn't throw, returns every field with its byte offset, describes bitfields and status codes, and reads hex dumps, captured frames and base64.

ESM only, with TypeScript types. `"sideEffects": false`, so bundlers keep only what you import.

| Import | min + gzip |
|---|---|
| `@idnteq/smpp-pdu` (whole entry) | 7.3 kB |
| `{ decodePdu, encodePdu, splitPdus }` only | 4.4 kB |
| `@idnteq/smpp-pdu/text` | 4.8 kB |
| `@idnteq/smpp-pdu/inspect` | 16.0 kB |

Measured with esbuild (`pnpm run size`).

## Install

```sh
npm install @idnteq/smpp-pdu
```

## Usage

### Encode and decode a PDU

```js
import { encodePdu, decodePdu, toHex } from "@idnteq/smpp-pdu";

const bytes = encodePdu({
  command: "submit_sm",
  sequence_number: 1,
  source_addr_ton: 1, source_addr_npi: 1, source_addr: "40404",
  dest_addr_ton: 1, dest_addr_npi: 1, destination_addr: "5551234",
  registered_delivery: 1,
  short_message: Uint8Array.of(0x48, 0x65, 0x6c, 0x6c, 0x6f), // "Hello"
});
toHex(bytes); // => "00000032000000040000000000000001000101343034303400010135353531323334000000000000010000000548656C6C6F"

const pdu = decodePdu(bytes);
pdu.command; // => "submit_sm"
pdu.destination_addr; // => "5551234"
pdu.registered_delivery; // => 1
```

Fields you leave out are sent empty (strings) or as 0 (integers). command_length, sm_length, number_of_dests and no_unsuccess are computed for you. A response with a non-zero command_status and no body fields is sent header only, as SMPP v3.4 asks.

### Frame a stream and answer errors

```js
import { splitPdus, decodePdu, encodePdu, SmppError, toHex } from "@idnteq/smpp-pdu";

// Two PDUs arrived, plus the first 2 octets of a third.
const received = Uint8Array.of(
  ...encodePdu({ command: "enquire_link", sequence_number: 7 }),
  0, 0, 0, 16, 0, 0, 0, 0x99, 0, 0, 0, 0, 0, 0, 0, 42, // unknown command_id
  0, 0,
);
const { pdus, rest } = splitPdus(received);
pdus.length; // => 2
// Keep the rest and put it in front of the next data that arrives.
rest.length; // => 2

decodePdu(pdus[0]).command; // => "enquire_link"

try {
  decodePdu(pdus[1]);
} catch (e) {
  e instanceof SmppError; // => true
  e.message; // => "Unknown command_id 0x00000099"
  const nack = encodePdu({ command: "generic_nack", command_status: e.status, sequence_number: e.header.sequence_number });
  toHex(nack); // => "0000001080000000000000030000002A"
}
```

`SmppError` has `status` (the command_status to reply with), `offset` (where in the PDU the problem is) and `header` (when the 16 header octets were there).

### TLVs and names

```js
import { encodePdu, decodePdu, getTlv, lookupStatus, MESSAGE_STATE } from "@idnteq/smpp-pdu";

const receipt = decodePdu(encodePdu({
  command: "deliver_sm",
  sequence_number: 2,
  esm_class: 0x04, // the short message is a delivery receipt
  tlvs: { receipted_message_id: "1a2b3c", message_state: 2, network_error_code: Uint8Array.of(3, 0, 0) },
}));
receipt.tlvs[0]; // => { tag: 0x001e, name: "receipted_message_id", value: "1a2b3c" }
getTlv(receipt, "message_state"); // => 2
MESSAGE_STATE[2]; // => "DELIVERED"

lookupStatus(0x58).name; // => "ESME_RTHROTTLED"
lookupStatus(0x58).meaning; // => "Throttling error (ESME exceeded allowed message limits)"
```

TLV values are numbers for Integer TLVs, strings for C-Octet Strings and `Uint8Array` for the rest and for tags outside the standard list. To encode, pass `tlvs` as an object keyed by spec name, or as a list of `{ tag, value }` (tag number or name) to keep the order or send vendor tags.

### Text, data_coding and long messages

```js
import { encodePdu, toHex } from "@idnteq/smpp-pdu";
import { encodeText, gsm7Length, splitMessage } from "@idnteq/smpp-pdu/text";

// The euro sign is in the extension table: 2 septets.
gsm7Length("Price: 10€"); // => 11
// á is not in the GSM alphabet, so the text needs UCS-2.
gsm7Length("Olá"); // => null

const text = encodeText("Olá");
text.data_coding; // => 8
toHex(text.bytes); // => "004F006C00E1"

// 200 GSM characters: two parts of at most 153, each behind a 6-octet UDH.
const parts = splitMessage("a".repeat(200), { ref: 0x42 });
parts.length; // => 2
parts[0].esm_class; // => 0x40
toHex(parts[0].short_message.subarray(0, 6)); // => "050003420201"

const pdus = parts.map((part, i) =>
  encodePdu({ command: "submit_sm", sequence_number: i + 1, destination_addr: "447700900123", ...part }),
);
pdus.length; // => 2
```

`splitMessage` keeps an extension character's escape and a UTF-16 surrogate pair in one part. Options: `encoding` (`"gsm7"` or `"ucs2"`; by default GSM 7-bit when the text allows it), `concat` (`"udh"` or `"sar"`), `ref`, `ref16` (16-bit reference) and `packed` (pack GSM septets, with fill bits after the UDH).

### Read a received message

```js
import { decodePdu, encodePdu } from "@idnteq/smpp-pdu";
import { readMessage, splitMessage } from "@idnteq/smpp-pdu/text";

const [first] = splitMessage("Olá! ".repeat(20), { ref: 9 });
const pdu = decodePdu(encodePdu({ command: "deliver_sm", sequence_number: 3, ...first }));

const msg = readMessage(pdu);
msg.text; // => "Olá! ".repeat(13) + "Ol"
msg.concat; // => { ref: 9, total: 2, seq: 1, source: "udh" }
```

`readMessage` takes short_message, or the message_payload TLV when short_message is empty, parses the UDH when esm_class has the UDHI bit, decodes the text by data_coding and reports concatenation from the UDH or the `sar_*` TLVs.

### User Data Header

```js
import { toHex } from "@idnteq/smpp-pdu";
import { buildUdh, concatElement, parseUdh, portElement } from "@idnteq/smpp-pdu/text";

const udh = buildUdh([portElement(2948, 9200), concatElement(0x1234, 3, 1, true)]);
toHex(udh); // => "0C05040B8423F0080412340301"
parseUdh(udh).concat; // => { ref: 0x1234, total: 3, seq: 1, ref16: true }
parseUdh(udh).ports; // => { destination: 2948, originator: 9200 }
```

### Inspect a capture

```js
import { readSmppInput, decodeStream } from "@idnteq/smpp-pdu/inspect";

// Hex as people paste it: spaces, 0x prefixes, Wireshark or tcpdump -X dumps, base64.
const input = readSmppInput("0x00000010 0x80000004 0x00000058 0x00000005");
const result = decodeStream(input.bytes);
result.pdus[0].commandName; // => "submit_sm_resp"
result.pdus[0].statusName; // => "ESME_RTHROTTLED"
result.pdus[0].fields.map((f) => [f.name, f.offset, f.length]); // => [["command_length", 0, 4], ["command_id", 4, 4], ["command_status", 8, 4], ["sequence_number", 12, 4], ["body", 16, 0]]
```

`decodeStream` never throws. Broken PDUs come back with the fields that are there, each problem in `errors` or `warnings`, and concatenated parts grouped and reassembled.

## API

**`@idnteq/smpp-pdu`**

| Export | What it does |
|---|---|
| `encodePdu(pdu)` | Object to octets. `command` (or `command_id`) and `sequence_number` are required. |
| `decodePdu(bytes)` | One whole PDU to an object. Throws `SmppError` on malformed input. |
| `splitPdus(bytes)` | `{ pdus, rest }`: whole PDUs in a stream, and the incomplete tail. |
| `readHeader(bytes, offset?)` | The 16-octet header. |
| `encodeTlvs`, `decodeTlvs`, `getTlv`, `tlvTag` | TLV streams and lookups. |
| `commandId(name)`, `COMMAND_IDS`, `isResponse` | command_id names. |
| `COMMAND_STATUS`, `lookupStatus(code)` | command_status names, meanings and likely causes (v3.4 and v5.0). |
| `TLV_TAGS`, `TLV_TYPES`, `tlvName(tag)` | TLV names and value types (v3.4 and v5.0). |
| `TON`, `NPI`, `MESSAGE_STATE`, `USSD_SERVICE_OPS`, `esmMessageType` | Value names. |
| `SmppError`, `toHex`, `readUintBE` | Error class and byte helpers. |

**`@idnteq/smpp-pdu/text`**

| Export | What it does |
|---|---|
| `encodeText`, `decodeText` | Text to octets with its data_coding, and back. |
| `encodeGsm7`, `decodeGsm7`, `stringToSeptets`, `septetsToString`, `gsm7Length` | GSM 7-bit default alphabet and extension table. |
| `pack7bit`, `unpack7bit`, `unpackGsm7`, `padCr` | Septet packing. |
| `encodeUcs2`, `decodeUcs2` | UCS-2 (UTF-16 big-endian). |
| `decodeDcs` | What a data_coding value means (SMPP table and TS 23.038 coding groups). |
| `parseUdh`, `buildUdh`, `concatElement`, `portElement` | User Data Header. |
| `splitMessage`, `readMessage` | Long text to submit_sm parts; a received PDU to text. |
| `smsSegments`, `charKind`, `gsmLookalikes` | Part count, per-character cost and look-alike characters, as in the [SMS segment calculator](https://telcobench.com/tools/sms-segment-calculator/). |

**`@idnteq/smpp-pdu/inspect`**

| Export | What it does |
|---|---|
| `decodeStream(bytes, opts?)` | Annotated, never-throwing decode of a stream of PDUs. |
| `parseDeliveryReceipt(text)` | The `id:... sub:... stat:...` receipt text (v3.4 Appendix B). |
| `readSmppInput(text)`, `cleanHex`, `decodeBase64` | Pasted hex, hex dumps, captured Ethernet/IP/TCP frames and base64 to bytes. |
| `decodeEsmClass`, `decodeRegisteredDelivery`, `describePort`, `DLR_STAT` | Descriptions of esm_class, registered_delivery, port numbers and receipt states. |

## Online version

The free [SMPP PDU decoder](https://telcobench.com/tools/smpp-pdu-decoder/) at telcobench.com uses the same code. Nothing you paste there is uploaded.

## Specifications

- SMPP Protocol Specification v3.4, Issue 1.2: PDU layouts (§4), command_status (§5.1.3), field values (§5.2), TLVs (§5.3), delivery receipt format (Appendix B).
- SMPP v5.0: the added command_status codes (Table 4-45), TLV tags (Table 4-60) and the broadcast PDUs, which are named and framed but whose bodies are kept as raw octets.
- 3GPP TS 23.038: GSM 7-bit default alphabet and extension table (§6.2.1), packing (§6.1.2.1.1), UCS-2 (§6.2.3), data coding scheme (§4).
- 3GPP TS 23.040: User Data Header (§9.2.3.24), concatenation (§9.2.3.24.1, §9.2.3.24.8), application ports (§9.2.3.24.3, §9.2.3.24.4).

## Licence

MIT © 2026 IDNTEQ
