/**
 * Plain-language explanations of SMPP bitfields and values: esm_class,
 * registered_delivery, application ports and delivery-receipt stat values.
 */

import { esmMessageType } from "../constants.js";

// esm_class (v3.4 §5.2.12, v5.0 §4.7.12). Bits 1-0 are the messaging mode,
// bits 5-2 are ONE message-type value (an enumeration, not independent flags),
// bits 7-6 are the GSM features (UDHI, reply path).
const ESM_MESSAGE_TYPE: Record<number, string> = {
  0x0: "Default message type (normal message)",
  0x1: "Short message contains an SMSC delivery receipt",
  0x2: "Short message contains an SME delivery acknowledgement",
  0x4: "Short message contains an SME manual/user acknowledgement",
  0x6: "Short message contains a conversation abort (Korean CDMA)",
  0x8: "Short message contains an intermediate delivery notification",
};

export function decodeEsmClass(esm: number): string[] {
  const out: string[] = [];
  const mode = esm & 0x03;
  out.push(
    `Messaging mode (bits 1-0 = ${mode}): ` +
      ["default SMSC mode", "datagram mode", "forward (transaction) mode", "store and forward mode"][mode] +
      ". Applies to ESME→SMSC PDUs; ignored in deliver_sm",
  );
  const type = esmMessageType(esm);
  const typeHex = `0x${(type << 2).toString(16).padStart(2, "0").toUpperCase()}`;
  out.push(`Message type (bits 5-2 = ${typeHex}): ${ESM_MESSAGE_TYPE[type] ?? "reserved value"}`);
  if (esm & 0x40) out.push("UDHI set: the message starts with a User Data Header [0x40]");
  if (esm & 0x80) out.push("Reply path set [0x80]");
  return out;
}

// registered_delivery (v3.4 §5.2.17, v5.0 §4.7.21).
export function decodeRegisteredDelivery(rd: number): string[] {
  const out: string[] = [];
  const dlr = rd & 0x03;
  out.push(
    [
      "No SMSC delivery receipt requested",
      "Receipt on final delivery success or failure",
      "Receipt on delivery failure only",
      "Receipt on delivery success only (SMPP v5.0; reserved in v3.4)",
    ][dlr],
  );
  const ack = (rd >> 2) & 0x03;
  if (ack === 1) out.push("SME Delivery Acknowledgement requested");
  if (ack === 2) out.push("SME Manual/User Acknowledgement requested");
  if (ack === 3) out.push("Both delivery and user ack requested");
  if (rd & 0x10) out.push("Intermediate notification requested");
  return out;
}

/**
 * Well-known application ports seen in source_port / destination_port TLVs and the
 * UDH application port element (3GPP TS 23.040 §9.2.3.24.4; port numbers
 * from the IANA service name and port number registry).
 */
export const APP_PORTS: Record<number, string> = {
  2948: "WAP Push (wap-push, WSP connectionless)",
  2949: "WAP Push, secure (wap-pushsecure)",
  9200: "WAP connectionless session (wap-wsp)",
  9201: "WAP session (wap-wsp-wtp)",
  9202: "WAP connectionless session, secure (wap-wsp-s)",
  9203: "WAP session, secure (wap-wsp-wtp-s)",
  9204: "WAP vCard (wap-vcard)",
  9205: "WAP vCalendar (wap-vcal)",
  9206: "WAP vCard, secure (wap-vcard-s)",
  9207: "WAP vCalendar, secure (wap-vcal-s)",
};

/** Name a port number, with the TS 23.040 range when it is not a known one. */
export function describePort(port: number): string {
  const known = APP_PORTS[port];
  if (known) return `${port}: ${known}`;
  if (port >= 16000 && port <= 16999) return `${port}: free for allocation by applications (TS 23.040 §9.2.3.24.4)`;
  return String(port);
}

/** Delivery-receipt `stat:` field values (v3.4 Appendix B). */
export const DLR_STAT: Record<string, string> = {
  DELIVRD: "Message delivered to destination",
  EXPIRED: "Message validity period expired",
  DELETED: "Message deleted",
  UNDELIV: "Message is undeliverable",
  ACCEPTD: "Message accepted (manually read on behalf of subscriber)",
  UNKNOWN: "Message in invalid/unknown state",
  REJECTD: "Message rejected by SMSC",
};

