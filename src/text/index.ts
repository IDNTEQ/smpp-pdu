/**
 * smpp-pdu/text: GSM 03.38 / 3GPP TS 23.038 7-bit default alphabet (with the
 * extension table, packed and unpacked), UCS-2, data_coding, User Data Header
 * (TS 23.040 §9.2.3.24) and splitting long text into concatenated parts.
 */
export * from "./gsm7.js";
export * from "./dcs.js";
export * from "./udh.js";
export * from "./message.js";
export * from "./segments.js";
