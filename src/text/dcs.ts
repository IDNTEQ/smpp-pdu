// data_coding (DCS). Values 0x00-0x0F are the SMPP enumeration (v3.4 §5.2.19,
// v5.0 §4.7.7). SMPP reserves 0x0F-0xBF and 0xE0-0xEF and points to GSM 03.38
// for 0xC0-0xDF and 0xF0-0xFF; those ranges are read with the 3GPP TS 23.038 §4
// coding groups, and the note says so where SMPP itself reserves the value.
export type DcsCharset =
  | "SMSC default"
  | "IA5/ASCII"
  | "Latin-1"
  | "8-bit binary"
  | "UCS-2"
  | "GSM 7-bit"
  | "JIS X 0208"
  | "ISO-8859-5"
  | "ISO-8859-8"
  | "Pictogram"
  | "ISO-2022-JP"
  | "JIS X 0212"
  | "KS C 5601"
  | "Reserved";

export interface DcsInfo {
  charset: DcsCharset;
  note?: string;
  messageClass?: number | null;
}

const SMPP_DCS: Record<number, DcsInfo> = {
  0x00: {
    charset: "SMSC default",
    note: "Alphabet is SMSC-specific (usually GSM 7-bit). Override the charset if the text looks wrong.",
  },
  0x01: { charset: "IA5/ASCII", note: "IA5 (CCITT T.50) / ASCII (ANSI X3.4)." },
  0x02: { charset: "8-bit binary", note: "Octet unspecified (8-bit binary)." },
  0x03: { charset: "Latin-1", note: "Latin 1 (ISO-8859-1)." },
  0x04: { charset: "8-bit binary", note: "Octet unspecified (8-bit binary)." },
  0x05: { charset: "JIS X 0208", note: "JIS (X 0208-1990). Not decoded to text; shown as hex." },
  0x06: { charset: "ISO-8859-5", note: "Cyrillic (ISO-8859-5)." },
  0x07: { charset: "ISO-8859-8", note: "Latin/Hebrew (ISO-8859-8)." },
  0x08: {
    charset: "UCS-2",
    note: "UCS2 (ISO/IEC-10646), big-endian; 70 characters in one SMS, 67 per part with a 6-octet concatenation header.",
  },
  0x09: { charset: "Pictogram", note: "Pictogram Encoding. Not decoded to text; shown as hex." },
  0x0a: { charset: "ISO-2022-JP", note: "ISO-2022-JP (Music Codes). Not decoded to text; shown as hex." },
  0x0b: { charset: "Reserved", note: "Reserved in SMPP v3.4 and v5.0." },
  0x0c: { charset: "Reserved", note: "Reserved in SMPP v3.4 and v5.0." },
  0x0d: { charset: "JIS X 0212", note: "Extended Kanji JIS (X 0212-1990). Not decoded to text; shown as hex." },
  0x0e: { charset: "KS C 5601", note: "KS C 5601 (Korean). Not decoded to text; shown as hex." },
  0x0f: { charset: "Reserved", note: "Reserved in SMPP v3.4 and v5.0." },
};

const MWI_TYPE = ["voicemail", "fax", "e-mail", "other"];

export function decodeDcs(dcs: number): DcsInfo {
  const d = dcs & 0xff;
  const table = SMPP_DCS[d];
  if (table) return { messageClass: null, ...table };

  const group = d >> 4;
  if (group <= 0x7) {
    // TS 23.038 general data coding (00xx) and automatic-deletion (01xx) groups.
    const alphabet = (d >> 2) & 0x03;
    const hasClass = (d & 0x10) !== 0;
    const cls = hasClass ? d & 0x03 : null;
    const charset: DcsCharset =
      alphabet === 0 ? "GSM 7-bit" : alphabet === 1 ? "8-bit binary" : alphabet === 2 ? "UCS-2" : "Reserved";
    const parts = ["Reserved in the SMPP table; read as a 3GPP TS 23.038 general data coding value."];
    if (group >= 0x4) parts.push("Marked for automatic deletion after reading.");
    if (d & 0x20) parts.push("Compressed text (TS 23.042): the text below is not decompressed.");
    if (hasClass) parts.push(`Message class ${cls}${cls === 0 ? " (flash SMS)" : ""}.`);
    if (alphabet === 3) parts.push("Character set bits are a reserved combination.");
    return { charset, note: parts.join(" "), messageClass: cls };
  }
  if (group <= 0xb) {
    return { charset: "Reserved", note: "Reserved coding group (SMPP and TS 23.038).", messageClass: null };
  }
  if (group === 0xc || group === 0xd || group === 0xe) {
    const active = (d & 0x08) !== 0;
    const kind = MWI_TYPE[d & 0x03];
    const what = group === 0xc ? "discard message" : "store message";
    const smppNote = group === 0xe ? " SMPP lists 0xE0-0xEF as reserved; read per TS 23.038." : "";
    return {
      charset: group === 0xe ? "UCS-2" : "GSM 7-bit",
      note: `GSM message waiting indication (${what}): ${kind} indication ${active ? "active" : "inactive"}.${smppNote}`,
      messageClass: null,
    };
  }
  // 1111xxxx: data coding / message class.
  const cls = d & 0x03;
  return {
    charset: (d & 0x04) !== 0 ? "8-bit binary" : "GSM 7-bit",
    note: `GSM message class control: class ${cls}${cls === 0 ? " (flash SMS)" : ""}.`,
    messageClass: cls,
  };
}

