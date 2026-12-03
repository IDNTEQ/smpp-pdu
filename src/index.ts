/**
 * smpp-pdu: SMPP v3.4 PDU codec (with the SMPP v5.0 TLV and command_status
 * names). No dependencies, no Node Buffer: works on Uint8Array everywhere.
 *
 * Text (GSM 7-bit, UCS-2, data_coding, UDH, splitting) is in `smpp-pdu/text`;
 * the annotated, never-throwing decoder for captures is in `smpp-pdu/inspect`.
 */
export {
  decodePdu,
  encodePdu,
  splitPdus,
  readHeader,
  commandId,
  getTlv,
  type Pdu,
  type PduInput,
  type PduHeader,
  type PduBodies,
  type CommandName,
  type RawCommandName,
  type BindBody,
  type SubmitBody,
  type SubmitMultiBody,
  type DataSmBody,
  type ReplaceBody,
  type MessageFields,
  type SourceAddress,
  type DestAddress,
  type MultiDestination,
  type UnsuccessSme,
} from "./codec.js";
export { decodeTlvs, encodeTlvs, tlvTag, TLV_TYPES, type Tlv, type TlvInput, type TlvsInput, type TlvValue } from "./tlv.js";
export { SmppError, type ErrorHeader } from "./errors.js";
export * from "./constants.js";
export { toHex, readUintBE } from "./hex.js";
