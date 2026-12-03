/**
 * SMPP v3.4 (Issue 1.2) + v5.0 constant tables.
 *
 * The tables are exhaustive for the standard values and the command_status
 * entries carry a likely cause where it helps an engineer debugging a link,
 * not just the spec's one-line meaning.
 */

export interface CommandStatusInfo {
  name: string;
  /** Short spec meaning. */
  meaning: string;
  /** Likely cause and fix, where one is worth giving. */
  hint?: string;
}

// command_id → name. Response bit is 0x80000000.
export const COMMAND_IDS: Record<number, string> = {
  0x00000001: "bind_receiver",
  0x80000001: "bind_receiver_resp",
  0x00000002: "bind_transmitter",
  0x80000002: "bind_transmitter_resp",
  0x00000003: "query_sm",
  0x80000003: "query_sm_resp",
  0x00000004: "submit_sm",
  0x80000004: "submit_sm_resp",
  0x00000005: "deliver_sm",
  0x80000005: "deliver_sm_resp",
  0x00000006: "unbind",
  0x80000006: "unbind_resp",
  0x00000007: "replace_sm",
  0x80000007: "replace_sm_resp",
  0x00000008: "cancel_sm",
  0x80000008: "cancel_sm_resp",
  0x00000009: "bind_transceiver",
  0x80000009: "bind_transceiver_resp",
  0x0000000b: "outbind",
  0x00000015: "enquire_link",
  0x80000015: "enquire_link_resp",
  0x00000021: "submit_multi",
  0x80000021: "submit_multi_resp",
  0x00000102: "alert_notification",
  0x00000103: "data_sm",
  0x80000103: "data_sm_resp",
  // v5.0 broadcast family
  0x00000111: "broadcast_sm",
  0x80000111: "broadcast_sm_resp",
  0x00000112: "query_broadcast_sm",
  0x80000112: "query_broadcast_sm_resp",
  0x00000113: "cancel_broadcast_sm",
  0x80000113: "cancel_broadcast_sm_resp",
  0x80000000: "generic_nack",
};

/** PDU body layouts differ; helpers classify a command_id. */
export function isResponse(commandId: number): boolean {
  return (commandId & 0x80000000) !== 0;
}

// command_status → info. The standard ESME_* table (v3.4 §5.1.3, v5.0 §4.7.6).
export const COMMAND_STATUS: Record<number, CommandStatusInfo> = {
  0x00000000: { name: "ESME_ROK", meaning: "No error" },
  0x00000001: {
    name: "ESME_RINVMSGLEN",
    meaning: "Message Length is invalid",
    hint: "short_message longer than 254 octets without using message_payload TLV.",
  },
  0x00000002: {
    name: "ESME_RINVCMDLEN",
    meaning: "Command Length is invalid",
    hint: "command_length field does not match the actual PDU size (a framing bug).",
  },
  0x00000003: {
    name: "ESME_RINVCMDID",
    meaning: "Invalid Command ID",
    hint: "PDU type not supported by the bound session (e.g. submit on a receiver bind).",
  },
  0x00000004: {
    name: "ESME_RINVBNDSTS",
    meaning: "Incorrect BIND Status for given command",
    hint: "Sending submit_sm on a receiver bind, or a command before binding.",
  },
  0x00000005: {
    name: "ESME_RALYBND",
    meaning: "ESME Already in Bound State",
    hint: "A second bind on an already-bound session. Unbind first.",
  },
  0x00000006: { name: "ESME_RINVPRTFLG", meaning: "Invalid Priority Flag" },
  0x00000007: { name: "ESME_RINVREGDLVFLG", meaning: "Invalid Registered Delivery Flag" },
  0x00000008: {
    name: "ESME_RSYSERR",
    meaning: "System Error",
    hint: "Generic SMSC-side failure. Retryable; check SMSC logs / capacity.",
  },
  0x0000000a: {
    name: "ESME_RINVSRCADR",
    meaning: "Invalid Source Address",
    hint: "source_addr TON/NPI/value not permitted for this account (alpha sender not provisioned).",
  },
  0x0000000b: {
    name: "ESME_RINVDSTADR",
    meaning: "Invalid Dest Addr",
    hint: "destination_addr malformed or outside allowed number ranges.",
  },
  0x0000000c: { name: "ESME_RINVMSGID", meaning: "Message ID is invalid", hint: "message_id in query/cancel/replace not known. A hex/decimal mismatch is the usual cause." },
  0x0000000d: {
    name: "ESME_RBINDFAIL",
    meaning: "Bind Failed",
    hint: "Generic bind rejection: wrong system_id/password, IP not allow-listed, or interface_version.",
  },
  0x0000000e: {
    name: "ESME_RINVPASWD",
    meaning: "Invalid Password",
    hint: "password field wrong or truncated (max 8 octets, C-Octet string, NULL-terminated).",
  },
  0x0000000f: {
    name: "ESME_RINVSYSID",
    meaning: "Invalid System ID",
    hint: "system_id unknown to the SMSC (typo, or bound to the wrong host/port).",
  },
  0x00000011: { name: "ESME_RCANCELFAIL", meaning: "Cancel SM Failed" },
  0x00000013: { name: "ESME_RREPLACEFAIL", meaning: "Replace SM Failed" },
  0x00000014: {
    name: "ESME_RMSGQFUL",
    meaning: "Message Queue Full",
    hint: "SMSC store is full. Back off and retry; this signals a capacity/throughput issue.",
  },
  0x00000015: { name: "ESME_RINVSERTYP", meaning: "Invalid Service Type" },
  0x00000033: { name: "ESME_RINVNUMDESTS", meaning: "Invalid number of destinations" },
  0x00000034: { name: "ESME_RINVDLNAME", meaning: "Invalid Distribution List name" },
  0x00000040: { name: "ESME_RINVDESTFLAG", meaning: "Destination flag is invalid (submit_multi)" },
  0x00000042: { name: "ESME_RINVSUBREP", meaning: "Invalid submit with replace request" },
  0x00000043: { name: "ESME_RINVESMCLASS", meaning: "Invalid esm_class field data" },
  0x00000044: { name: "ESME_RCNTSUBDL", meaning: "Cannot Submit to Distribution List" },
  0x00000045: {
    name: "ESME_RSUBMITFAIL",
    meaning: "submit_sm or submit_multi failed",
    hint: "Generic submit rejection. Inspect account limits, spam filters, invalid content, or routing gaps.",
  },
  0x00000048: { name: "ESME_RINVSRCTON", meaning: "Invalid Source address TON" },
  0x00000049: { name: "ESME_RINVSRCNPI", meaning: "Invalid Source address NPI" },
  0x00000050: { name: "ESME_RINVDSTTON", meaning: "Invalid Destination address TON" },
  0x00000051: { name: "ESME_RINVDSTNPI", meaning: "Invalid Destination address NPI" },
  0x00000053: { name: "ESME_RINVSYSTYP", meaning: "Invalid system_type field" },
  0x00000054: { name: "ESME_RINVREPFLAG", meaning: "Invalid replace_if_present flag" },
  0x00000055: { name: "ESME_RINVNUMMSGS", meaning: "Invalid number of messages" },
  0x00000058: {
    name: "ESME_RTHROTTLED",
    meaning: "Throttling error (ESME exceeded allowed message limits)",
    hint: "You are sending above your negotiated TPS/window. Slow down, tune window size, apply backoff.",
  },
  0x00000061: { name: "ESME_RINVSCHED", meaning: "Invalid Scheduled Delivery Time" },
  0x00000062: { name: "ESME_RINVEXPIRY", meaning: "Invalid message validity period (Expiry time)" },
  0x00000063: { name: "ESME_RINVDFTMSGID", meaning: "Predefined Message ID is Invalid or not found" },
  0x00000064: {
    name: "ESME_RX_T_APPN",
    meaning: "ESME Receiver Temporary App Error Code",
    hint: "Receiver app is temporarily down; the SMSC will retry the deliver_sm.",
  },
  0x00000065: {
    name: "ESME_RX_P_APPN",
    meaning: "ESME Receiver Permanent App Error Code",
    hint: "Receiver rejected the message permanently; the SMSC drops it without retrying.",
  },
  0x00000066: { name: "ESME_RX_R_APPN", meaning: "ESME Receiver Reject Message Error Code" },
  0x00000067: { name: "ESME_RQUERYFAIL", meaning: "query_sm request failed" },
  0x000000c0: { name: "ESME_RINVOPTPARSTREAM", meaning: "Error in the optional part of the PDU Body (TLV stream)" },
  0x000000c1: { name: "ESME_ROPTPARNOTALLWD", meaning: "Optional Parameter not allowed" },
  0x000000c2: { name: "ESME_RINVPARLEN", meaning: "Invalid Parameter Length" },
  0x000000c3: { name: "ESME_RMISSINGOPTPARAM", meaning: "Expected Optional Parameter missing" },
  0x000000c4: { name: "ESME_RINVOPTPARAMVAL", meaning: "Invalid Optional Parameter Value" },
  0x000000fe: {
    name: "ESME_RDELIVERYFAILURE",
    meaning: "Delivery Failure (data_sm_resp)",
    hint: "Used with data_sm: the message could not be delivered to the MS.",
  },
  0x000000ff: {
    name: "ESME_RUNKNOWNERR",
    meaning: "Unknown Error",
    hint: "SMSC returned an unspecified failure. Check its logs; the code often maps to an internal reason.",
  },
  // SMPP v5.0 additions (v5.0 §4.7.6, Table 4-45). Reserved in v3.4.
  0x00000100: { name: "ESME_RSERTYPUNAUTH", meaning: "ESME not authorised to use the specified service_type (v5.0)" },
  0x00000101: { name: "ESME_RPROHIBITED", meaning: "ESME prohibited from using the specified operation (v5.0)" },
  0x00000102: { name: "ESME_RSERTYPUNAVAIL", meaning: "Specified service_type is unavailable (v5.0)" },
  0x00000103: { name: "ESME_RSERTYPDENIED", meaning: "Specified service_type is denied (v5.0)" },
  0x00000104: { name: "ESME_RINVDCS", meaning: "Invalid Data Coding Scheme (v5.0)" },
  0x00000105: { name: "ESME_RINVSRCADDRSUBUNIT", meaning: "Source Address Sub unit is invalid (v5.0)" },
  0x00000106: { name: "ESME_RINVDSTADDRSUBUNIT", meaning: "Destination Address Sub unit is invalid (v5.0)" },
  0x00000107: { name: "ESME_RINVBCASTFREQINT", meaning: "Broadcast Frequency Interval is invalid (v5.0)" },
  0x00000108: { name: "ESME_RINVBCASTALIAS_NAME", meaning: "Broadcast Alias Name is invalid (v5.0)" },
  0x00000109: { name: "ESME_RINVBCASTAREAFMT", meaning: "Broadcast Area Format is invalid (v5.0)" },
  0x0000010a: { name: "ESME_RINVNUMBCAST_AREAS", meaning: "Number of Broadcast Areas is invalid (v5.0)" },
  0x0000010b: { name: "ESME_RINVBCASTCNTTYPE", meaning: "Broadcast Content Type is invalid (v5.0)" },
  0x0000010c: { name: "ESME_RINVBCASTMSGCLASS", meaning: "Broadcast Message Class is invalid (v5.0)" },
  0x0000010d: { name: "ESME_RBCASTFAIL", meaning: "broadcast_sm operation failed (v5.0)" },
  0x0000010e: { name: "ESME_RBCASTQUERYFAIL", meaning: "query_broadcast_sm operation failed (v5.0)" },
  0x0000010f: { name: "ESME_RBCASTCANCELFAIL", meaning: "cancel_broadcast_sm operation failed (v5.0)" },
  0x00000110: { name: "ESME_RINVBCAST_REP", meaning: "Number of Repeated Broadcasts is invalid (v5.0)" },
  0x00000111: { name: "ESME_RINVBCASTSRVGRP", meaning: "Broadcast Service Group is invalid (v5.0)" },
  0x00000112: { name: "ESME_RINVBCASTCHANIND", meaning: "Broadcast Channel Indicator is invalid (v5.0)" },
};

/** Look up a command_status, flagging vendor-specific ranges. */
export function lookupStatus(status: number): CommandStatusInfo {
  const hit = COMMAND_STATUS[status];
  if (hit) return hit;
  if (status >= 0x00000100 && status <= 0x000003ff) {
    return { name: "Reserved", meaning: "Reserved (not assigned in SMPP v3.4 or v5.0)" };
  }
  if (status >= 0x00000400 && status <= 0x000004ff) {
    return {
      name: "Vendor-specific",
      meaning: "Reserved for SMSC vendor-specific errors",
      hint: "Consult your SMSC/aggregator documentation for this code.",
    };
  }
  return { name: "Unknown", meaning: "Not a recognised SMPP command_status" };
}

// TON — Type of Number (address_range / TON fields).
export const TON: Record<number, string> = {
  0x00: "Unknown",
  0x01: "International",
  0x02: "National",
  0x03: "Network Specific",
  0x04: "Subscriber Number",
  0x05: "Alphanumeric",
  0x06: "Abbreviated",
};

// NPI — Numbering Plan Indicator.
export const NPI: Record<number, string> = {
  0x00: "Unknown",
  0x01: "ISDN (E.163/E.164)",
  0x03: "Data (X.121)",
  0x04: "Telex (F.69)",
  0x06: "Land Mobile (E.212)",
  0x08: "National",
  0x09: "Private",
  0x0a: "ERMES",
  0x0e: "Internet (IP)",
  0x12: "WAP Client Id",
};

/** Message-type value from esm_class bits 5-2 (v3.4 §5.2.12). */
export function esmMessageType(esm: number): number {
  return (esm >> 2) & 0x0f;
}

// TLV tag dictionary (standard optional parameters).
export const TLV_TAGS: Record<number, string> = {
  0x0005: "dest_addr_subunit",
  0x0006: "dest_network_type",
  0x0007: "dest_bearer_type",
  0x0008: "dest_telematics_id",
  0x000d: "source_addr_subunit",
  0x000e: "source_network_type",
  0x000f: "source_bearer_type",
  0x0010: "source_telematics_id",
  0x0017: "qos_time_to_live",
  0x0019: "payload_type",
  0x001d: "additional_status_info_text",
  0x001e: "receipted_message_id",
  0x0030: "ms_msg_wait_facilities",
  0x0201: "privacy_indicator",
  0x0202: "source_subaddress",
  0x0203: "dest_subaddress",
  0x0204: "user_message_reference",
  0x0205: "user_response_code",
  0x020a: "source_port",
  0x020b: "destination_port",
  0x020c: "sar_msg_ref_num",
  0x020d: "language_indicator",
  0x020e: "sar_total_segments",
  0x020f: "sar_segment_seqnum",
  0x0210: "sc_interface_version",
  0x0302: "callback_num_pres_ind",
  0x0303: "callback_num_atag",
  0x0304: "number_of_messages",
  0x0381: "callback_num",
  0x0420: "dpf_result",
  0x0421: "set_dpf",
  0x0422: "ms_availability_status",
  0x0423: "network_error_code",
  0x0424: "message_payload",
  0x0425: "delivery_failure_reason",
  0x0426: "more_messages_to_send",
  0x0427: "message_state",
  0x0428: "congestion_state", // v5.0
  0x0501: "ussd_service_op",
  // SMPP v5.0 additions (v5.0 §4.8.1, Table 4-60).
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
  0x1201: "display_time",
  0x1203: "sms_signal",
  0x1204: "ms_validity",
  0x130c: "alert_on_message_delivery",
  0x1380: "its_reply_type",
  0x1383: "its_session_info",
};

/** message_state values (used in DLR message_state TLV 0x0427). */
export const MESSAGE_STATE: Record<number, string> = {
  0: "SCHEDULED",
  1: "ENROUTE",
  2: "DELIVERED",
  3: "EXPIRED",
  4: "DELETED",
  5: "UNDELIVERABLE",
  6: "ACCEPTED",
  7: "UNKNOWN",
  8: "REJECTED",
  9: "SKIPPED",
};

/**
 * ussd_service_op values (TLV 0x0501, v3.4 §5.3.2.44). Indications and
 * confirms come from the network side; requests and responses from the ESME.
 */
export const USSD_SERVICE_OPS: Record<number, string> = {
  0: "PSSD indication",
  1: "PSSR indication",
  2: "USSR request",
  3: "USSN request",
  16: "PSSD response",
  17: "PSSR response",
  18: "USSR confirm",
  19: "USSN confirm",
};

/**
 * Human name for a TLV tag. `vendor` is true only for the tag range the spec
 * sets aside for SMSC vendors (0x1400-0x3FFF); `known` is false for any tag
 * that is not in the standard dictionary.
 */
export function tlvName(tag: number): { name: string; vendor: boolean; known: boolean } {
  const known = TLV_TAGS[tag];
  if (known) return { name: known, vendor: false, known: true };
  if (tag >= 0x1400 && tag <= 0x3fff) return { name: "vendor-specific", vendor: true, known: false };
  return { name: "unknown", vendor: false, known: false };
}
