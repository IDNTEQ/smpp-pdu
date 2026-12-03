/** Header of a PDU that failed to decode, when the 16 header octets were there. */
export interface ErrorHeader {
  command_length: number;
  command_id: number;
  command_status: number;
  sequence_number: number;
}

/**
 * Thrown by {@link decodePdu} and {@link splitPdus} on malformed input.
 *
 * `status` is the SMPP command_status a peer would answer with (for example
 * 0x00000002 ESME_RINVCMDLEN), so a gateway can reply with a generic_nack or
 * an error response without mapping errors itself. `offset` is the octet
 * offset within the PDU where the problem was found. `header` is set when the
 * header could be read, so the reply can carry the right sequence_number.
 */
export class SmppError extends Error {
  override name = "SmppError";
  constructor(
    message: string,
    public status: number,
    public offset: number,
    public header?: ErrorHeader,
  ) {
    super(message);
  }
}
