/**
 * How the exchange ended, as this gateway observed it. `served` covers a refusal the caller received: the answer the
 * deployment decided was delivered, and this field weighs delivery rather than agreement. `abandoned` is a caller that
 * stopped consuming before the answer ended, and `destroyed` is this gateway ending the response before the answer
 * was written whole, whether or not earlier bytes reached the caller. The words are chosen by the server and no
 * caller text reaches them, which is what keeps this member inside the allowlist rather than a new place a request
 * can write to.
 */
export type AccessEnd = 'served' | 'abandoned' | 'destroyed';

/**
 * One JSONL line per request, and the field names are the whole allowlist: nothing a
 * future hook learns about a caller can reach the log, because only these keys are
 * ever read out of an object. Bodies, headers, keys, secrets, query strings, source
 * addresses and user agents have no field to be written into.
 */
export interface AccessRecord {
  /**
   * Epoch milliseconds at the request's arrival, read through the time source this process was given:
   * a whole second scaled to milliseconds, so the cutoff that ages this line and the stamp it is aged
   * against come off one clock. Section 7 of `docs/access-control.md` states that to a log reader.
   */
  readonly t: number;
  /** Server-generated request id, the join key between a line and a support ticket. */
  readonly rid: string;
  readonly cred: string | null;
  readonly auth: 'pop' | 'bearer' | null;
  readonly scope: string | null;
  readonly m: string;
  /** Path only. The query string is dropped: it carries report data and receipt ids. */
  readonly p: string;
  /** The receipt a read route was asked for. Only /v1/receipts/:id names one in its target, so a
   * completion that issues a receipt leaves this null, as does a request refused before admission. */
  readonly rcp: string | null;
  readonly nce: string | null;
  readonly st: number;
  readonly dur: number;
  /** What this gateway decided a rejection was, which for a collapsed refusal is not the code the caller was told. */
  readonly deny: string | null;
  /**
   * How the exchange ended. Every line this gateway writes states one; the only line that reads back as null is one
   * written before the member existed, which a retained log can outlive by months, so the reader takes that absence
   * as history rather than corruption and the writer refuses to emit it.
   */
  readonly end: AccessEnd | null;
}
