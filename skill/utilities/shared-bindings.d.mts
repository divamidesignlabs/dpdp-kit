// Shared binding shapes (../reference/conventions.md, "Standard calls"), declared once. Types only: no utility imports
// anything at run time. 03, 17, 18 and 19 re-export these from their own .d.mts, so a host writes one
// `processorNotifier` and one `disclosureLog` and passes the same object to each. Copying a utility into a project?
// Copy this file beside its folder too (the .d.mts files import it as `../shared-bindings.mjs`).

/** What every processorNotifier call returns. "Not confirmed" is `confirmed: false`, never a throw; a throw is a transport error. */
export interface ProcessorReceipt { confirmed: boolean; ref?: string }

/** 03: stop processing for a withdrawn consent. `noticeId` makes a repeat idempotent. */
export interface StopNotice { subjectId: string; purposeId: string; channel: string; noticeId: string }
/**
 * 17: restrict a class now. `eraseAfter` is when erasure is due (ISO-8601 UTC), or null when it is not known yet (a
 * TBD retention, an unknown last processing): restrict now, wait for a second instruction before erasing.
 */
export interface RestrictNotice { subjectId: string; classId: string; eraseAfter: string | null; noticeId: string }
/** 17: erase a class, sent only once the store steps succeeded. */
export interface EraseNotice { subjectId: string; classId: string; noticeId: string }
/** 18: pass a correction on. The host sends the current values of `fields`. */
export interface CorrectNotice { subjectId: string; classIds: string[]; fields: string[]; requestId: string | null; noticeId: string }

/**
 * The one `processorNotifier` binding (03, 17, 18). Each utility needs only the methods it calls
 * (`Pick<ProcessorNotifier, "stop">` for 03), so a host wiring 03 before 17 need not write `restrict` yet.
 * 18's `correct` goes to every recipient of the class, other fiduciaries as well as processors.
 */
export interface ProcessorNotifier {
  stop(recipientId: string, notice: StopNotice): Promise<ProcessorReceipt>;
  restrict(recipientId: string, notice: RestrictNotice): Promise<ProcessorReceipt>;
  erase(recipientId: string, notice: EraseNotice): Promise<ProcessorReceipt>;
  correct(recipientId: string, notice: CorrectNotice): Promise<ProcessorReceipt>;
}

/**
 * One `disclosureLog` row: one actual disclosure of a person's data to a recipient (owner 04, which writes it at
 * sharing time). 18 reads `recipientId` and `dataClasses`; 19 reads every field.
 */
export interface DisclosureRow {
  subjectId: string;
  recipientId: string;
  purposeId: string;
  /** Data class ids from dataInventory. */
  dataClasses: readonly string[];
  /** ISO-8601 UTC. */
  at: string;
  /** s.11(2): a written request from a fiduciary authorised by law. Never shown to the person. */
  lawfulRequest?: boolean;
  /** r.23(2): a government direction not to tell the person. Never shown, never counted. */
  suppressed?: boolean;
}
export interface DisclosureLog {
  forSubject(subjectId: string): Promise<readonly DisclosureRow[]> | readonly DisclosureRow[];
}
