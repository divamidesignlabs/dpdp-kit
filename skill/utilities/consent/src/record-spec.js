// Consent record specification (control 02, section 6). The single source of truth for field names,
// allowed values and which fields the server must fill. Tests and adapters import from here.

/** Allowed values of `state`. Only `granted` permits processing. */
export const STATES = Object.freeze(["granted", "denied", "withdrawn", "expired"]);

/** States a person can choose on a capture screen. `withdrawn` belongs to control 03, `expired` to a job (D5). */
export const CAPTURE_STATES = Object.freeze(["granted", "denied"]);

/** Allowed values of `source`. A proxy capture is `direct` with `proxy: true` and the actor recorded. */
export const SOURCES = Object.freeze(["direct", "consentManager"]);

/** Allowed values of `actorType` (canonical log fields, reference/conventions.md). */
export const ACTOR_TYPES = Object.freeze(["user", "staff", "service"]);

/** Fields every stored record must hold, non-null. */
export const REQUIRED_FIELDS = Object.freeze([
  "subjectId", "purposeId", "channel", "state", "noticeVersion", "noticeHash", "language",
  "source", "proxy", "actorId", "actorType", "at",
]);

/** Fields required when `source` is `consentManager`. */
export const CONSENT_MANAGER_FIELDS = Object.freeze(["consentManagerId"]);

/** Fields required when a parent or lawful guardian gave the consent (control 32). */
export const GUARDIAN_FIELDS = Object.freeze([
  "guardianSubjectId", "verificationMethod", "verificationRef", "verifiedBy",
]);

/** Every field covered by the row hash, in a fixed order. Changing this order breaks existing chains. */
export const HASHED_FIELDS = Object.freeze([
  ...REQUIRED_FIELDS, ...CONSENT_MANAGER_FIELDS, ...GUARDIAN_FIELDS,
]);

/** Fields only the person chooses. Everything else is filled by the server; client values are ignored. */
export const CLIENT_FIELDS = Object.freeze(["purposeId", "channel", "state"]);

/**
 * @typedef {Object} ConsentRecord
 * @property {string} subjectId          opaque id of the person (from the session, never the request)
 * @property {string} purposeId          one purpose from purposeRegister
 * @property {string} channel            "email" | "sms" | "push" | ... or "any" when D1 is per purpose
 * @property {"granted"|"denied"|"withdrawn"|"expired"} state
 * @property {string} noticeVersion      version of the notice shown before the choice
 * @property {string} noticeHash         hash of that notice text
 * @property {string} language           language the notice was shown in
 * @property {"direct"|"consentManager"} source
 * @property {string|null} [consentManagerId]
 * @property {boolean} proxy             true when the actor is not the person
 * @property {string} actorId
 * @property {"user"|"staff"|"service"} actorType
 * @property {string|null} [guardianSubjectId]
 * @property {string|null} [verificationMethod]
 * @property {string|null} [verificationRef]
 * @property {string|null} [verifiedBy]
 * @property {string} at                 ISO-8601 UTC time from clockSource
 */

/** @typedef {ConsentRecord & { id: number|string, prevHash: string, rowHash: string }} StoredConsent */
