// Types for registers.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with registers.mjs. registers.test.mjs does not check this file: run the command in README.md,
// section "TypeScript", after changing either file.

/** `TBD — <owner>`: an unknown value, allowed where control 27 D3 allows it. */
export type Tbd = `TBD — ${string}`;
export type Kind = "service" | "communication" | "analytics" | "profiling" | "marketing" | "tracking" | "advertising" | "legal";
export type ChildRestrictedKind = "tracking" | "profiling" | "advertising";
export type Role = "processor" | "fiduciary";
export type S16Result = "clear" | "restricted";
/** `consent`, one exact s.7 clause (`s.7(a)` ... `s.7(i)`), or TBD. */
export type Ground = "consent" | `s.7(${"a" | "b" | "c" | "d" | "e" | "f" | "g" | "h" | "i"})` | Tbd;
export type RegisterName = "dataInventory" | "purposeRegister" | "recipientRegister";

export declare const INDIA: "IN";
export declare const KINDS: readonly Kind[];
export declare const CHILD_RESTRICTED_KINDS: readonly ChildRestrictedKind[];
export declare const ROLES: readonly Role[];
export declare const S16_1_RESULTS: readonly S16Result[];
export declare const DEFAULT_RESTRICTED_COUNTRIES: readonly string[];
export declare const TBD_PATTERN: RegExp;
export declare const S7_PATTERN: RegExp;
export declare const LIST_KEYS: Readonly<{ dataInventory: "inventory"; purposeRegister: "purposes"; recipientRegister: "recipients" }>;
/** Field validators per register; for ports and docs. */
export declare const SPECS: Readonly<Record<RegisterName, { required: Record<string, unknown>; optional: Record<string, unknown> }>>;

export interface TransferCheck {
  /** YYYY-MM-DD. A YAML Date is normalised to this form. */
  readonly date: string;
  readonly s16_1: S16Result;
  /** `none`, or the stricter law that applies (s.16(2)). */
  readonly s16_2: string;
  /** `none`, or the r.15 order that applies. */
  readonly r15: string;
  readonly by?: string;
}

export interface Store {
  readonly name: string;
  /** ISO 3166 two-letter code (IN for India), or TBD. */
  readonly country: string;
  readonly region: string;
  readonly encrypted: boolean | Tbd;
  readonly transferCheck?: TransferCheck;
}

export interface Localisation {
  /** The law that restricts transfer, e.g. an RBI direction (s.16(2)) or `r.13(4)`. */
  readonly basis: string;
  readonly indiaOnly: boolean;
}

/** One row per data class per store (D2). */
export interface InventoryRow {
  readonly class: string;
  readonly principal: string;
  readonly child: boolean | Tbd;
  readonly collectedAt: string;
  readonly services: readonly string[];
  readonly store: Store;
  readonly fields: readonly string[];
  readonly purposeIds: readonly string[];
  readonly retentionClass: string;
  readonly deletion: string;
  readonly codeRef: string;
  readonly localisation?: Localisation;
  /** Keys allowed through `extraKeys`, copied unvalidated. */
  readonly [extra: string]: unknown;
}

export interface Purpose {
  readonly id: string;
  readonly description: string;
  readonly ground: Ground;
  readonly kind: Kind | Tbd;
  readonly dataClasses: readonly string[];
  readonly recipients: readonly string[];
  /** null or `none` when no Fourth Schedule item is claimed. */
  readonly exemption: string | null;
  readonly owner: string;
  readonly label?: string;
  readonly channels?: readonly string[];
  /** Required for s.7(b)–(i): the law, order or duty relied on (see 04). */
  readonly groundBasis?: string;
  readonly [extra: string]: unknown;
}

export interface Contract {
  readonly ref: string;
  readonly date: string;
  readonly securityClauses: boolean | Tbd;
  readonly eraseOnInstruction: boolean | Tbd;
}

export interface Recipient {
  readonly id: string;
  readonly name: string;
  readonly role: Role;
  readonly dataClasses: readonly string[];
  readonly purposeIds: readonly string[];
  readonly ground: Ground;
  readonly country: string;
  readonly region: string;
  readonly contract: Contract;
  readonly codeRef: string;
  readonly transferCheck?: TransferCheck;
  readonly [extra: string]: unknown;
}

export interface Problem {
  path: string;
  code:
    | "bad_type" | "unknown_key" | "missing" | "bad_value" | "bad_register_shape" | "duplicate"
    | "unknown_purpose" | "unknown_class" | "unknown_recipient" | "recipient_purpose_mismatch"
    | "class_outside_purpose" | "class_purpose_mismatch" | "processor_contract"
    | "localisation" | "transfer_unchecked" | "transfer_blocked";
  message: string;
}

export interface TransferEntry {
  readonly register: "dataInventory" | "recipientRegister";
  readonly id: string;
  readonly country: string;
  readonly status: "checked" | "blocked" | "unknown";
  readonly checkedOn?: string;
  readonly s16_1?: S16Result;
  readonly s16_2?: string;
  readonly r15?: string;
}

export interface RegisterReport {
  /** Paths of every `TBD — owner` value. */
  readonly tbd: readonly string[];
  /** Every store or recipient outside India, or with an unknown country. */
  readonly transfers: readonly TransferEntry[];
  /** s.9(3) kinds with no exemption, and the child-data rows linked to them (see 32). */
  readonly childRestricted: readonly { readonly purposeId: string; readonly kind: ChildRestrictedKind; readonly childRows: readonly string[] }[];
}

/** One register file: a list, or `{ version?, _comment?, <list key>: [...] }`. Parsed from YAML or JSON. */
export type RegisterInput = unknown;

export interface RegisterInputs {
  dataInventory: RegisterInput;
  purposeRegister: RegisterInput;
  recipientRegister: RegisterInput;
}

/** Whether the person still has a ground for a purpose: a current consent, or an s.7 ground that still applies. */
export type GroundFor = (subjectId: string, purposeId: string) => boolean | Promise<boolean>;

export interface LoadOptions {
  /** Countries notified under s.16(1). Default empty, TBD: the D5 owner keeps it current. */
  restrictedCountries?: readonly string[];
  /** Needed by `purposeRegister.classesOnlyFor`. */
  groundFor?: GroundFor;
  /** Project-specific keys allowed on entries, copied unvalidated. Cannot redefine a kit field. */
  extraKeys?: { dataInventory?: readonly string[]; purposeRegister?: readonly string[]; recipientRegister?: readonly string[] };
}

export declare class RegisterError extends Error {
  constructor(status: number, code: string, message: string, problems?: Problem[]);
  status: number;
  code: string;
  problems: Problem[];
}

export declare function toHttp(error: unknown): { status: number; body: { error: string; message: string } };
export declare function hasExemption(purpose: Pick<Purpose, "exemption">): boolean;

export declare function checkRegisters(
  input: RegisterInputs,
  options?: LoadOptions,
): {
  ok: boolean;
  problems: Problem[];
  report: RegisterReport;
  parsed: {
    dataInventory: { version: string | null; entries: InventoryRow[] };
    purposeRegister: { version: string | null; entries: Purpose[] };
    recipientRegister: { version: string | null; entries: Recipient[] };
  };
};

/** The named fields of an entry, without its index signature for extra keys. */
export type KnownFields<T> = { [K in keyof T as string extends K ? never : number extends K ? never : K]: T[K] };
/**
 * `list(filter)`: keys are the entry's fields, so a typo fails in tsc. A list field matches when it contains the
 * value. Keys allowed through `extraKeys` are not in the type: filter the returned list on those instead.
 */
export type ListFilter<T> = { [K in keyof KnownFields<T>]?: T[K] extends readonly (infer E)[] | undefined ? E : T[K] };

export interface DataInventoryLookup {
  readonly version: string | null;
  list(filter?: ListFilter<InventoryRow>): readonly InventoryRow[];
  classes(): readonly string[];
  byClass(classId: string): readonly InventoryRow[];
  byStore(storeName: string): readonly InventoryRow[];
  field(storeName: string, fieldName: string): InventoryRow | undefined;
}

export interface PurposeRegisterLookup {
  readonly version: string | null;
  get(purposeId: string): Purpose | undefined;
  list(filter?: ListFilter<Purpose>): readonly Purpose[];
  classesOnlyFor(subjectId: string, purposeId: string): Promise<readonly string[]>;
}

export interface RecipientRegisterLookup {
  readonly version: string | null;
  get(recipientId: string): Recipient | undefined;
  list(filter?: ListFilter<Recipient>): readonly Recipient[];
  allowed(recipientId: string, purposeId: string): boolean;
}

export interface Registers {
  readonly dataInventory: DataInventoryLookup;
  readonly purposeRegister: PurposeRegisterLookup;
  readonly recipientRegister: RecipientRegisterLookup;
  readonly report: RegisterReport;
}

export declare function loadRegisters(input: RegisterInputs, options?: LoadOptions): Registers;
/**
 * The dataInventory store holding a table (fields written `table.column`): `undefined` when no field names it; throws
 * RegisterError 500 `table_in_two_stores` when two stores do.
 */
export declare function storeForTable(
  dataInventory: { list(): readonly { readonly store: { readonly name: string }; readonly fields: readonly string[] }[] },
  table: string,
): string | undefined;
