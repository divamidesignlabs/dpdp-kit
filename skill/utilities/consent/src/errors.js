// One error type with an HTTP status, so any web framework can map it the same way.

export class ConsentError extends Error {
  /**
   * @param {number} status  HTTP status the caller should return
   * @param {string} code    stable machine-readable code
   * @param {string} message plain-language message, safe to show (no personal data)
   */
  constructor(status, code, message) {
    super(message);
    this.name = "ConsentError";
    this.status = status;
    this.code = code;
  }
}

/** Map any error to `{ status, body }`. Unknown errors become 500 without leaking details. */
export function toHttp(error) {
  if (error instanceof ConsentError) return { status: error.status, body: { error: error.code, message: error.message } };
  if (error && Number.isInteger(error.status) && error.status >= 400 && error.status < 500)
    return { status: error.status, body: { error: error.code ?? "request_refused", message: error.message } };
  return { status: 500, body: { error: "internal_error", message: "The choice was not saved. Please try again." } };
}
