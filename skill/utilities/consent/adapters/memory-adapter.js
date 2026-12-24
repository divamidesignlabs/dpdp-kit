// In-memory ConsentAdapter: for tests, demos and as the readable reference for real adapters.
// Transactions are serialised and roll back on error, like a database transaction with a chain lock.

export function createMemoryAdapter({ failInsertAt } = {}) {
  /** @type {any[]} */
  let rows = [];
  let nextId = 1;
  let queue = Promise.resolve();
  let inserts = 0;

  const byNewest = (pred) => { for (let i = rows.length - 1; i >= 0; i--) if (pred(rows[i])) return rows[i]; return null; };
  const copy = (r) => (r ? { ...r } : null);

  return {
    transaction(work) {
      const run = queue.then(async () => {
        const snapshot = rows.slice();
        const idBefore = nextId;
        try {
          return await work({});
        } catch (e) {
          rows = snapshot;
          nextId = idBefore;
          throw e;
        }
      });
      queue = run.catch(() => {});
      return run;
    },
    async lastRow() { return copy(rows[rows.length - 1] ?? null); },
    async insert(_tx, row) {
      inserts += 1;
      if (failInsertAt && inserts === failInsertAt) throw new Error("simulated database failure");
      const stored = Object.freeze({ id: nextId++, ...row });
      rows.push(stored);
      return { ...stored };
    },
    async latest(subjectId, purposeId, channel) {
      return copy(byNewest((r) => r.subjectId === subjectId && r.purposeId === purposeId && (channel === undefined || r.channel === channel)));
    },
    async history(subjectId) { return rows.filter((r) => r.subjectId === subjectId).map(copy); },
    async allRows() { return rows.map(copy); },
    /** Test-only: bypass the append-only rule, as an attacker with database access would. */
    _tamper(id, changes) {
      rows = rows.map((r) => (r.id === id ? Object.freeze({ ...r, ...changes }) : r));
    },
  };
}
