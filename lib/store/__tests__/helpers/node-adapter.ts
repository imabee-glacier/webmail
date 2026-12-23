/** The storage adapter for tests: real SQLite with FTS5 through node:sqlite. */

import type { DatabaseSync, SQLInputValue } from 'node:sqlite';
import { runTransaction, type SqlRow, type SqlValue, type StorageAdapter } from '../../storage';

// Not an import: Vite refuses node:sqlite in the jsdom tests of lib/offline.
const sqlite = process.getBuiltinModule('node:sqlite');

export function openMemoryStore(): StorageAdapter {
  return adapterFor(new sqlite.DatabaseSync(':memory:'));
}

export function openFileStore(file: string): StorageAdapter {
  return adapterFor(new sqlite.DatabaseSync(file));
}

function adapterFor(db: DatabaseSync): StorageAdapter {
  const tx = { depth: 0 };
  const prepared = new Map<string, ReturnType<DatabaseSync['prepare']>>();
  const runPrepared = new Map<string, ReturnType<DatabaseSync['prepare']>>();
  const statement = (sql: string) => {
    let stmt = prepared.get(sql);
    if (!stmt) {
      stmt = db.prepare(sql);
      prepared.set(sql, stmt);
    }
    return stmt;
  };
  // Node 26's node:sqlite throws ERR_OUT_OF_RANGE on run() when FTS5 deletes
  // update internal shadow-table rowids above Number.MAX_SAFE_INTEGER unless
  // readBigInts is enabled. Keeping run() statements separate ensures all()/get()
  // still return plain JS numbers.
  const runStatement = (sql: string) => {
    let stmt = runPrepared.get(sql);
    if (!stmt) {
      stmt = db.prepare(sql);
      stmt.setReadBigInts(true);
      runPrepared.set(sql, stmt);
    }
    return stmt;
  };
  return {
    exec: (sql) => db.exec(sql),
    run: (sql, params = []) => {
      const result = runStatement(sql).run(...(params as SQLInputValue[]));
      return { changes: Number(result.changes), lastInsertRowid: Number(result.lastInsertRowid) };
    },
    all: <T extends object = SqlRow>(sql: string, params: readonly SqlValue[] = []) => statement(sql).all(...(params as SQLInputValue[])) as T[],
    get: <T extends object = SqlRow>(sql: string, params: readonly SqlValue[] = []) => statement(sql).get(...(params as SQLInputValue[])) as T | undefined,
    transaction: (fn) => runTransaction(tx, (sql) => db.exec(sql), fn),
    close: () => db.close(),
  };
}
