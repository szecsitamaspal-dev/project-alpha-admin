const fs = require('node:fs');
const path = require('node:path');
const schema = [
  "CREATE TABLE IF NOT EXISTS accounts (id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, role TEXT, status TEXT NOT NULL CHECK(status IN ('pending','active','rejected','disabled')), created_at TEXT NOT NULL, CHECK ((status IN ('pending','rejected') AND role IS NULL) OR (status IN ('active','disabled') AND role IS NOT NULL)), CHECK(role IS NULL OR role IN ('Tulajdonos','Fejlesztő','Contributor','Director','Szuperadmin','Főadmin','Admin 5','Admin 4','Admin 3','Admin 2','Admin 1')), CHECK(role IS NULL OR role <> 'Tulajdonos' OR status = 'active'))",
  "CREATE UNIQUE INDEX IF NOT EXISTS single_owner ON accounts(role) WHERE role = 'Tulajdonos'",
  "CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, expires_at BIGINT NOT NULL)",
  "CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at)",
  "CREATE TABLE IF NOT EXISTS audit (id TEXT PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, created_at TEXT NOT NULL)"
];
async function openDB() {
  let pool, sqlite;
  if (process.env.DATABASE_URL) {
    const {Pool} = require('pg');
    pool = new Pool({connectionString:process.env.DATABASE_URL,max:5,connectionTimeoutMillis:10000});
    pool.on('error', () => console.error('Adatbázis-kapcsolati hiba.'));
  } else {
    if (process.env.NODE_ENV === 'production' || process.env.RENDER) throw Error('Éles üzemben DATABASE_URL kötelező.');
    const {DatabaseSync} = require('node:sqlite');
    const dir = process.env.DATA_DIR || path.join(__dirname,'data');
    fs.mkdirSync(dir,{recursive:true});
    sqlite = new DatabaseSync(path.join(dir,'alpha-v2.sqlite'));
    sqlite.exec('PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000');
  }
  let tail = Promise.resolve();
  function tx(work) {
    // All operations use a transaction. The advisory lock also serializes across instances.
    async function run() {
      const client = pool ? await pool.connect() : null;
      const q = async (sql, args=[]) => {
        if (client) {
          let i=0;
          const result = await client.query(sql.replace(/\?/g,()=>'$'+(++i)),args);
          return result.rows;
        }
        const stmt=sqlite.prepare(sql);
        if (/^\s*(SELECT|WITH)\b/i.test(sql) || /\bRETURNING\b/i.test(sql)) return stmt.all(...args);
        stmt.run(...args); return [];
      };
      try {
        if (client) { await client.query('BEGIN'); await client.query('SELECT pg_advisory_xact_lock(92413721)'); }
        else sqlite.exec('BEGIN IMMEDIATE');
        const result = await work(q);
        if (client) await client.query('COMMIT'); else sqlite.exec('COMMIT');
        return result;
      } catch(e) {
        try { if(client) await client.query('ROLLBACK'); else sqlite.exec('ROLLBACK'); } catch {}
        throw e;
      } finally { client?.release(); }
    }
    const job=tail.then(run,run); tail=job.catch(()=>{}); return job;
  }
  await tx(async q=>{for(const sql of schema) await q(sql)});
  return {tx,close:()=>pool?pool.end():sqlite.close()};
}
module.exports={openDB};
