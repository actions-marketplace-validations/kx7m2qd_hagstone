
// Constants, placeholder lists and a builder's compiled SQL (Ghost migrations, Strapi relations).
const INDEX_NAME = 'posts_published_at_index';
async function addIndex(knex) {
  // ok: js-sql-formatted-query
  await knex.raw(`show index from posts where Key_name = '${INDEX_NAME}'`);
}
async function reorder(db, select, ids) {
  const placeholders = ids.map(() => '?').join(', ');
  // ok: js-sql-formatted-query
  await db.raw(`UPDATE ?? as a, ( ${select.sql} ) AS b SET ?? = b.src_order WHERE b.id IN (${placeholders})`, [...select.bindings, ...ids]);
  // ok: js-sql-formatted-query
  await db.raw(`DELETE FROM ?? WHERE ?? IN (${ids.map(() => '?').join(', ')})`, ids);
}
async function byName(db, name) {
  // ruleid: js-sql-formatted-query
  await db.raw(`DELETE FROM sessions WHERE name = '${name}'`);
}
async function escapedIdentifiers(db, driver, table, columns, escapeTableName, escape) {
  // ok: js-sql-formatted-query
  await db.query(`DELETE FROM ${escapeTableName(table)}`);
  // ok: js-sql-formatted-query
  await db.query(`SELECT id FROM ${driver.escape(table)} LIMIT 1`);
  // ok: js-sql-formatted-query
  await db.query(`SELECT ${columns.map(escape).join(', ')} FROM ${escape(table)}`);
}
async function escapedPlusRaw(db, escape, table, where) {
  // ruleid: js-sql-formatted-query
  await db.query(`SELECT * FROM ${escape(table)} WHERE ${where}`);
}
async function escapeNamedButCallsOut(db, escape, req) {
  // ruleid: js-sql-formatted-query
  await db.query(`SELECT * FROM t WHERE a = ${escape(req.query.a) + req.query.b}`);
}

async function extend(manager, key, expire) {
  // ok: js-sql-formatted-query
  await manager.execute(`UPDATE locking SET expiration = NOW() + INTERVAL '${+expire} SECONDS' WHERE id = ?`, [key]);
}
