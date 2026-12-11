// Data access in its own module: the request data arrives as plain parameters.
const db = require('./pool');

async function findOrders(customer, status) {
  // expect: js-sql-injection
  return db.query(`SELECT * FROM orders WHERE customer = '${customer}' AND status = $1`, [status]);
}

async function findOrder(id) {
  // ok: bound parameter
  return db.query('SELECT * FROM orders WHERE id = $1', [id]);
}

async function archiveDir(name) {
  const { exec } = require('child_process');
  // expect: js-command-injection
  exec(`tar czf /backups/${name}.tgz /data/${name}`);
}

module.exports = { findOrders, findOrder, archiveDir };
