const express = require('express');
const { pool } = require('./db');
const { prisma } = require('./prisma');
const app = express();

app.get('/users', async (req, res) => {
  // ruleid: js-sql-injection
  const rows = await pool.query("SELECT * FROM users WHERE name = '" + req.query.name + "'");
  res.json(rows);
});

app.get('/orders/:id', async (req, res) => {
  const sql = `SELECT * FROM orders WHERE id = ${req.params.id}`;
  // ruleid: js-sql-injection
  res.json(await pool.query(sql));
});

app.post('/search', async (req, res) => {
  const { term } = req.body;
  // ruleid: js-sql-injection
  res.json(await prisma.$queryRawUnsafe(`SELECT * FROM posts WHERE title LIKE '%${term}%'`));
});

app.get('/safe', async (req, res) => {
  // ok: js-sql-injection
  const rows = await pool.query('SELECT * FROM users WHERE name = $1', [req.query.name]);
  res.json(rows);
});

app.get('/safe-int/:id', async (req, res) => {
  const id = Number(req.params.id);
  // ok: js-sql-injection
  res.json(await pool.query(`SELECT * FROM orders WHERE id = ${id}`));
});

app.get('/safe-prisma', async (req, res) => {
  // ok: js-sql-injection
  res.json(await prisma.$queryRaw`SELECT * FROM posts WHERE id = ${req.query.id}`);
});

const ALLOWED_DEFAULT_FUNCTIONS = ['gen_random_uuid()', 'uuid_generate_v4()'];

app.post('/columns', async (req, res) => {
  const def = req.body.default;
  if (ALLOWED_DEFAULT_FUNCTIONS.includes(def)) {
    // ok: js-sql-injection
    await knex.raw(def);
  }
  // A boolean that holds the allowlist check, read in an else-if chain (Directus fields.ts).
  const isString = typeof def === 'string';
  const isAllowedFunction = isString && ALLOWED_DEFAULT_FUNCTIONS.includes(def);
  if (def === 'now()') {
    await knex.fn.now();
  } else if (isAllowedFunction) {
    // ok: js-sql-injection
    await knex.raw(def);
  } else {
    // The value as a parameter, not as SQL.
    await knex('columns').insert({ def });
  }
  if (!ALLOWED_DEFAULT_FUNCTIONS.includes(def)) {
    // ruleid: js-sql-injection
    await knex.raw(def);
  }
  res.sendStatus(204);
});

// Strapi: db.query(uid) picks a model and returns a query builder.
app.get('/relations/:model', async (req, res) => {
  const { model } = req.params;
  // ok: js-sql-injection
  const entity = await strapi.db.query(model).findOne({ select: ['documentId'] });
  // ruleid: js-sql-injection
  pool.query(req.params.model).then((r) => res.json(r.rows));
  res.json(entity);
});

// An HTTP interceptor's execute() sends a request; it is not a database (Hoppscotch testRunner.ts).
app.post('/gql', async (req, res) => {
  const kernelRequest = { url: req.body.url, headers: req.headers };
  // ok: js-sql-injection
  const { response } = kernelInterceptorService.execute(kernelRequest);
  // ruleid: js-sql-injection
  await connection.execute(req.body.sql);
  res.json(await response);
});

// Two parameters don't make a request handler: here `entityManager.query` is the database (ToolJet migration).
class BackfillRunpy {
  async attach(entityManager, version) {
    const rows = await entityManager.query('select id from data_queries where app_version_id = $1', [version.id]);
    // ok: js-sql-injection
    await entityManager.query(`update data_queries set kind = 'runpy' where id in (${rows.map(({ id }) => `'${id}'`).join()})`);
  }
}
