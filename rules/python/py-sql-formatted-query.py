import sqlite3

import pandas as pd
from sqlalchemy import text


def delete_key(curs, issuer, key_id):
    # ruleid: py-sql-formatted-query
    curs.execute("DELETE FROM keycache WHERE issuer = '{}' AND key_id = '{}'".format(issuer, key_id))


def find_links(c, data):
    statuses = "','".join(x[3] for x in data)
    # ruleid: py-sql-formatted-query
    c.execute(f"SELECT id FROM links WHERE url IN ('{statuses}')")


def tasks(db, workflow_id):
    query = """SELECT task_id FROM task
               WHERE task.run_id='%s'""" % (workflow_id)
    # ruleid: py-sql-formatted-query
    return pd.read_sql_query(query, db.engine)


def srid(connection, schema_name, name):
    # ruleid: py-sql-formatted-query
    return connection.execute(text(f"SELECT Find_SRID('{schema_name}', '{name}');")).fetchone()


async def spend(prisma_client, api_key):
    sql_query = (
        """SELECT * FROM "LiteLLM_SpendLogs" WHERE api_key = '"""
        + api_key
        + """' ORDER BY "date";"""
    )
    # ruleid: py-sql-formatted-query
    return await prisma_client.db.query_raw(query=sql_query)


def by_name(cur, name):
    sql = "SELECT * FROM users WHERE name = '" + name + "'"
    # ruleid: py-sql-formatted-query
    cur.execute(sql)


def delete_key_safe(curs, issuer, key_id):
    # ok: py-sql-formatted-query
    curs.execute("DELETE FROM keycache WHERE issuer = ? AND key_id = ?", [issuer, key_id])


def tasks_safe(db, workflow_id):
    query = "SELECT task_id FROM task WHERE task.run_id = %(run_id)s"
    # ok: py-sql-formatted-query
    return pd.read_sql_query(query, db.engine, params={"run_id": workflow_id})


def srid_safe(connection, schema_name, name):
    # ok: py-sql-formatted-query
    return connection.execute(text("SELECT Find_SRID(:schema, :name);"), {"schema": schema_name, "name": name})


def count_users(cur):
    # ok: py-sql-formatted-query
    cur.execute("SELECT count(*) FROM users WHERE active = 1")


def log_line(logger, n):
    # ok: py-sql-formatted-query
    logger.execute(f"processed {n} rows")


def find_links_safe(c, data):
    urls = [x[3] for x in data]
    placeholders = ",".join("?" * len(urls))
    # ok: py-sql-formatted-query
    c.execute(f"SELECT id FROM links WHERE url IN ({placeholders})", urls)


def find_links_inline_safe(c, urls):
    # ok: py-sql-formatted-query
    c.execute(f"SELECT id FROM links WHERE url IN ({', '.join(['%s'] * len(urls))})", urls)


def find_links_table(c, table, urls):
    placeholders = ",".join("?" for _ in urls)
    # ruleid: py-sql-formatted-query
    c.execute(f"SELECT id FROM {table} WHERE url IN ({placeholders})", urls)


def by_password(cur, password):
    sql = f"SELECT username FROM users WHERE password = ?"
    # ok: py-sql-formatted-query
    cur.execute(sql, (password,))


# ---- SQL assembled from a list of fragments (py-sql-joined-fragments reports the unverified ones as low) ----


def list_events(cur, agent_id=None, category=None, limit=200):
    where, args = [], []
    if agent_id:
        where.append("agent_id=?")
        args.append(agent_id)
    if category:
        where.append("category=?")
        args.append(category)
    sql = "SELECT * FROM events" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY id DESC LIMIT ?"
    args.append(limit)
    # ok: py-sql-formatted-query
    return cur.execute(sql, args).fetchall()


def list_alerts(cur, status=None, severity=None):
    where, args = [], []
    for col, val in (("status", status), ("severity", severity)):
        if val:
            where.append(f"{col}=?")
            args.append(val)
    sql = "SELECT * FROM alerts" + (" WHERE " + " AND ".join(where) if where else "")
    # ok: py-sql-formatted-query
    return cur.execute(sql, args).fetchall()


class AlertStore:
    COLS = ("rule_id", "title", "severity")

    def insert(self, cur, a):
        cur.execute(
            # ok: py-sql-formatted-query
            f"INSERT INTO alerts ({','.join(self.COLS)}) VALUES ({','.join('?' * len(self.COLS))})",
            [a[c] for c in self.COLS],
        )


def constant_pieces(cur):
    sql = "SELECT id FROM t" + " WHERE active = 1"
    # ok: py-sql-formatted-query
    return cur.execute(sql)


def list_sorted(cur, sort, name):
    where, args = [], []
    where.append(f"{sort}=?")
    args.append(name)
    sql = "SELECT * FROM t WHERE " + " AND ".join(where)
    # ruleid: py-sql-formatted-query
    return cur.execute(sql, args)


def list_concat_fragment(cur, column, name):
    where = ["deleted=0"]
    where.append(column + "=?")
    sql = "SELECT * FROM t WHERE " + " AND ".join(where)
    # ruleid: py-sql-formatted-query
    return cur.execute(sql, [name])


def by_ids_no_params(cur, where):
    sql = "SELECT * FROM t WHERE " + " OR ".join(where)
    # ruleid: py-sql-formatted-query
    return cur.execute(sql)


def by_ids_comprehension(cur, ids):
    sql = "SELECT * FROM t WHERE " + " OR ".join([f"id={i}" for i in ids])
    # ruleid: py-sql-formatted-query
    return cur.execute(sql, [])


class AlertStoreTwoParts:
    COLS = ("rule_id", "title")

    def insert(self, cur, a):
        cur.execute(
            # ok: py-sql-formatted-query
            f"INSERT INTO alerts ({','.join(self.COLS)}, created_at) "
            f"VALUES ({','.join('?' * len(self.COLS))},?)",
            [a[c] for c in self.COLS] + [a["now"]],
        )


def events_by_ids(cur, ids):
    # ok: py-sql-formatted-query
    return cur.execute(f"SELECT * FROM events WHERE id IN ({','.join('?' * len(ids))}) ORDER BY ts", ids)


DEFAULT_TABLE_NAME = "documents"


def delete_node(conn, node_id, table):
    # ok: py-sql-formatted-query
    conn.execute("DELETE FROM " + DEFAULT_TABLE_NAME + " WHERE id = ?", (node_id,))
    # ok: py-sql-formatted-query
    conn.execute(f"DROP TABLE IF EXISTS {DEFAULT_TABLE_NAME}")
    # ruleid: py-sql-formatted-query
    conn.execute("DELETE FROM " + table + " WHERE id = ?", (node_id,))
