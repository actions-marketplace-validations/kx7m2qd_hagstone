# SQL assembled from a list of fragments with the values bound: low, because the fragments can't be verified.
# Proven-constant pieces and fragments formatted from a variable (py-sql-formatted-query, medium) are not this rule's.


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
    # ruleid: py-sql-joined-fragments
    return cur.execute(sql, args).fetchall()


def list_alerts(cur, status=None, severity=None):
    where, args = [], []
    for col, val in (("status", status), ("severity", severity)):
        if val:
            where.append(f"{col}=?")
            args.append(val)
    sql = "SELECT * FROM alerts" + (" WHERE " + " AND ".join(where) if where else "")
    # ruleid: py-sql-joined-fragments
    return cur.execute(sql, args).fetchall()


class AlertStore:
    COLS = ("rule_id", "title", "severity")

    def insert(self, cur, a):
        cur.execute(
            # ruleid: py-sql-joined-fragments
            f"INSERT INTO alerts ({','.join(self.COLS)}) VALUES ({','.join('?' * len(self.COLS))})",
            [a[c] for c in self.COLS],
        )


def constant_pieces(cur):
    sql = "SELECT id FROM t" + " WHERE active = 1"
    # ok: py-sql-joined-fragments
    return cur.execute(sql)


def list_sorted(cur, sort, name):
    where, args = [], []
    where.append(f"{sort}=?")
    args.append(name)
    sql = "SELECT * FROM t WHERE " + " AND ".join(where)
    # ok: py-sql-joined-fragments
    return cur.execute(sql, args)


def list_concat_fragment(cur, column, name):
    where = ["deleted=0"]
    where.append(column + "=?")
    sql = "SELECT * FROM t WHERE " + " AND ".join(where)
    # ok: py-sql-joined-fragments
    return cur.execute(sql, [name])


def by_ids_no_params(cur, where):
    sql = "SELECT * FROM t WHERE " + " OR ".join(where)
    # ok: py-sql-joined-fragments
    return cur.execute(sql)


def by_ids_comprehension(cur, ids):
    sql = "SELECT * FROM t WHERE " + " OR ".join([f"id={i}" for i in ids])
    # ok: py-sql-joined-fragments
    return cur.execute(sql, [])



class AlertStoreTwoParts:
    COLS = ("rule_id", "title")

    def insert(self, cur, a):
        cur.execute(
            # ruleid: py-sql-joined-fragments
            f"INSERT INTO alerts ({','.join(self.COLS)}, created_at) "
            f"VALUES ({','.join('?' * len(self.COLS))},?)",
            [a[c] for c in self.COLS] + [a["now"]],
        )


def events_by_ids(cur, ids):
    # ok: py-sql-joined-fragments
    return cur.execute(f"SELECT * FROM events WHERE id IN ({','.join('?' * len(ids))}) ORDER BY ts", ids)
