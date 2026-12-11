import sqlite3

from flask import Flask, request
from sqlalchemy import text

app = Flask(__name__)
db = sqlite3.connect("app.db")


@app.route("/user")
def user():
    name = request.args.get("name")
    cur = db.cursor()
    # ruleid: py-sql-injection
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    return str(cur.fetchall())


@app.route("/order")
def order():
    cur = db.cursor()
    # ruleid: py-sql-injection
    cur.execute("SELECT * FROM orders WHERE id = %s" % request.args["id"])
    return str(cur.fetchall())


@app.route("/report")
def report(session=None):
    col = request.args.get("sort")
    # ruleid: py-sql-injection
    return str(session.execute(text("SELECT * FROM sales ORDER BY " + col)).all())


@app.route("/safe")
def safe():
    cur = db.cursor()
    # ok: py-sql-injection
    cur.execute("SELECT * FROM users WHERE name = ?", (request.args.get("name"),))
    return str(cur.fetchall())


@app.route("/safe-int")
def safe_int():
    oid = int(request.args["id"])
    cur = db.cursor()
    # ok: py-sql-injection
    cur.execute(f"SELECT * FROM orders WHERE id = {oid}")
    return str(cur.fetchall())


async def aiohttp_students(request):
    data = await request.post()
    async with request.app["db"].acquire() as conn:
        async with conn.cursor() as cur:
            # ruleid: py-sql-injection
            await cur.execute("INSERT INTO students (name) VALUES ('%s')" % data["name"])


async def aiohttp_student(request):
    student_id = int(request.match_info["id"])
    async with request.app["db"].acquire() as conn:
        async with conn.cursor() as cur:
            # ok: py-sql-injection
            await cur.execute("SELECT * FROM students WHERE id = %s" % student_id)


class Report:
    async def build(self, query):
        # ok: py-sql-injection
        await self.cur.execute("SELECT %s" % self.query)


def delete_cache_keys(request):
    keys = request.GET.getlist("keys")
    stmt = CacheKey.__table__.delete().where(CacheKey.cache_key.in_(keys))
    # ok: py-sql-injection
    db.session.execute(stmt)
    # ruleid: py-sql-injection
    db.session.execute(sqlalchemy.text("DELETE FROM cache_keys WHERE key = '%s'" % keys[0]))
