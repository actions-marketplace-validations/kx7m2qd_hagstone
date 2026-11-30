"""Data access in its own module: request data arrives as plain parameters."""
import sqlite3
import subprocess


class InvoiceRepo:
    @staticmethod
    def by_customer(conn: sqlite3.Connection, customer):
        # expect: py-sql-injection
        return conn.execute(f"SELECT * FROM invoices WHERE customer = '{customer}'").fetchall()

    @staticmethod
    def by_id(conn: sqlite3.Connection, invoice_id):
        # ok: bound parameter
        return conn.execute("SELECT * FROM invoices WHERE id = ?", (invoice_id,)).fetchall()


def export_pdf(name):
    # expect: py-command-injection
    subprocess.run(f"wkhtmltopdf /invoices/{name}.html /out/{name}.pdf", shell=True)
