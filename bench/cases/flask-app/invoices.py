import sqlite3

from flask import Blueprint, jsonify, request

from .repo.invoices import InvoiceRepo, export_pdf

bp = Blueprint("invoices", __name__)


@bp.get("/invoices")
def invoices():
    conn = sqlite3.connect("app.db")
    return jsonify(InvoiceRepo.by_customer(conn, request.args.get("customer")))


@bp.get("/invoices/<int:invoice_id>")
def invoice(invoice_id):
    conn = sqlite3.connect("app.db")
    return jsonify(InvoiceRepo.by_id(conn, request.args.get("id")))


@bp.post("/invoices/export")
def export():
    export_pdf(request.form["name"])
    return "", 202


@bp.get("/invoices/internal")
def internal():
    conn = sqlite3.connect("app.db")
    # A fixed value: the summarised sink is reached with no request data.
    return jsonify(InvoiceRepo.by_customer(conn, "internal"))
