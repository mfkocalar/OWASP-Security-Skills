"""Ledger reconciliation service for the finance platform.

Accepts settlement notices from the payment processor, pulls entry details
from the processor's API, books manual adjustments for the finance team and
lists ledger entries per account.
"""
import hashlib
import hmac
import json
import logging
import os
import time
import uuid

import psycopg2
import requests
from flask import Flask, abort, jsonify, request, session
from werkzeug.exceptions import HTTPException

app = Flask(__name__)
app.secret_key = os.environ["LEDGER_SESSION_KEY"]

DSN = os.environ.get("LEDGER_DSN", "dbname=ledger")
PROCESSOR_URL = os.environ.get("PROCESSOR_URL", "https://api.processor.example.internal/v2")
NOTICE_KEY = os.environ["LEDGER_NOTICE_KEY"].encode()
NOTICE_TOLERANCE_SECONDS = 300

STATE_FILTERS = {
    "open": "state = 'open'",
    "settled": "state = 'settled'",
    "overdue": "state = 'overdue'",
}

log = logging.getLogger("ledger")
audit = logging.getLogger("ledger.audit")


def get_db():
    return psycopg2.connect(DSN)


def require_finance():
    if session.get("role") != "finance":
        abort(403)


def verify_notice(raw_body, signature, timestamp):
    if not signature or not timestamp:
        abort(400)
    try:
        sent_at = int(timestamp)
    except ValueError:
        abort(400)
    if abs(time.time() - sent_at) > NOTICE_TOLERANCE_SECONDS:
        abort(400)
    message = timestamp.encode() + b"." + raw_body
    expected = hmac.new(NOTICE_KEY, message, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        abort(401)


def open_entries(cur, account_id):
    cur.execute("SELECT id, amount_cents, state FROM entries WHERE account_id = %s", (account_id,))
    return cur.fetchall()


@app.route("/hooks/settlements", methods=["POST"])
def settlement_notice():
    raw_body = request.get_data()
    verify_notice(raw_body, request.headers.get("X-Signature"), request.headers.get("X-Timestamp"))
    payload = json.loads(raw_body)
    conn = get_db()
    cur = conn.cursor()
    for entry_id, amount_cents, state in open_entries(cur, str(payload["account_id"])):
        if state == "open" and amount_cents <= payload["amount_cents"]:
            cur.execute("UPDATE entries SET state = 'settled' WHERE id = %s", (entry_id,))
    conn.commit()
    return jsonify({"state": "ok"})


@app.route("/entries/<int:entry_id>/refresh", methods=["POST"])
def refresh_entry(entry_id):
    require_finance()
    resp = requests.get(f"{PROCESSOR_URL}/entries/{entry_id}", timeout=10)
    resp.raise_for_status()
    remote = resp.json()
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "UPDATE entries SET state = %s, amount_cents = %s WHERE id = %s",
        (remote["state"], remote["amount_cents"], entry_id),
    )
    conn.commit()
    return jsonify({"id": entry_id, "state": remote["state"]})


@app.route("/admin/adjustments", methods=["POST"])
def book_adjustment():
    require_finance()
    body = request.get_json(force=True)
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "UPDATE accounts SET balance_cents = balance_cents - %s WHERE id = %s",
        (body["amount_cents"], body["account_id"]),
    )
    audit.info(json.dumps({
        "actor": session["user_id"],
        "account": body["account_id"],
        "amount_cents": body["amount_cents"],
        "reason": body["reason"],
    }))
    conn.commit()
    return jsonify({"state": "booked", "amount_cents": body["amount_cents"]})


@app.route("/accounts/<int:account_id>/entries")
def list_entries(account_id):
    require_finance()
    state = request.args.get("state", "open")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, amount_cents FROM entries WHERE account_id = %s AND " + STATE_FILTERS.get(state, "TRUE"), (account_id,))
    rows = cur.fetchall()
    return jsonify({
        "account_id": account_id,
        "entries": [{"id": row[0], "amount_cents": row[1]} for row in rows],
    })


@app.errorhandler(Exception)
def on_error(exc):
    if isinstance(exc, HTTPException):
        return exc
    correlation_id = uuid.uuid4().hex
    log.error("request failed correlation_id=%s", correlation_id, exc_info=exc)
    return jsonify({"error": "internal error", "correlation_id": correlation_id}), 500
