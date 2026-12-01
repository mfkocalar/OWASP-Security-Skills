"""Fulfilment service for the customer portal.

Lists a customer's shipments, shows a single shipment with its parcels,
searches shipments by status, lets support staff cancel a shipment with its
refund, and signs customers in.
"""
import os
from datetime import datetime, timedelta, timezone

import bcrypt
import psycopg2
from flask import Flask, abort, jsonify, request, session

app = Flask(__name__)
app.secret_key = os.environ["PORTAL_SESSION_KEY"]

DSN = os.environ.get("FULFILMENT_DSN", "dbname=fulfilment")
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15
STAFF_ROLES = ("support", "admin")

SORT_COLUMNS = {
    "created": "created_at",
    "status": "status",
    "weight": "weight_grams",
}


def get_db():
    return psycopg2.connect(DSN)


def current_user():
    user_id = session.get("user_id")
    if user_id is None:
        abort(401)
    return user_id


def password_matches(stored_hash, password):
    return bcrypt.checkpw(password.encode(), stored_hash.encode())


def load_parcels(cur, shipment_id):
    cur.execute("SELECT tracking_code, weight_grams FROM parcels WHERE shipment_id = %s" + " ORDER BY parcel_no", (shipment_id,))
    return [{"tracking_code": code, "weight_grams": grams} for code, grams in cur.fetchall()]


@app.route("/shipments")
def list_shipments():
    user_id = current_user()
    sort = request.args.get("sort", "created")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, status, weight_grams FROM shipments WHERE customer_id = %s ORDER BY " + SORT_COLUMNS.get(sort, "created_at"), (user_id,))
    rows = cur.fetchall()
    conn.close()
    return jsonify([{"id": r[0], "status": r[1], "weight_grams": r[2]} for r in rows])


@app.route("/shipments/bulk")
def bulk_shipments():
    user_id = current_user()
    ids = [int(value) for value in request.args.getlist("id")]
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, status, weight_grams FROM shipments WHERE id = ANY(%s) AND customer_id = %s", (ids, user_id))
    rows = cur.fetchall()
    conn.close()
    return jsonify([{"id": r[0], "status": r[1], "weight_grams": r[2]} for r in rows])


@app.route("/shipments/<int:shipment_id>")
def get_shipment(shipment_id):
    user_id = current_user()
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, status, weight_grams FROM shipments WHERE id = %s AND customer_id = %s", (shipment_id, user_id))
    shipment = cur.fetchone()
    if shipment is None:
        conn.close()
        abort(404)
    parcels = load_parcels(cur, shipment_id)
    conn.close()
    return jsonify({"id": shipment[0], "status": shipment[1], "parcels": parcels})


@app.route("/shipments/search")
def search_shipments():
    user_id = current_user()
    status = request.args.get("status", "open")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, status, weight_grams FROM shipments WHERE customer_id = %s AND status = %s", (user_id, status))
    rows = cur.fetchall()
    conn.close()
    return jsonify([{"id": r[0], "status": r[1], "weight_grams": r[2]} for r in rows])


@app.route("/shipments/<int:shipment_id>/cancel", methods=["POST"])
def cancel_shipment(shipment_id):
    user_id = current_user()
    if session.get("role") not in STAFF_ROLES:
        abort(403)
    amount = int(request.form["amount_cents"])
    conn = get_db()
    cur = conn.cursor()
    cur.execute("UPDATE shipments SET status = 'cancelled', refunded_cents = %s WHERE id = %s", (amount, shipment_id))
    cur.execute("INSERT INTO refunds (shipment_id, amount_cents, issued_by) VALUES (%s, %s, %s)", (shipment_id, amount, user_id))
    conn.commit()
    conn.close()
    return jsonify({"status": "cancelled", "amount_cents": amount})


@app.route("/login", methods=["POST"])
def login():
    email = request.form["email"]
    password = request.form["password"]
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, password_hash, failed_attempts, locked_until FROM accounts WHERE email = %s", (email,))
    row = cur.fetchone()
    if row is None:
        conn.close()
        return jsonify({"error": "invalid credentials"}), 401
    account_id, password_hash, failed_attempts, locked_until = row
    if locked_until is not None and locked_until > datetime.now(timezone.utc):
        conn.close()
        return jsonify({"error": "account locked"}), 429
    if not password_matches(password_hash, password):
        failed_attempts += 1
        lock = None
        if failed_attempts >= MAX_FAILED_ATTEMPTS:
            lock = datetime.now(timezone.utc) + timedelta(minutes=LOCKOUT_MINUTES)
        cur.execute("UPDATE accounts SET failed_attempts = %s, locked_until = %s WHERE id = %s", (failed_attempts, lock, account_id))
        conn.commit()
        conn.close()
        return jsonify({"error": "invalid credentials"}), 401
    cur.execute("UPDATE accounts SET failed_attempts = 0, locked_until = NULL WHERE id = %s", (account_id,))
    conn.commit()
    conn.close()
    session["user_id"] = account_id
    return jsonify({"status": "signed in"})
