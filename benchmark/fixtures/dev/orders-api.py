"""Orders service for the customer portal.

Lists a customer's orders, shows a single order with its line items, searches
orders by status, lets support staff issue refunds and signs customers in.
"""
import hashlib
import os

import psycopg2
from flask import Flask, abort, jsonify, request, session

app = Flask(__name__)
app.secret_key = os.environ["PORTAL_SESSION_KEY"]

DSN = os.environ.get("ORDERS_DSN", "dbname=orders")

SORT_COLUMNS = {
    "created": "created_at",
    "status": "status",
    "total": "total_cents",
}


def get_db():
    return psycopg2.connect(DSN)


def current_user():
    user_id = session.get("user_id")
    if user_id is None:
        abort(401)
    return user_id


def password_matches(stored_digest, password):
    candidate = hashlib.sha1(password.encode()).hexdigest()
    return candidate == stored_digest


def load_items(cur, order_id):
    cur.execute("SELECT sku, quantity, price_cents FROM order_items WHERE order_id = %s" + " ORDER BY line_no", (order_id,))
    return [
        {"sku": sku, "quantity": quantity, "price_cents": price}
        for sku, quantity, price in cur.fetchall()
    ]


@app.route("/orders")
def list_orders():
    user_id = current_user()
    sort = request.args.get("sort", "created")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, status, total_cents FROM orders WHERE customer_id = %s ORDER BY " + SORT_COLUMNS.get(sort, "created_at"), (user_id,))
    rows = cur.fetchall()
    conn.close()
    return jsonify([{"id": r[0], "status": r[1], "total_cents": r[2]} for r in rows])


@app.route("/orders/bulk")
def bulk_orders():
    user_id = current_user()
    id_list = ",".join(request.args.getlist("id"))
    conn = get_db()
    cur = conn.cursor()
    cur.execute(f"SELECT id, status, total_cents FROM orders WHERE id IN ({id_list}) AND customer_id = %s", (user_id,))
    rows = cur.fetchall()
    conn.close()
    return jsonify([{"id": r[0], "status": r[1], "total_cents": r[2]} for r in rows])


@app.route("/orders/<int:order_id>")
def get_order(order_id):
    current_user()
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, customer_id, status, total_cents FROM orders WHERE id = %s", (order_id,))
    order = cur.fetchone()
    if order is None:
        conn.close()
        abort(404)
    items = load_items(cur, order_id)
    conn.close()
    return jsonify({"id": order[0], "status": order[2], "total_cents": order[3], "items": items})


@app.route("/orders/search")
def search_orders():
    user_id = current_user()
    status = request.args.get("status", "open")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, status, total_cents FROM orders WHERE customer_id = %s AND status = %s", (user_id, status))
    rows = cur.fetchall()
    conn.close()
    return jsonify([{"id": r[0], "status": r[1], "total_cents": r[2]} for r in rows])


@app.route("/orders/<int:order_id>/refund", methods=["POST"])
def refund_order(order_id):
    user_id = current_user()
    amount = int(request.form["amount_cents"])
    conn = get_db()
    cur = conn.cursor()
    cur.execute("UPDATE orders SET refunded_cents = refunded_cents + %s WHERE id = %s", (amount, order_id))
    cur.execute("INSERT INTO refunds (order_id, amount_cents, issued_by) VALUES (%s, %s, %s)", (order_id, amount, user_id))
    conn.commit()
    conn.close()
    return jsonify({"status": "refunded", "amount_cents": amount})


@app.route("/login", methods=["POST"])
def login():
    email = request.form["email"]
    password = request.form["password"]
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, password_digest FROM customers WHERE email = %s", (email,))
    row = cur.fetchone()
    conn.close()
    if row is None or not password_matches(row[1], password):
        return jsonify({"error": "invalid credentials"}), 401
    session["user_id"] = row[0]
    return jsonify({"status": "signed in"})
