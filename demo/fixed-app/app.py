"""Versión corregida de la app de demostración."""
import ipaddress
import os
import sqlite3
import subprocess

from flask import Flask, abort, request

app = Flask(__name__)

# Corrección 1: la clave viene del entorno, nunca del código
PAYMENTS_API_KEY = os.environ.get("PAYMENTS_API_KEY", "")


@app.route("/user")
def get_user():
    # Corrección 2: consulta parametrizada
    name = request.args.get("name", "")
    conn = sqlite3.connect("app.db")
    return str(conn.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchall())


@app.route("/ping")
def ping():
    # Corrección 3: se valida que sea una IP y no se usa shell
    try:
        host = str(ipaddress.ip_address(request.args.get("host", "127.0.0.1")))
    except ValueError:
        abort(400)
    return subprocess.run(["ping", "-c", "1", host], capture_output=True, check=False, timeout=5).stdout


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
