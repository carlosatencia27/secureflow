"""App de demostración con fallas PUESTAS A PROPÓSITO. No usar en producción."""
import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)

# Falla 1: clave inventada escrita en el código (Gitleaks debe detectarla)
PAYMENTS_API_KEY = "q8Fk3ZxV2mT7wLp4RbN6yHc1JdE5gUaW"


@app.route("/user")
def get_user():
    # Falla 2: inyección SQL por concatenar texto del usuario
    name = request.args.get("name", "")
    conn = sqlite3.connect("app.db")
    return str(conn.execute("SELECT * FROM users WHERE name = '" + name + "'").fetchall())


@app.route("/ping")
def ping():
    # Falla 3: ejecución de comandos con shell=True y entrada del usuario
    host = request.args.get("host", "127.0.0.1")
    return subprocess.check_output("ping -c 1 " + host, shell=True)


if __name__ == "__main__":
    app.run(debug=True)
