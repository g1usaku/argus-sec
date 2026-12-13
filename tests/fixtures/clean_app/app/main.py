import os
import sqlite3


def get_user(conn: sqlite3.Connection, user_id: int) -> tuple | None:
    # Parameterised query: no injection.
    cur = conn.execute("SELECT id, name FROM users WHERE id = ?", (user_id,))
    return cur.fetchone()


def get_secret_key() -> str:
    # Secrets come from the environment, never from source code.
    return os.environ["APP_SECRET_KEY"]
