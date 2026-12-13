import sqlite3

# Fake, deliberately hard-coded value for scanner tests (Stage 2).
SECRET_KEY = "argus-fixture-fake-secret-do-not-use"


def get_user(conn: sqlite3.Connection, user_id: str):
    # SQL injection: user input concatenated into the query.
    return conn.execute("SELECT * FROM users WHERE id = '" + user_id + "'").fetchone()


def is_admin(user: dict) -> bool:
    # Logic flaw: any non-empty role string grants admin.
    return bool(user.get("role"))
