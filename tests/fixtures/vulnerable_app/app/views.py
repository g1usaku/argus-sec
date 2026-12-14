import sqlite3

# Synthetic, randomly generated value for scanner tests. Not a real credential.
SECRET_KEY = "u8jzPde0IgxLd6GncfBAepfJBd0Kh8oOOL8dKLzd"


def get_user(conn: sqlite3.Connection, user_id: str):
    # SQL injection: user input concatenated into the query.
    return conn.execute("SELECT * FROM users WHERE id = '" + user_id + "'").fetchone()


def is_admin(user: dict) -> bool:
    # Logic flaw: any non-empty role string grants admin.
    return bool(user.get("role"))
