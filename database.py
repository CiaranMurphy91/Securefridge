import sqlite3
from pathlib import Path
from security.auth import hash_password,ITERATIONS
BASE_DIR = Path(__file__).resolve()
DATA_DIR = BASE_DIR.parent / "data"
DB_PATH = DATA_DIR / "securefridge.db"
def get_connection():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH)
    return connection
def initialise_database():
    connection = get_connection()
    try:
        connection.execute("""CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        salt BLOB NOT NULL,
        password_hash BLOB NOT NULL,
        iterations INTEGER NOT NULL,
        created_at Text NOT NULL
            DEFAULT CURRENT_TIMESTAMP
        )
        """)
        connection.commit()
    finally:
        connection.close()
def create_user(username, password):
    username = username.strip()
    if not username or not password:
        return False
    salt, password_hash = hash_password(password)
    connection = get_connection()
    try:
        connection.execute(""" INSERT INTO users(
        username,
        salt,
        password_hash,
        iterations
        )
        values(?,?,?,?)
        """,(
            username,
            salt,
            password_hash,
            ITERATIONS
        ))
        connection.commit()
        return True
    except sqlite3.IntegrityError:
        connection.rollback()
        return False
    finally:
        connection.close()

