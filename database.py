import sqlite3
from pathlib import Path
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

