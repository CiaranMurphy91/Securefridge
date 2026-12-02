#Manages the SWLite database for user accounts, authentication,
#security audit logs and previously exected commands.
import sqlite3
from pathlib import Path
from security.auth import hash_password,verify_password,ITERATIONS
BASE_DIR = Path(__file__).resolve()
DATA_DIR = BASE_DIR.parent / "data"
DB_PATH = DATA_DIR / "securefridge.db"
#Opens and returns a connection to the SWLite database.
def get_connection():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH)
    return connection
#Creates the user and security tables if they do not already exist.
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
        initialise_audit_tables(connection)
        connection.commit()
    finally:
        connection.close()
#Creates a mew iser accpimt amd securely stores the salted password hash.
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
#Checks the supplied login crendentials against the stored user credentials.
def authenticate_user(username,password):
    username = username.strip()
    if not username or not password:
        return False
    connection = get_connection()
    try:
        cursor = connection.execute("""
        SELECT salt, password_hash, iterations
        FROM users
        WHERE username = ?
        """,(username,))
        user = cursor.fetchone()
    finally:
        connection.close()
    if user is None:
        return False
    salt, stored_hash, iterations =user
    return verify_password(
        password,
        salt,
        stored_hash,
        iterations
    )

#Creates the audit and executed command tables for logging and replay presentation.
def initialise_audit_tables(connection):
    """Create persistent security audit and replay tables."""

    connection.execute("""
        CREATE TABLE IF NOT EXISTS audit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL DEFAULT (
                strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
            ),
            event_type TEXT NOT NULL,
            username TEXT,
            outcome TEXT NOT NULL CHECK (
                outcome IN ('SUCCESS', 'FAILURE')
            ),
            details TEXT NOT NULL,
            command_id TEXT
        )
    """)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS executed_commands (
            command_id TEXT PRIMARY KEY NOT NULL,
            controller_id TEXT NOT NULL,
            engineer TEXT NOT NULL,
            temperature REAL NOT NULL CHECK (
                temperature BETWEEN 0 AND 5
            ),
            executed_at TEXT NOT NULL DEFAULT (
                strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
            )
        )
    """)

    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_audit_timestamp
        ON audit_events(timestamp)
    """)

#Records a security event in the database using SQL
def record_audit_event(
    event_type,
    username,
    outcome,
    details,
    command_id=None
):
    """Store a security event using parameterised SQL."""

    connection = get_connection()

    try:
        connection.execute("""
            INSERT INTO audit_events (
                event_type,
                username,
                outcome,
                details,
                command_id
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            event_type,
            username,
            outcome,
            details,
            command_id
        ))

        connection.commit()

    finally:
        connection.close()

# Retrieves the most recent security audit events from the database.
def get_audit_events(limit=100):
    """Return the most recent security events."""

    if type(limit) is not int or not 1 <= limit <= 1000:
        raise ValueError("Audit limit must be between 1 and 1000")

    connection = get_connection()

    try:
        connection.row_factory = sqlite3.Row

        cursor = connection.execute("""
            SELECT
                id,
                timestamp,
                event_type,
                username,
                outcome,
                details,
                command_id
            FROM audit_events
            ORDER BY id DESC
            LIMIT ?
        """, (limit,))

        return [dict(row) for row in cursor.fetchall()]

    finally:
        connection.close()

# Retrieves previously executed command IDs to prevent replay attacks.
def get_executed_command_ids():
    """Load persistent replay history."""

    connection = get_connection()

    try:
        rows = connection.execute("""
            SELECT command_id FROM executed_commands
        """).fetchall()

        return {row[0] for row in rows}

    finally:
        connection.close()

#Records a  comand and its audit event in a single database trasction
def record_executed_command(command):
    """Atomically record command execution and its audit event."""

    connection = get_connection()

    try:
        with connection:
            cursor = connection.execute("""
                INSERT INTO executed_commands (
                    command_id,
                    controller_id,
                    engineer,
                    temperature
                )
                VALUES (?, ?, ?, ?)
                ON CONFLICT(command_id) DO NOTHING
            """, (
                command["command_id"],
                command["controller_id"],
                command["engineer"],
                command["temperature"]
            ))

            if cursor.rowcount != 1:
                return False

            connection.execute("""
                INSERT INTO audit_events (
                    event_type,
                    username,
                    outcome,
                    details,
                    command_id
                )
                VALUES (?, ?, ?, ?, ?)
            """, (
                "COMMAND_EXECUTION",
                command["engineer"],
                "SUCCESS",
                "Command accepted for simulated execution",
                command["command_id"]
            ))

        return True

    finally:
        connection.close()
