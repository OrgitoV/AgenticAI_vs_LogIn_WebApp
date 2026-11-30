import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "app.db"
connection = sqlite3.connect(DB_PATH)

connection.execute("""
    CREATE TABLE IF NOT EXISTS Users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        mfa_enabled INTEGER NOT NULL DEFAULT 0,
        totp_secret TEXT,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
""")

columns = connection.execute("PRAGMA table_info(Users)").fetchall()
column_names = {column[1] for column in columns}
if 'last_totp_step' not in column_names:
    connection.execute('ALTER TABLE Users ADD COLUMN last_totp_step INTEGER')
if 'failed_login_attempts' not in column_names:
    connection.execute(
        'ALTER TABLE Users ADD COLUMN failed_login_attempts INTEGER NOT NULL DEFAULT 0'
    )
if 'locked_until' not in column_names:
    connection.execute('ALTER TABLE Users ADD COLUMN locked_until INTEGER')
if 'session_version' not in column_names:
    connection.execute(
        'ALTER TABLE Users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 1'
    )

connection.execute("""
    CREATE TABLE IF NOT EXISTS RecoveryCodes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        code_hash TEXT NOT NULL,
        used_at TEXT,
        FOREIGN KEY (user_id) REFERENCES Users(id) ON DELETE CASCADE
    )
""")

connection.execute("""
    CREATE TABLE IF NOT EXISTS PasswordResetTokens (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        expires_at INTEGER NOT NULL,
        used_at INTEGER,
        FOREIGN KEY (user_id) REFERENCES Users(id) ON DELETE CASCADE
    )
""")

connection.commit()
columns = connection.execute("PRAGMA table_info(Users)").fetchall()

print("Users columns:", [(column[0], column[1]) for column in columns])
connection.close()

print("Database Initialized.")
