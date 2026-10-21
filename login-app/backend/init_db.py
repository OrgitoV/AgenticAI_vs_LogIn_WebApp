import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "app.db"
connection = sqlite3.connect(DB_PATH)

# # Reset database (uncomment the following lines if you want to reset the database)
connection.execute("""
    DROP TABLE IF EXISTS Users
""")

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


connection.commit()
columns = connection.execute("PRAGMA table_info(Users)").fetchall()

print("Users columns:", [(column[0], column[1]) for column in columns])
connection.close()

print("Database Initialized.")
