import sqlite3

connection = sqlite3.connect("app.db")

connection.execute("""
    CREATE TABLE IF NOT EXISTS Users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        mfa_enabled INTEGER NOT NULL DEFAULT 0,
        totp_secret TEXT,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
""")

# Reset database (uncomment the following lines if you want to reset the database)
# connection.execute("""
#     DELETE FROM Users
# """)

connection.commit()
tables = connection.execute("""
    SELECT name
    FROM sqlite_master
    WHERE type = 'table'
""").fetchall()

print(tables)
connection.close()

print("Database Initialized.")
