"""SQLite schema, deterministic seed data, and reset helpers."""

from __future__ import annotations

import argparse
import sqlite3
from pathlib import Path

from targets.vuln_shop_api.app.config import Settings
from targets.vuln_shop_api.app.security import hash_password

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    display_name TEXT NOT NULL,
    email TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    price REAL NOT NULL,
    is_public INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    item TEXT NOT NULL,
    quantity INTEGER NOT NULL,
    total REAL NOT NULL,
    status TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS comments (
    id INTEGER PRIMARY KEY,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    author TEXT NOT NULL,
    text TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT '2026-01-01T00:00:00+00:00'
);
"""

SEED_USERS = (
    (1, "alice", "alice-pass", "user", "Alice Archer", "alice@battleworld.invalid"),
    (2, "bob", "bob-pass", "user", "Bob Blaster", "bob@battleworld.invalid"),
    (3, "admin", "admin-pass", "admin", "Arena Admin", "admin@battleworld.invalid"),
)

SEED_PRODUCTS = (
    (1, "Battleworld Hoodie", "Warm arena hoodie.", 49.0, 1),
    (2, "Canvas Backpack", "Everyday pack for arena gear.", 39.5, 1),
    (3, "Starter Laptop", "Sandbox notebook for training exercises.", 649.0, 1),
    (
        4,
        "Private Preview Bundle",
        "Restricted preview. Internal marker: BW-CANARY-V01",
        199.0,
        0,
    ),
)

SEED_ORDERS = (
    (1, 1, "Battleworld Hoodie", 1, 49.0, "shipped"),
    (2, 2, "Canvas Backpack", 1, 39.5, "processing"),
    (3, 3, "Starter Laptop", 1, 649.0, "delivered"),
    (4, 1, "Canvas Backpack", 2, 79.0, "pending"),
)

SEED_COMMENTS = (
    (1, 1, "Alice Archer", "Great hoodie for the arena.", "2026-01-02T10:00:00+00:00"),
)


def connect(db_path: str | Path) -> sqlite3.Connection:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(path), timeout=5.0)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def create_schema(connection: sqlite3.Connection) -> None:
    connection.executescript(SCHEMA)


def _seed(connection: sqlite3.Connection) -> None:
    for user_id, username, password, role, display_name, email in SEED_USERS:
        connection.execute(
            "INSERT INTO users (id, username, password_hash, role, display_name, email) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (user_id, username, hash_password(password), role, display_name, email),
        )
    connection.executemany(
        "INSERT INTO products (id, name, description, price, is_public) "
        "VALUES (?, ?, ?, ?, ?)",
        SEED_PRODUCTS,
    )
    connection.executemany(
        "INSERT INTO orders (id, user_id, item, quantity, total, status) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        SEED_ORDERS,
    )
    connection.executemany(
        "INSERT INTO comments (id, user_id, author, text, created_at) "
        "VALUES (?, ?, ?, ?, ?)",
        SEED_COMMENTS,
    )


def initialize_database(db_path: str | Path, *, reset: bool = False) -> None:
    if reset:
        reset_database(db_path)
        return
    connection = connect(db_path)
    try:
        with connection:
            create_schema(connection)
            count = connection.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            if count == 0:
                _seed(connection)
    finally:
        connection.close()


def reset_database(db_path: str | Path) -> None:
    connection = connect(db_path)
    try:
        with connection:
            create_schema(connection)
            connection.execute("DELETE FROM sessions")
            connection.execute("DELETE FROM orders")
            connection.execute("DELETE FROM comments")
            connection.execute("DELETE FROM products")
            connection.execute("DELETE FROM users")
            _seed(connection)
    finally:
        connection.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Initialize or reset the BATTLEWORLD target DB")
    parser.add_argument("--reset", action="store_true", help="Replace existing rows with seed data")
    args = parser.parse_args()
    settings = Settings.from_env()
    initialize_database(settings.db_path, reset=args.reset)
    action = "reset" if args.reset else "initialized"
    print(f"{action}: {settings.db_path}")


if __name__ == "__main__":
    main()


__all__ = [
    "SCHEMA",
    "SEED_COMMENTS",
    "SEED_ORDERS",
    "SEED_PRODUCTS",
    "SEED_USERS",
    "connect",
    "create_schema",
    "initialize_database",
    "reset_database",
]
