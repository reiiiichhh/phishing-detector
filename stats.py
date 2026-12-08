import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).parent / "stats.db"


def _connect():
    return sqlite3.connect(DB_PATH)


def init_db():
    with _connect() as db:
        db.execute(
            """CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created TEXT NOT NULL,
                level TEXT NOT NULL,
                score INTEGER NOT NULL,
                warnings TEXT NOT NULL
            )"""
        )
        db.execute(
            """CREATE TABLE IF NOT EXISTS visitors (
                id TEXT PRIMARY KEY,
                first_seen TEXT NOT NULL
            )"""
        )


def save_visitor(visitor_id):
    """Save a random anonymous ID (no name, no IP address)."""
    with _connect() as db:
        db.execute(
            "INSERT OR IGNORE INTO visitors (id, first_seen) VALUES (?, ?)",
            (visitor_id, datetime.now(timezone.utc).isoformat(timespec="seconds")),
        )


def save_scan(result):
    """Save only the result. The URL itself is NOT stored (privacy)."""
    with _connect() as db:
        db.execute(
            "INSERT INTO scans (created, level, score, warnings) VALUES (?, ?, ?, ?)",
            (
                datetime.now(timezone.utc).isoformat(timespec="seconds"),
                result["level"],
                result["score"],
                "|".join(result["warnings"]),
            ),
        )


def get_stats():
    with _connect() as db:
        rows = db.execute("SELECT created, level, warnings FROM scans").fetchall()

    with _connect() as db:
        visitors = db.execute("SELECT COUNT(*) FROM visitors").fetchone()[0]

    today = datetime.now(timezone.utc).date().isoformat()
    levels = Counter(r[1] for r in rows)
    warnings = Counter(w for r in rows for w in r[2].split("|") if w)
    days = Counter(r[0][:10] for r in rows)

    return {
        "visitors": visitors,
        "total": len(rows),
        "today": days.get(today, 0),
        "low": levels.get("low", 0),
        "medium": levels.get("medium", 0),
        "high": levels.get("high", 0),
        "top_warnings": warnings.most_common(5),
        "per_day": sorted(days.items(), reverse=True)[:7],
    }
