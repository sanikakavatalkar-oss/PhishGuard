
import sqlite3
import json
from datetime import datetime, timezone

DATABASE = "phishguard.db"


def get_connection():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    connection = get_connection()

    connection.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            hostname TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            findings TEXT NOT NULL,
            scanned_at TEXT NOT NULL
        )
    """)

    connection.commit()
    connection.close()


def save_scan(result):
    connection = get_connection()

    connection.execute("""
        INSERT INTO scans
        (url, hostname, risk_score, risk_level, findings, scanned_at)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        result["url"],
        result["hostname"],
        result["risk_score"],
        result["risk_level"],
        json.dumps(result["findings"]),
        datetime.now(timezone.utc).isoformat()
    ))

    connection.commit()
    connection.close()


def get_scan_history(limit=50):
    connection = get_connection()

    rows = connection.execute("""
        SELECT * FROM scans
        ORDER BY id DESC
        LIMIT ?
    """, (limit,)).fetchall()

    connection.close()

    history = []

    for row in rows:
        item = dict(row)
        item["findings"] = json.loads(item["findings"])
        history.append(item)

    return history


def get_statistics():
    connection = get_connection()

    total = connection.execute(
        "SELECT COUNT(*) FROM scans"
    ).fetchone()[0]

    high = connection.execute(
        "SELECT COUNT(*) FROM scans WHERE risk_level = 'High'"
    ).fetchone()[0]

    medium = connection.execute(
        "SELECT COUNT(*) FROM scans WHERE risk_level = 'Medium'"
    ).fetchone()[0]

    low = connection.execute(
        "SELECT COUNT(*) FROM scans WHERE risk_level = 'Low'"
    ).fetchone()[0]

    connection.close()

    return {
        "total_scans": total,
        "high_risk": high,
        "medium_risk": medium,
        "low_risk": low
    }
