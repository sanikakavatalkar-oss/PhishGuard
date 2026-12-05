
import sqlite3
import json
from pathlib import Path
from contextlib import closing
from datetime import datetime, timezone

# Store database in the project directory
DATABASE = Path(__file__).resolve().parent / "phishguard.db"


def get_connection():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():

    with closing(get_connection()) as connection:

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

        # Index for faster risk-level queries
        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_scans_risk_level
            ON scans(risk_level)
        """)

        connection.commit()


def save_scan(result):

    with closing(get_connection()) as connection:

        try:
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

        except Exception:
            connection.rollback()
            raise


def get_scan_history(limit=50):

    limit = max(1, min(int(limit), 200))

    with closing(get_connection()) as connection:

        rows = connection.execute("""
            SELECT * FROM scans
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()

    history = []

    for row in rows:
        item = dict(row)
        item["findings"] = json.loads(item["findings"])
        history.append(item)

    return history


def get_statistics():

    with closing(get_connection()) as connection:

        row = connection.execute("""
            SELECT
                COUNT(*) AS total_scans,

                COALESCE(SUM(
                    CASE WHEN risk_level = 'High'
                    THEN 1 ELSE 0 END
                ), 0) AS high_risk,

                COALESCE(SUM(
                    CASE WHEN risk_level = 'Medium'
                    THEN 1 ELSE 0 END
                ), 0) AS medium_risk,

                COALESCE(SUM(
                    CASE WHEN risk_level = 'Low'
                    THEN 1 ELSE 0 END
                ), 0) AS low_risk

            FROM scans
        """).fetchone()

    return dict(row)
