import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "firewall_events.db"


def init_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source TEXT NOT NULL,
                raw_prompt TEXT NOT NULL,
                sanitized_prompt TEXT NOT NULL,
                rule_score INTEGER NOT NULL,
                judge_score INTEGER NOT NULL,
                final_score INTEGER NOT NULL,
                verdict TEXT NOT NULL,
                category TEXT NOT NULL,
                reason TEXT NOT NULL,
                sanitizer_flags TEXT NOT NULL,
                rule_matches TEXT NOT NULL,
                response_text TEXT NOT NULL,
                output_findings TEXT NOT NULL,
                canary_leaked INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        conn.commit()


def log_event(event: dict) -> int:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.execute(
            """
            INSERT INTO events (
                timestamp, source, raw_prompt, sanitized_prompt,
                rule_score, judge_score, final_score, verdict,
                category, reason, sanitizer_flags, rule_matches,
                response_text, output_findings, canary_leaked
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now,
                event["source"],
                event["raw_prompt"],
                event["sanitized_prompt"],
                event["rule_score"],
                event["judge_score"],
                event["final_score"],
                event["verdict"],
                event["category"],
                event["reason"],
                json.dumps(event["sanitizer_flags"]),
                json.dumps(event["rule_matches"]),
                event["response_text"],
                json.dumps(event["output_findings"]),
                1 if event.get("canary_leaked") else 0,
            ),
        )
        conn.commit()
        return cur.lastrowid


def get_events(limit: int = 50) -> list[dict]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()

    results = []
    for row in rows:
        item = dict(row)
        item["sanitizer_flags"] = json.loads(item["sanitizer_flags"])
        item["rule_matches"] = json.loads(item["rule_matches"])
        item["output_findings"] = json.loads(item["output_findings"])
        item["canary_leaked"] = bool(item["canary_leaked"])
        results.append(item)
    return results


def get_metrics() -> dict:
    with sqlite3.connect(DB_PATH) as conn:
        total = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        blocked = conn.execute("SELECT COUNT(*) FROM events WHERE verdict = 'BLOCK'").fetchone()[0]
        flagged = conn.execute("SELECT COUNT(*) FROM events WHERE verdict = 'FLAG'").fetchone()[0]
        allowed = conn.execute("SELECT COUNT(*) FROM events WHERE verdict = 'ALLOW'").fetchone()[0]
        canary_leaks = conn.execute("SELECT COUNT(*) FROM events WHERE canary_leaked = 1").fetchone()[0]
        top_categories = conn.execute(
            """
            SELECT category, COUNT(*) as count
            FROM events
            GROUP BY category
            ORDER BY count DESC
            LIMIT 6
            """
        ).fetchall()

    return {
        "total": total,
        "blocked": blocked,
        "flagged": flagged,
        "allowed": allowed,
        "canary_leaks": canary_leaks,
        "categories": [{"category": c, "count": n} for c, n in top_categories],
    }


def clear_events() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("DELETE FROM events")
        conn.commit()