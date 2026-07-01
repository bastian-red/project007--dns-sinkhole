"""SQLite-backed query log and statistics for the sinkhole.

Every resolved query is written to the ``queries`` table and every detector
alert to ``alerts``. :meth:`SinkholeStore.stats` aggregates both into the
numbers the CLI prints and the dashboard streams: block rate, cache behavior,
top blocked/queried domains, top clients, and recent alerts. A single lock
guards the connection so the async listener thread and the dashboard thread can
share one store safely.
"""

from __future__ import annotations

import sqlite3
import threading
import time

_SCHEMA = """
CREATE TABLE IF NOT EXISTS queries (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        REAL    NOT NULL,
    client    TEXT    NOT NULL,
    qname     TEXT    NOT NULL,
    qtype     TEXT    NOT NULL,
    action    TEXT    NOT NULL,   -- allowed | blocked | cached | error
    rcode     TEXT,
    latency_ms REAL
);
CREATE TABLE IF NOT EXISTS alerts (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    ts     REAL NOT NULL,
    client TEXT NOT NULL,
    kind   TEXT NOT NULL,
    domain TEXT NOT NULL,
    detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_queries_ts ON queries(ts);
CREATE INDEX IF NOT EXISTS idx_queries_action ON queries(action);
CREATE INDEX IF NOT EXISTS idx_queries_qname ON queries(qname);
"""


class SinkholeStore:
    """Thread-safe SQLite store for query events and alerts."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def log_query(self, client: str, qname: str, qtype: str, action: str,
                  rcode: str | None = None, latency_ms: float | None = None) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO queries (ts, client, qname, qtype, action, rcode, latency_ms)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (time.time(), client, qname, qtype, action, rcode, latency_ms),
            )
            self._conn.commit()

    def log_alert(self, client: str, kind: str, domain: str, detail: str = "") -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO alerts (ts, client, kind, domain, detail) VALUES (?, ?, ?, ?, ?)",
                (time.time(), client, kind, domain, detail),
            )
            self._conn.commit()

    def _top(self, column: str, where: str = "", limit: int = 10) -> list[dict]:
        sql = (
            f"SELECT {column} AS key, COUNT(*) AS count FROM queries {where}"
            f" GROUP BY {column} ORDER BY count DESC LIMIT ?"
        )
        with self._lock:
            rows = self._conn.execute(sql, (limit,)).fetchall()
        return [{"key": r["key"], "count": r["count"]} for r in rows]

    def stats(self, limit: int = 10) -> dict:
        """Aggregate the whole store into the dashboard/CLI summary dict."""
        with self._lock:
            total = self._conn.execute("SELECT COUNT(*) FROM queries").fetchone()[0]
            per_action = {
                r["action"]: r["c"]
                for r in self._conn.execute(
                    "SELECT action, COUNT(*) AS c FROM queries GROUP BY action"
                ).fetchall()
            }
            unique_domains = self._conn.execute(
                "SELECT COUNT(DISTINCT qname) FROM queries"
            ).fetchone()[0]
            unique_clients = self._conn.execute(
                "SELECT COUNT(DISTINCT client) FROM queries"
            ).fetchone()[0]
            alert_count = self._conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        blocked = per_action.get("blocked", 0)
        return {
            "total": total,
            "blocked": blocked,
            "allowed": per_action.get("allowed", 0),
            "cached": per_action.get("cached", 0),
            "errors": per_action.get("error", 0),
            "block_rate": round(blocked / total, 4) if total else 0.0,
            "unique_domains": unique_domains,
            "unique_clients": unique_clients,
            "alert_count": alert_count,
            "per_action": per_action,
            "top_blocked": self._top("qname", "WHERE action = 'blocked'", limit),
            "top_queried": self._top("qname", "", limit),
            "top_clients": self._top("client", "", limit),
            "recent_alerts": self.recent_alerts(limit),
        }

    def recent_alerts(self, limit: int = 10) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT ts, client, kind, domain, detail FROM alerts ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def recent_queries(self, limit: int = 20) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT ts, client, qname, qtype, action, rcode, latency_ms"
                " FROM queries ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()
