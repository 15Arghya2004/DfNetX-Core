import logging
import sqlite3

from dfnetx_core.response_engine.soar_engine import get_soar_engine

logger = logging.getLogger("dfnetx.investigation.response_collector")


class ResponseCollector:
    def __init__(self, db_path=None):
        self.db_path = db_path

    def _read_audit_log(self, limit: int) -> list:
        """Read SOAR audit entries.

        Uses the process-wide SOAR engine singleton. Constructing a new SOAREngine here
        would start 4 worker threads plus an event-bus subscriber per investigation that are
        never stopped (thread leak + duplicate playbook execution). When an explicit db_path
        is given, the audit table is read directly so the shared engine is never mutated.
        """
        if self.db_path:
            conn = sqlite3.connect(self.db_path, timeout=30.0)
            conn.row_factory = sqlite3.Row
            try:
                rows = conn.execute(
                    "SELECT * FROM soar_actions ORDER BY timestamp DESC LIMIT ?", (limit,)
                ).fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()
        return get_soar_engine().get_audit_log(limit=limit)

    def collect(self, source_ip: str, affected_host: str = None, **kwargs) -> dict:
        try:
            actions = self._read_audit_log(limit=50)
            targets = {source_ip, affected_host} - {None, ""}
            matching_actions = [a for a in actions if a.get("target") in targets]
            return {
                "executed": [a for a in matching_actions if a.get("status") in ("success", "executed", "completed")],
                "pending": [a for a in matching_actions if a.get("status") == "pending"],
                "recommended": [a for a in matching_actions if a.get("status") not in ("success", "executed", "completed", "pending")]
            }
        except Exception as exc:
            logger.warning("ResponseCollector failed for %s: %s", source_ip, exc)
        return {"executed": [], "pending": [], "recommended": []}
