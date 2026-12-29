"""PostgreSQL connection for the store's parameterized SQL."""
import sqlite3

import psycopg
from psycopg.rows import dict_row


class Connection(psycopg.Connection):
    def execute(self, query, params=None, **kwargs):
        try:
            return super().execute(query.replace("?", "%s"), params, **kwargs)
        except psycopg.errors.UniqueViolation as exc:
            raise sqlite3.IntegrityError("duplicate record") from exc

    def initialize(self, schema):
        with self.transaction():
            self.execute("SELECT pg_advisory_xact_lock(42819610)")
            self.execute("CREATE TABLE IF NOT EXISTS sentinel_schema (version INTEGER PRIMARY KEY)")
            if self.execute("SELECT version FROM sentinel_schema WHERE version=3").fetchone():
                return
            self.execute(schema.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "BIGSERIAL PRIMARY KEY")
                         .replace(" REAL", " DOUBLE PRECISION").replace("result_id INTEGER", "result_id BIGINT")
                         .replace("capture INTEGER", "capture BIGINT"))
            self.execute("ALTER TABLE analysis_jobs ADD COLUMN IF NOT EXISTS feed_id TEXT")
            self.execute("ALTER TABLE reports ADD COLUMN IF NOT EXISTS components INTEGER")
            self.execute("""
                CREATE OR REPLACE FUNCTION reject_report_update() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN RAISE EXCEPTION 'saved reports cannot be updated'; END; $$;
                CREATE OR REPLACE TRIGGER reports_immutable BEFORE UPDATE ON reports
                FOR EACH ROW EXECUTE FUNCTION reject_report_update()
            """)
            self.execute("INSERT INTO sentinel_schema (version) VALUES (3)")


def connect(url):
    return Connection.connect(url, autocommit=True, row_factory=dict_row, connect_timeout=10)
