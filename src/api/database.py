"""
database.py — Motor de persistencia para el NIDS con soporte para PostgreSQL y SQLite.

Gestiona la persistencia de:
  - Usuarios (autenticación y roles)
  - Incidentes/Alertas (flujos clasificados por el pipeline Random Forest)
  - Logs de auditoría (acciones de usuarios y eventos del sistema)

Motor primario: PostgreSQL (psycopg2).
Motor secundario / de respaldo: SQLite3 nativo.
Thread-safe con locks explícitos y reconexión automática.
"""

from __future__ import annotations

import logging
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from config import settings

log = logging.getLogger(__name__)

_ROOT = Path(__file__).resolve().parents[2]
SQLITE_DB_PATH = settings.database.sqlite_path


class PostgresDatabase:
    """Implementación de persistencia sobre PostgreSQL mediante psycopg2."""

    def __init__(
        self,
        host: str | None = None,
        port: int | None = None,
        user: str | None = None,
        password: str | None = None,
        dbname: str | None = None,
    ) -> None:
        import psycopg2
        from psycopg2.extras import RealDictCursor

        self._host = host or settings.database.host
        self._port = port or settings.database.port
        self._user = user or settings.database.user
        self._password = password or settings.database.password
        self._dbname = dbname or settings.database.dbname

        self.engine_name = "postgresql"
        self._conn_lock = threading.RLock()
        self._conn = psycopg2.connect(
            host=self._host,
            port=self._port,
            user=self._user,
            password=self._password,
            dbname=self._dbname,
            cursor_factory=RealDictCursor,
            connect_timeout=5,
        )
        self._create_tables()
        log.info("Base de datos PostgreSQL inicializada exitosamente: %s:%s/%s", self._host, self._port, self._dbname)

    def _ensure_connection(self) -> None:
        """Verifica el estado de la conexión y reconecta si es necesario."""
        import psycopg2
        from psycopg2.extras import RealDictCursor

        if self._conn.closed != 0:
            log.warning("Conexión PostgreSQL cerrada. Reconectando...")
            self._conn = psycopg2.connect(
                host=self._host,
                port=self._port,
                user=self._user,
                password=self._password,
                dbname=self._dbname,
                cursor_factory=RealDictCursor,
                connect_timeout=5,
            )

    def _create_tables(self) -> None:
        """Crea tablas e índices en PostgreSQL si no existen."""
        with self._conn_lock:
            self._ensure_connection()
            with self._conn.cursor() as cur:
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS users (
                        id SERIAL PRIMARY KEY,
                        username VARCHAR(100) NOT NULL UNIQUE,
                        email VARCHAR(255) NOT NULL UNIQUE,
                        password_hash VARCHAR(255) NOT NULL,
                        full_name VARCHAR(150) DEFAULT '',
                        role VARCHAR(50) DEFAULT 'analyst',
                        is_active INTEGER DEFAULT 1,
                        created_at VARCHAR(50) DEFAULT CURRENT_TIMESTAMP,
                        last_login VARCHAR(50) DEFAULT NULL
                    );

                    CREATE TABLE IF NOT EXISTS incidents (
                        id SERIAL PRIMARY KEY,
                        src_ip VARCHAR(45) NOT NULL,
                        dst_ip VARCHAR(45) NOT NULL,
                        src_port INTEGER NOT NULL,
                        dst_port INTEGER NOT NULL,
                        protocol INTEGER NOT NULL,
                        proto_name VARCHAR(20) DEFAULT 'TCP',
                        duration DOUBLE PRECISION DEFAULT 0.0,
                        orig_bytes BIGINT DEFAULT 0,
                        resp_bytes BIGINT DEFAULT 0,
                        orig_pkts INTEGER DEFAULT 0,
                        resp_pkts INTEGER DEFAULT 0,
                        total_bytes BIGINT DEFAULT 0,
                        total_pkts INTEGER DEFAULT 0,
                        timestamp VARCHAR(50) NOT NULL,
                        prediction INTEGER NOT NULL,
                        label VARCHAR(50) NOT NULL,
                        confidence DOUBLE PRECISION DEFAULT 0.0,
                        is_threat INTEGER DEFAULT 0,
                        severity VARCHAR(20) DEFAULT NULL,
                        recommendation TEXT DEFAULT NULL
                    );

                    CREATE TABLE IF NOT EXISTS audit_logs (
                        id SERIAL PRIMARY KEY,
                        user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                        action VARCHAR(100) NOT NULL,
                        details TEXT DEFAULT '',
                        ip_address VARCHAR(45) DEFAULT '',
                        timestamp VARCHAR(50) DEFAULT CURRENT_TIMESTAMP
                    );

                    CREATE INDEX IF NOT EXISTS idx_incidents_is_threat ON incidents(is_threat);
                    CREATE INDEX IF NOT EXISTS idx_incidents_timestamp ON incidents(timestamp DESC);
                    CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents(severity);
                    CREATE INDEX IF NOT EXISTS idx_incidents_src_ip ON incidents(src_ip);
                    CREATE INDEX IF NOT EXISTS idx_audit_logs_user ON audit_logs(user_id);
                """)
                self._conn.commit()

    # ═══════════════════════════════════════════════
    # USUARIOS
    # ═══════════════════════════════════════════════

    def create_user(
        self, username: str, email: str, password_hash: str,
        full_name: str = "", role: str = "analyst",
    ) -> dict | None:
        with self._conn_lock:
            self._ensure_connection()
            try:
                with self._conn.cursor() as cur:
                    cur.execute(
                        """INSERT INTO users (username, email, password_hash, full_name, role)
                           VALUES (%s, %s, %s, %s, %s) RETURNING id""",
                        (username, email, password_hash, full_name, role),
                    )
                    user_id = cur.fetchone()["id"]
                    self._conn.commit()
                    return self.get_user_by_id(user_id)
            except Exception as e:
                self._conn.rollback()
                log.debug("Error creando usuario en PostgreSQL: %s", e)
                return None

    def get_user_by_username(self, username: str) -> dict | None:
        with self._conn_lock:
            self._ensure_connection()
            with self._conn.cursor() as cur:
                cur.execute("SELECT * FROM users WHERE username = %s", (username,))
                row = cur.fetchone()
                return dict(row) if row else None

    def get_user_by_email(self, email: str) -> dict | None:
        with self._conn_lock:
            self._ensure_connection()
            with self._conn.cursor() as cur:
                cur.execute("SELECT * FROM users WHERE email = %s", (email,))
                row = cur.fetchone()
                return dict(row) if row else None

    def get_user_by_id(self, user_id: int) -> dict | None:
        with self._conn_lock:
            self._ensure_connection()
            with self._conn.cursor() as cur:
                cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))
                row = cur.fetchone()
                return dict(row) if row else None

    def update_last_login(self, user_id: int) -> None:
        with self._conn_lock:
            self._ensure_connection()
            with self._conn.cursor() as cur:
                cur.execute(
                    "UPDATE users SET last_login = %s WHERE id = %s",
                    (datetime.now(timezone.utc).isoformat(), user_id),
                )
                self._conn.commit()

    def get_all_users(self) -> list[dict]:
        with self._conn_lock:
            self._ensure_connection()
            with self._conn.cursor() as cur:
                cur.execute("SELECT id, username, email, full_name, role, is_active, created_at, last_login FROM users ORDER BY id ASC")
                rows = cur.fetchall()
                return [dict(r) for r in rows]

    # ═══════════════════════════════════════════════
    # INCIDENTES
    # ═══════════════════════════════════════════════

    def add_incident(self, record: dict) -> int:
        with self._conn_lock:
            self._ensure_connection()
            with self._conn.cursor() as cur:
                cur.execute(
                    """INSERT INTO incidents
                       (src_ip, dst_ip, src_port, dst_port, protocol, proto_name,
                        duration, orig_bytes, resp_bytes, orig_pkts, resp_pkts,
                        total_bytes, total_pkts, timestamp, prediction, label,
                        confidence, is_threat, severity, recommendation)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                       RETURNING id""",
                    (
                        record.get("src_ip", ""),
                        record.get("dst_ip", ""),
                        record.get("src_port", 0),
                        record.get("dst_port", 0),
                        record.get("protocol", 0),
                        record.get("proto_name", "TCP"),
                        record.get("duration", 0.0),
                        record.get("orig_bytes", 0),
                        record.get("resp_bytes", 0),
                        record.get("orig_pkts", 0),
                        record.get("resp_pkts", 0),
                        record.get("total_bytes", 0),
                        record.get("total_pkts", 0),
                        record.get("timestamp", datetime.now(timezone.utc).isoformat()),
                        record.get("prediction", 0),
                        record.get("label", "Normal"),
                        record.get("confidence", 0.0),
                        1 if record.get("is_threat") else 0,
                        record.get("severity"),
                        record.get("recommendation"),
                    ),
                )
                row = cur.fetchone()
                self._conn.commit()
                return row["id"]

    def get_incidents(
        self,
        page: int = 1,
        size: int = 20,
        filter_type: str = "all",
        start_date: str | None = None,
        end_date: str | None = None,
    ) -> tuple[list[dict], int]:
        clauses = []
        params: list = []

        if filter_type == "threats":
            clauses.append("is_threat = 1")
        elif filter_type == "normal":
            clauses.append("is_threat = 0")

        if start_date:
            clauses.append("timestamp >= %s")
            params.append(f"{start_date}T00:00:00")

        if end_date:
            clauses.append("timestamp <= %s")
            params.append(f"{end_date}T23:59:59.999999")

        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""

        with self._conn_lock:
            self._ensure_connection()
            with self._conn.cursor() as cur:
                cur.execute(f"SELECT COUNT(*) as total FROM incidents {where}", params)
                total_row = cur.fetchone()
                total = total_row["total"] if total_row else 0

                offset = (page - 1) * size
                cur.execute(
                    f"SELECT * FROM incidents {where} ORDER BY id DESC LIMIT %s OFFSET %s",
                    (*params, size, offset),
                )
                rows = cur.fetchall()
                return [dict(r) for r in rows], total

    def get_incident_by_id(self, incident_id: int) -> dict | None:
        with self._conn_lock:
            self._ensure_connection()
            with self._conn.cursor() as cur:
                cur.execute("SELECT * FROM incidents WHERE id = %s", (incident_id,))
                row = cur.fetchone()
                return dict(row) if row else None

    def get_latest_threats(self, count: int) -> list[dict]:
        with self._conn_lock:
            self._ensure_connection()
            with self._conn.cursor() as cur:
                cur.execute(
                    "SELECT * FROM incidents WHERE is_threat = 1 ORDER BY id DESC LIMIT %s",
                    (count,),
                )
                rows = cur.fetchall()
                return [dict(r) for r in rows]

    def get_all_incidents_for_export(
        self,
        filter_type: str = "all",
        start_date: str | None = None,
        end_date: str | None = None,
    ) -> list[dict]:
        clauses = []
        params: list = []

        if filter_type == "threats":
            clauses.append("is_threat = 1")
        elif filter_type == "normal":
            clauses.append("is_threat = 0")

        if start_date:
            clauses.append("timestamp >= %s")
            params.append(f"{start_date}T00:00:00")

        if end_date:
            clauses.append("timestamp <= %s")
            params.append(f"{end_date}T23:59:59.999999")

        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""

        with self._conn_lock:
            self._ensure_connection()
            with self._conn.cursor() as cur:
                cur.execute(f"SELECT * FROM incidents {where} ORDER BY id DESC", params)
                rows = cur.fetchall()
                return [dict(r) for r in rows]

    def get_incident_stats(self) -> dict:
        with self._conn_lock:
            self._ensure_connection()
            with self._conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) as c FROM incidents")
                total = cur.fetchone()["c"]
                cur.execute("SELECT COUNT(*) as c FROM incidents WHERE is_threat = 1")
                threats = cur.fetchone()["c"]
                cur.execute("SELECT COUNT(*) as c FROM incidents WHERE is_threat = 0")
                normal = cur.fetchone()["c"]

                cur.execute("""
                    SELECT severity, COUNT(*) as count
                    FROM incidents WHERE is_threat = 1 AND severity IS NOT NULL
                    GROUP BY severity
                """)
                severity_rows = cur.fetchall()
                severity_dist = {r["severity"]: r["count"] for r in severity_rows}

                cur.execute("""
                    SELECT src_ip, COUNT(*) as count
                    FROM incidents WHERE is_threat = 1
                    GROUP BY src_ip ORDER BY count DESC LIMIT 10
                """)
                top_src = cur.fetchall()

                cur.execute("""
                    SELECT dst_port, COUNT(*) as count
                    FROM incidents WHERE is_threat = 1
                    GROUP BY dst_port ORDER BY count DESC LIMIT 10
                """)
                top_ports = cur.fetchall()

                cur.execute("""
                    SELECT SUBSTR(timestamp, 12, 2) as hour, COUNT(*) as count
                    FROM incidents WHERE is_threat = 1
                    GROUP BY hour ORDER BY hour
                """)
                hourly = cur.fetchall()

                cur.execute("""
                    SELECT id, timestamp, src_ip, dst_ip, dst_port, severity, confidence
                    FROM incidents WHERE is_threat = 1
                    ORDER BY id DESC LIMIT 30
                """)
                timeline = cur.fetchall()

                return {
                    "total_flows": total,
                    "total_threats": threats,
                    "total_normal": normal,
                    "severity_distribution": severity_dist,
                    "top_source_ips": [dict(r) for r in top_src],
                    "top_target_ports": [dict(r) for r in top_ports],
                    "hourly_activity": [dict(r) for r in hourly],
                    "attack_timeline": [dict(r) for r in timeline],
                }

    def get_threat_count(self) -> int:
        with self._conn_lock:
            self._ensure_connection()
            with self._conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) as c FROM incidents WHERE is_threat = 1")
                row = cur.fetchone()
                return row["c"] if row else 0

    # ═══════════════════════════════════════════════
    # LOGS DE AUDITORÍA
    # ═══════════════════════════════════════════════

    def add_audit_log(
        self, action: str, details: str = "", user_id: int | None = None,
        ip_address: str = "",
    ) -> None:
        with self._conn_lock:
            self._ensure_connection()
            with self._conn.cursor() as cur:
                cur.execute(
                    """INSERT INTO audit_logs (user_id, action, details, ip_address, timestamp)
                       VALUES (%s, %s, %s, %s, %s)""",
                    (user_id, action, details, ip_address, datetime.now(timezone.utc).isoformat()),
                )
                self._conn.commit()

    def get_audit_logs(self, page: int = 1, size: int = 50) -> tuple[list[dict], int]:
        with self._conn_lock:
            self._ensure_connection()
            with self._conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) as c FROM audit_logs")
                total = cur.fetchone()["c"]
                offset = (page - 1) * size
                cur.execute(
                    """SELECT al.*, u.username
                       FROM audit_logs al
                       LEFT JOIN users u ON al.user_id = u.id
                       ORDER BY al.id DESC LIMIT %s OFFSET %s""",
                    (size, offset),
                )
                rows = cur.fetchall()
                return [dict(r) for r in rows], total

    def migrate_from_json(self, json_path: Path) -> int:
        import json as json_lib

        if not json_path.exists():
            return 0

        try:
            with open(json_path, "r", encoding="utf-8") as f:
                data = json_lib.load(f)
            flows = data.get("flows", [])
        except Exception as e:
            log.error("Error leyendo JSON para migración: %s", e)
            return 0

        with self._conn_lock:
            self._ensure_connection()
            with self._conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) as c FROM incidents")
                existing = cur.fetchone()["c"]

        if existing > 0:
            log.info("PostgreSQL ya tiene %d incidentes, omitiendo migración JSON", existing)
            return 0

        count = 0
        for flow in flows:
            try:
                self.add_incident(flow)
                count += 1
            except Exception as e:
                log.debug("Error migrando flujo a PostgreSQL: %s", e)

        log.info("Migrados %d registros de JSON a PostgreSQL", count)
        return count

    def close(self) -> None:
        with self._conn_lock:
            if self._conn and not self._conn.closed:
                self._conn.close()
        log.info("Base de datos PostgreSQL cerrada")


class SQLiteDatabase:
    """Implementación de persistencia sobre SQLite3 (soporte local y fallback)."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.engine_name = "sqlite"
        self._db_path = db_path or SQLITE_DB_PATH
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn_lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self._db_path),
            check_same_thread=False,
            timeout=10,
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._create_tables()
        log.info("Base de datos SQLite inicializada: %s", self._db_path)

    def _create_tables(self) -> None:
        with self._conn_lock:
            cursor = self._conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    username    TEXT    NOT NULL UNIQUE,
                    email       TEXT    NOT NULL UNIQUE,
                    password_hash TEXT  NOT NULL,
                    full_name   TEXT    DEFAULT '',
                    role        TEXT    DEFAULT 'analyst',
                    is_active   INTEGER DEFAULT 1,
                    created_at  TEXT    DEFAULT (datetime('now')),
                    last_login  TEXT    DEFAULT NULL
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS incidents (
                    id             INTEGER PRIMARY KEY AUTOINCREMENT,
                    src_ip         TEXT    NOT NULL,
                    dst_ip         TEXT    NOT NULL,
                    src_port       INTEGER NOT NULL,
                    dst_port       INTEGER NOT NULL,
                    protocol       INTEGER NOT NULL,
                    proto_name     TEXT    DEFAULT 'TCP',
                    duration       REAL    DEFAULT 0.0,
                    orig_bytes     INTEGER DEFAULT 0,
                    resp_bytes     INTEGER DEFAULT 0,
                    orig_pkts      INTEGER DEFAULT 0,
                    resp_pkts      INTEGER DEFAULT 0,
                    total_bytes    INTEGER DEFAULT 0,
                    total_pkts     INTEGER DEFAULT 0,
                    timestamp      TEXT    NOT NULL,
                    prediction     INTEGER NOT NULL,
                    label          TEXT    NOT NULL,
                    confidence     REAL    DEFAULT 0.0,
                    is_threat      INTEGER DEFAULT 0,
                    severity       TEXT    DEFAULT NULL,
                    recommendation TEXT    DEFAULT NULL
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id    INTEGER DEFAULT NULL,
                    action     TEXT    NOT NULL,
                    details    TEXT    DEFAULT '',
                    ip_address TEXT    DEFAULT '',
                    timestamp  TEXT    DEFAULT (datetime('now')),
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
                )
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_incidents_is_threat ON incidents(is_threat)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_incidents_timestamp ON incidents(timestamp DESC)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents(severity)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_incidents_src_ip ON incidents(src_ip)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_audit_logs_user ON audit_logs(user_id)")
            self._conn.commit()

    def create_user(
        self, username: str, email: str, password_hash: str,
        full_name: str = "", role: str = "analyst",
    ) -> dict | None:
        with self._conn_lock:
            try:
                cursor = self._conn.execute(
                    """INSERT INTO users (username, email, password_hash, full_name, role)
                       VALUES (?, ?, ?, ?, ?)""",
                    (username, email, password_hash, full_name, role),
                )
                self._conn.commit()
                return self.get_user_by_id(cursor.lastrowid)
            except sqlite3.IntegrityError:
                return None

    def get_user_by_username(self, username: str) -> dict | None:
        with self._conn_lock:
            row = self._conn.execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()
            return dict(row) if row else None

    def get_user_by_email(self, email: str) -> dict | None:
        with self._conn_lock:
            row = self._conn.execute(
                "SELECT * FROM users WHERE email = ?", (email,)
            ).fetchone()
            return dict(row) if row else None

    def get_user_by_id(self, user_id: int) -> dict | None:
        with self._conn_lock:
            row = self._conn.execute(
                "SELECT * FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            return dict(row) if row else None

    def update_last_login(self, user_id: int) -> None:
        with self._conn_lock:
            self._conn.execute(
                "UPDATE users SET last_login = ? WHERE id = ?",
                (datetime.now(timezone.utc).isoformat(), user_id),
            )
            self._conn.commit()

    def get_all_users(self) -> list[dict]:
        with self._conn_lock:
            rows = self._conn.execute(
                "SELECT id, username, email, full_name, role, is_active, created_at, last_login FROM users"
            ).fetchall()
            return [dict(r) for r in rows]

    def add_incident(self, record: dict) -> int:
        with self._conn_lock:
            cursor = self._conn.execute(
                """INSERT INTO incidents
                   (src_ip, dst_ip, src_port, dst_port, protocol, proto_name,
                    duration, orig_bytes, resp_bytes, orig_pkts, resp_pkts,
                    total_bytes, total_pkts, timestamp, prediction, label,
                    confidence, is_threat, severity, recommendation)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    record.get("src_ip", ""),
                    record.get("dst_ip", ""),
                    record.get("src_port", 0),
                    record.get("dst_port", 0),
                    record.get("protocol", 0),
                    record.get("proto_name", "TCP"),
                    record.get("duration", 0.0),
                    record.get("orig_bytes", 0),
                    record.get("resp_bytes", 0),
                    record.get("orig_pkts", 0),
                    record.get("resp_pkts", 0),
                    record.get("total_bytes", 0),
                    record.get("total_pkts", 0),
                    record.get("timestamp", datetime.now(timezone.utc).isoformat()),
                    record.get("prediction", 0),
                    record.get("label", "Normal"),
                    record.get("confidence", 0.0),
                    1 if record.get("is_threat") else 0,
                    record.get("severity"),
                    record.get("recommendation"),
                ),
            )
            self._conn.commit()
            return cursor.lastrowid

    def get_incidents(
        self,
        page: int = 1,
        size: int = 20,
        filter_type: str = "all",
        start_date: str | None = None,
        end_date: str | None = None,
    ) -> tuple[list[dict], int]:
        clauses = []
        params: list = []

        if filter_type == "threats":
            clauses.append("is_threat = 1")
        elif filter_type == "normal":
            clauses.append("is_threat = 0")

        if start_date:
            clauses.append("timestamp >= ?")
            params.append(f"{start_date}T00:00:00")

        if end_date:
            clauses.append("timestamp <= ?")
            params.append(f"{end_date}T23:59:59.999999")

        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""

        with self._conn_lock:
            total_row = self._conn.execute(
                f"SELECT COUNT(*) FROM incidents {where}", params
            ).fetchone()
            total = total_row[0] if total_row else 0

            offset = (page - 1) * size
            rows = self._conn.execute(
                f"SELECT * FROM incidents {where} ORDER BY id DESC LIMIT ? OFFSET ?",
                (*params, size, offset),
            ).fetchall()

            return [dict(r) for r in rows], total

    def get_incident_by_id(self, incident_id: int) -> dict | None:
        with self._conn_lock:
            row = self._conn.execute(
                "SELECT * FROM incidents WHERE id = ?", (incident_id,)
            ).fetchone()
            return dict(row) if row else None

    def get_latest_threats(self, count: int) -> list[dict]:
        with self._conn_lock:
            rows = self._conn.execute(
                "SELECT * FROM incidents WHERE is_threat = 1 ORDER BY id DESC LIMIT ?",
                (count,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_all_incidents_for_export(
        self,
        filter_type: str = "all",
        start_date: str | None = None,
        end_date: str | None = None,
    ) -> list[dict]:
        clauses = []
        params: list = []

        if filter_type == "threats":
            clauses.append("is_threat = 1")
        elif filter_type == "normal":
            clauses.append("is_threat = 0")

        if start_date:
            clauses.append("timestamp >= ?")
            params.append(f"{start_date}T00:00:00")

        if end_date:
            clauses.append("timestamp <= ?")
            params.append(f"{end_date}T23:59:59.999999")

        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""

        with self._conn_lock:
            rows = self._conn.execute(
                f"SELECT * FROM incidents {where} ORDER BY id DESC", params
            ).fetchall()
            return [dict(r) for r in rows]

    def get_incident_stats(self) -> dict:
        with self._conn_lock:
            total = self._conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            threats = self._conn.execute("SELECT COUNT(*) FROM incidents WHERE is_threat = 1").fetchone()[0]
            normal = self._conn.execute("SELECT COUNT(*) FROM incidents WHERE is_threat = 0").fetchone()[0]

            severity_rows = self._conn.execute(
                """SELECT severity, COUNT(*) as count
                   FROM incidents WHERE is_threat = 1 AND severity IS NOT NULL
                   GROUP BY severity"""
            ).fetchall()
            severity_dist = {row["severity"]: row["count"] for row in severity_rows}

            top_src = self._conn.execute(
                """SELECT src_ip, COUNT(*) as count
                   FROM incidents WHERE is_threat = 1
                   GROUP BY src_ip ORDER BY count DESC LIMIT 10"""
            ).fetchall()

            top_ports = self._conn.execute(
                """SELECT dst_port, COUNT(*) as count
                   FROM incidents WHERE is_threat = 1
                   GROUP BY dst_port ORDER BY count DESC LIMIT 10"""
            ).fetchall()

            hourly = self._conn.execute(
                """SELECT SUBSTR(timestamp, 12, 2) as hour, COUNT(*) as count
                   FROM incidents WHERE is_threat = 1
                   GROUP BY hour ORDER BY hour"""
            ).fetchall()

            timeline = self._conn.execute(
                """SELECT id, timestamp, src_ip, dst_ip, dst_port, severity, confidence
                   FROM incidents WHERE is_threat = 1
                   ORDER BY id DESC LIMIT 30"""
            ).fetchall()

            return {
                "total_flows": total,
                "total_threats": threats,
                "total_normal": normal,
                "severity_distribution": severity_dist,
                "top_source_ips": [dict(r) for r in top_src],
                "top_target_ports": [dict(r) for r in top_ports],
                "hourly_activity": [dict(r) for r in hourly],
                "attack_timeline": [dict(r) for r in timeline],
            }

    def get_threat_count(self) -> int:
        with self._conn_lock:
            row = self._conn.execute("SELECT COUNT(*) FROM incidents WHERE is_threat = 1").fetchone()
            return row[0] if row else 0

    def add_audit_log(
        self, action: str, details: str = "", user_id: int | None = None,
        ip_address: str = "",
    ) -> None:
        with self._conn_lock:
            self._conn.execute(
                """INSERT INTO audit_logs (user_id, action, details, ip_address, timestamp)
                   VALUES (?, ?, ?, ?, ?)""",
                (user_id, action, details, ip_address, datetime.now(timezone.utc).isoformat()),
            )
            self._conn.commit()

    def get_audit_logs(self, page: int = 1, size: int = 50) -> tuple[list[dict], int]:
        with self._conn_lock:
            total = self._conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
            offset = (page - 1) * size
            rows = self._conn.execute(
                """SELECT al.*, u.username
                   FROM audit_logs al
                   LEFT JOIN users u ON al.user_id = u.id
                   ORDER BY al.id DESC LIMIT ? OFFSET ?""",
                (size, offset),
            ).fetchall()
            return [dict(r) for r in rows], total

    def migrate_from_json(self, json_path: Path) -> int:
        import json as json_lib

        if not json_path.exists():
            return 0

        try:
            with open(json_path, "r", encoding="utf-8") as f:
                data = json_lib.load(f)
            flows = data.get("flows", [])
        except Exception as e:
            log.error("Error leyendo JSON para migración: %s", e)
            return 0

        with self._conn_lock:
            existing = self._conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]

        if existing > 0:
            log.info("SQLite ya tiene %d registros, omitiendo migración", existing)
            return 0

        count = 0
        for flow in flows:
            try:
                self.add_incident(flow)
                count += 1
            except Exception as e:
                log.debug("Error migrando flujo a SQLite: %s", e)

        log.info("Migrados %d registros de JSON a SQLite", count)
        return count

    def close(self) -> None:
        with self._conn_lock:
            self._conn.close()
        log.info("Base de datos SQLite cerrada")


# ──────────────────────────────────────────────
# Singleton y fábrica global
# ──────────────────────────────────────────────

Database = PostgresDatabase  # Alias por compatibilidad de tipos

_db_instance: Any = None
_db_lock = threading.Lock()


def get_database() -> PostgresDatabase | SQLiteDatabase:
    """Retorna la instancia singleton de la base de datos.
    
    Por defecto intenta inicializar PostgreSQL según la configuración.
    Si PostgreSQL no responde o no está disponible, realiza un fallback automático
    transparente a SQLite para garantizar 100% de disponibilidad.
    """
    global _db_instance
    with _db_lock:
        if _db_instance is not None:
            return _db_instance

        engine_choice = getattr(settings.database, "engine", "postgresql").lower()

        if engine_choice == "postgresql":
            try:
                _db_instance = PostgresDatabase()
                log.info("Conectado exitosamente al motor primario: PostgreSQL")
                return _db_instance
            except Exception as e:
                log.warning("No se pudo conectar a PostgreSQL (%s). Activando fallback a SQLite...", e)

        # Fallback o selección explícita de SQLite
        _db_instance = SQLiteDatabase()
        log.info("Utilizando motor de base de datos SQLite (%s)", _db_instance._db_path)
        return _db_instance
