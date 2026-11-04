"""
database.py — Módulo de base de datos SQLite para el NIDS.

Gestiona la persistencia de:
  - Usuarios (autenticación y roles)
  - Incidentes/Alertas (flujos clasificados por el ML)
  - Logs de auditoría (acciones de usuarios)

Usa sqlite3 nativo de Python — no requiere instalación adicional.
Thread-safe con check_same_thread=False y locks explícitos.
"""

from __future__ import annotations

import logging
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger(__name__)

# ──────────────────────────────────────────────
# Ruta de la base de datos
# ──────────────────────────────────────────────

_ROOT = Path(__file__).resolve().parents[2]
DB_PATH = _ROOT / "data" / "nids.db"


class Database:
    """Gestiona la base de datos SQLite del NIDS.

    Singleton thread-safe con pool de conexiones implícito.
    """

    _instance: Database | None = None
    _lock = threading.Lock()

    def __new__(cls, db_path: Path | None = None) -> Database:
        with cls._lock:
            if cls._instance is None:
                cls._instance = super().__new__(cls)
                cls._instance._initialized = False
            return cls._instance

    def __init__(self, db_path: Path | None = None) -> None:
        if self._initialized:
            return
        self._db_path = db_path or DB_PATH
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
        self._initialized = True
        log.info(" Base de datos SQLite inicializada: %s", self._db_path)

    def _create_tables(self) -> None:
        """Crea las tablas si no existen."""
        with self._conn_lock:
            cursor = self._conn.cursor()

            # ── Tabla de usuarios ──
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

            # ── Tabla de incidentes ──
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

            # ── Tabla de logs de auditoría ──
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

            # ── Índices para búsquedas rápidas ──
            cursor.execute("""
                CREATE INDEX IF NOT EXISTS idx_incidents_is_threat
                ON incidents(is_threat)
            """)
            cursor.execute("""
                CREATE INDEX IF NOT EXISTS idx_incidents_timestamp
                ON incidents(timestamp DESC)
            """)
            cursor.execute("""
                CREATE INDEX IF NOT EXISTS idx_incidents_severity
                ON incidents(severity)
            """)
            cursor.execute("""
                CREATE INDEX IF NOT EXISTS idx_incidents_src_ip
                ON incidents(src_ip)
            """)
            cursor.execute("""
                CREATE INDEX IF NOT EXISTS idx_audit_logs_user
                ON audit_logs(user_id)
            """)

            self._conn.commit()
            log.info(" Tablas creadas/verificadas: users, incidents, audit_logs")

    # ═══════════════════════════════════════════════
    # USUARIOS
    # ═══════════════════════════════════════════════

    def create_user(
        self, username: str, email: str, password_hash: str,
        full_name: str = "", role: str = "analyst",
    ) -> dict | None:
        """Crea un nuevo usuario. Retorna el usuario creado o None si ya existe."""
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
        """Busca un usuario por username."""
        with self._conn_lock:
            row = self._conn.execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()
            return dict(row) if row else None

    def get_user_by_email(self, email: str) -> dict | None:
        """Busca un usuario por email."""
        with self._conn_lock:
            row = self._conn.execute(
                "SELECT * FROM users WHERE email = ?", (email,)
            ).fetchone()
            return dict(row) if row else None

    def get_user_by_id(self, user_id: int) -> dict | None:
        """Busca un usuario por ID."""
        with self._conn_lock:
            row = self._conn.execute(
                "SELECT * FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            return dict(row) if row else None

    def update_last_login(self, user_id: int) -> None:
        """Actualiza la fecha de último login."""
        with self._conn_lock:
            self._conn.execute(
                "UPDATE users SET last_login = ? WHERE id = ?",
                (datetime.now(timezone.utc).isoformat(), user_id),
            )
            self._conn.commit()

    def get_all_users(self) -> list[dict]:
        """Retorna todos los usuarios (sin password_hash)."""
        with self._conn_lock:
            rows = self._conn.execute(
                "SELECT id, username, email, full_name, role, is_active, created_at, last_login FROM users"
            ).fetchall()
            return [dict(r) for r in rows]

    # ═══════════════════════════════════════════════
    # INCIDENTES
    # ═══════════════════════════════════════════════

    def add_incident(self, record: dict) -> int:
        """Inserta un incidente y retorna su ID."""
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
        """Obtiene incidentes paginados con filtro de tipo y rango de fechas.

        Args:
            filter_type: 'all' | 'threats' | 'normal'
            start_date: Fecha inicio en formato YYYY-MM-DD
            end_date: Fecha fin en formato YYYY-MM-DD

        Returns:
            Tupla (lista_de_incidentes, total).
        """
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
        """Obtiene un incidente por ID."""
        with self._conn_lock:
            row = self._conn.execute(
                "SELECT * FROM incidents WHERE id = ?", (incident_id,)
            ).fetchone()
            return dict(row) if row else None

    def get_latest_threats(self, count: int) -> list[dict]:
        """Obtiene las últimas N amenazas."""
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
        """Obtiene TODOS los incidentes (sin paginación) para exportación."""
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
        """Obtiene estadísticas de incidentes para el dashboard."""
        with self._conn_lock:
            total = self._conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            threats = self._conn.execute("SELECT COUNT(*) FROM incidents WHERE is_threat = 1").fetchone()[0]
            normal = self._conn.execute("SELECT COUNT(*) FROM incidents WHERE is_threat = 0").fetchone()[0]

            # Distribución por severidad
            severity_rows = self._conn.execute(
                """SELECT severity, COUNT(*) as count
                   FROM incidents WHERE is_threat = 1 AND severity IS NOT NULL
                   GROUP BY severity"""
            ).fetchall()
            severity_dist = {row["severity"]: row["count"] for row in severity_rows}

            # Top IPs atacantes
            top_src = self._conn.execute(
                """SELECT src_ip, COUNT(*) as count
                   FROM incidents WHERE is_threat = 1
                   GROUP BY src_ip ORDER BY count DESC LIMIT 10"""
            ).fetchall()

            # Top puertos atacados
            top_ports = self._conn.execute(
                """SELECT dst_port, COUNT(*) as count
                   FROM incidents WHERE is_threat = 1
                   GROUP BY dst_port ORDER BY count DESC LIMIT 10"""
            ).fetchall()

            # Actividad por hora (últimas 24h)
            hourly = self._conn.execute(
                """SELECT strftime('%H', timestamp) as hour, COUNT(*) as count
                   FROM incidents WHERE is_threat = 1
                   GROUP BY hour ORDER BY hour"""
            ).fetchall()

            # Timeline de ataques (últimos 30 registros)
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
        """Retorna el contador actual de amenazas (para secuencia monotónica)."""
        with self._conn_lock:
            row = self._conn.execute("SELECT COUNT(*) FROM incidents WHERE is_threat = 1").fetchone()
            return row[0] if row else 0

    # ═══════════════════════════════════════════════
    # LOGS DE AUDITORÍA
    # ═══════════════════════════════════════════════

    def add_audit_log(
        self, action: str, details: str = "", user_id: int | None = None,
        ip_address: str = "",
    ) -> None:
        """Registra una acción en el log de auditoría."""
        with self._conn_lock:
            self._conn.execute(
                """INSERT INTO audit_logs (user_id, action, details, ip_address)
                   VALUES (?, ?, ?, ?)""",
                (user_id, action, details, ip_address),
            )
            self._conn.commit()

    def get_audit_logs(self, page: int = 1, size: int = 50) -> tuple[list[dict], int]:
        """Obtiene logs de auditoría paginados."""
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

    # ═══════════════════════════════════════════════
    # MIGRACIÓN DE DATOS EXISTENTES
    # ═══════════════════════════════════════════════

    def migrate_from_json(self, json_path: Path) -> int:
        """Migra datos existentes del JSON a la base de datos SQLite.

        Solo importa registros que no existan ya en la DB.
        Retorna la cantidad de registros migrados.
        """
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

        # Verificar si ya hay datos migrados
        with self._conn_lock:
            existing = self._conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]

        if existing > 0:
            log.info("BD ya tiene %d registros, omitiendo migración", existing)
            return 0

        count = 0
        for flow in flows:
            try:
                self.add_incident(flow)
                count += 1
            except Exception as e:
                log.debug("Error migrando flujo: %s", e)

        log.info(" Migrados %d registros de JSON a SQLite", count)
        return count

    def close(self) -> None:
        """Cierra la conexión a la base de datos."""
        with self._conn_lock:
            self._conn.close()
        log.info("Base de datos cerrada")


# ──────────────────────────────────────────────
# Singleton global
# ──────────────────────────────────────────────

def get_database() -> Database:
    """Retorna la instancia singleton de la base de datos."""
    return Database()
