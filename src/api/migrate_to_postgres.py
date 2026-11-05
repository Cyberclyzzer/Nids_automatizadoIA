"""
migrate_to_postgres.py — Script de migración de datos de SQLite a PostgreSQL.

Transfiere usuarios, incidentes y logs de auditoría preservando IDs y secuencias.
"""

import os
import sys
import sqlite3
import psycopg2
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from config import BASE_DIR

SQLITE_PATH = BASE_DIR / "data" / "nids.db"

PG_HOST = os.environ.get("NIDS_PG_HOST", "localhost")
PG_PORT = int(os.environ.get("NIDS_PG_PORT", "5432"))
PG_USER = os.environ.get("NIDS_PG_USER", "postgres")
PG_PASS = os.environ.get("NIDS_PG_PASSWORD", "123456")
PG_DB = os.environ.get("NIDS_PG_DB", "nids")


def run_migration():
    if not SQLITE_PATH.exists():
        print(f"Base de datos SQLite no encontrada en {SQLITE_PATH}")
        return

    print(f"Conectando a PostgreSQL en {PG_HOST}:{PG_PORT}/{PG_DB}...")
    pg_conn = psycopg2.connect(
        host=PG_HOST, port=PG_PORT, user=PG_USER, password=PG_PASS, dbname=PG_DB
    )
    pg_cur = pg_conn.cursor()

    # Crear tablas
    pg_cur.execute("""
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
    pg_conn.commit()

    sqlite_conn = sqlite3.connect(str(SQLITE_PATH))
    sqlite_conn.row_factory = sqlite3.Row

    # Migrar usuarios
    pg_cur.execute("SELECT COUNT(*) FROM users")
    if pg_cur.fetchone()[0] == 0:
        users = sqlite_conn.execute("SELECT * FROM users").fetchall()
        for u in users:
            pg_cur.execute(
                """INSERT INTO users (id, username, email, password_hash, full_name, role, is_active, created_at, last_login)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                (u['id'], u['username'], u['email'], u['password_hash'], u['full_name'], u['role'], u['is_active'], u['created_at'], u['last_login'])
            )
        pg_cur.execute("SELECT setval('users_id_seq', COALESCE((SELECT MAX(id) FROM users), 1))")
        print(f"Migrados {len(users)} usuarios a PostgreSQL")
    else:
        print("Tabla users ya contiene registros en PostgreSQL.")

    # Migrar incidentes
    pg_cur.execute("SELECT COUNT(*) FROM incidents")
    if pg_cur.fetchone()[0] == 0:
        incidents = sqlite_conn.execute("SELECT * FROM incidents").fetchall()
        insert_sql = """INSERT INTO incidents 
            (id, src_ip, dst_ip, src_port, dst_port, protocol, proto_name, duration,
             orig_bytes, resp_bytes, orig_pkts, resp_pkts, total_bytes, total_pkts,
             timestamp, prediction, label, confidence, is_threat, severity, recommendation)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)"""
        for inc in incidents:
            pg_cur.execute(insert_sql, tuple(inc))
        pg_cur.execute("SELECT setval('incidents_id_seq', COALESCE((SELECT MAX(id) FROM incidents), 1))")
        print(f"Migrados {len(incidents)} incidentes a PostgreSQL")
    else:
        print("Tabla incidents ya contiene registros en PostgreSQL.")

    # Migrar audit_logs
    pg_cur.execute("SELECT COUNT(*) FROM audit_logs")
    if pg_cur.fetchone()[0] == 0:
        logs = sqlite_conn.execute("SELECT * FROM audit_logs").fetchall()
        for l in logs:
            pg_cur.execute(
                """INSERT INTO audit_logs (id, user_id, action, details, ip_address, timestamp)
                   VALUES (%s, %s, %s, %s, %s, %s)""",
                (l['id'], l['user_id'], l['action'], l['details'], l['ip_address'], l['timestamp'])
            )
        pg_cur.execute("SELECT setval('audit_logs_id_seq', COALESCE((SELECT MAX(id) FROM audit_logs), 1))")
        print(f"Migrados {len(logs)} audit logs a PostgreSQL")
    else:
        print("Tabla audit_logs ya contiene registros en PostgreSQL.")

    pg_conn.commit()
    sqlite_conn.close()
    pg_conn.close()
    print("Migracion completada exitosamente!")


if __name__ == "__main__":
    run_migration()

