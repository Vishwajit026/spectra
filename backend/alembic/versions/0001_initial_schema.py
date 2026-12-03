"""Initial TimescaleDB schema migration for Spectra.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-01 00:00:00+00:00
"""

from __future__ import annotations

from alembic import op

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Create core tables and TimescaleDB hypertables."""
    op.execute("CREATE EXTENSION IF NOT EXISTS timescaledb;")
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS flows (
            id BIGSERIAL,
            ts TIMESTAMPTZ NOT NULL,
            src_ip VARCHAR(45) NOT NULL,
            src_port INTEGER NOT NULL,
            dst_ip VARCHAR(45) NOT NULL,
            dst_port INTEGER NOT NULL,
            proto VARCHAR(10) NOT NULL,
            packets BIGINT DEFAULT 0,
            bytes BIGINT DEFAULT 0,
            duration DOUBLE PRECISION DEFAULT 0.0,
            service VARCHAR(50),
            conn_state VARCHAR(20),
            ja3 VARCHAR(64),
            ja3s VARCHAR(64),
            sni VARCHAR(255),
            dns_query VARCHAR(255),
            dns_rcode VARCHAR(20),
            http_host VARCHAR(255),
            http_uri VARCHAR(1024),
            http_user_agent VARCHAR(512),
            http_status INTEGER,
            threat_score DOUBLE PRECISION DEFAULT 0.0,
            anomaly_score DOUBLE PRECISION DEFAULT 0.0,
            PRIMARY KEY (id, ts),
            CONSTRAINT uq_flows_tuple UNIQUE (ts, src_ip, src_port, dst_ip, dst_port, proto)
        );
        SELECT create_hypertable('flows', 'ts', if_not_exists => TRUE);
        """
    )
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS alerts (
            id BIGSERIAL,
            ts TIMESTAMPTZ NOT NULL,
            flow_id BIGINT,
            src_ip VARCHAR(45) NOT NULL,
            dst_ip VARCHAR(45) NOT NULL,
            src_port INTEGER,
            dst_port INTEGER,
            proto VARCHAR(10) NOT NULL,
            source VARCHAR(30) NOT NULL,
            rule_id VARCHAR(100),
            rule_name VARCHAR(255),
            threat_score DOUBLE PRECISION NOT NULL,
            confidence DOUBLE PRECISION NOT NULL,
            severity VARCHAR(20) NOT NULL,
            mitre_tactic_ids VARCHAR[] DEFAULT '{}',
            mitre_technique_ids VARCHAR[] DEFAULT '{}',
            explanation JSONB DEFAULT '{}'::jsonb,
            status VARCHAR(20) DEFAULT 'new',
            assignee VARCHAR(100),
            notes TEXT,
            PRIMARY KEY (id, ts)
        );
        SELECT create_hypertable('alerts', 'ts', if_not_exists => TRUE);
        """
    )
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS model_metrics (
            id BIGSERIAL,
            ts TIMESTAMPTZ NOT NULL,
            model_name VARCHAR(100) NOT NULL,
            model_version VARCHAR(50) NOT NULL,
            precision DOUBLE PRECISION,
            recall DOUBLE PRECISION,
            f1 DOUBLE PRECISION,
            auc_roc DOUBLE PRECISION,
            auc_pr DOUBLE PRECISION,
            false_positives_per_day DOUBLE PRECISION,
            feature_drift_js DOUBLE PRECISION,
            prediction_drift_ks DOUBLE PRECISION,
            PRIMARY KEY (id, ts)
        );
        SELECT create_hypertable('model_metrics', 'ts', if_not_exists => TRUE);
        """
    )


def downgrade() -> None:
    """Drop TimescaleDB hypertables."""
    op.execute("DROP TABLE IF EXISTS model_metrics CASCADE;")
    op.execute("DROP TABLE IF EXISTS alerts CASCADE;")
    op.execute("DROP TABLE IF EXISTS flows CASCADE;")
