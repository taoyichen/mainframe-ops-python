"""Portable nine-table ANSI-92 SQL storage contract working identically across PostgreSQL 19, SQLite 3 WAL, and ODBC."""

from __future__ import annotations

import hashlib
from typing import Any

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine


PORTABLE_NINE_TABLE_SQL_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS core_closed_contracts (
        contract_uri                VARCHAR(160) NOT NULL,
        contract_version            VARCHAR(32)  NOT NULL,
        display_title               VARCHAR(160) NOT NULL,
        closed_asn1_definition      TEXT         NOT NULL,
        smtlib2_invariant_theory    TEXT         NOT NULL,
        definition_sha256           VARCHAR(64)  NOT NULL,
        hybrid_logical_clock        BIGINT       NOT NULL,
        PRIMARY KEY (contract_uri, contract_version)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS core_contract_lenses (
        source_contract_uri         VARCHAR(160) NOT NULL,
        source_contract_version     VARCHAR(32)  NOT NULL,
        target_contract_uri         VARCHAR(160) NOT NULL,
        target_contract_version     VARCHAR(32)  NOT NULL,
        morphism_kind               VARCHAR(32)  NOT NULL,
        declarative_mapping_der     TEXT         NOT NULL,
        smtlib2_proof_sha256        VARCHAR(64)  NOT NULL,
        hybrid_logical_clock        BIGINT       NOT NULL,
        PRIMARY KEY (source_contract_uri, source_contract_version, target_contract_uri, target_contract_version)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS core_domain_records (
        record_identifier           VARCHAR(36)  PRIMARY KEY,
        tenant_identifier           VARCHAR(64)  NOT NULL DEFAULT 'primary',
        contract_uri                VARCHAR(160) NOT NULL,
        contract_version            VARCHAR(32)  NOT NULL,
        title_summary               VARCHAR(512) NOT NULL,
        status_facet                VARCHAR(64),
        effective_or_due_iso_date   VARCHAR(40),
        canonical_der_base64        TEXT         NOT NULL,
        closed_jer_json_view        TEXT         NOT NULL,
        canonical_der_sha256        VARCHAR(64)  NOT NULL,
        last_modified_by_plugin     VARCHAR(128) NOT NULL,
        hybrid_logical_clock        BIGINT       NOT NULL,
        deleted_logical_clock       BIGINT
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_domain_records_contract ON core_domain_records (tenant_identifier, contract_uri, deleted_logical_clock)",
    "CREATE INDEX IF NOT EXISTS idx_domain_records_due_date ON core_domain_records (tenant_identifier, effective_or_due_iso_date)",
    """
    CREATE TABLE IF NOT EXISTS core_instance_configuration (
        configuration_key           VARCHAR(128) PRIMARY KEY,
        canonical_der_base64        TEXT         NOT NULL,
        hybrid_logical_clock        BIGINT       NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS core_replication_outbox (
        hybrid_logical_clock        BIGINT       NOT NULL,
        target_table_name           VARCHAR(64)  NOT NULL,
        record_primary_key          VARCHAR(256) NOT NULL,
        uper_wire_frame_base64      TEXT         NOT NULL,
        wire_frame_sha256           VARCHAR(64)  NOT NULL,
        PRIMARY KEY (hybrid_logical_clock, target_table_name, record_primary_key)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS core_replication_peers (
        peer_tower_identifier       VARCHAR(64)  PRIMARY KEY,
        last_acknowledged_clock     BIGINT       NOT NULL,
        last_verified_state_sha256  VARCHAR(64)  NOT NULL,
        updated_utc_timestamp       VARCHAR(40)  NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS vault_passkey_wrappers (
        credential_identifier_b64   VARCHAR(256) PRIMARY KEY,
        authenticator_label         VARCHAR(128) NOT NULL,
        cose_public_key_base64      TEXT         NOT NULL,
        prf_salt_32bytes_base64     VARCHAR(64)  NOT NULL,
        wrapped_master_key_der_b64  TEXT         NOT NULL,
        signature_counter           BIGINT       NOT NULL,
        hybrid_logical_clock        BIGINT       NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS vault_encrypted_credentials (
        secret_identifier           VARCHAR(128) PRIMARY KEY,
        secret_scope                VARCHAR(32)  NOT NULL,
        target_environment_name     VARCHAR(128) NOT NULL,
        encrypted_envelope_der_b64  TEXT         NOT NULL,
        envelope_sha256             VARCHAR(64)  NOT NULL,
        hybrid_logical_clock        BIGINT       NOT NULL,
        deleted_logical_clock       BIGINT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS compute_loading_profiles (
        profile_identifier          VARCHAR(64)  PRIMARY KEY,
        display_name                VARCHAR(160) NOT NULL,
        closed_profile_der_base64   TEXT         NOT NULL,
        hybrid_logical_clock        BIGINT       NOT NULL,
        deleted_logical_clock       BIGINT
    )
    """,
)


def create_and_initialize_portable_sql_engine(database_url: str) -> Engine:
    """Creates a SQLAlchemy engine for PostgreSQL, SQLite 3 WAL, or ODBC and initializes the 9 fixed tables."""
    connect_arguments: dict[str, Any] = {}
    if database_url.startswith("sqlite"):
        connect_arguments["check_same_thread"] = False

    sql_engine = create_engine(database_url, connect_args=connect_arguments, pool_pre_ping=True)

    if database_url.startswith("sqlite"):
        @event.listens_for(sql_engine, "connect")
        def _configure_sqlite_wal(dbapi_connection: Any, _connection_record: Any) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.execute("PRAGMA synchronous=NORMAL;")
            cursor.execute("PRAGMA busy_timeout=5000;")
            cursor.close()

    with sql_engine.begin() as connection:
        for ddl_statement in PORTABLE_NINE_TABLE_SQL_STATEMENTS:
            connection.execute(text(ddl_statement))

    return sql_engine


def compute_canonical_database_state_sha256(sql_engine: Engine) -> str:
    """Computes a deterministic engine-independent SHA-256 digest across domain records and encrypted vault envelopes."""
    digest = hashlib.sha256()
    with sql_engine.connect() as connection:
        domain_rows = connection.execute(
            text(
                "SELECT record_identifier, contract_uri, contract_version, canonical_der_sha256, "
                "hybrid_logical_clock, COALESCE(deleted_logical_clock, -1) "
                "FROM core_domain_records ORDER BY record_identifier ASC"
            )
        ).fetchall()
        for row in domain_rows:
            digest.update(f"DOMAIN|{row[0]}|{row[1]}|{row[2]}|{row[3]}|{row[4]}|{row[5]}\n".encode("utf-8"))

        vault_rows = connection.execute(
            text(
                "SELECT secret_identifier, secret_scope, envelope_sha256, "
                "hybrid_logical_clock, COALESCE(deleted_logical_clock, -1) "
                "FROM vault_encrypted_credentials ORDER BY secret_identifier ASC"
            )
        ).fetchall()
        for row in vault_rows:
            digest.update(f"VAULT|{row[0]}|{row[1]}|{row[2]}|{row[3]}|{row[4]}\n".encode("utf-8"))

    return digest.hexdigest()
