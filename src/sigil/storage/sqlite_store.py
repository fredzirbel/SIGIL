"""SQLite storage for rules, results, and coverage snapshots.

Provides a lightweight persistence layer that stores validation, conversion,
and test results alongside ATT&CK coverage snapshots. All data is serialised
to a single SQLite database file so the entire history of pipeline runs can
be queried offline.

Security note: parameterised queries are used throughout to prevent SQL
injection — no user-supplied values are interpolated into SQL strings.
"""

from __future__ import annotations

import json
import sqlite3

from sigil.models import (
    ConversionResult,
    CoverageReport,
    TestResult,
    ValidationResult,
)


class SqliteStore:
    """SQLite-backed persistence for SIGIL pipeline artefacts.

    Attributes:
        db_path: Filesystem path to the SQLite database file.
    """

    def __init__(self, db_path: str = "sigil.db") -> None:
        """Initialise the store and create tables if they do not exist.

        Args:
            db_path: Path to the SQLite database file.  Defaults to
                ``sigil.db`` in the current working directory.
        """
        self.db_path = db_path
        self._init_db()

    # ------------------------------------------------------------------
    # Schema bootstrap
    # ------------------------------------------------------------------

    def _init_db(self) -> None:
        """Create tables if they do not already exist.

        Tables:
            rules              – rule file metadata (path, title, id).
            validation_results – per-rule validation outcomes.
            conversion_results – per-rule SIEM query conversions.
            test_results       – per-rule / per-log test verdicts.
            coverage_snapshots – point-in-time ATT&CK coverage reports.
        """
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS rules (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_id     TEXT NOT NULL,
                    rule_path   TEXT NOT NULL,
                    title       TEXT NOT NULL DEFAULT '',
                    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
                );

                CREATE TABLE IF NOT EXISTS validation_results (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_path   TEXT NOT NULL,
                    valid       INTEGER NOT NULL,
                    errors      TEXT NOT NULL DEFAULT '[]',
                    warnings    TEXT NOT NULL DEFAULT '[]',
                    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
                );

                CREATE TABLE IF NOT EXISTS conversion_results (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_id         TEXT NOT NULL,
                    rule_title      TEXT NOT NULL DEFAULT '',
                    target          TEXT NOT NULL,
                    query           TEXT NOT NULL DEFAULT '',
                    pipeline_applied TEXT NOT NULL DEFAULT '',
                    errors          TEXT NOT NULL DEFAULT '[]',
                    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
                );

                CREATE TABLE IF NOT EXISTS test_results (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_id         TEXT NOT NULL,
                    log_file        TEXT NOT NULL,
                    expected_match  INTEGER NOT NULL,
                    actual_match    INTEGER NOT NULL,
                    verdict         TEXT NOT NULL,
                    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
                );

                CREATE TABLE IF NOT EXISTS coverage_snapshots (
                    id                       INTEGER PRIMARY KEY AUTOINCREMENT,
                    total_techniques_covered INTEGER NOT NULL,
                    total_techniques_in_matrix INTEGER NOT NULL,
                    coverage_percentage      REAL NOT NULL,
                    tactics_json             TEXT NOT NULL DEFAULT '{}',
                    gaps_json                TEXT NOT NULL DEFAULT '[]',
                    generated_at             TEXT NOT NULL,
                    created_at               TEXT NOT NULL DEFAULT (datetime('now'))
                );
                """
            )

    # ------------------------------------------------------------------
    # Connection helper
    # ------------------------------------------------------------------

    def _connect(self) -> sqlite3.Connection:
        """Open a connection to the database with row-factory enabled.

        Returns:
            An open ``sqlite3.Connection``.
        """
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    # ------------------------------------------------------------------
    # Validation results
    # ------------------------------------------------------------------

    def save_validation_results(self, results: list[ValidationResult]) -> None:
        """Persist a batch of validation results.

        Args:
            results: List of :class:`ValidationResult` from a validation run.
        """
        with self._connect() as conn:
            conn.executemany(
                """
                INSERT INTO validation_results (rule_path, valid, errors, warnings)
                VALUES (?, ?, ?, ?)
                """,
                [
                    (
                        r.rule_path,
                        int(r.valid),
                        json.dumps(r.errors),
                        json.dumps(r.warnings),
                    )
                    for r in results
                ],
            )

    def get_validation_results(
        self, limit: int = 100
    ) -> list[dict]:
        """Return the most recent validation results.

        Args:
            limit: Maximum number of rows to return.

        Returns:
            List of result dicts ordered by newest first.
        """
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT rule_path, valid, errors, warnings, created_at
                FROM validation_results
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

        return [
            {
                "rule_path": row["rule_path"],
                "valid": bool(row["valid"]),
                "errors": json.loads(row["errors"]),
                "warnings": json.loads(row["warnings"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    # ------------------------------------------------------------------
    # Conversion results
    # ------------------------------------------------------------------

    def save_conversion_results(self, results: list[ConversionResult]) -> None:
        """Persist a batch of conversion results.

        Args:
            results: List of :class:`ConversionResult` from a conversion run.
        """
        with self._connect() as conn:
            conn.executemany(
                """
                INSERT INTO conversion_results
                    (rule_id, rule_title, target, query, pipeline_applied, errors)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        r.rule_id,
                        r.rule_title,
                        r.target,
                        r.query,
                        r.pipeline_applied,
                        json.dumps(r.errors),
                    )
                    for r in results
                ],
            )

    def get_conversion_results(
        self, limit: int = 100
    ) -> list[dict]:
        """Return the most recent conversion results.

        Args:
            limit: Maximum number of rows to return.

        Returns:
            List of result dicts ordered by newest first.
        """
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT rule_id, rule_title, target, query,
                       pipeline_applied, errors, created_at
                FROM conversion_results
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

        return [
            {
                "rule_id": row["rule_id"],
                "rule_title": row["rule_title"],
                "target": row["target"],
                "query": row["query"],
                "pipeline_applied": row["pipeline_applied"],
                "errors": json.loads(row["errors"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    # ------------------------------------------------------------------
    # Test results
    # ------------------------------------------------------------------

    def save_test_results(self, results: list[TestResult]) -> None:
        """Persist a batch of test results.

        Args:
            results: List of :class:`TestResult` from a testing run.
        """
        with self._connect() as conn:
            conn.executemany(
                """
                INSERT INTO test_results
                    (rule_id, log_file, expected_match, actual_match, verdict)
                VALUES (?, ?, ?, ?, ?)
                """,
                [
                    (
                        r.rule_id,
                        r.log_file,
                        int(r.expected_match),
                        int(r.actual_match),
                        r.verdict.value,
                    )
                    for r in results
                ],
            )

    def get_test_results(self, limit: int = 100) -> list[dict]:
        """Return the most recent test results.

        Args:
            limit: Maximum number of rows to return.

        Returns:
            List of result dicts ordered by newest first.
        """
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT rule_id, log_file, expected_match, actual_match,
                       verdict, created_at
                FROM test_results
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

        return [
            {
                "rule_id": row["rule_id"],
                "log_file": row["log_file"],
                "expected_match": bool(row["expected_match"]),
                "actual_match": bool(row["actual_match"]),
                "verdict": row["verdict"],
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    # ------------------------------------------------------------------
    # Coverage snapshots
    # ------------------------------------------------------------------

    def save_coverage_snapshot(self, report: CoverageReport) -> None:
        """Persist a point-in-time ATT&CK coverage snapshot.

        Args:
            report: A :class:`CoverageReport` generated by the coverage mapper.
        """
        # Serialise nested Pydantic models to JSON-safe dicts
        tactics_json = json.dumps(
            {
                tactic: [cov.model_dump() for cov in coverages]
                for tactic, coverages in report.tactics.items()
            }
        )
        gaps_json = json.dumps([g.model_dump() for g in report.gaps])

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO coverage_snapshots
                    (total_techniques_covered, total_techniques_in_matrix,
                     coverage_percentage, tactics_json, gaps_json, generated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    report.total_techniques_covered,
                    report.total_techniques_in_matrix,
                    report.coverage_percentage,
                    tactics_json,
                    gaps_json,
                    report.generated_at.isoformat(),
                ),
            )

    def get_latest_coverage(self) -> dict | None:
        """Return the most recent ATT&CK coverage snapshot.

        Returns:
            A dict with coverage fields, or ``None`` if no snapshots exist.
        """
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT total_techniques_covered, total_techniques_in_matrix,
                       coverage_percentage, tactics_json, gaps_json,
                       generated_at, created_at
                FROM coverage_snapshots
                ORDER BY created_at DESC
                LIMIT 1
                """
            ).fetchone()

        if row is None:
            return None

        return {
            "total_techniques_covered": row["total_techniques_covered"],
            "total_techniques_in_matrix": row["total_techniques_in_matrix"],
            "coverage_percentage": row["coverage_percentage"],
            "tactics": json.loads(row["tactics_json"]),
            "gaps": json.loads(row["gaps_json"]),
            "generated_at": row["generated_at"],
            "created_at": row["created_at"],
        }

    def get_coverage_history(self, limit: int = 30) -> list[dict]:
        """Return recent coverage snapshots for trend analysis.

        Args:
            limit: Maximum number of snapshots to return.

        Returns:
            List of coverage summary dicts, newest first.
        """
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT total_techniques_covered, total_techniques_in_matrix,
                       coverage_percentage, generated_at, created_at
                FROM coverage_snapshots
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

        return [
            {
                "total_techniques_covered": row["total_techniques_covered"],
                "total_techniques_in_matrix": row["total_techniques_in_matrix"],
                "coverage_percentage": row["coverage_percentage"],
                "generated_at": row["generated_at"],
                "created_at": row["created_at"],
            }
            for row in rows
        ]
