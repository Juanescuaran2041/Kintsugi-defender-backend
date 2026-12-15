"""Athena adapter for LogQueryPort (G2, task 2.5).

Implements the two queries of the port:

- ``query_cloudtrail``: live mode. Starts a query over the CloudTrail table and
  polls until it finishes or the timeout runs out (R11.1, R11.3). When the
  timeout expires it returns whatever is available, flagged with
  ``timeout_expired=True``, without blocking the flow.
- ``query_replay_dataset``: replay mode. Queries the replay table, filtered by
  the S3 path of the configured dataset (R11.2).

The CloudTrail table columns in Athena come back lowercase (``eventid``,
``eventname``...), while the rest of the system expects the original CloudTrail
keys (``eventID``, ``eventName``...). The adapter normalizes both forms and
deserializes the structs (``useridentity``, ``resources``) that Athena hands over
as JSON text.

The Athena client is injected in the constructor so tests can fake it.
"""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable
from typing import Any

import boto3
from botocore.exceptions import ClientError

from src.domain.ports.log_query_port import LogQueryPort, QueryResult
from src.shared.config import Config
from src.shared.exceptions import InfrastructureError

logger = logging.getLogger(__name__)

# Terminal states of an Athena execution.
_TERMINAL_STATES = {"SUCCEEDED", "FAILED", "CANCELLED"}

_DELIVERY_WAIT = 30

# CloudTrail table columns -> CloudTrail event keys.
_COLUMN_TO_KEY: dict[str, str] = {
    "eventid": "eventID",
    "eventtime": "eventTime",
    "eventname": "eventName",
    "sourceipaddress": "sourceIPAddress",
    "useragent": "userAgent",
    "useridentity": "userIdentity",
    "resources": "resources",
    "errormessage": "errorMessage",
    "awsregion": "awsRegion",
    "eventtype": "eventType",
    "requestid": "requestID",
    "requestparameters": "requestParameters",
    "responseelements": "responseElements",
    "recipientaccountid": "recipientAccountId",
    "eventsource": "eventSource",
}


class AthenaLogQuery(LogQueryPort):
    """LogQueryPort implemented on Amazon Athena."""

    def __init__(
        self,
        config: Config,
        client: Any | None = None,
        *,
        poll_interval: float = 1.0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        expected_events: int = 0,
    ) -> None:
        self._config = config
        self._client = client or boto3.client("athena", region_name=config.region)
        self._poll_interval = poll_interval
        self._clock = clock
        self._sleep = sleep
        # In live mode the query is retried until this many distinct eventNames show up
        # (CloudTrail takes its time).
        self._expected = expected_events

    # --- LogQueryPort -------------------------------------------------

    def query_cloudtrail(
        self, run_id: str, start_time: str, end_time: str, timeout_seconds: int
    ) -> QueryResult:
        """Waits for CloudTrail to deliver the decoy events (this takes minutes)."""
        user = self._escape(self._config.decoy_user_name)
        where = self._time_filter(start_time, end_time)
        where = f"{where} AND " if where else "WHERE "
        where += f"useridentity LIKE '%{user}%'"
        sql = self._build_sql(self._config.athena_cloudtrail_table, where)
        deadline = self._clock() + max(timeout_seconds, 0)
        events: list[dict[str, Any]] = []
        while True:
            query = self._run_query(sql, max(deadline - self._clock(), 0))
            events = query.events or events
            if not query.timeout_expired and len({e.get("eventName") for e in events}) >= self._expected:
                return QueryResult(events=events)
            if self._clock() >= deadline:
                return QueryResult(events=events, timeout_expired=True)
            self._sleep(_DELIVERY_WAIT)

    def query_replay_dataset(self, s3_path: str) -> QueryResult:
        """Queries the replay table, filtered by the S3 path of the dataset."""
        where = ""
        if s3_path:
            path = self._escape(s3_path.rstrip("/"))
            where = f"""WHERE "$path" LIKE '{path}/%'"""
        sql = self._build_sql(self._config.athena_replay_table, where)
        return self._run_query(sql, self._config.cloudtrail_poll_timeout_seconds)

    # --- Query construction ---------------------------------------------

    def _build_sql(self, table: str, where: str) -> str:
        db = self._config.athena_database
        sql = f'SELECT * FROM "{db}"."{table}"'
        if where:
            sql = f"{sql} {where}"
        return sql

    @staticmethod
    def _time_filter(start_time: str, end_time: str) -> str:
        """Filters on eventtime when the use case supplies the window."""
        conditions: list[str] = []
        if start_time:
            conditions.append(f"eventtime >= '{AthenaLogQuery._escape(start_time)}'")
        if end_time:
            conditions.append(f"eventtime <= '{AthenaLogQuery._escape(end_time)}'")
        if not conditions:
            return ""
        return "WHERE " + " AND ".join(conditions)

    @staticmethod
    def _escape(value: str) -> str:
        """Escapes single quotes so the SQL does not break."""
        return value.replace("'", "''")

    # --- Execution and polling -------------------------------------------

    def _run_query(self, sql: str, timeout_seconds: int) -> QueryResult:
        query_id = self._start_query(sql)
        deadline = self._clock() + max(timeout_seconds, 0)

        while True:
            state = self._query_state(query_id)
            if state in _TERMINAL_STATES:
                break
            if self._clock() >= deadline:
                logger.warning(
                    "Athena timed out after %ss (query %s); carrying on with what is available",
                    timeout_seconds,
                    query_id,
                )
                return QueryResult(events=[], timeout_expired=True)
            self._sleep(self._poll_interval)

        if state != "SUCCEEDED":
            reason = self._failure_reason(query_id)
            raise InfrastructureError(
                f"Athena query {query_id} ended in state {state}: {reason}"
            )

        return QueryResult(events=self._read_results(query_id))

    def _start_query(self, sql: str) -> str:
        try:
            response = self._client.start_query_execution(
                QueryString=sql,
                QueryExecutionContext={"Database": self._config.athena_database},
                WorkGroup=self._config.athena_workgroup,
            )
        except ClientError as exc:
            raise InfrastructureError(f"Could not start the Athena query: {exc}") from exc
        return response["QueryExecutionId"]

    def _query_state(self, query_id: str) -> str:
        try:
            response = self._client.get_query_execution(QueryExecutionId=query_id)
        except ClientError as exc:
            raise InfrastructureError(f"Could not read the Athena query state: {exc}") from exc
        return response["QueryExecution"]["Status"]["State"]

    def _failure_reason(self, query_id: str) -> str:
        try:
            response = self._client.get_query_execution(QueryExecutionId=query_id)
        except ClientError:
            return "no detail"
        return response["QueryExecution"]["Status"].get("StateChangeReason", "no detail")

    # --- Reading the results ---------------------------------------------

    def _read_results(self, query_id: str) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        next_token: str | None = None

        while True:
            kwargs: dict[str, Any] = {"QueryExecutionId": query_id}
            if next_token:
                kwargs["NextToken"] = next_token
            try:
                page = self._client.get_query_results(**kwargs)
            except ClientError as exc:
                raise InfrastructureError(f"Could not read the results: {exc}") from exc

            names = [
                col.get("Name", "").lower()
                for col in page["ResultSet"]["ResultSetMetadata"]["ColumnInfo"]
            ]
            columns = [self._map_column(name) for name in names]

            for row in page["ResultSet"]["Rows"]:
                data = row.get("Data", [])
                # Athena repeats the header on every page: drop it.
                if self._is_header(names, data):
                    continue
                events.append(self._row_to_event(columns, data))

            next_token = page.get("NextToken")
            if not next_token:
                break

        return events

    @staticmethod
    def _is_header(names: list[str], data: list[dict[str, Any]]) -> bool:
        values = [str(cell.get("VarCharValue", "")).lower() for cell in data]
        return values == names

    @staticmethod
    def _map_column(name: str) -> str:
        return _COLUMN_TO_KEY.get(name, name)

    def _row_to_event(
        self, columns: list[str], data: list[dict[str, Any]]
    ) -> dict[str, Any]:
        event: dict[str, Any] = {}
        for column, cell in zip(columns, data):
            event[column] = self._convert_value(cell.get("VarCharValue"))
        return event

    @staticmethod
    def _convert_value(value: str | None) -> Any:
        if value is None:
            return None
        trimmed = value.strip()
        if trimmed.startswith(("{", "[")):
            try:
                return json.loads(trimmed)
            except json.JSONDecodeError:
                return value
        return value
