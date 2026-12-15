"""Tests for AthenaLogQuery (G2, task 2.5) with a fake Athena client."""

from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

from src.adapters.outbound.athena_log_query import AthenaLogQuery
from src.shared.config import Config
from src.shared.exceptions import InfrastructureError


def _make_config(**overrides: str) -> Config:
    env = {
        "AWS_DEFAULT_REGION": "us-east-1",
        "ATHENA_DATABASE": "kintsugi",
        "ATHENA_WORKGROUP": "kintsugi-wg",
        "ATHENA_CLOUDTRAIL_TABLE": "cloudtrail_logs",
        "ATHENA_REPLAY_TABLE": "cloudtrail_replay",
        "CLOUDTRAIL_POLL_TIMEOUT_SECONDS": "10",
    }
    env.update(overrides)
    return Config.from_env(env)


def _page(columns: list[str], rows: list[list[str]], next_token: str | None = None):
    """Builds a get_query_results reply with a header row plus data rows."""
    rows = [
        {"Data": [{"VarCharValue": col} for col in columns]},
        *[
            {"Data": [{"VarCharValue": value} for value in row]}
            for row in rows
        ],
    ]
    page = {
        "ResultSet": {
            "ResultSetMetadata": {"ColumnInfo": [{"Name": col} for col in columns]},
            "Rows": rows,
        }
    }
    if next_token:
        page["NextToken"] = next_token
    return page


def _client(statuses: list[str], results: list[dict]):
    """Mock Athena client with a sequence of states and result pages."""
    client = MagicMock()
    client.start_query_execution.return_value = {"QueryExecutionId": "q-1"}

    def get_query_execution(QueryExecutionId, **kwargs):
        status = statuses.pop(0) if len(statuses) > 1 else statuses[0]
        return {
            "QueryExecution": {
                "QueryExecutionId": QueryExecutionId,
                "Status": {"State": status, "StateChangeReason": "failure detail"},
            }
        }

    client.get_query_execution.side_effect = get_query_execution
    client.get_query_results.side_effect = results
    return client


def _make(statuses=None, results=None, clock=None, sleep=None, **env) -> AthenaLogQuery:
    statuses = statuses or ["SUCCEEDED"]
    results = results or [_page(["eventid"], [])]
    return AthenaLogQuery(
        _make_config(**env),
        client=_client(statuses, results),
        poll_interval=1.0,
        clock=clock or (lambda: 0.0),
        sleep=sleep or (lambda _s: None),
    )


def test_query_cloudtrail_maps_columns_and_rows():
    """Maps Athena columns to CloudTrail keys and skips the header."""
    results = [
        _page(
            ["eventid", "eventname", "sourceipaddress", "useragent"],
            [["e-1", "GetCallerIdentity", "1.2.3.4", "aws-cli/2"]],
        )
    ]
    query = _make(statuses=["RUNNING", "SUCCEEDED"], results=results)

    result = query.query_cloudtrail("r1", "", "", timeout_seconds=10)

    assert result.timeout_expired is False
    assert result.events == [
        {
            "eventID": "e-1",
            "eventName": "GetCallerIdentity",
            "sourceIPAddress": "1.2.3.4",
            "userAgent": "aws-cli/2",
        }
    ]


def test_query_cloudtrail_filters_by_time_window():
    """start_time and end_time become conditions on eventtime."""
    query = _make()
    query.query_cloudtrail("r1", "2026-01-01T00:00:00Z", "2026-01-01T01:00:00Z", 10)

    sql = query._client.start_query_execution.call_args.kwargs["QueryString"]
    assert 'FROM "kintsugi"."cloudtrail_logs"' in sql
    assert "eventtime >= '2026-01-01T00:00:00Z'" in sql
    assert "eventtime <= '2026-01-01T01:00:00Z'" in sql


def test_query_cloudtrail_without_window_filters_only_the_decoy():
    """Without start_time/end_time, only the decoy user is filtered on."""
    query = _make()
    query.query_cloudtrail("r1", "", "", 10)

    sql = query._client.start_query_execution.call_args.kwargs["QueryString"]
    assert "eventtime" not in sql
    assert "useridentity LIKE '%" in sql


def test_query_cloudtrail_uses_workgroup_and_database():
    """The query runs in the configured workgroup and database."""
    query = _make()
    query.query_cloudtrail("r1", "", "", 10)

    kwargs = query._client.start_query_execution.call_args.kwargs
    assert kwargs["WorkGroup"] == "kintsugi-wg"
    assert kwargs["QueryExecutionContext"] == {"Database": "kintsugi"}


def test_query_cloudtrail_timeout_returns_empty_without_blocking():
    """When the timeout expires it returns empty with timeout_expired=True."""

    class Reloj:
        def __init__(self) -> None:
            self.now = 0.0

        def __call__(self) -> float:
            return self.now

        def dormir(self, segundos: float) -> None:
            self.now += segundos

    reloj = Reloj()
    query = _make(
        statuses=["RUNNING"],
        clock=reloj,
        sleep=reloj.dormir,
        CLOUDTRAIL_POLL_TIMEOUT_SECONDS="3",
    )

    result = query.query_cloudtrail("r1", "", "", timeout_seconds=3)

    assert result.events == []
    assert result.timeout_expired is True
    assert query._client.get_query_execution.call_count == 4


def test_query_cloudtrail_failed_state_raises_infra_error():
    """A FAILED state becomes an InfrastructureError."""
    query = _make(statuses=["FAILED"])

    with pytest.raises(InfrastructureError, match="FAILED"):
        query.query_cloudtrail("r1", "", "", 10)


def test_query_replay_filters_by_s3_path():
    """Replay mode queries the replay table with a partition filter."""
    query = _make()
    query.query_replay_dataset("s3://bucket/dataset/")

    sql = query._client.start_query_execution.call_args.kwargs["QueryString"]
    assert 'FROM "kintsugi"."cloudtrail_replay"' in sql
    assert '"$path" LIKE' in sql
    assert "s3://bucket/dataset/%" in sql


def test_query_replay_without_path_does_not_filter():
    """Without an S3 path, replay mode queries the whole table."""
    query = _make()
    query.query_replay_dataset("")

    sql = query._client.start_query_execution.call_args.kwargs["QueryString"]
    assert "WHERE" not in sql


def test_deserializes_json_structs():
    """useridentity and resources go from JSON text to objects."""
    results = [
        _page(
            ["eventid", "useridentity", "resources"],
            [
                [
                    "e-2",
                    '{"accessKeyId": "AKIAEXAMPLE"}',
                    '[{"ARN": "arn:aws:iam::123:user/u1"}]',
                ]
            ],
        )
    ]
    query = _make(results=results)

    result = query.query_cloudtrail("r1", "", "", 10)

    event = result.events[0]
    assert event["userIdentity"] == {"accessKeyId": "AKIAEXAMPLE"}
    assert event["resources"] == [{"ARN": "arn:aws:iam::123:user/u1"}]


def test_pagination_joins_results():
    """With NextToken every page is read and each header is skipped."""
    results = [
        _page(["eventid"], [["e-1"]], next_token="t-1"),
        _page(["eventid"], [["e-2"]]),
    ]
    query = _make(results=results)

    result = query.query_cloudtrail("r1", "", "", 10)

    assert [e["eventID"] for e in result.events] == ["e-1", "e-2"]
    assert query._client.get_query_results.call_count == 2


def test_escapes_quotes_in_the_window():
    """Single quotes in the filter are doubled so the SQL does not break."""
    query = _make()
    query.query_cloudtrail("r1", "2026-01-01'--", "", 10)

    sql = query._client.start_query_execution.call_args.kwargs["QueryString"]
    assert "2026-01-01''--" in sql


def test_error_starting_query_raises_infra_error():
    """A ClientError while starting the query becomes an InfrastructureError."""
    query = _make()
    query._client.start_query_execution.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "not authorized"}},
        "StartQueryExecution",
    )

    with pytest.raises(InfrastructureError):
        query.query_cloudtrail("r1", "", "", 10)


def test_error_reading_results_raises_infra_error():
    """A ClientError while reading results becomes an InfrastructureError."""
    query = _make()
    query._client.get_query_results.side_effect = ClientError(
        {"Error": {"Code": "InternalServerException", "Message": "boom"}},
        "GetQueryResults",
    )

    with pytest.raises(InfrastructureError):
        query.query_cloudtrail("r1", "", "", 10)


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main([__file__, "-v"]))


def test_query_cloudtrail_retries_until_the_events_arrive():
    """CloudTrail delivers late: the query is retried until the expected events show up."""
    pages = [_page(["eventname"], []), _page(["eventname"], [["ListUsers"], ["GetObject"]])]
    esperas: list[float] = []
    query = AthenaLogQuery(
        _make_config(), client=_client(["SUCCEEDED"], pages),
        clock=lambda: 0.0, sleep=esperas.append, expected_events=2,
    )

    result = query.query_cloudtrail("r1", "", "", 60)

    assert len(result.events) == 2
    assert esperas == [30]
