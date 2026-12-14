"""Tests para AthenaLogQuery (G2, tarea 2.5) con cliente Athena simulado."""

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


def _pagina(columnas: list[str], filas: list[list[str]], next_token: str | None = None):
    """Construye una respuesta de get_query_results con cabecera + filas."""
    rows = [
        {"Data": [{"VarCharValue": col} for col in columnas]},
        *[
            {"Data": [{"VarCharValue": valor} for valor in fila]}
            for fila in filas
        ],
    ]
    pagina = {
        "ResultSet": {
            "ResultSetMetadata": {"ColumnInfo": [{"Name": col} for col in columnas]},
            "Rows": rows,
        }
    }
    if next_token:
        pagina["NextToken"] = next_token
    return pagina


def _cliente(estados: list[str], resultados: list[dict]):
    """Cliente Athena mock con secuencia de estados y páginas de resultados."""
    cliente = MagicMock()
    cliente.start_query_execution.return_value = {"QueryExecutionId": "q-1"}

    def get_query_execution(QueryExecutionId, **kwargs):
        estado = estados.pop(0) if len(estados) > 1 else estados[0]
        return {
            "QueryExecution": {
                "QueryExecutionId": QueryExecutionId,
                "Status": {"State": estado, "StateChangeReason": "detalle de fallo"},
            }
        }

    cliente.get_query_execution.side_effect = get_query_execution
    cliente.get_query_results.side_effect = resultados
    return cliente


def _make(estados=None, resultados=None, clock=None, sleep=None, **env) -> AthenaLogQuery:
    estados = estados or ["SUCCEEDED"]
    resultados = resultados or [_pagina(["eventid"], [])]
    return AthenaLogQuery(
        _make_config(**env),
        client=_cliente(estados, resultados),
        poll_interval=1.0,
        clock=clock or (lambda: 0.0),
        sleep=sleep or (lambda _s: None),
    )


def test_query_cloudtrail_mapea_columnas_y_filas():
    """Traduce columnas de Athena a claves CloudTrail y salta la cabecera."""
    resultados = [
        _pagina(
            ["eventid", "eventname", "sourceipaddress", "useragent"],
            [["e-1", "GetCallerIdentity", "1.2.3.4", "aws-cli/2"]],
        )
    ]
    query = _make(estados=["RUNNING", "SUCCEEDED"], resultados=resultados)

    resultado = query.query_cloudtrail("r1", "", "", timeout_seconds=10)

    assert resultado.timeout_expirado is False
    assert resultado.eventos == [
        {
            "eventID": "e-1",
            "eventName": "GetCallerIdentity",
            "sourceIPAddress": "1.2.3.4",
            "userAgent": "aws-cli/2",
        }
    ]


def test_query_cloudtrail_filtra_por_ventana_de_tiempo():
    """start_time y end_time se traducen en condiciones sobre eventtime."""
    query = _make()
    query.query_cloudtrail("r1", "2026-01-01T00:00:00Z", "2026-01-01T01:00:00Z", 10)

    sql = query._client.start_query_execution.call_args.kwargs["QueryString"]
    assert 'FROM "kintsugi"."cloudtrail_logs"' in sql
    assert "eventtime >= '2026-01-01T00:00:00Z'" in sql
    assert "eventtime <= '2026-01-01T01:00:00Z'" in sql


def test_query_cloudtrail_sin_ventana_filtra_solo_el_senuelo():
    """Sin start_time/end_time solo se filtra por el usuario señuelo."""
    query = _make()
    query.query_cloudtrail("r1", "", "", 10)

    sql = query._client.start_query_execution.call_args.kwargs["QueryString"]
    assert "eventtime" not in sql
    assert "useridentity LIKE '%" in sql


def test_query_cloudtrail_usa_workgroup_y_database():
    """La consulta se ejecuta en el workgroup y la base configurados."""
    query = _make()
    query.query_cloudtrail("r1", "", "", 10)

    kwargs = query._client.start_query_execution.call_args.kwargs
    assert kwargs["WorkGroup"] == "kintsugi-wg"
    assert kwargs["QueryExecutionContext"] == {"Database": "kintsugi"}


def test_query_cloudtrail_timeout_devuelve_vacio_sin_bloquear():
    """Si el timeout expira, retorna vacío con timeout_expirado=True."""

    class Reloj:
        def __init__(self) -> None:
            self.now = 0.0

        def __call__(self) -> float:
            return self.now

        def dormir(self, segundos: float) -> None:
            self.now += segundos

    reloj = Reloj()
    query = _make(
        estados=["RUNNING"],
        clock=reloj,
        sleep=reloj.dormir,
        CLOUDTRAIL_POLL_TIMEOUT_SECONDS="3",
    )

    resultado = query.query_cloudtrail("r1", "", "", timeout_seconds=3)

    assert resultado.eventos == []
    assert resultado.timeout_expirado is True
    assert query._client.get_query_execution.call_count == 4


def test_query_cloudtrail_estado_fallido_lanza_infra_error():
    """Un estado FAILED se traduce en InfrastructureError."""
    query = _make(estados=["FAILED"])

    with pytest.raises(InfrastructureError, match="FAILED"):
        query.query_cloudtrail("r1", "", "", 10)


def test_query_replay_filtra_por_ruta_s3():
    """El modo replay consulta la tabla de replay con filtro de partición."""
    query = _make()
    query.query_replay_dataset("s3://bucket/dataset/")

    sql = query._client.start_query_execution.call_args.kwargs["QueryString"]
    assert 'FROM "kintsugi"."cloudtrail_replay"' in sql
    assert '"$path" LIKE' in sql
    assert "s3://bucket/dataset/%" in sql


def test_query_replay_sin_ruta_no_filtra():
    """Sin ruta S3, el modo replay consulta toda la tabla."""
    query = _make()
    query.query_replay_dataset("")

    sql = query._client.start_query_execution.call_args.kwargs["QueryString"]
    assert "WHERE" not in sql


def test_deserializa_structs_json():
    """useridentity y resources se convierten de texto JSON a objetos."""
    resultados = [
        _pagina(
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
    query = _make(resultados=resultados)

    resultado = query.query_cloudtrail("r1", "", "", 10)

    evento = resultado.eventos[0]
    assert evento["userIdentity"] == {"accessKeyId": "AKIAEXAMPLE"}
    assert evento["resources"] == [{"ARN": "arn:aws:iam::123:user/u1"}]


def test_paginacion_une_resultados():
    """Con NextToken se leen todas las páginas y se saltan sus cabeceras."""
    resultados = [
        _pagina(["eventid"], [["e-1"]], next_token="t-1"),
        _pagina(["eventid"], [["e-2"]]),
    ]
    query = _make(resultados=resultados)

    resultado = query.query_cloudtrail("r1", "", "", 10)

    assert [e["eventID"] for e in resultado.eventos] == ["e-1", "e-2"]
    assert query._client.get_query_results.call_count == 2


def test_escapa_comillas_en_la_ventana():
    """Las comillas simples del filtro se duplican para no romper el SQL."""
    query = _make()
    query.query_cloudtrail("r1", "2026-01-01'--", "", 10)

    sql = query._client.start_query_execution.call_args.kwargs["QueryString"]
    assert "2026-01-01''--" in sql


def test_error_al_iniciar_consulta_lanza_infra_error():
    """Un ClientError al iniciar la consulta se traduce en InfrastructureError."""
    query = _make()
    query._client.start_query_execution.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "no autorizado"}},
        "StartQueryExecution",
    )

    with pytest.raises(InfrastructureError):
        query.query_cloudtrail("r1", "", "", 10)


def test_error_al_leer_resultados_lanza_infra_error():
    """Un ClientError al leer resultados se traduce en InfrastructureError."""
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


def test_query_cloudtrail_reintenta_hasta_que_lleguen_los_eventos():
    """CloudTrail entrega tarde: se reconsulta hasta ver los eventos esperados."""
    paginas = [_pagina(["eventname"], []), _pagina(["eventname"], [["ListUsers"], ["GetObject"]])]
    esperas: list[float] = []
    query = AthenaLogQuery(
        _make_config(), client=_cliente(["SUCCEEDED"], paginas),
        clock=lambda: 0.0, sleep=esperas.append, eventos_esperados=2,
    )

    resultado = query.query_cloudtrail("r1", "", "", 60)

    assert len(resultado.eventos) == 2
    assert esperas == [30]
