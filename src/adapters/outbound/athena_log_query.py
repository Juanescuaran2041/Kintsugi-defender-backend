"""Adaptador Athena para LogQueryPort (G2, tarea 2.5).

Implementa las dos consultas del puerto:

- ``query_cloudtrail``: modo live. Lanza una consulta sobre la tabla de
  CloudTrail, hace polling hasta que termina o hasta agotar el timeout
  (R11.1, R11.3). Si el timeout expira, devuelve lo disponible marcando
  ``timeout_expirado=True`` sin bloquear el flujo.
- ``query_replay_dataset``: modo replay. Consulta la tabla de replay filtrando
  por la ruta S3 del dataset configurado (R11.2).

Las columnas de las tablas de CloudTrail en Athena vienen en minúsculas
(``eventid``, ``eventname``...), pero el resto del sistema espera las claves
originales de CloudTrail (``eventID``, ``eventName``...). El adaptador
normaliza ambos formatos y deserializa los structs (``useridentity``,
``resources``) que Athena entrega como JSON en texto.

El cliente Athena se inyecta en el constructor para poder simularlo en tests.
"""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable
from typing import Any

import boto3
from botocore.exceptions import ClientError

from src.domain.ports.log_query_port import LogQueryPort, ResultadoConsulta
from src.shared.config import Config
from src.shared.exceptions import InfrastructureError

logger = logging.getLogger(__name__)

# Estados terminales de una ejecución de Athena.
_ESTADOS_FINALES = {"SUCCEEDED", "FAILED", "CANCELLED"}

_ESPERA_ENTREGA = 30

# Columnas de la tabla de CloudTrail -> claves del evento CloudTrail.
_COLUMNA_A_CLAVE: dict[str, str] = {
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
    """Implementación de LogQueryPort sobre Amazon Athena."""

    def __init__(
        self,
        config: Config,
        client: Any | None = None,
        *,
        poll_interval: float = 1.0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        eventos_esperados: int = 0,
    ) -> None:
        self._config = config
        self._client = client or boto3.client("athena", region_name=config.region)
        self._poll_interval = poll_interval
        self._clock = clock
        self._sleep = sleep
        # En live se reconsulta hasta ver estos eventName distintos (CloudTrail tarda).
        self._esperados = eventos_esperados

    # --- LogQueryPort -------------------------------------------------

    def query_cloudtrail(
        self, run_id: str, start_time: str, end_time: str, timeout_seconds: int
    ) -> ResultadoConsulta:
        """Espera a que CloudTrail entregue los eventos del señuelo (tarda minutos)."""
        usuario = self._escapar(self._config.decoy_user_name)
        where = self._filtro_tiempo(start_time, end_time)
        where = f"{where} AND " if where else "WHERE "
        where += f"useridentity LIKE '%{usuario}%'"
        sql = self._construir_sql(self._config.athena_cloudtrail_table, where)
        limite = self._clock() + max(timeout_seconds, 0)
        eventos: list[dict[str, Any]] = []
        while True:
            consulta = self._ejecutar(sql, max(limite - self._clock(), 0))
            eventos = consulta.eventos or eventos
            if not consulta.timeout_expirado and len({e.get("eventName") for e in eventos}) >= self._esperados:
                return ResultadoConsulta(eventos=eventos)
            if self._clock() >= limite:
                return ResultadoConsulta(eventos=eventos, timeout_expirado=True)
            self._sleep(_ESPERA_ENTREGA)

    def query_replay_dataset(self, s3_path: str) -> ResultadoConsulta:
        """Consulta la tabla de replay filtrando por la ruta S3 del dataset."""
        where = ""
        if s3_path:
            ruta = self._escapar(s3_path.rstrip("/"))
            where = f"""WHERE "$path" LIKE '{ruta}/%'"""
        sql = self._construir_sql(self._config.athena_replay_table, where)
        return self._ejecutar(sql, self._config.cloudtrail_poll_timeout_seconds)

    # --- Construcción de la consulta ----------------------------------

    def _construir_sql(self, tabla: str, where: str) -> str:
        db = self._config.athena_database
        sql = f'SELECT * FROM "{db}"."{tabla}"'
        if where:
            sql = f"{sql} {where}"
        return sql

    @staticmethod
    def _filtro_tiempo(start_time: str, end_time: str) -> str:
        """Filtra por eventtime cuando el caso de uso entrega la ventana."""
        condiciones: list[str] = []
        if start_time:
            condiciones.append(f"eventtime >= '{AthenaLogQuery._escapar(start_time)}'")
        if end_time:
            condiciones.append(f"eventtime <= '{AthenaLogQuery._escapar(end_time)}'")
        if not condiciones:
            return ""
        return "WHERE " + " AND ".join(condiciones)

    @staticmethod
    def _escapar(valor: str) -> str:
        """Escapa comillas simples para evitar romper el SQL."""
        return valor.replace("'", "''")

    # --- Ejecución y polling ------------------------------------------

    def _ejecutar(self, sql: str, timeout_seconds: int) -> ResultadoConsulta:
        query_id = self._iniciar_consulta(sql)
        limite = self._clock() + max(timeout_seconds, 0)

        while True:
            estado = self._estado_consulta(query_id)
            if estado in _ESTADOS_FINALES:
                break
            if self._clock() >= limite:
                logger.warning(
                    "Timeout de Athena tras %ss (query %s); se continúa con lo disponible",
                    timeout_seconds,
                    query_id,
                )
                return ResultadoConsulta(eventos=[], timeout_expirado=True)
            self._sleep(self._poll_interval)

        if estado != "SUCCEEDED":
            motivo = self._motivo_fallo(query_id)
            raise InfrastructureError(
                f"Consulta de Athena {query_id} terminó en estado {estado}: {motivo}"
            )

        return ResultadoConsulta(eventos=self._leer_resultados(query_id))

    def _iniciar_consulta(self, sql: str) -> str:
        try:
            respuesta = self._client.start_query_execution(
                QueryString=sql,
                QueryExecutionContext={"Database": self._config.athena_database},
                WorkGroup=self._config.athena_workgroup,
            )
        except ClientError as exc:
            raise InfrastructureError(f"No se pudo iniciar la consulta de Athena: {exc}") from exc
        return respuesta["QueryExecutionId"]

    def _estado_consulta(self, query_id: str) -> str:
        try:
            respuesta = self._client.get_query_execution(QueryExecutionId=query_id)
        except ClientError as exc:
            raise InfrastructureError(f"No se pudo consultar el estado de Athena: {exc}") from exc
        return respuesta["QueryExecution"]["Status"]["State"]

    def _motivo_fallo(self, query_id: str) -> str:
        try:
            respuesta = self._client.get_query_execution(QueryExecutionId=query_id)
        except ClientError:
            return "sin detalle"
        return respuesta["QueryExecution"]["Status"].get("StateChangeReason", "sin detalle")

    # --- Lectura de resultados ----------------------------------------

    def _leer_resultados(self, query_id: str) -> list[dict[str, Any]]:
        eventos: list[dict[str, Any]] = []
        next_token: str | None = None

        while True:
            kwargs: dict[str, Any] = {"QueryExecutionId": query_id}
            if next_token:
                kwargs["NextToken"] = next_token
            try:
                pagina = self._client.get_query_results(**kwargs)
            except ClientError as exc:
                raise InfrastructureError(f"No se pudieron leer los resultados: {exc}") from exc

            nombres = [
                col.get("Name", "").lower()
                for col in pagina["ResultSet"]["ResultSetMetadata"]["ColumnInfo"]
            ]
            columnas = [self._mapear_columna(nombre) for nombre in nombres]

            for fila in pagina["ResultSet"]["Rows"]:
                datos = fila.get("Data", [])
                # Athena repite la cabecera en cada página: se descarta.
                if self._es_cabecera(nombres, datos):
                    continue
                eventos.append(self._fila_a_evento(columnas, datos))

            next_token = pagina.get("NextToken")
            if not next_token:
                break

        return eventos

    @staticmethod
    def _es_cabecera(nombres: list[str], datos: list[dict[str, Any]]) -> bool:
        valores = [str(dato.get("VarCharValue", "")).lower() for dato in datos]
        return valores == nombres

    @staticmethod
    def _mapear_columna(nombre: str) -> str:
        return _COLUMNA_A_CLAVE.get(nombre, nombre)

    def _fila_a_evento(
        self, columnas: list[str], datos: list[dict[str, Any]]
    ) -> dict[str, Any]:
        evento: dict[str, Any] = {}
        for columna, dato in zip(columnas, datos):
            evento[columna] = self._convertir_valor(dato.get("VarCharValue"))
        return evento

    @staticmethod
    def _convertir_valor(valor: str | None) -> Any:
        if valor is None:
            return None
        recortado = valor.strip()
        if recortado.startswith(("{", "[")):
            try:
                return json.loads(recortado)
            except json.JSONDecodeError:
                return valor
        return valor
