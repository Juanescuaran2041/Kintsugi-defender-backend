"""Use case: investigate_incident (G1, task 1.2).

Investigates a run by querying CloudTrail: builds the timeline, computes the
blast radius, extracts IOCs and generates the hypotheses and the verdict.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
import json
import logging
from datetime import datetime, timezone, timedelta
from typing import Any

from src.domain.entities.decision import Verdict, VerdictResult
from src.domain.entities.finding import Finding, Hypothesis
from src.domain.entities.run import Run, RunMode, RunStatus
from src.domain.ports.log_query_port import LogQueryPort, QueryResult
from src.domain.ports.reasoning_engine import ReasoningEngine
from src.domain.ports.run_repository import RunRepository
from src.shared.exceptions import RunNotFoundError

logger = logging.getLogger(__name__)


# CloudTrail event names mapped to MITRE ATT&CK techniques.
EVENT_TO_TECHNIQUE: dict[str, str] = {
    "GetCallerIdentity": "T1078.004",
    "ListUsers": "T1087.004",
    "ListBuckets": "T1526",
    "GetObject": "T1530",
    "AttachUserPolicy": "T1098.001",
}


@dataclass
class InvestigateIncidentResult:
    run: Run
    findings: list[Finding]
    hypotheses: list[Hypothesis]
    verdict: Verdict | None
    timeline: list[dict[str, Any]]
    blast_radius: list[str]
    iocs: dict[str, list[str]]


class InvestigateIncident:
    """Use case: investigates an incident on a run."""

    def __init__(
        self,
        run_repository: RunRepository,
        log_query: LogQueryPort,
        reasoning_engine: ReasoningEngine,
        replay_s3_path: str = "",
    ) -> None:
        self._repo = run_repository
        self._replay_s3_path = replay_s3_path
        self._logs = log_query
        self._llm = reasoning_engine

    def execute(
        self,
        run_id: str,
        start_time: str | None = None,
        end_time: str | None = None,
        timeout_seconds: int = 300,
    ) -> InvestigateIncidentResult:
        run = self._repo.get_run(run_id)
        if run is None:
            raise RunNotFoundError(run_id)

        run.status = RunStatus.INVESTIGATING
        run.updated_at = datetime.now(timezone.utc)
        self._repo.save_run(run)

        # 1. Query CloudTrail; in replay mode, the recorded dataset (D11).
        result: QueryResult
        if run.mode == RunMode.REPLAY:
            result = self._logs.query_replay_dataset(self._replay_s3_path)
        else:
            result = self._logs.query_cloudtrail(
                run_id,
                start_time or run.created_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                end_time or "",
                timeout_seconds,
            )

        # 2. Build the findings from the events.
        findings: list[Finding] = []
        for event in result.events:
            finding = self._event_to_finding(run_id, event)
            self._repo.save_finding(finding)
            findings.append(finding)

        # 3. Compute the blast radius (unique resources touched).
        blast_radius: list[str] = []
        for h in findings:
            for resource in h.resources:
                if resource not in blast_radius:
                    blast_radius.append(resource)

        # 4. Extract the IOCs.
        iocs = self._extract_iocs(findings)

        # 5. Build the timeline.
        timeline = self._build_timeline(findings)

        # 6. Generate the hypotheses with the LLM.
        hypotheses = self._generate_hypotheses(run_id, findings, timeline, iocs)

        # 7. Generate the verdict (LLM, with a computed fallback).
        failed_ids = {str(e.get("eventID", "")) for e in result.events if e.get("errorCode") or e.get("errorcode")}
        verdict = self._generate_verdict(run_id, findings, hypotheses, iocs, failed_ids)

        # 8. Update the run.
        run.verdict = verdict
        run.resources_touched = blast_radius
        run.iocs = iocs
        run.detection_seconds = self._detection_seconds(findings)
        run.updated_at = datetime.now(timezone.utc)
        self._repo.save_run(run)

        return InvestigateIncidentResult(
            run=run,
            findings=findings,
            hypotheses=hypotheses,
            verdict=verdict,
            timeline=timeline,
            blast_radius=blast_radius,
            iocs=iocs,
        )

    def _event_to_finding(self, run_id: str, event: dict[str, Any]) -> Finding:
        event_id = str(event.get("eventID", ""))
        event_time = event.get("eventTime", "")
        timestamp = self._parse_timestamp(event_time)
        event_name = str(event.get("eventName", ""))
        source_ip = str(event.get("sourceIPAddress", ""))
        user_agent = str(event.get("userAgent", ""))
        mitre_technique = EVENT_TO_TECHNIQUE.get(event_name, "unknown")
        description = event.get("errorMessage", "") or f"{event_name} from {source_ip}"

        # Pull the access key out of userIdentity when it is there.
        access_key_id: str | None = None
        user_identity = event.get("userIdentity", {})
        if isinstance(user_identity, dict):
            access_key_id = user_identity.get("accessKeyId") or user_identity.get("accesskeyid")

        # Pull out the resources.
        resources: list[str] = []
        raw_resources = event.get("resources", [])
        if isinstance(raw_resources, list):
            for r in raw_resources:
                if isinstance(r, dict):
                    arn = r.get("ARN", "")
                    if arn:
                        resources.append(arn)

        finding_id = f"hal-{hashlib.sha1((run_id + event_id).encode()).hexdigest()[:8]}"

        return Finding(
            finding_id=finding_id,
            run_id=run_id,
            event_id=event_id,
            timestamp=timestamp,
            event_name=event_name,
            source_ip=source_ip,
            user_agent=user_agent,
            mitre_technique=mitre_technique,
            description=description,
            access_key_id=access_key_id,
            resources=resources,
        )

    def _extract_iocs(self, findings: list[Finding]) -> dict[str, list[str]]:
        ips: set[str] = set()
        user_agents: set[str] = set()
        access_keys: set[str] = set()

        for h in findings:
            if h.source_ip:
                ips.add(h.source_ip)
            if h.user_agent:
                user_agents.add(h.user_agent)
            if h.access_key_id:
                access_keys.add(h.access_key_id)

        return {
            "source_ips": sorted(ips),
            "user_agents": sorted(user_agents),
            "access_keys": sorted(access_keys),
        }

    def _build_timeline(self, findings: list[Finding]) -> list[dict[str, Any]]:
        ordered = sorted(findings, key=lambda h: h.timestamp or datetime.min.replace(tzinfo=timezone.utc))
        return [
            {
                "finding_id": h.finding_id,
                "event_id": h.event_id,
                "timestamp": h.timestamp.isoformat() if h.timestamp else None,
                "event_name": h.event_name,
                "mitre_technique": h.mitre_technique,
                "source_ip": h.source_ip,
                "description": h.description,
            }
            for h in ordered
        ]

    def _generate_hypotheses(
        self,
        run_id: str,
        findings: list[Finding],
        timeline: list[dict[str, Any]],
        iocs: dict[str, list[str]],
    ) -> list[Hypothesis]:
        techniques = sorted({h.mitre_technique for h in findings if h.mitre_technique != "unknown"})

        system_prompt = (
            "You are a security analyst in an isolated cybersecurity lab. "
            "Given a set of CloudTrail findings, generate 2 or 3 hypotheses about "
            "what the attacker tried to do. Reply with valid JSON ONLY, under the key "
            '"hypotheses": [{"text": "...", "evidence_event_ids": ["evt-1", ...]}]. '
            # The dashboard is Spanish; only the keys are not.
            "Write each text in Spanish."
        )
        events_summary = "\n".join(
            f"- {e['timestamp']} {e['event_name']} ({e['mitre_technique']}) from {e['source_ip']}"
            for e in timeline[:20]
        )
        user_message = (
            f"Run: {run_id}\n"
            f"Detected techniques: {', '.join(techniques) if techniques else '(none)'}\n"
            f"IOCs: {json.dumps(iocs)}\n"
            f"Events (first 20):\n{events_summary}\n"
            "Generate 2-3 hypotheses about what the attacker was after."
        )

        hypotheses: list[Hypothesis] = []
        try:
            response = self._llm.invoke(system_prompt, user_message, 1024)
            data = json.loads(response)
            for i, h in enumerate(data.get("hypotheses", [])[:3]):
                hypotheses.append(Hypothesis(
                    hypothesis_id=f"hip-{i + 1}",
                    text=h.get("text", ""),
                    confirmed=False,
                    evidence_event_ids=h.get("evidence_event_ids", []),
                ))
        except Exception:
            logger.exception("LLM failed generating hypotheses")
            # Default hypotheses, based on the detected techniques.
            for i, technique in enumerate(techniques[:3]):
                hypotheses.append(Hypothesis(
                    hypothesis_id=f"hip-{i + 1}",
                    text=f"El atacante intentó la técnica {technique}.",
                    confirmed=False,
                    evidence_event_ids=[
                        h.event_id for h in findings if h.mitre_technique == technique
                    ][:5],
                ))

        for h in hypotheses:
            self._repo.save_decision(
                run_id,
                self._hypothesis_to_decision(run_id, h),
            )

        return hypotheses

    def _hypothesis_to_decision(self, run_id: str, h: Hypothesis):
        from src.domain.entities.decision import AttackerDecision, AttackerDecisionSource
        return AttackerDecision(
            step=0,
            phase="investigation",
            observation=h.text,
            reasoning="Hipótesis generada durante la investigación",
            proposed_technique="",
            accepted=True,
            source=AttackerDecisionSource.LLM,
        )

    def _generate_verdict(
        self,
        run_id: str,
        findings: list[Finding],
        hypotheses: list[Hypothesis],
        iocs: dict[str, list[str]],
        failed_ids: set[str],
    ) -> Verdict | None:
        detected_techniques = sorted({h.mitre_technique for h in findings if h.mitre_technique != "unknown"})
        event_ids = [h.event_id for h in findings]

        system_prompt = (
            "You are a security analyst. Given the CloudTrail findings, decide "
            "whether there was a security compromise. Reply with valid JSON ONLY, "
            'with the keys: "result" (compromiso_confirmado, intento_bloqueado, sin_evidencia), '
            '"severity" (critico, alto, medio, bajo), "summary", "techniques", "evidence_event_ids". '
            # The operator reads the summary on a Spanish dashboard.
            "Write the summary in Spanish."
        )
        user_message = (
            f"Run: {run_id}\n"
            f"Detected techniques: {', '.join(detected_techniques) if detected_techniques else '(none)'}\n"
            f"Number of findings: {len(findings)}\n"
            f"IOCs: {json.dumps(iocs)}\n"
            "Events of the decoy user (an event without ERROR succeeded):\n"
            + "".join(
                f"- {h.event_id} {h.event_name} ({h.mitre_technique})"
                f"{' ERROR' if h.event_id in failed_ids else ''}\n"
                for h in findings[:20]
            ) +
            "Decide the verdict for this incident."
        )

        try:
            response = self._llm.invoke(system_prompt, user_message, 1024)
            data = json.loads(response)
            succeeded = any(
                h.event_id not in failed_ids and h.mitre_technique not in ("unknown", "T1078.004")
                for h in findings
            )
            if succeeded and data.get("result") != "compromiso_confirmado":
                raise ValueError("the model verdict contradicts the logs")
            return Verdict(
                result=VerdictResult(data.get("result", "sin_evidencia")),
                severity=data.get("severity", "bajo"),
                summary=data.get("summary", "Sin veredicto disponible"),
                techniques=data.get("techniques", detected_techniques),
                # D21: eventIDs that are not in the logs are dropped.
                evidence_event_ids=[
                    e for e in data.get("evidence_event_ids", event_ids) if e in event_ids
                ],
            )
        except Exception:
            logger.exception("LLM failed generating the verdict")
            # Verdict computed from the findings.
            # A data or user read that AWS did not refuse is a compromise.
            succeeded_events = [
                h for h in findings
                if h.event_id not in failed_ids and h.mitre_technique not in ("unknown", "T1078.004")
            ]
            if succeeded_events:
                return Verdict(
                    result=VerdictResult.COMPROMISE_CONFIRMED,
                    severity="alto",
                    summary=f"{len(succeeded_events)} acciones del atacante terminaron sin error en los registros.",
                    techniques=sorted({h.mitre_technique for h in succeeded_events}),
                    evidence_event_ids=[h.event_id for h in succeeded_events],
                )
            if detected_techniques:
                return Verdict(
                    result=VerdictResult.ATTEMPT_BLOCKED,
                    severity="medio",
                    summary=f"Se detectaron {len(detected_techniques)} técnicas MITRE sin confirmación de compromiso.",
                    techniques=detected_techniques,
                    evidence_event_ids=event_ids,
                )
            return Verdict(
                result=VerdictResult.NO_EVIDENCE,
                severity="bajo",
                summary="No se encontró evidencia de compromiso.",
                techniques=[],
                evidence_event_ids=[],
            )

    def _detection_seconds(self, findings: list[Finding]) -> float | None:
        if not findings:
            return None
        first = min(
            (h.timestamp for h in findings if h.timestamp),
            default=None,
        )
        last = max(
            (h.timestamp for h in findings if h.timestamp),
            default=None,
        )
        if first and last:
            return (last - first).total_seconds()
        return None

    def _parse_timestamp(self, value: str) -> datetime | None:
        if not value:
            return None
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except Exception:
            return None
