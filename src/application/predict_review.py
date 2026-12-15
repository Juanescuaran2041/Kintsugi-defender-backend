"""Portable inference for the logistic regression fitted in SageMaker Processing."""
import json
import logging
import math
from pathlib import Path

from src.domain.ports.reasoning_engine import ReasoningEngine
from src.shared.exceptions import InfrastructureError, ValidationError

MODEL = json.loads(Path(__file__).with_name("review_model.json").read_text(encoding="utf-8"))
ACTIONS = {
    "mfa_percent": "Pide al responsable de accesos que active la verificación en dos pasos en las cuentas pendientes y confirme la cobertura.",
    "unencrypted_percent": "Pide al equipo de datos que revise los recursos sin cifrar y confirme cuáles necesitan protección.",
    "key_age_days": "Pide al responsable de accesos que revise la clave más antigua y planifique su reemplazo sin interrumpir el servicio.",
}
PROMPT = (
    "Explica en español sencillo por qué conviene la medida propuesta para la próxima revisión. "
    "Es una estimación educativa con datos sintéticos, no una predicción de ataques. "
    "Usa una frase breve, sin números, jerga, formato ni órdenes técnicas. "
    "No inventes hechos ni afirmes que se hicieron cambios."
)


def probability(values: list[int]) -> float:
    terms = (w * x / limit for x, w, limit in zip(values, MODEL["weights"], MODEL["limits"], strict=True))
    return 1 / (1 + math.exp(-MODEL["intercept"] - sum(terms)))


def predict_review(body: dict, explainer: ReasoningEngine | None) -> dict:
    features = MODEL["features"]
    if not isinstance(body, dict) or set(body) != set(features):
        raise ValidationError("Se requieren exactamente los tres indicadores de revisión.")
    values = [body[key] for key in features]
    for name, value, limit in zip(features, values, MODEL["limits"], strict=True):
        if type(value) is not int or not 0 <= value <= limit:
            raise ValidationError(f"Ingresa un entero entre 0 y {limit}.", name)

    risk = probability(values)
    # Rank by the change in the model estimate, not by the raw input units.
    alternatives = []
    for i, target in enumerate([100, 0, 0]):
        adjusted = values.copy()
        adjusted[i] = target
        alternatives.append(probability(adjusted))
    priority = features[alternatives.index(min(alternatives))]
    action = ACTIONS[priority] if min(alternatives) < risk else (
        "Conserva el informe de controles y programa la próxima revisión con tu equipo."
    )
    result = dict(probability=round(risk, 4), action=action, explanation=None,
                  synthetic=True, job=MODEL["job"], metrics=MODEL["metrics"])
    if explainer:
        try:
            summary = json.dumps({"probabilidad_de_correcciones": result["probability"], "medida": action})
            text = explainer.invoke(PROMPT, summary, 160).strip()
            if 0 < len(text) <= 420 and not any(c.isdigit() for c in text):
                result["explanation"] = text
        except InfrastructureError:
            logging.getLogger(__name__).warning("Bedrock explanation unavailable")
    return result
