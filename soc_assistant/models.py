from typing import Literal

from pydantic import BaseModel

LEVELS = ["Informational", "Low", "Medium", "High", "Critical"]


class MitreTechnique(BaseModel):
    id: str
    name: str
    justification: str


class Report(BaseModel):
    summary: str
    severity: Literal["Informational", "Low", "Medium", "High", "Critical"]
    confidence: Literal["Low", "Medium", "High"]
    malicious_iocs: list[str]
    mitre_techniques: list[MitreTechnique]
    recommended_steps: list[str]
    possible_false_positives: list[str]
