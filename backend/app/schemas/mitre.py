from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class Technique(BaseModel):
    """Schema for a MITRE ATT&CK technique."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    tactic: str
    description: str = ""
    detection_coverage: float = 0.0
    last_detected: datetime | None = None


class Tactic(BaseModel):
    """Schema for a MITRE ATT&CK tactic."""

    model_config = ConfigDict(from_attributes=True)

    tactic_id: str
    name: str


class CoverageCell(BaseModel):
    """Single cell in the MITRE ATT&CK coverage matrix."""

    technique_id: str
    tactic_id: str
    coverage: float = 0.0
    alert_count: int = 0
    rule_count: int = 0


class CoverageMatrix(BaseModel):
    """Schema for MITRE ATT&CK coverage matrix."""

    tactics: list[Tactic] = Field(default_factory=list)
    cells: list[CoverageCell] = Field(default_factory=list)
