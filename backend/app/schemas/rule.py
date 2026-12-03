from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class RuleBase(BaseModel):
    """Base schema for detection rules."""

    model_config = ConfigDict(from_attributes=True)

    name: str
    source: str
    rule_text: str
    enabled: bool = True
    severity: str = "medium"
    mitre_technique_ids: list[str] = Field(default_factory=list)
    description: str | None = None


class RuleCreate(RuleBase):
    """Schema for creating a detection rule."""

    id: str
    created_by: str = "system"


class RuleUpdate(BaseModel):
    """Schema for updating a detection rule."""

    name: str | None = None
    rule_text: str | None = None
    enabled: bool | None = None
    severity: str | None = None
    mitre_technique_ids: list[str] | None = None
    description: str | None = None


class RuleRead(RuleBase):
    """Schema for reading a detection rule."""

    id: str
    compiled: bool
    created_at: datetime
    updated_at: datetime
    created_by: str
    last_tested_at: datetime | None = None
    last_test_passed: bool | None = None


class RuleTestRequest(BaseModel):
    """Schema for testing a detection rule payload."""

    rule_text: str
    pcap_path: str | None = None
    pcap_base64: str | None = None


class RuleTestStats(BaseModel):
    """Packet processing statistics from rule PCAP test."""

    packets_processed: int = 0


class RuleTestResult(BaseModel):
    """Schema for detection rule test outcome."""

    passed: bool
    matched_count: int = 0
    errors: list[str] = Field(default_factory=list)
    matches: list[str] = Field(default_factory=list)
    alerts: list[dict[str, object]] = Field(default_factory=list)
    stats: RuleTestStats = Field(default_factory=RuleTestStats)


class RuleDeployRequest(BaseModel):
    """Schema for deploying a rule to sensor targets."""

    targets: list[str] = Field(default_factory=lambda: ["all"])


class RuleDeployResult(BaseModel):
    """Schema for rule deployment job outcome."""

    job_id: str
    status: str
    targets: list[str] = Field(default_factory=list)


class RuleVersion(BaseModel):
    """Git commit metadata for a rule version."""

    commit_hash: str
    author: str
    timestamp: str
    message: str
