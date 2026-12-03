from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db
from app.core.config import get_settings
from app.core.demo_store import demo_store
from app.db.models.alert import Alert
from app.db.models.rule import Rule
from app.schemas.mitre import CoverageCell, CoverageMatrix, Tactic, Technique

mitre_router = APIRouter()

MITRE_TACTICS: list[Tactic] = [
    Tactic(tactic_id="reconnaissance", name="Reconnaissance"),
    Tactic(tactic_id="resource-development", name="Resource Development"),
    Tactic(tactic_id="initial-access", name="Initial Access"),
    Tactic(tactic_id="execution", name="Execution"),
    Tactic(tactic_id="persistence", name="Persistence"),
    Tactic(tactic_id="privilege-escalation", name="Privilege Escalation"),
    Tactic(tactic_id="defense-evasion", name="Defense Evasion"),
    Tactic(tactic_id="credential-access", name="Credential Access"),
    Tactic(tactic_id="discovery", name="Discovery"),
    Tactic(tactic_id="lateral-movement", name="Lateral Movement"),
    Tactic(tactic_id="collection", name="Collection"),
    Tactic(tactic_id="command-and-control", name="Command and Control"),
    Tactic(tactic_id="exfiltration", name="Exfiltration"),
    Tactic(tactic_id="impact", name="Impact"),
]

MITRE_TECHNIQUES_CATALOG: list[Technique] = [
    Technique(id="T1595", name="Active Scanning", tactic="reconnaissance"),
    Technique(id="T1583", name="Acquire Infrastructure", tactic="resource-development"),
    Technique(id="T1190", name="Exploit Public-Facing Application", tactic="initial-access"),
    Technique(id="T1059", name="Command and Scripting Interpreter", tactic="execution"),
    Technique(id="T1053", name="Scheduled Task/Job", tactic="persistence"),
    Technique(id="T1548", name="Abuse Elevation Control Mechanism", tactic="privilege-escalation"),
    Technique(id="T1070", name="Indicator Removal", tactic="defense-evasion"),
    Technique(id="T1110", name="Brute Force", tactic="credential-access"),
    Technique(id="T1046", name="Network Service Discovery", tactic="discovery"),
    Technique(id="T1021", name="Remote Services", tactic="lateral-movement"),
    Technique(id="T1005", name="Data from Local System", tactic="collection"),
    Technique(id="T1071", name="Application Layer Protocol", tactic="command-and-control"),
    Technique(id="T1041", name="Exfiltration Over C2 Channel", tactic="exfiltration"),
    Technique(id="T1498", name="Network Denial of Service", tactic="impact"),
]


@mitre_router.get("/coverage", response_model=CoverageMatrix, summary="Get MITRE coverage matrix")
async def get_mitre_coverage(db: AsyncSession = Depends(get_db)) -> CoverageMatrix:
    """Compute detection coverage across MITRE ATT&CK tactics from alerts and rules."""
    if get_settings().local_demo_mode:
        return demo_store.mitre_coverage(MITRE_TACTICS, MITRE_TECHNIQUES_CATALOG)
    alert_res = await db.execute(select(Alert.mitre_technique_ids, Alert.source))
    rule_res = await db.execute(select(Rule.mitre_technique_ids))

    alert_counts: dict[str, int] = {}
    ml_detected: set[str] = set()
    rule_detected: set[str] = set()

    for tech_ids, source in alert_res.fetchall():
        for tid in tech_ids or []:
            alert_counts[tid] = alert_counts.get(tid, 0) + 1
            if source in ("supervised", "unsupervised", "fusion"):
                ml_detected.add(tid)
            else:
                rule_detected.add(tid)

    rule_counts: dict[str, int] = {}
    for (tech_ids,) in rule_res.fetchall():
        for tid in tech_ids or []:
            rule_counts[tid] = rule_counts.get(tid, 0) + 1
            rule_detected.add(tid)

    cells: list[CoverageCell] = []
    for tech in MITRE_TECHNIQUES_CATALOG:
        has_rule = tech.id in rule_detected
        has_ml = tech.id in ml_detected
        cov = 1.0 if (has_rule and has_ml) else 0.5 if (has_rule or has_ml) else 0.0
        cells.append(
            CoverageCell(
                technique_id=tech.id,
                tactic_id=tech.tactic,
                coverage=cov,
                alert_count=alert_counts.get(tech.id, 0),
                rule_count=rule_counts.get(tech.id, 0),
            )
        )
    return CoverageMatrix(tactics=MITRE_TACTICS, cells=cells)


@mitre_router.get("/techniques", response_model=list[Technique], summary="List MITRE techniques")
async def list_techniques() -> list[Technique]:
    """Return embedded MITRE ATT&CK v14 technique catalog."""
    return MITRE_TECHNIQUES_CATALOG
