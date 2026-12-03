from datetime import UTC, datetime

from app.schemas import (
    AlertCreate,
    AlertRead,
    AlertSearch,
    AlertStatusUpdate,
    AssetCreate,
    AssetDetail,
    AssetRead,
    AssetSearch,
    CoverageCell,
    CoverageMatrix,
    EVEAlertBlock,
    EVEEvent,
    EVEFlow,
    FlowCreate,
    FlowRead,
    FlowSearch,
    ModelCreate,
    ModelDrift,
    ModelPerformance,
    ModelRead,
    ProblemDetail,
    RuleCreate,
    RuleRead,
    RuleTestRequest,
    RuleTestResult,
    RuleUpdate,
    Tactic,
    Technique,
)


def test_all_schemas_validate_and_serialize() -> None:
    now = datetime.now(UTC)

    flow = FlowCreate(
        ts=now,
        src_ip="10.0.0.1",
        src_port=12345,
        dst_ip="10.0.0.2",
        dst_port=443,
        proto="tcp",
        packets=10,
        bytes=1200,
    )
    flow_read = FlowRead(id=1, **flow.model_dump())
    assert flow_read.id == 1
    assert FlowSearch(proto="tcp").proto == "tcp"

    alert = AlertCreate(
        ts=now,
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        source="suricata",
        threat_score=85.0,
        severity="high",
    )
    alert_read = AlertRead(id=1, **alert.model_dump())
    assert alert_read.severity == "high"
    assert AlertSearch(severity="high").severity == "high"
    assert AlertStatusUpdate(status="ack").status == "ack"

    asset = AssetCreate(ip="10.0.0.1", first_seen=now, last_seen=now)
    asset_read = AssetRead(**asset.model_dump())
    asset_detail = AssetDetail(**asset_read.model_dump(), alert_count=3)
    assert asset_detail.alert_count == 3
    assert AssetSearch(query="10.0").query == "10.0"

    model = ModelCreate(ts=now, model_name="iforest", model_version="1.0.0")
    assert ModelRead(id=1, **model.model_dump()).model_name == "iforest"
    assert ModelPerformance(model_name="iforest", model_version="1.0.0").model_name == "iforest"
    assert ModelDrift(model_name="iforest", model_version="1.0.0").sample_count == 0

    rule = RuleCreate(
        id="suricata:1",
        name="Test Rule",
        source="suricata",
        rule_text="alert tcp any any -> any any (sid:1;)",
    )
    rule_read = RuleRead(
        **rule.model_dump(),
        compiled=True,
        created_at=now,
        updated_at=now,
    )
    assert rule_read.compiled is True
    assert RuleUpdate(enabled=False).enabled is False
    assert RuleTestRequest(rule_text="alert").rule_text == "alert"
    assert RuleTestResult(passed=True, matched_count=2).passed is True

    tech = Technique(id="T1059", name="Command & Scripting", tactic="execution")
    tactic = Tactic(tactic_id="execution", name="Execution")
    cell = CoverageCell(
        technique_id="T1059", tactic_id="execution", coverage=1.0, alert_count=4, rule_count=1
    )
    matrix = CoverageMatrix(tactics=[tactic], cells=[cell])
    assert tech.id == "T1059"
    assert len(matrix.cells) == 1

    eve = EVEEvent(
        timestamp=now,
        event_type="alert",
        src_ip="10.0.0.1",
        dest_ip="10.0.0.2",
        flow=EVEFlow(packets=5, bytes=500),
        alert=EVEAlertBlock(signature_id=1001, signature="Test Alert", severity=1),
    )
    assert eve.alert is not None
    assert ProblemDetail(title="Bad Request", status=400, detail="Invalid").status == 400
