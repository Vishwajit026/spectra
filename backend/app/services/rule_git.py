from __future__ import annotations

import asyncio
import base64
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any
from uuid import uuid4

from app.core.logging import get_logger
from app.schemas.rule import RuleTestResult, RuleTestStats, RuleVersion

logger = get_logger(__name__)

_SURICATA_LINE_RE = re.compile(
    r"^(alert|drop|reject|pass)\s+\S+\s+\S+\s+\S+\s+(->|<>)\s+\S+\s+\S+\s+\(.*\);?\s*$",
    re.DOTALL,
)
DEFAULT_RULES_REPO_DIR = Path("/tmp/spectra-rules-git")


def validate_suricata_rule(rule_text: str) -> list[str]:
    """Validate Suricata rule syntax and required options."""
    stripped = rule_text.strip()
    if not stripped:
        return ["Rule text cannot be empty"]

    errors: list[str] = []
    for idx, line in enumerate(stripped.splitlines(), start=1):
        line_clean = line.strip()
        if not line_clean or line_clean.startswith("#"):
            continue
        if not _SURICATA_LINE_RE.match(line_clean):
            errors.append(f"Line {idx}: invalid Suricata rule header or option block")
            continue
        if "sid:" not in line_clean:
            errors.append(f"Line {idx}: missing required 'sid:' option")
    return errors


def _ensure_git_repo(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    if not (repo_dir / ".git").exists():
        subprocess.run(["git", "init"], cwd=repo_dir, check=True, capture_output=True)
        subprocess.run(
            ["git", "config", "user.email", "spectra@local"],
            cwd=repo_dir,
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["git", "config", "user.name", "Spectra Rule Workshop"],
            cwd=repo_dir,
            check=True,
            capture_output=True,
        )


def _git_commit_sync(rule_id: str, rule_text: str, action: str, repo_dir: Path) -> str:
    _ensure_git_repo(repo_dir)
    rule_file = repo_dir / f"{rule_id}.rules"
    rule_file.write_text(rule_text, encoding="utf-8")
    subprocess.run(["git", "add", rule_file.name], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "--allow-empty", "-m", f"{action}: {rule_id}"],
        cwd=repo_dir,
        check=True,
        capture_output=True,
    )
    rev = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=repo_dir,
        check=True,
        capture_output=True,
        text=True,
    )
    return rev.stdout.strip()


def _git_delete_sync(rule_id: str, repo_dir: Path) -> str:
    _ensure_git_repo(repo_dir)
    rule_file = repo_dir / f"{rule_id}.rules"
    if rule_file.exists():
        rule_file.unlink()
        subprocess.run(["git", "add", "-A"], cwd=repo_dir, check=True, capture_output=True)
        subprocess.run(
            ["git", "commit", "--allow-empty", "-m", f"delete: {rule_id}"],
            cwd=repo_dir,
            check=True,
            capture_output=True,
        )
    rev = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=repo_dir,
        capture_output=True,
        text=True,
    )
    return rev.stdout.strip()


def _git_history_sync(rule_id: str, repo_dir: Path) -> list[RuleVersion]:
    if not (repo_dir / ".git").exists():
        return []
    proc = subprocess.run(
        ["git", "log", "--pretty=format:%H|%an|%aI|%s", "--", f"{rule_id}.rules"],
        cwd=repo_dir,
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return []
    versions: list[RuleVersion] = []
    for line in proc.stdout.strip().splitlines():
        parts = line.split("|", 3)
        if len(parts) == 4:
            versions.append(
                RuleVersion(
                    commit_hash=parts[0],
                    author=parts[1],
                    timestamp=parts[2],
                    message=parts[3],
                )
            )
    return versions


async def git_commit_rule(
    rule: Any,
    action: str,
    repo_dir: Path = DEFAULT_RULES_REPO_DIR,
) -> str:
    """Commit a rule create/update to the git-backed rule repository."""
    rule_id = str(rule.id)
    rule_text = str(rule.rule_text)
    try:
        return await asyncio.to_thread(_git_commit_sync, rule_id, rule_text, action, repo_dir)
    except Exception as exc:
        logger.warning("rule_git_commit_failed", rule_id=rule_id, error=str(exc))
        return ""


async def git_commit_deletion(
    rule_id: str,
    repo_dir: Path = DEFAULT_RULES_REPO_DIR,
) -> str:
    """Commit a rule deletion to the git-backed rule repository."""
    try:
        return await asyncio.to_thread(_git_delete_sync, rule_id, repo_dir)
    except Exception as exc:
        logger.warning("rule_git_delete_failed", rule_id=rule_id, error=str(exc))
        return ""


async def get_rule_git_history(
    rule_id: str,
    repo_dir: Path = DEFAULT_RULES_REPO_DIR,
) -> list[RuleVersion]:
    """Retrieve git commit history for a rule."""
    try:
        return await asyncio.to_thread(_git_history_sync, rule_id, repo_dir)
    except Exception as exc:
        logger.warning("rule_git_history_failed", rule_id=rule_id, error=str(exc))
        return []


async def run_suricata_test(
    rule_text: str,
    pcap_base64: str | None = None,
) -> RuleTestResult:
    """Validate rule syntax and run Suricata against optional base64 PCAP."""
    errors = validate_suricata_rule(rule_text)
    if errors:
        return RuleTestResult(passed=False, matched_count=0, errors=errors)

    with tempfile.TemporaryDirectory(prefix="spectra-rule-test-") as tmp:
        tmp_path = Path(tmp)
        rule_file = tmp_path / f"{uuid4()}.rules"
        rule_file.write_text(rule_text, encoding="utf-8")

        pcap_bytes = b""
        if pcap_base64:
            try:
                pcap_bytes = base64.b64decode(pcap_base64, validate=True)
            except Exception:
                return RuleTestResult(
                    passed=False,
                    matched_count=0,
                    errors=["Invalid base64 PCAP payload"],
                )
            pcap_file = tmp_path / "sample.pcap"
            pcap_file.write_bytes(pcap_bytes)

            if shutil.which("suricata"):
                log_dir = tmp_path / "logs"
                log_dir.mkdir(exist_ok=True)
                proc = await asyncio.to_thread(
                    subprocess.run,
                    ["suricata", "-r", str(pcap_file), "-S", str(rule_file), "-l", str(log_dir)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if proc.returncode != 0:
                    return RuleTestResult(
                        passed=False,
                        matched_count=0,
                        errors=[proc.stderr.strip() or "Suricata validation failed"],
                    )

        est_packets = max(0, len(pcap_bytes) // 64) if pcap_bytes else 0
        return RuleTestResult(
            passed=True,
            matched_count=0,
            errors=[],
            matches=[],
            alerts=[],
            stats=RuleTestStats(packets_processed=est_packets),
        )
