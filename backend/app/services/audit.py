import hashlib
from datetime import datetime, timezone
from typing import Optional
from sqlalchemy.orm import Session

from app.models import AuditLogEntry


def _compute_entry_hash(
    prev_hash: str,
    timestamp: str,
    trace_id: str,
    actor: str,
    client_id: str,
    tool_name: str,
    args_hash: str,
    policy_decision: str,
    approval_id: Optional[str],
    approver: Optional[str],
    execution_status: str,
    result_summary: str,
) -> str:
    payload = "|".join(
        [
            prev_hash,
            timestamp,
            trace_id,
            actor,
            client_id,
            tool_name,
            args_hash,
            policy_decision,
            approval_id or "",
            approver or "",
            execution_status,
            result_summary,
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def append_audit_log(
    db: Session,
    trace_id: str,
    actor: str,
    client_id: str,
    tool_name: str,
    args_hash: str,
    policy_decision: str,
    execution_status: str,
    result_summary: str,
    approval_id: Optional[str] = None,
    approver: Optional[str] = None,
) -> AuditLogEntry:
    """Append an immutable SHA-256 hash-chained audit record."""
    last = db.query(AuditLogEntry).order_by(AuditLogEntry.id.desc()).first()
    prev_hash = last.entry_hash if last else "GENESIS"
    ts = datetime.now(timezone.utc).isoformat()
    clean_summary = result_summary[:500]

    entry_hash = _compute_entry_hash(
        prev_hash=prev_hash,
        timestamp=ts,
        trace_id=trace_id,
        actor=actor,
        client_id=client_id,
        tool_name=tool_name,
        args_hash=args_hash,
        policy_decision=policy_decision,
        approval_id=approval_id,
        approver=approver,
        execution_status=execution_status,
        result_summary=clean_summary,
    )

    entry = AuditLogEntry(
        trace_id=trace_id,
        timestamp=ts,
        actor=actor,
        client_id=client_id,
        tool_name=tool_name,
        args_hash=args_hash,
        policy_decision=policy_decision,
        approval_id=approval_id,
        approver=approver,
        execution_status=execution_status,
        result_summary=clean_summary,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


def verify_audit_chain(db: Session) -> dict:
    """Walk the entire audit log from GENESIS to verify no record was tampered with."""
    entries = db.query(AuditLogEntry).order_by(AuditLogEntry.id.asc()).all()
    expected_prev = "GENESIS"
    for entry in entries:
        if entry.prev_hash != expected_prev:
            return {
                "valid": False,
                "total_entries": len(entries),
                "broken_at_id": entry.id,
                "reason": "prev_hash linkage mismatch",
                "head_hash": expected_prev,
            }
        recomputed = _compute_entry_hash(
            prev_hash=entry.prev_hash,
            timestamp=entry.timestamp,
            trace_id=entry.trace_id,
            actor=entry.actor,
            client_id=entry.client_id,
            tool_name=entry.tool_name,
            args_hash=entry.args_hash,
            policy_decision=entry.policy_decision,
            approval_id=entry.approval_id,
            approver=entry.approver,
            execution_status=entry.execution_status,
            result_summary=entry.result_summary,
        )
        if recomputed != entry.entry_hash:
            return {
                "valid": False,
                "total_entries": len(entries),
                "broken_at_id": entry.id,
                "reason": "entry_hash content digest mismatch",
                "head_hash": entry.prev_hash,
            }
        expected_prev = entry.entry_hash

    return {
        "valid": True,
        "total_entries": len(entries),
        "broken_at_id": None,
        "reason": "All audit entries cryptographically verified.",
        "head_hash": expected_prev,
    }
