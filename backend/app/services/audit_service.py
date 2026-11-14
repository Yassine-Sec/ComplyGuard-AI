"""
ComplyGuard AI - In-Memory Hash-Chained Audit Log
Demo integrity utility; it is not a compliance certification or durable audit store.
"""
import uuid
from datetime import datetime, timezone
from typing import List, Dict, Any, Tuple, Optional
from ..domain.models import AuditLogEntry
from ..core.security import SecurityManager


class ImmutableAuditService:
    """
    Manages an append-only, tamper-evident audit log stream.
    Every event calculates SHA256(previous_hash + event_data).
    """

    def __init__(self):
        # Process-local storage; records are lost when the backend restarts.
        self._logs: List[AuditLogEntry] = []
        self._latest_hash: str = "0" * 64

    def record_event(
        self,
        tenant_id: str,
        actor_email: str,
        action: str,
        resource_type: str,
        resource_id: str,
        payload_changes: Dict[str, Any],
        actor_id: str = "",
        ip_address: str = "127.0.0.1"
    ) -> AuditLogEntry:
        """Appends an event and updates cryptographic hash chain."""
        log_id = str(uuid.uuid4())
        now_ts = datetime.now(timezone.utc).isoformat()

        current_hash = SecurityManager.compute_audit_hash(
            previous_hash=self._latest_hash,
            log_id=log_id,
            tenant_id=tenant_id,
            actor_email=actor_email,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            payload_changes=payload_changes,
            timestamp=now_ts
        )

        entry = AuditLogEntry(
            id=log_id,
            tenant_id=tenant_id,
            actor_id=actor_id,
            actor_email=actor_email,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            ip_address=ip_address,
            payload_changes=payload_changes,
            previous_hash=self._latest_hash,
            current_hash=current_hash,
            timestamp=now_ts
        )

        self._logs.append(entry)
        self._latest_hash = current_hash
        return entry

    def get_logs_for_tenant(self, tenant_id: str, limit: int = 50) -> List[AuditLogEntry]:
        """Returns recent logs for tenant."""
        tenant_logs = [log for log in self._logs if log.tenant_id == tenant_id]
        return list(reversed(tenant_logs[-limit:]))

    def verify_chain_integrity(self) -> Tuple[bool, Optional[str]]:
        """
        Scans entire audit stream to verify that no log entry has been tampered with or deleted.
        Returns (True, None) if completely pristine, or (False, error_details) if corrupted.
        """
        prev_hash = "0" * 64

        for idx, entry in enumerate(self._logs):
            if entry.previous_hash != prev_hash:
                return False, f"Broken chain at index {idx} (ID: {entry.id}): expected previous hash {prev_hash}, found {entry.previous_hash}"

            recomputed_hash = SecurityManager.compute_audit_hash(
                previous_hash=entry.previous_hash,
                log_id=entry.id,
                tenant_id=entry.tenant_id,
                actor_email=entry.actor_email,
                action=entry.action,
                resource_type=entry.resource_type,
                resource_id=entry.resource_id,
                payload_changes=entry.payload_changes,
                timestamp=entry.timestamp
            )

            if entry.current_hash != recomputed_hash:
                return False, f"Tampered record at index {idx} (ID: {entry.id}): hash mismatch!"

            prev_hash = entry.current_hash

        return True, None
