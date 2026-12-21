"""HMAC-SHA256 signed MRTR checkpoint store with TTL, FSM transitions, and replay protection."""
import base64
import copy
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional, Tuple


class MrtrCheckpointError(ValueError):
    """Raised when an MRTR checkpoint cursor fails verification, TTL, transition, or replay checks."""


@dataclass(frozen=True)
class MrtrCheckpointPolicy:
    """Configuration policy for MRTR pause/resume state cursors."""

    default_ttl_seconds: int = 900
    max_steps: int = 16
    enforce_idempotency: bool = True
    allowed_transitions: Optional[Dict[str, Tuple[str, ...]]] = None


@dataclass(frozen=True)
class CheckpointPayload:
    """Decoded and verified MRTR checkpoint cursor payload."""

    workflow_id: str
    step: str
    status: str
    sequence: int
    issued_at: float
    expires_at: float
    nonce: str
    state_data: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "workflow_id": self.workflow_id,
            "step": self.step,
            "status": self.status,
            "sequence": self.sequence,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "nonce": self.nonce,
            "state_data": copy.deepcopy(self.state_data),
        }


@dataclass(frozen=True)
class MrtrResumeReport:
    """Result of resuming or completing an MRTR workflow checkpoint."""

    accepted: bool
    workflow_id: str
    previous_step: str
    next_step: str
    status: str
    sequence: int
    replayed: bool
    remaining_ttl_seconds: float
    cursor_token: Optional[str]
    state_data: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "accepted": self.accepted,
            "workflow_id": self.workflow_id,
            "previous_step": self.previous_step,
            "next_step": self.next_step,
            "status": self.status,
            "sequence": self.sequence,
            "replayed": self.replayed,
            "remaining_ttl_seconds": round(self.remaining_ttl_seconds, 3),
            "cursor_token": self.cursor_token,
            "state_data": copy.deepcopy(self.state_data),
        }


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(token_part: str) -> bytes:
    padding = "=" * ((4 - len(token_part) % 4) % 4)
    try:
        return base64.urlsafe_b64decode((token_part + padding).encode("ascii"))
    except Exception as exc:
        raise MrtrCheckpointError("Malformed base64url segment in MRTR cursor.") from exc


class MrtrCheckpointStore:
    """Stateless-friendly signed cursor issuer/verifier with replay cache."""

    def __init__(
        self,
        secret_key: str,
        policy: Optional[MrtrCheckpointPolicy] = None,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        if not isinstance(secret_key, str) or len(secret_key) < 8:
            raise MrtrCheckpointError("secret_key must be a string of at least 8 characters.")
        self._secret = secret_key.encode("utf-8")
        self._policy = policy or MrtrCheckpointPolicy()
        self._clock = clock or time.time
        self._consumed_nonces: Dict[str, Tuple[str, Optional[str]]] = {}
        self._idempotency_cache: Dict[str, MrtrResumeReport] = {}

    def _sign_bytes(self, payload_b64: str) -> str:
        digest = hmac.new(self._secret, payload_b64.encode("ascii"), hashlib.sha256).digest()
        return _b64url_encode(digest)

    def _encode_payload(self, data: Dict[str, Any]) -> str:
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
        payload_b64 = _b64url_encode(canonical)
        sig_b64 = self._sign_bytes(payload_b64)
        return f"mrtr1.{payload_b64}.{sig_b64}"

    def issue_checkpoint(
        self,
        workflow_id: str,
        step: str,
        state_data: Optional[Dict[str, Any]] = None,
        ttl_seconds: Optional[int] = None,
        status: str = "awaiting_input",
        sequence: int = 1,
    ) -> str:
        """Issue a new HMAC-SHA256 signed MRTR cursor token."""
        if not isinstance(workflow_id, str) or not workflow_id.strip():
            raise MrtrCheckpointError("workflow_id must be a non-empty string.")
        if not isinstance(step, str) or not step.strip():
            raise MrtrCheckpointError("step must be a non-empty string.")
        if state_data is not None and not isinstance(state_data, dict):
            raise MrtrCheckpointError("state_data must be a dict.")

        ttl = self._policy.default_ttl_seconds if ttl_seconds is None else int(ttl_seconds)
        if ttl <= 0:
            raise MrtrCheckpointError("ttl_seconds must be positive.")

        now = float(self._clock())
        payload = {
            "workflow_id": workflow_id,
            "step": step,
            "status": status,
            "sequence": int(sequence),
            "issued_at": now,
            "expires_at": now + ttl,
            "nonce": secrets.token_hex(12),
            "state_data": copy.deepcopy(state_data or {}),
        }
        return self._encode_payload(payload)

    def verify_cursor(self, token: str) -> CheckpointPayload:
        """Verify token format, HMAC-SHA256 signature, and TTL expiration."""
        if not isinstance(token, str) or not token.startswith("mrtr1."):
            raise MrtrCheckpointError("Invalid MRTR cursor prefix; expected 'mrtr1.'.")

        parts = token.split(".")
        if len(parts) != 3:
            raise MrtrCheckpointError("Malformed MRTR cursor structure.")

        _, payload_b64, sig_b64 = parts
        expected_sig = self._sign_bytes(payload_b64)
        if not hmac.compare_digest(sig_b64, expected_sig):
            raise MrtrCheckpointError("MRTR cursor signature verification failed.")

        try:
            raw_json = _b64url_decode(payload_b64).decode("utf-8")
            obj = json.loads(raw_json)
        except Exception as exc:
            raise MrtrCheckpointError("Corrupt JSON payload inside MRTR cursor.") from exc

        if not isinstance(obj, dict):
            raise MrtrCheckpointError("Decoded MRTR payload must be a JSON object.")

        now = float(self._clock())
        expires_at = float(obj.get("expires_at", 0.0))
        if now > expires_at:
            raise MrtrCheckpointError("MRTR checkpoint cursor has expired.")

        return CheckpointPayload(
            workflow_id=str(obj["workflow_id"]),
            step=str(obj["step"]),
            status=str(obj.get("status", "awaiting_input")),
            sequence=int(obj.get("sequence", 1)),
            issued_at=float(obj.get("issued_at", 0.0)),
            expires_at=expires_at,
            nonce=str(obj["nonce"]),
            state_data=copy.deepcopy(obj.get("state_data") or {}),
        )

    def resume_checkpoint(
        self,
        token: str,
        next_step: str,
        patch_data: Optional[Dict[str, Any]] = None,
        idempotency_key: Optional[str] = None,
        status: str = "in_progress",
        ttl_seconds: Optional[int] = None,
    ) -> MrtrResumeReport:
        """Verify cursor, enforce step transition & replay protection, and emit next cursor."""
        if not isinstance(next_step, str) or not next_step.strip():
            raise MrtrCheckpointError("next_step must be a non-empty string.")
        if patch_data is not None and not isinstance(patch_data, dict):
            raise MrtrCheckpointError("patch_data must be a dict.")

        payload = self.verify_cursor(token)

        if payload.nonce in self._consumed_nonces:
            recorded_step, recorded_idem = self._consumed_nonces[payload.nonce]
            if (
                self._policy.enforce_idempotency
                and idempotency_key is not None
                and recorded_idem == idempotency_key
                and recorded_step == next_step
                and idempotency_key in self._idempotency_cache
            ):
                cached = self._idempotency_cache[idempotency_key]
                return MrtrResumeReport(
                    accepted=cached.accepted,
                    workflow_id=cached.workflow_id,
                    previous_step=cached.previous_step,
                    next_step=cached.next_step,
                    status=cached.status,
                    sequence=cached.sequence,
                    replayed=True,
                    remaining_ttl_seconds=cached.remaining_ttl_seconds,
                    cursor_token=cached.cursor_token,
                    state_data=copy.deepcopy(cached.state_data),
                )
            raise MrtrCheckpointError("MRTR cursor replay rejected: nonce already consumed.")

        if payload.sequence >= self._policy.max_steps:
            raise MrtrCheckpointError(
                f"MRTR workflow exceeded max_steps ({self._policy.max_steps})."
            )

        transitions = self._policy.allowed_transitions
        if transitions is not None:
            allowed_next = transitions.get(payload.step, ())
            if next_step not in allowed_next:
                raise MrtrCheckpointError(
                    f"Illegal MRTR transition '{payload.step}' -> '{next_step}'."
                )

        merged_state = copy.deepcopy(payload.state_data)
        if patch_data:
            merged_state.update(copy.deepcopy(patch_data))

        next_seq = payload.sequence + 1
        remaining_ttl = max(0.0, payload.expires_at - float(self._clock()))
        next_cursor: Optional[str] = None
        if status != "completed":
            next_cursor = self.issue_checkpoint(
                workflow_id=payload.workflow_id,
                step=next_step,
                state_data=merged_state,
                ttl_seconds=ttl_seconds,
                status=status,
                sequence=next_seq,
            )

        report = MrtrResumeReport(
            accepted=True,
            workflow_id=payload.workflow_id,
            previous_step=payload.step,
            next_step=next_step,
            status=status,
            sequence=next_seq,
            replayed=False,
            remaining_ttl_seconds=remaining_ttl,
            cursor_token=next_cursor,
            state_data=merged_state,
        )

        self._consumed_nonces[payload.nonce] = (next_step, idempotency_key)
        if idempotency_key:
            self._idempotency_cache[idempotency_key] = report
        return report

    def complete_checkpoint(
        self,
        token: str,
        final_step: str = "completed",
        final_data: Optional[Dict[str, Any]] = None,
        idempotency_key: Optional[str] = None,
    ) -> MrtrResumeReport:
        """Finalize an MRTR workflow without issuing a subsequent cursor."""
        return self.resume_checkpoint(
            token=token,
            next_step=final_step,
            patch_data=final_data,
            idempotency_key=idempotency_key,
            status="completed",
        )
