import hashlib
import hmac
import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
import jwt

from app.config import settings


def canonical_args_hash(arguments: dict[str, Any]) -> str:
    """Compute deterministic SHA-256 over canonical JSON arguments to prevent TOCTOU tampering."""
    canonical = json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def sign_approval_token(
    request_id: str,
    args_hash: str,
    approver: str,
    expires_at: datetime,
) -> str:
    """Create a single-use HMAC-SHA256 signed approval token bound to exact arguments."""
    nonce = secrets.token_hex(12)
    exp_ts = int(expires_at.timestamp())
    message = f"{request_id}|{args_hash}|{approver}|{exp_ts}|{nonce}"
    sig = hmac.new(
        settings.secret_key.encode("utf-8"),
        message.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"{message}|{sig}"


def verify_approval_token(
    token: str,
    expected_request_id: str,
    expected_args_hash: str,
    now: Optional[datetime] = None,
) -> tuple[bool, str]:
    """Verify cryptographic signature, argument hash binding, and TTL expiration."""
    now = now or datetime.now(timezone.utc)
    parts = token.split("|")
    if len(parts) != 6:
        return False, "Malformed approval token."

    req_id, args_hash, approver, exp_str, nonce, provided_sig = parts
    message = f"{req_id}|{args_hash}|{approver}|{exp_str}|{nonce}"
    expected_sig = hmac.new(
        settings.secret_key.encode("utf-8"),
        message.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    if not hmac.compare_digest(provided_sig, expected_sig):
        return False, "Invalid approval signature."
    if req_id != expected_request_id:
        return False, "Approval token does not match request ID."
    if not hmac.compare_digest(args_hash, expected_args_hash):
        return False, "Argument hash mismatch detected (potential TOCTOU tampering)."
    try:
        exp_ts = int(exp_str)
    except ValueError:
        return False, "Invalid token expiration."
    if int(now.timestamp()) > exp_ts:
        return False, "Approval token has expired."

    return True, f"Verified approval signed by {approver}."


def create_user_jwt(username: str, role: str = "reviewer", ttl_hours: int = 12) -> str:
    """Issue a signed JWT for authenticated human decision makers."""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": username,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=ttl_hours)).timestamp()),
    }
    return jwt.encode(payload, settings.secret_key, algorithm="HS256")


def decode_user_jwt(token: str) -> dict[str, Any]:
    """Verify and decode human reviewer JWT."""
    return jwt.decode(token, settings.secret_key, algorithms=["HS256"])
