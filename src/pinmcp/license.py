"""Polar.sh public license-key validation with 7-day offline caching."""

from __future__ import annotations

import hashlib
import json
import os
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from pinmcp import __version__

POLAR_VALIDATE_URL = "https://api.polar.sh/v1/customer-portal/license-keys/validate"

# Replace these 3 IDs with your Polar.sh identifiers on Day 5 (or set env vars)
DEFAULT_POLAR_ORG_ID = "364d2154-3c5c-4101-a0a9-1f0889862317"
DEFAULT_TEAM_BENEFIT_ID = "6c19b69d-36d8-4c65-91d9-be7fafeaf37e"
DEFAULT_COMPANY_BENEFIT_ID = "401eb8d4-e700-4c70-a090-b2cf8ff0459e"

OFFLINE_CACHE_TTL_DAYS = 7
TIER_RANK = {"free": 0, "team": 1, "company": 2}

HttpPostFn = Callable[[str, dict[str, Any], float], dict[str, Any]]


class LicenseError(RuntimeError):
    """Raised when a paid feature lacks a valid license or validation fails."""


@dataclass(frozen=True)
class LicenseRecord:
    tier: str  # "free", "team", "company"
    status: str  # "free", "granted"
    display_key: str
    benefit_id: str
    organization_id: str
    expires_at: str | None
    validated_at: str
    key_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> LicenseRecord:
        return cls(
            tier=str(data["tier"]),
            status=str(data["status"]),
            display_key=str(data.get("display_key", "")),
            benefit_id=str(data.get("benefit_id", "")),
            organization_id=str(data.get("organization_id", "")),
            expires_at=data.get("expires_at"),
            validated_at=str(data["validated_at"]),
            key_sha256=str(data.get("key_sha256", "")),
        )


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_iso_utc(ts: str) -> datetime:
    normalized = ts.replace("Z", "+00:00")
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _key_hash(key: str) -> str:
    return hashlib.sha256(key.strip().encode("utf-8")).hexdigest()


def _resolve_ids(
    org_id: str | None = None,
    team_benefit_id: str | None = None,
    company_benefit_id: str | None = None,
) -> tuple[str, str, str]:
    resolved_org = org_id or os.environ.get("PINMCP_POLAR_ORG_ID") or DEFAULT_POLAR_ORG_ID
    resolved_team = (
        team_benefit_id
        or os.environ.get("PINMCP_TEAM_BENEFIT_ID")
        or DEFAULT_TEAM_BENEFIT_ID
    )
    resolved_company = (
        company_benefit_id
        or os.environ.get("PINMCP_COMPANY_BENEFIT_ID")
        or DEFAULT_COMPANY_BENEFIT_ID
    )
    return resolved_org, resolved_team, resolved_company


def license_cache_path() -> Path:
    base = Path(os.environ.get("PINMCP_HOME", Path.home() / ".pinmcp"))
    return base / "license.json"


def _default_http_post(
    url: str, payload: dict[str, Any], timeout: float = 10.0
) -> dict[str, Any]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": f"pinmcp/{__version__}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.reason
        try:
            err_body = json.loads(exc.read().decode("utf-8"))
            detail = err_body.get("detail") or err_body.get("error") or detail
        except Exception:
            pass
        raise LicenseError(
            f"Polar license validation rejected (HTTP {exc.code}): {detail}"
        ) from exc
    except urllib.error.URLError as exc:
        raise LicenseError(f"Could not reach Polar license server: {exc.reason}") from exc


def validate_polar_key(
    key: str,
    org_id: str | None = None,
    team_benefit_id: str | None = None,
    company_benefit_id: str | None = None,
    api_url: str | None = None,
    http_post: HttpPostFn | None = None,
    timeout: float = 10.0,
) -> LicenseRecord:
    """Validate a Polar.sh license key via the unauthenticated Customer Portal endpoint."""
    cleaned_key = key.strip()
    if not cleaned_key:
        raise LicenseError("License key cannot be empty.")

    resolved_org, resolved_team, resolved_company = _resolve_ids(
        org_id, team_benefit_id, company_benefit_id
    )
    endpoint = api_url or os.environ.get("PINMCP_POLAR_API_URL") or POLAR_VALIDATE_URL
    post_fn = http_post or _default_http_post

    resp = post_fn(
        endpoint,
        {"key": cleaned_key, "organization_id": resolved_org},
        timeout,
    )

    status = str(resp.get("status", ""))
    if status != "granted":
        raise LicenseError(f"License key is not active (status={status!r}).")

    resp_org = str(resp.get("organization_id", ""))
    if resp_org and resp_org != resolved_org:
        raise LicenseError("License key belongs to a different Polar organization.")

    expires_at = resp.get("expires_at")
    if isinstance(expires_at, str) and expires_at:
        if _parse_iso_utc(expires_at) <= _utc_now():
            raise LicenseError(f"License key expired at {expires_at}.")

    benefit_id = str(resp.get("benefit_id", ""))
    if benefit_id == resolved_company:
        tier = "company"
    elif benefit_id == resolved_team:
        tier = "team"
    else:
        raise LicenseError(
            f"Unrecognized PinMCP benefit_id '{benefit_id}'. Check your plan configuration."
        )

    return LicenseRecord(
        tier=tier,
        status=status,
        display_key=str(resp.get("display_key", cleaned_key[:8] + "...")),
        benefit_id=benefit_id,
        organization_id=resolved_org,
        expires_at=expires_at if isinstance(expires_at, str) else None,
        validated_at=_utc_now().strftime("%Y-%m-%dT%H:%M:%SZ"),
        key_sha256=_key_hash(cleaned_key),
    )


def save_license_cache(record: LicenseRecord, cache_path: Path | None = None) -> Path:
    path = cache_path or license_cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record.to_dict(), indent=2) + "\n", encoding="utf-8")
    return path


def load_license_cache(cache_path: Path | None = None) -> LicenseRecord | None:
    path = cache_path or license_cache_path()
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return LicenseRecord.from_dict(data)
    except (ValueError, KeyError, OSError):
        return None


def clear_license_cache(cache_path: Path | None = None) -> bool:
    path = cache_path or license_cache_path()
    if path.exists():
        path.unlink()
        return True
    return False


def _is_cache_fresh(record: LicenseRecord) -> bool:
    if record.status != "granted" or record.tier not in ("team", "company"):
        return False
    now = _utc_now()
    if record.expires_at:
        try:
            if _parse_iso_utc(record.expires_at) <= now:
                return False
        except ValueError:
            return False
    try:
        validated = _parse_iso_utc(record.validated_at)
    except ValueError:
        return False
    return (now - validated) <= timedelta(days=OFFLINE_CACHE_TTL_DAYS)


def free_license_record() -> LicenseRecord:
    return LicenseRecord(
        tier="free",
        status="free",
        display_key="none",
        benefit_id="",
        organization_id="",
        expires_at=None,
        validated_at=_utc_now().strftime("%Y-%m-%dT%H:%M:%SZ"),
        key_sha256="",
    )


def resolve_license(
    key: str | None = None,
    force_online: bool = False,
    cache_path: Path | None = None,
    http_post: HttpPostFn | None = None,
) -> LicenseRecord:
    """Resolve active license from cache, PINMCP_LICENSE_KEY env var, or Polar API."""
    active_key = (key or os.environ.get("PINMCP_LICENSE_KEY") or "").strip()
    cached = load_license_cache(cache_path)

    if not force_online and cached is not None and _is_cache_fresh(cached):
        if not active_key or cached.key_sha256 == _key_hash(active_key):
            return cached

    if active_key:
        record = validate_polar_key(active_key, http_post=http_post)
        save_license_cache(record, cache_path=cache_path)
        return record

    if cached is not None and _is_cache_fresh(cached):
        return cached

    return free_license_record()


def require_tier(
    min_tier: str,
    feature_name: str,
    key: str | None = None,
    cache_path: Path | None = None,
    http_post: HttpPostFn | None = None,
) -> LicenseRecord:
    """Enforce that the active license meets at least min_tier ('team' or 'company')."""
    if min_tier not in TIER_RANK:
        raise ValueError(f"Unknown license tier: {min_tier}")
    record = resolve_license(key=key, cache_path=cache_path, http_post=http_post)
    if TIER_RANK.get(record.tier, 0) < TIER_RANK[min_tier]:
        raise LicenseError(
            f"{feature_name} requires a PinMCP {min_tier.title()} license "
            f"(current plan: {record.tier}). "
            "Run 'pinmcp license activate <KEY>' or set PINMCP_LICENSE_KEY."
        )
    return record