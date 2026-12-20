"""
Crazy Alchemy - Centralized System Local Time Utilities
Ensures all logged timestamps, database records, sync indicators, and UI
displays consistently reference the host Windows system local time while
remaining backward-compatible with legacy UTC ISO-8601 or SQLite timestamps.
"""

from datetime import datetime, timezone
from typing import Any, Optional


def local_now() -> datetime:
    """Returns a timezone-aware datetime in the current OS system local timezone."""
    return datetime.now().astimezone()


def local_now_iso(timespec: str = "auto") -> str:
    """Returns an ISO-8601 timestamp string anchored to the current system local timezone."""
    return local_now().isoformat(timespec=timespec)


def _parse_timestamp(value: Any, assume_utc_for_naive: bool = False) -> Optional[datetime]:
    """Parses epoch numbers, ISO-8601 strings, or SQLite datetime strings into a local-tz datetime."""
    if value is None or isinstance(value, bool):
        return None

    if isinstance(value, (int, float)):
        ts = float(value)
        if ts <= 0:
            return None
        try:
            return datetime.fromtimestamp(ts, tz=timezone.utc).astimezone()
        except (OSError, OverflowError, ValueError):
            return None

    if isinstance(value, datetime):
        try:
            if value.tzinfo is None:
                return value.replace(tzinfo=timezone.utc).astimezone() if assume_utc_for_naive else value.astimezone()
            return value.astimezone()
        except (OSError, OverflowError, ValueError):
            return None

    raw = str(value).strip()
    if not raw or raw.lower() in ("never", "error", "none", "null", "n/a", "unknown"):
        return None

    # Numeric epoch stored as string
    try:
        if raw.replace(".", "", 1).isdigit():
            ts = float(raw)
            if ts <= 0:
                return None
            return datetime.fromtimestamp(ts, tz=timezone.utc).astimezone()
    except (OSError, OverflowError, ValueError):
        return None

    iso_cand = raw
    if iso_cand.endswith(("Z", "z")):
        iso_cand = iso_cand[:-1] + "+00:00"

    dt: Optional[datetime] = None
    try:
        dt = datetime.fromisoformat(iso_cand)
    except ValueError:
        for pat, slen in (("%Y-%m-%d %H:%M:%S", 19), ("%Y-%m-%dT%H:%M:%S", 19), ("%Y-%m-%d %H:%M", 16), ("%Y-%m-%d", 10)):
            try:
                dt = datetime.strptime(raw[:slen], pat)
                break
            except ValueError:
                continue

    if dt is None:
        return None

    try:
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc).astimezone() if assume_utc_for_naive else dt.astimezone()
        return dt.astimezone()
    except (OSError, OverflowError, ValueError):
        return None


def format_timestamp_local(
    value: Any,
    fmt: str = "%Y-%m-%d %H:%M:%S",
    assume_utc_for_naive: bool = False,
    default: str = ""
) -> str:
    """
    Formats any timestamp (epoch, ISO-8601 UTC/offset, or SQLite datetime) into
    the host system's local time using `fmt`.
    """
    if value is None:
        return default
    raw_str = str(value).strip() if not isinstance(value, (int, float, datetime)) else ""
    if raw_str in ("Never", "Error"):
        return raw_str

    dt = _parse_timestamp(value, assume_utc_for_naive=assume_utc_for_naive)
    if dt is None:
        return raw_str if raw_str else default
    return dt.strftime(fmt)


def format_time_only_local(
    value: Any,
    assume_utc_for_naive: bool = False,
    default: str = ""
) -> str:
    """Formats any timestamp into local HH:MM:SS clock time."""
    return format_timestamp_local(
        value,
        fmt="%H:%M:%S",
        assume_utc_for_naive=assume_utc_for_naive,
        default=default,
    )
