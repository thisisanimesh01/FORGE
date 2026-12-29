"""Secure, allowlisted import of provider credentials from FRIDAY's .env.

Only explicitly authorized provider credential variables are imported.
The FRIDAY .env is never modified, never sourced, and never executed.
Credential values are never logged or exposed.
"""

import os
import re
from pathlib import Path
from typing import Dict, List, Optional

# Only these provider credential variable names may be imported.
#: Default location of FRIDAY's local .env (read-only; never modified).
DEFAULT_CREDENTIAL_SOURCE = Path("/Users/animeshyadav/Desktop/project/friday/.env")

ALLOWED_PROVIDER_CREDENTIAL_VARS = frozenset(
    {
        "GROQ_API",
        "GROQ_API_KEY",
        "GEMINI_API",
        "GEMINI_API_KEY",
        "DEEPSEEK_API",
        "DEEPSEEK_API_KEY",
    }
)

# Safe single-line KEY=VALUE parser. Shell constructs are rejected.
_ENV_LINE_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")

# Characters that indicate a shell construct or injection attempt.
_FORBIDDEN_VALUE_CHARS = set(";|&`$(){}<>\\'\"")


def parse_env_file(path: Path) -> Dict[str, str]:
    """Parse an env file line by line without executing any shell content.

    Returns only allowlisted provider credential variables. Values are
    returned for in-process use; callers must never log them.
    """
    values: Dict[str, str] = {}
    try:
        if not isinstance(path, Path):
            path = Path(path)
        text = path.read_text(encoding="utf-8")
    except OSError:
        return values
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = _ENV_LINE_RE.match(line)
        if not match:
            # Skip malformed / shell-construct lines silently.
            continue
        key = match.group(1)
        value = match.group(2).strip()
        if key not in ALLOWED_PROVIDER_CREDENTIAL_VARS:
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if any(ch in value for ch in _FORBIDDEN_VALUE_CHARS):
            continue
        if value:
            values[key] = value
    return values


def import_authorized_credentials(
    source: Path,
    target: Optional[Dict[str, str]] = None,
) -> List[str]:
    """Import allowlisted provider credentials from ``source``.

    Only keys not already present are imported. Values are never logged.
    ``target`` defaults to ``os.environ``.
    """
    imported: List[str] = []
    if target is None:
        target = os.environ
    for key, value in parse_env_file(source).items():
        if key not in target or target.get(key) in (None, ""):
            target[key] = value
            imported.append(key)
    return imported
