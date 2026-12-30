"""Repository framework, structure, and configuration detector."""

import configparser
import os
import re
import tomllib
from pathlib import Path
from typing import Dict, List, Set, Tuple
from pydantic import BaseModel, Field

from forge.repository.protection import is_protected_name, is_protected_path
from forge.repository.validation import assert_contained_path


class ProjectIntelligence(BaseModel):
    """Discovered structure and properties of the repository."""
    is_python: bool = False
    detected_frameworks: List[str] = Field(default_factory=list)
    configuration_files: List[str] = Field(default_factory=list)
    entrypoints: List[str] = Field(default_factory=list)
    test_directories: List[str] = Field(default_factory=list)
    has_test_infrastructure: bool = False
    test_evidence: List[str] = Field(default_factory=list)
    package_directories: List[str] = Field(default_factory=list)
    instruction_files: List[str] = Field(default_factory=list)
    total_files: int = 0
    total_python_files: int = 0
    total_lines: int = 0
    file_type_breakdown: Dict[str, int] = Field(default_factory=dict)


EXCLUDED_DIRS: Set[str] = {
    ".git",
    ".venv",
    "venv",
    "ENV",
    "env",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    ".tox",
    ".eggs",
}

KNOWN_FRAMEWORK_SIGNATURES: Dict[str, List[str]] = {
    "pytest": ["pytest", "pytest.ini", "tests/conftest.py"],
    "django": ["django", "manage.py", "settings.py", "wsgi.py"],
    "fastapi": ["fastapi", "uvicorn"],
    "flask": ["flask"],
    "pydantic": ["pydantic"],
    "typer": ["typer"],
    "celery": ["celery"],
    "sqlalchemy": ["sqlalchemy", "alembic"],
    "httpx": ["httpx"],
    "requests": ["requests"],
}

CONFIG_FILENAMES: Set[str] = {
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "requirements.txt",
    "requirements-dev.txt",
    "pytest.ini",
    ".pytest.ini",
    "tox.ini",
    "Pipfile",
    "Pipfile.lock",
    "poetry.lock",
    ".pylintrc",
    ".flake8",
    "ruff.toml",
}

INSTRUCTION_FILENAMES: Set[str] = {
    "AGENTS.md",
    "README.md",
    "README.rst",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "DEVELOPMENT.md",
}


_TEST_DEF_RE = re.compile(
    rb"^\s*(?:(?:async\s+)?def\s+test_\w+\s*\(|class\s+Test\w*\b)",
    re.MULTILINE,
)
_UNITTEST_CASE_RE = re.compile(rb"\bunittest\.TestCase\b")
_TEST_DIR_NAMES = {"tests", "testing", "test"}


def _is_test_filename(filename: str) -> bool:
    """Return True for recognizable Python test filenames and conftest.py."""
    if filename == "conftest.py":
        return True
    return filename.endswith(".py") and (
        filename.startswith("test_") or filename.endswith("_test.py")
    )


def _has_test_definitions(raw_bytes: bytes) -> bool:
    """Return True if Python source contains test functions or test classes."""
    return bool(_TEST_DEF_RE.search(raw_bytes) or _UNITTEST_CASE_RE.search(raw_bytes))


def _parse_testpaths_value(raw_value: str) -> List[str]:
    """Split a whitespace- or comma-separated testpaths config value."""
    return [p.strip().strip("\"'") for p in re.split(r"[\s,]+", raw_value) if p.strip()]


def _extract_test_config_evidence(filename: str, content: str) -> Tuple[bool, List[str]]:
    """Inspect a configuration file for pytest/tox/setup.cfg test configuration."""
    if filename in {"pytest.ini", ".pytest.ini"}:
        parser = configparser.RawConfigParser()
        try:
            parser.read_string(content)
            for section in ("pytest", "tool:pytest"):
                if parser.has_section(section) and parser.has_option(section, "testpaths"):
                    return True, _parse_testpaths_value(parser.get(section, "testpaths"))
        except Exception:
            pass
        return True, []

    if filename == "pyproject.toml":
        try:
            data = tomllib.loads(content)
            tool = data.get("tool")
            if isinstance(tool, dict):
                pytest_cfg = tool.get("pytest")
                if isinstance(pytest_cfg, dict):
                    ini_opts = pytest_cfg.get("ini_options")
                    if isinstance(ini_opts, dict):
                        raw_tp = ini_opts.get("testpaths")
                        if isinstance(raw_tp, list):
                            return True, [str(p).strip() for p in raw_tp if str(p).strip()]
                        if isinstance(raw_tp, str):
                            return True, _parse_testpaths_value(raw_tp)
                    return True, []
        except Exception:
            pass
        return False, []

    if filename in {"tox.ini", "setup.cfg"}:
        parser = configparser.RawConfigParser()
        try:
            parser.read_string(content)
            found = False
            testpaths: List[str] = []
            for section in parser.sections():
                lower_sec = section.strip().lower()
                if lower_sec in {"pytest", "tool:pytest"} or lower_sec == "testenv" or lower_sec.startswith("testenv:"):
                    found = True
                    if parser.has_option(section, "testpaths"):
                        testpaths.extend(_parse_testpaths_value(parser.get(section, "testpaths")))
            return found, testpaths
        except Exception:
            pass
        return False, []

    return False, []


def detect_repository(
    repo_root: Path,
    max_files: int = 1000,
    max_file_size_bytes: int = 500_000,
) -> ProjectIntelligence:
    """Safely traverse and inspect repository layout without executing code."""
    root = repo_root.resolve()
    intel = ProjectIntelligence()

    frameworks_detected: Set[str] = set()
    config_files: List[str] = []
    entrypoints: List[str] = []
    test_dirs: Set[str] = set()
    dir_has_test_evidence: Set[str] = set()
    configured_testpaths: List[str] = []
    test_evidence: Set[str] = set()
    package_dirs: Set[str] = set()
    instruction_files: List[str] = []
    file_types: Dict[str, int] = {}
    config_contents_text = ""

    scanned_count = 0

    for dirpath_str, dirnames, filenames in os.walk(root):
        dirpath = Path(dirpath_str)

        # Enforce containment
        assert_contained_path(dirpath, root)

        # Prune excluded and protected directories
        dirnames[:] = [
            d for d in dirnames
            if d not in EXCLUDED_DIRS
            and not d.endswith(".egg-info")
            and not is_protected_path(dirpath / d, base_dir=root)
        ]

        rel_dir = dirpath.relative_to(root)
        rel_dir_str = str(rel_dir)

        # Check for package dirs
        if "__init__.py" in filenames and rel_dir_str != ".":
            package_dirs.add(rel_dir_str)

        for filename in filenames:
            if is_protected_name(filename):
                continue
            file_path = dirpath / filename
            # Prevent following symlinks outside root and check symlink target protection
            try:
                resolved_file = assert_contained_path(file_path, root)
            except Exception:
                continue

            if is_protected_path(resolved_file, base_dir=root):
                continue

            scanned_count += 1
            if scanned_count > max_files:
                break

            rel_file_str = str(resolved_file.relative_to(root))
            ext = file_path.suffix.lower() or "<no_ext>"
            file_types[ext] = file_types.get(ext, 0) + 1

            # Match instruction files
            if filename in INSTRUCTION_FILENAMES:
                instruction_files.append(rel_file_str)

            # Match configuration files
            if filename in CONFIG_FILENAMES or filename.startswith("requirements"):
                config_files.append(rel_file_str)
                # Read config file to detect framework mentions (size capped)
                try:
                    if file_path.stat().st_size <= max_file_size_bytes:
                        cfg_text = file_path.read_text(encoding="utf-8", errors="ignore")
                        config_contents_text += "\n" + cfg_text
                        has_test_cfg, cfg_testpaths = _extract_test_config_evidence(filename, cfg_text)
                        if has_test_cfg:
                            test_evidence.add(f"config:{rel_file_str}")
                            configured_testpaths.extend(cfg_testpaths)
                            if rel_dir_str != "." and any(p in _TEST_DIR_NAMES for p in rel_dir.parts):
                                dir_has_test_evidence.add(rel_dir_str)
                except Exception:
                    pass

            # Match Python files
            if filename.endswith(".py"):
                intel.total_python_files += 1
                if filename in ["main.py", "app.py", "cli.py", "manage.py", "wsgi.py", "__main__.py"]:
                    entrypoints.append(rel_file_str)
                is_test_file = _is_test_filename(filename)
                if is_test_file:
                    test_evidence.add(f"file:{rel_file_str}")
                    dir_has_test_evidence.add(rel_dir_str)
                # Count lines safely without allocating decoded line lists
                try:
                    st_size = file_path.stat().st_size
                    if st_size <= max_file_size_bytes and st_size > 0:
                        raw_bytes = file_path.read_bytes()
                        line_count = raw_bytes.count(b"\n") + (0 if raw_bytes.endswith(b"\n") else 1)
                        intel.total_lines += line_count
                        if not is_test_file and _has_test_definitions(raw_bytes):
                            test_evidence.add(f"test_def:{rel_file_str}")
                            dir_has_test_evidence.add(rel_dir_str)
                except Exception:
                    pass

        if scanned_count > max_files:
            break

    # Resolve evidence-backed test directories (tests/, testing/, test/, nested test packages, and testpaths)
    for ev_dir in dir_has_test_evidence:
        if ev_dir == ".":
            continue
        parts = Path(ev_dir).parts
        if any(part in _TEST_DIR_NAMES for part in parts):
            test_dirs.add(ev_dir)
            # Also include the top-level matching test directory (e.g. 'testing' for 'testing/unit')
            for idx, part in enumerate(parts):
                if part in _TEST_DIR_NAMES:
                    test_dirs.add(str(Path(*parts[: idx + 1])))
                    break

    for tp in configured_testpaths:
        tp_path = (root / tp).resolve()
        try:
            rel_tp = tp_path.relative_to(root)
        except ValueError:
            continue
        if tp_path.is_dir() and str(rel_tp) != ".":
            test_dirs.add(str(rel_tp))
            test_evidence.add(f"testpath:{rel_tp}")

    # Analyze framework signatures
    lower_config = config_contents_text.lower()
    for framework, signatures in KNOWN_FRAMEWORK_SIGNATURES.items():
        if any(sig in lower_config for sig in signatures):
            frameworks_detected.add(framework)

    intel.is_python = intel.total_python_files > 0 or "pyproject.toml" in [Path(f).name for f in config_files]
    intel.detected_frameworks = sorted(list(frameworks_detected))
    intel.configuration_files = sorted(config_files)
    intel.entrypoints = sorted(entrypoints)
    intel.test_directories = sorted(list(test_dirs))
    intel.has_test_infrastructure = bool(test_dirs or test_evidence)
    intel.test_evidence = sorted(list(test_evidence))
    intel.package_directories = sorted(list(package_dirs))
    intel.instruction_files = sorted(instruction_files)
    intel.total_files = scanned_count
    intel.file_type_breakdown = file_types

    return intel
