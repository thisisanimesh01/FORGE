"""Repository framework, structure, and configuration detector."""

import configparser
import os
import re
import stat
import ast
from pathlib import Path
from typing import Dict, List, Set, Tuple
from pydantic import BaseModel, Field

from forge.repository.python_metadata import PythonProjectMetadata, collect_python_metadata, parse_project_config
from forge.repository.protection import is_protected_name, resolve_unprotected_path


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
    python_metadata: PythonProjectMetadata = Field(default_factory=PythonProjectMetadata)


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
    "uv.lock",
    "uv.toml",
    "pytest.toml",
    ".pytest.toml",
    ".python-version",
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


def _extract_test_config_evidence(
    filename: str, parsed: dict | configparser.ConfigParser | None,
) -> Tuple[bool, List[str]]:
    """Read pytest test paths from the configuration already parsed by the scan."""
    if isinstance(parsed, dict):
        tool = parsed.get("tool")
        cfg = tool.get("pytest") if isinstance(tool, dict) else None
        if filename in {"pytest.toml", ".pytest.toml"}:
            cfg = parsed.get("pytest")
        if isinstance(cfg, dict):
            options = cfg.get("ini_options", cfg)
            paths = options.get("testpaths") if isinstance(options, dict) else None
            if isinstance(paths, list):
                return True, [path for path in paths if isinstance(path, str) and path.strip()]
            return True, _parse_testpaths_value(paths) if isinstance(paths, str) else []
    if isinstance(parsed, configparser.ConfigParser):
        for section in ("pytest", "tool:pytest"):
            if parsed.has_section(section):
                return True, _parse_testpaths_value(parsed.get(section, "testpaths", fallback=""))
    return filename in {"pytest.ini", ".pytest.ini"}, []


def _has_unittest_case(source: bytes) -> bool:
    """Recognize unittest.TestCase subclasses, including imported aliases."""
    if b"unittest" not in source or b"TestCase" not in source:
        return False
    try:
        tree = ast.parse(source)
    except (ValueError, SyntaxError, RecursionError):
        return False
    modules = {
        alias.asname or alias.name for node in tree.body if isinstance(node, ast.Import)
        for alias in node.names if alias.name == "unittest"
    }
    base_names = {
        alias.asname or alias.name for node in tree.body
        if isinstance(node, ast.ImportFrom) and node.module == "unittest" and node.level == 0
        for alias in node.names if alias.name == "TestCase"
    }
    return any(
        (isinstance(base, ast.Name) and base.id in base_names)
        or (isinstance(base, ast.Attribute) and base.attr == "TestCase"
            and isinstance(base.value, ast.Name) and base.value.id in modules)
        for node in tree.body if isinstance(node, ast.ClassDef) for base in node.bases
    )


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
    configured_testpaths: List[Tuple[Path, str]] = []
    parsed_configs: dict[str, tuple[str, dict | configparser.ConfigParser | None]] = {}
    test_frameworks: set[str] = set()
    src_namespaces: set[str] = set()
    plain_test_evidence = False
    root_module = False
    test_evidence: Set[str] = set()
    package_dirs: Set[str] = set()
    instruction_files: List[str] = []
    file_types: Dict[str, int] = {}
    config_contents: list[str] = []

    scanned_count = 0

    for dirpath_str, dirnames, filenames in os.walk(root):
        dirpath = Path(dirpath_str)

        if resolve_unprotected_path(dirpath, resolved_base=root) is None:
            dirnames.clear()
            continue

        # Prune excluded and protected directories
        dirnames[:] = [
            d for d in dirnames
            if d not in EXCLUDED_DIRS
            and not d.endswith(".egg-info")
            and resolve_unprotected_path(dirpath / d, resolved_base=root) is not None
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
            resolved_file = resolve_unprotected_path(file_path, resolved_base=root)
            if resolved_file is None:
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
                    if filename.endswith(".lock"):
                        continue
                    file_stat = resolved_file.stat()
                    if stat.S_ISREG(file_stat.st_mode) and file_stat.st_size <= max_file_size_bytes:
                        cfg_text = resolved_file.read_text(encoding="utf-8", errors="ignore")
                        config_contents.append(cfg_text)
                        parsed = parse_project_config(filename, cfg_text)
                        parsed_configs[rel_file_str] = (cfg_text, parsed)
                        if filename == "tox.ini" and isinstance(parsed, configparser.ConfigParser):
                            for section in parsed.sections():
                                if section == "testenv" or section.startswith("testenv:"):
                                    commands = parsed.get(section, "commands", fallback="")
                                    if re.search(r"(?m)^\s*(?:python\s+-m\s+)?pytest(?:\s|$)", commands):
                                        test_frameworks.add("pytest")
                                    if re.search(r"(?m)^\s*python\s+-m\s+unittest(?:\s|$)", commands):
                                        test_frameworks.add("unittest")
                        has_test_cfg, cfg_testpaths = _extract_test_config_evidence(filename, parsed)
                        if has_test_cfg:
                            test_evidence.add(f"config:{rel_file_str}")
                            test_frameworks.add("pytest")
                            configured_testpaths.extend((dirpath, p) for p in cfg_testpaths)
                            if rel_dir_str != "." and any(p in _TEST_DIR_NAMES for p in rel_dir.parts):
                                dir_has_test_evidence.add(rel_dir_str)
                except Exception:
                    pass

            # Match Python files
            if filename.endswith(".py"):
                intel.total_python_files += 1
                if len(rel_dir.parts) >= 2 and rel_dir.parts[0] == "src" and rel_dir.parts[1].isidentifier():
                    src_namespaces.add(str(Path(*rel_dir.parts[:2])))
                if filename in ["main.py", "app.py", "cli.py", "manage.py", "wsgi.py", "__main__.py"]:
                    entrypoints.append(rel_file_str)
                is_test_file = _is_test_filename(filename)
                if rel_dir_str == "." and not is_test_file and filename != "setup.py":
                    root_module = True
                if is_test_file:
                    test_evidence.add(f"file:{rel_file_str}")
                    dir_has_test_evidence.add(rel_dir_str)
                # Count lines safely without allocating decoded line lists
                try:
                    file_stat = resolved_file.stat()
                    if stat.S_ISREG(file_stat.st_mode) and 0 < file_stat.st_size <= max_file_size_bytes:
                        raw_bytes = resolved_file.read_bytes()
                        line_count = raw_bytes.count(b"\n") + (0 if raw_bytes.endswith(b"\n") else 1)
                        intel.total_lines += line_count
                        unittest_case = _has_unittest_case(raw_bytes)
                        if unittest_case:
                            test_frameworks.add("unittest")
                        if (
                            (is_test_file or any(part in _TEST_DIR_NAMES for part in rel_dir.parts))
                            and _has_test_definitions(raw_bytes) and not unittest_case
                        ):
                            plain_test_evidence = True
                        if not is_test_file and (unittest_case or _has_test_definitions(raw_bytes)):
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

    for config_dir, tp in configured_testpaths:
        tp_path = (config_dir / tp).resolve()
        try:
            rel_tp = tp_path.relative_to(root)
        except ValueError:
            continue
        if tp_path.is_dir() and str(rel_tp) != "." and resolve_unprotected_path(tp_path, resolved_base=root) is not None:
            test_dirs.add(str(rel_tp))
            test_evidence.add(f"testpath:{rel_tp}")

    # Analyze framework signatures
    lower_config = "\n".join(config_contents).lower()
    for framework, signatures in KNOWN_FRAMEWORK_SIGNATURES.items():
        if any(sig in lower_config for sig in signatures):
            frameworks_detected.add(framework)

    metadata = collect_python_metadata(
        root, parsed_configs, config_files, max_file_size=max_file_size_bytes,
    )
    if plain_test_evidence or any(dep.name == "pytest" for dep in metadata.dependencies):
        test_frameworks.add("pytest")
    metadata.test_frameworks = sorted(test_frameworks)
    frameworks_detected.update(test_frameworks)
    package_dirs.update(src_namespaces)
    layouts = {
        "src" if Path(path).parts[0] == "src" else "flat"
        for path in package_dirs
        if not any(part in _TEST_DIR_NAMES for part in Path(path).parts)
    }
    metadata.package_layouts = sorted(layouts or ({"flat"} if root_module else set()))
    intel.python_metadata = metadata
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
