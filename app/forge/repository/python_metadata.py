"""Static Python project metadata and checks against an explicitly selected environment."""

from __future__ import annotations

import configparser
from functools import lru_cache
from importlib import metadata
import re
import sys
import tomllib
from pathlib import Path
from typing import Any, Callable

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version
from pydantic import BaseModel, Field

from forge.repository.protection import resolve_unprotected_path


class DeclaredDependency(BaseModel):
    name: str
    specifier: str = ""
    marker: str | None = None
    source: str
    group: str = "runtime"
    verification_limited: bool = False


class PythonProjectMetadata(BaseModel):
    requires_python: str | None = None
    python_version_file: str | None = None
    dependency_files: list[str] = Field(default_factory=list)
    lockfiles: list[str] = Field(default_factory=list)
    dependency_managers: list[str] = Field(default_factory=list)
    dependencies: list[DeclaredDependency] = Field(default_factory=list)
    package_layouts: list[str] = Field(default_factory=list)
    test_frameworks: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


class CompatibilityDiagnostic(BaseModel):
    status: str
    subject: str
    message: str


def parse_project_config(name: str, text: str) -> dict[str, Any] | configparser.ConfigParser | None:
    """Parse structured configuration once per scan."""
    try:
        if name in {"pyproject.toml", "pytest.toml", ".pytest.toml", "uv.toml"}:
            return tomllib.loads(text)
        if name.endswith((".ini", ".cfg")):
            parser = configparser.ConfigParser(interpolation=None)
            parser.read_string(text)
            return parser
    except (ValueError, configparser.Error):
        return None
    return None


def _poetry_specifier(value: str) -> str:
    value = value.strip()
    if value == "*":
        return ""
    match = re.fullmatch(r"([~^]?)(\d+(?:\.\d+){0,2})", value)
    if not match:
        return f"=={value}" if re.fullmatch(r"\d+(?:\.\d+)*\.\*", value) else value
    operator, version = match.groups()
    if not operator:
        return f"=={version}"
    components = [int(part) for part in version.split(".")]
    if operator == "~":
        pivot = min(1, len(components) - 1)
    else:
        pivot = next((i for i, part in enumerate(components) if part), len(components) - 1)
    upper = components[:pivot + 1]
    upper[-1] += 1
    return f">={version},<{'.'.join(map(str, upper))}"


def _table(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _array(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def collect_python_metadata(
    root: Path,
    configs: dict[str, tuple[str, dict[str, Any] | configparser.ConfigParser | None]],
    config_files: list[str],
    *,
    max_file_size: int,
) -> PythonProjectMetadata:
    """Collect root declarations from the detector's already-read configuration."""
    result = PythonProjectMetadata()
    result.dependency_files = sorted(
        path for path in config_files
        if Path(path).name in {"pyproject.toml", "setup.py", "setup.cfg", "uv.lock", "poetry.lock",
                               "Pipfile", "Pipfile.lock", "tox.ini", "pytest.ini", ".pytest.ini",
                               "pytest.toml", ".pytest.toml", "uv.toml", ".python-version"}
        or Path(path).name.startswith("requirements")
    )
    result.lockfiles = [name for name in ("uv.lock", "poetry.lock", "Pipfile.lock") if name in config_files]

    def add(requirement: object, source: str, group: str, *, limited: bool = False) -> None:
        if not isinstance(requirement, str) or not requirement.strip():
            return
        try:
            parsed = Requirement(requirement.strip())
        except InvalidRequirement:
            note = f"{source} contains unsupported dependency declarations."
            if note not in result.limitations:
                result.limitations.append(note)
            return
        result.dependencies.append(DeclaredDependency(
            name=canonicalize_name(parsed.name),
            specifier=str(parsed.specifier),
            marker=str(parsed.marker) if parsed.marker else None,
            source=source, group=group,
            verification_limited=limited or bool(parsed.url or parsed.extras),
        ))

    pyproject = configs.get("pyproject.toml", ("", None))[1]
    if isinstance(pyproject, dict):
        project = _table(pyproject.get("project"))
        if project:
            python_constraint = project.get("requires-python")
            if isinstance(python_constraint, str):
                result.requires_python = python_constraint
            for requirement in _array(project.get("dependencies")):
                add(requirement, "pyproject.toml", "runtime")
            for group, dependencies in _table(project.get("optional-dependencies")).items():
                for requirement in _array(dependencies):
                    add(requirement, "pyproject.toml", f"optional:{group}")
        tool = _table(pyproject.get("tool"))
        if "uv" in tool or "uv.lock" in result.lockfiles:
            result.dependency_managers.append("uv")
        for group, dependencies in _table(pyproject.get("dependency-groups")).items():
            for requirement in _array(dependencies):
                if isinstance(requirement, dict):
                    note = "pyproject.toml has dependency-group includes requiring explicit resolution."
                    if note not in result.limitations:
                        result.limitations.append(note)
                else:
                    add(requirement, "pyproject.toml", f"group:{group}")
        for requirement in _array(_table(tool.get("uv")).get("dev-dependencies")):
            add(requirement, "pyproject.toml", "group:dev")
        poetry = tool.get("poetry")
        if isinstance(poetry, dict):
            result.dependency_managers.append("poetry")
            runtime = _table(poetry.get("dependencies"))
            python = runtime.get("python")
            if result.requires_python is None and isinstance(python, str):
                result.requires_python = _poetry_specifier(python)
            groups = {"runtime": runtime, "group:dev": _table(poetry.get("dev-dependencies"))}
            groups.update({f"group:{g}": entry.get("dependencies", {})
                           for g, entry in _table(poetry.get("group")).items() if isinstance(entry, dict)})
            for group, dependencies in groups.items():
                for name, entry in _table(dependencies).items():
                    if name == "python" and group == "runtime":
                        continue
                    version = entry.get("version", "*") if isinstance(entry, dict) else entry
                    if not isinstance(version, str):
                        add(name, "pyproject.toml", group, limited=True)
                        continue
                    effective_group = "optional:poetry" if isinstance(entry, dict) and entry.get("optional") else group
                    specifier = _poetry_specifier(version)
                    try:
                        SpecifierSet(specifier)
                    except InvalidSpecifier:
                        add(name, "pyproject.toml", effective_group, limited=True)
                    else:
                        add(name + specifier, "pyproject.toml", effective_group, limited=isinstance(entry, dict))

    for filename, manager in (("uv.lock", "uv"), ("uv.toml", "uv"), ("poetry.lock", "poetry")):
        if filename in config_files and manager not in result.dependency_managers:
            result.dependency_managers.append(manager)

    for name in ("pyproject.toml", "setup.cfg"):
        if name in config_files and configs.get(name, ("", None))[1] is None:
            result.limitations.append(f"{name} could not be parsed as project metadata.")
    setup = configs.get("setup.cfg", ("", None))[1]
    if isinstance(setup, configparser.ConfigParser):
        result.requires_python = result.requires_python or setup.get("options", "python_requires", fallback=None)
        for requirement in setup.get("options", "install_requires", fallback="").splitlines():
            add(requirement, "setup.cfg", "runtime")
        if setup.has_section("options.extras_require"):
            for group, value in setup.items("options.extras_require"):
                for requirement in value.splitlines():
                    add(requirement, "setup.cfg", f"optional:{group}")
    pin = configs.get(".python-version", ("", None))[0].strip()
    if re.fullmatch(r"3(?:\.\d+){0,2}", pin):
        result.python_version_file = pin

    visited: set[tuple[str, str]] = set()

    def requirements(relative: str, group: str) -> None:
        if (relative, group) in visited or len(visited) >= 32:
            return
        visited.add((relative, group))
        if relative in configs:
            text = configs[relative][0]
        else:
            try:
                path = resolve_unprotected_path(root / relative, resolved_base=root)
                if path is None or not path.is_file() or path.stat().st_size > max_file_size:
                    raise ValueError("unavailable")
                text = path.read_text(encoding="utf-8")
            except (OSError, ValueError):
                result.limitations.append(f"{relative} could not be read as a local requirements file.")
                return
        if relative not in result.dependency_files:
            result.dependency_files.append(relative)
        for line in text.replace("\\\n", "").splitlines():
            line = re.split(r"\s+#", line, maxsplit=1)[0].strip()
            if not line or line.startswith("#"):
                continue
            include = re.fullmatch(r"(?:-r\s*|--requirement(?:\s+|=))([\w./-]+)", line)
            if include:
                try:
                    candidate = root / Path(relative).parent / include[1]
                    child = resolve_unprotected_path(candidate, resolved_base=root)
                    if child is None:
                        raise ValueError("unsafe include")
                    requirements(child.relative_to(root).as_posix(), group)
                except ValueError:
                    result.limitations.append(f"{relative} contains an unsafe requirements include.")
            else:
                add(line, relative, group)

    for name, group in (("requirements.txt", "runtime"), ("requirements-dev.txt", "group:dev")):
        if name in configs:
            requirements(name, group)

    if result.requires_python:
        try:
            SpecifierSet(result.requires_python)
        except InvalidSpecifier:
            result.requires_python = None
            result.limitations.append("The declared Python version constraint could not be evaluated.")
    result.dependency_files.sort()
    return result


def diagnose_python_environment(
    project: PythonProjectMetadata,
    *,
    python_version: str | None = None,
    installed_version: Callable[[str], str] = metadata.version,
) -> list[CompatibilityDiagnostic]:
    """Compare declarations to the running interpreter without importing project code."""
    current = python_version or ".".join(map(str, sys.version_info[:3]))
    diagnostics: list[CompatibilityDiagnostic] = []
    if project.requires_python:
        try:
            supported = SpecifierSet(project.requires_python).contains(current)
        except (InvalidSpecifier, InvalidVersion):
            diagnostics.append(CompatibilityDiagnostic(
                status="unverified", subject="python", message="Python version constraint could not be evaluated.",
            ))
        else:
            if not supported:
                diagnostics.append(CompatibilityDiagnostic(
                    status="unsupported_python", subject="python",
                    message=f"Python {current} does not satisfy {project.requires_python}.",
                ))

    @lru_cache(maxsize=None)
    def version(name: str) -> str | None:
        try:
            return installed_version(name)
        except metadata.PackageNotFoundError:
            return None

    for dependency in project.dependencies:
        if dependency.group != "runtime":
            continue
        if dependency.marker:
            from packaging.markers import Marker

            parts = current.split(".")
            if not Marker(dependency.marker).evaluate({
                "python_version": ".".join(parts[:2]), "python_full_version": current,
            }):
                continue
        installed = version(dependency.name)
        if installed is None:
            diagnostics.append(CompatibilityDiagnostic(
                status="missing_dependency", subject=dependency.name,
                message=f"{dependency.name}{dependency.specifier} is declared in {dependency.source} and is missing from this interpreter.",
            ))
        elif dependency.verification_limited:
            diagnostics.append(CompatibilityDiagnostic(
                status="unverified", subject=dependency.name,
                message=f"The installed {dependency.name} distribution cannot verify the declared source, extras, or Poetry options.",
            ))
        elif dependency.specifier:
            try:
                compatible = SpecifierSet(dependency.specifier).contains(installed)
            except InvalidVersion:
                compatible = False
            if not compatible:
                diagnostics.append(CompatibilityDiagnostic(
                    status="incompatible_dependency", subject=dependency.name,
                    message=f"Installed {dependency.name} {installed} does not satisfy {dependency.specifier}.",
                ))
    if "pytest" in project.test_frameworks and version("pytest") is None:
        diagnostics.append(CompatibilityDiagnostic(
            status="unavailable_testing_tool", subject="pytest",
            message="pytest was detected in the project and is unavailable in this interpreter.",
        ))
    return diagnostics
