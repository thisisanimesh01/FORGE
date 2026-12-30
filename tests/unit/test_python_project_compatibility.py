"""Compatibility checks use developer-owned fixtures and never run setup code."""

from importlib import metadata
from pathlib import Path
from unittest.mock import patch
import tomllib

from typer.testing import CliRunner

from forge.cli import app
from forge.repository.detector import detect_repository
from forge.repository.python_metadata import diagnose_python_environment
from forge.workflow.p15_reproduction import detect_environment_spec


def write(root: Path, relative: str, contents: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(contents, encoding="utf-8")


def test_uv_src_project_reuses_one_metadata_parse(tmp_path: Path) -> None:
    write(tmp_path, "pyproject.toml", """
[project]
name = "fixture"
requires-python = ">=3.12,<3.14"
dependencies = ["httpx>=0.27", "colorama; sys_platform == 'win32'"]
[tool.pytest]
testpaths = ["testing/unit"]
[dependency-groups]
test = ["pytest>=9"]
""")
    write(tmp_path, "uv.lock", "version = 1")
    write(tmp_path, "src/example/values.py", "def value(): return 2\n")
    write(tmp_path, "testing/unit/check_values.py", "def test_value(): assert 2 == 2\n")

    with patch("tomllib.loads", wraps=tomllib.loads) as loads:
        intel = detect_repository(tmp_path)
        spec = detect_environment_spec(tmp_path, intelligence=intel)
    project = intel.python_metadata
    assert loads.call_count == 1
    assert project.package_layouts == ["src"]
    assert "src/example" in intel.package_directories
    assert project.dependency_managers == ["uv"]
    assert project.lockfiles == ["uv.lock"]
    assert project.requires_python == ">=3.12,<3.14"
    assert "testing/unit" in intel.test_directories
    assert spec.test_frameworks == ["pytest"]
    assert "uv.lock" in spec.dependency_files
    assert {item.group for item in project.dependencies} == {"runtime", "group:test"}


def test_poetry_constraints_and_optional_groups(tmp_path: Path) -> None:
    write(tmp_path, "pyproject.toml", """
[tool.poetry]
name = "fixture"
[tool.poetry.dependencies]
python = "^3.11"
httpx = "^0.27"
click = {version = "^8.1", optional = true}
[tool.poetry.group.test.dependencies]
pytest = "~8.3"
""")
    write(tmp_path, "poetry.lock", "[metadata]\nlock-version='2.0'\n")
    write(tmp_path, ".python-version", "3.12\n")
    project = detect_repository(tmp_path).python_metadata
    dependencies = {item.name: item for item in project.dependencies}
    assert project.dependency_managers == ["poetry"]
    assert project.requires_python == ">=3.11,<4"
    assert project.python_version_file == "3.12"
    assert dependencies["httpx"].specifier == "<0.28,>=0.27"
    assert dependencies["click"].group == "optional:poetry"
    assert dependencies["pytest"].specifier == "<8.4,>=8.3"


def test_setup_cfg_flat_unittest_and_nested_pytest_config(tmp_path: Path) -> None:
    write(tmp_path, "setup.cfg", """
[options]
python_requires = >=3.10
install_requires =
    requests>=2
[options.extras_require]
dev =
    ruff
""")
    write(tmp_path, "example/__init__.py", "")
    write(tmp_path, "tests/deep/test_values.py", """
from unittest import TestCase as BaseCase
class Values(BaseCase):
    def test_value(self):
        self.assertEqual(len([]), 0)
""")
    intel = detect_repository(tmp_path)
    assert intel.python_metadata.package_layouts == ["flat"]
    assert intel.python_metadata.requires_python == ">=3.10"
    assert intel.python_metadata.test_frameworks == ["unittest"]
    assert sorted(intel.test_directories) == ["tests", "tests/deep"]
    write(tmp_path, "component/pytest.ini", "[pytest]\ntestpaths = checks\n")
    write(tmp_path, "component/checks/check_values.py", "def test_check(): assert True\n")
    assert "component/checks" in detect_repository(tmp_path).test_directories


def test_local_requirements_and_environment_diagnostics(tmp_path: Path) -> None:
    project = tmp_path / "fixture"
    write(project, "pyproject.toml", '[project]\nrequires-python=">=3.12"\n[tool.pytest.ini_options]\n')
    write(project, "requirements.txt", "-r requirements/common.txt\n-r ../elsewhere.txt\n")
    write(project, "requirements/common.txt", "httpx>=0.27 # needed\nfor-fixture; python_version < '3.12'\n")
    write(tmp_path, "elsewhere.txt", "outside-fixture-package\n")
    result = detect_repository(project).python_metadata
    assert {item.name for item in result.dependencies} == {"httpx", "for-fixture"}
    assert any("unsafe" in note for note in result.limitations)

    def installed(name: str) -> str:
        if name == "httpx":
            return "0.26"
        raise metadata.PackageNotFoundError(name)

    statuses = {item.status for item in diagnose_python_environment(
        result, python_version="3.11.8", installed_version=installed,
    )}
    assert statuses == {"unsupported_python", "incompatible_dependency",
                        "missing_dependency", "unavailable_testing_tool"}


def test_invalid_metadata_and_plain_pyproject_do_not_imply_pytest(tmp_path: Path) -> None:
    write(tmp_path, "pyproject.toml", '[project]\nname = "fixture"\ndescription = "Works without pytest"\n')
    assert detect_environment_spec(tmp_path).test_frameworks == []
    write(tmp_path, "pyproject.toml", "[broken")
    assert detect_repository(tmp_path).python_metadata.limitations == [
        "pyproject.toml could not be parsed as project metadata."
    ]


def test_inspect_environment_checks_without_running_project(tmp_path: Path, monkeypatch) -> None:
    project = tmp_path / "fixture"
    write(project, "setup.py", "raise RuntimeError('must never run')\n")
    write(project, "pyproject.toml", """
[project]
name = "fixture"
requires-python = ">=99"
dependencies = ["forge-controlled-fixture-missing-dependency"]
""")
    monkeypatch.setenv("FORGE_WORKSPACE_DIR", str(tmp_path / "workspaces"))
    args = ["inspect", str(project), "--no-llm"]
    ordinary = CliRunner().invoke(app, args)
    assert ordinary.exit_code == 0, ordinary.output
    assert "[missing_dependency]" not in ordinary.output
    checked = CliRunner().invoke(app, [*args, "--check-local-environment"])
    assert checked.exit_code == 0, checked.output
    assert "[unsupported_python]" in checked.output
    assert "[missing_dependency]" in checked.output


def test_protected_and_external_metadata_links_are_ignored(tmp_path: Path) -> None:
    root = tmp_path / "fixture"
    write(root, ".env.project", '[project]\nrequires-python=">=99"\n')
    write(tmp_path, "outside.cfg", "[options]\npython_requires = >=98\n")
    (root / "pyproject.toml").symlink_to(".env.project")
    (root / "setup.cfg").symlink_to(tmp_path / "outside.cfg")
    project = detect_repository(root).python_metadata
    assert project.requires_python is None
    assert project.dependency_files == []


def test_native_pytest_and_uv_config_with_flat_module(tmp_path: Path) -> None:
    write(tmp_path, "value.py", "def value(): return 1\n")
    write(tmp_path, "pytest.toml", '[pytest]\ntestpaths = ["checks"]\n')
    write(tmp_path, "uv.toml", "offline = true\n")
    write(tmp_path, "checks/check_value.py", "def test_value(): assert 1 == 1\n")
    intel = detect_repository(tmp_path)
    assert intel.python_metadata.package_layouts == ["flat"]
    assert intel.python_metadata.dependency_managers == ["uv"]
    assert intel.test_directories == ["checks"]
