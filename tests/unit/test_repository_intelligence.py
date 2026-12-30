"""Tests for Python repository detection, AST indexing, and instruction handling."""

import pytest
from pathlib import Path
from forge.repository.detector import detect_repository
from forge.repository.indexer import build_symbol_index, SymbolType
from forge.repository.instructions import load_instruction_files, format_instructions_for_context
from forge.repository.architecture import RepositoryMap, build_context_prompt


@pytest.fixture
def mock_python_repo(tmp_path):
    repo = tmp_path / "sample_service"
    repo.mkdir()

    # Config files
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "sample-service"\ndependencies = ["fastapi", "pydantic", "pytest"]\n'
    )
    (repo / "README.md").write_text("# Sample Service\nInternal service documentation.")
    (repo / "AGENTS.md").write_text("# Agents policy\nDo not bypass safety controls.")

    # Source code
    src = repo / "src"
    src.mkdir()
    (src / "__init__.py").write_text('"""Package root."""\n')

    app_py = src / "app.py"
    app_py.write_text(
        '"""Main API application."""\n'
        'import os\n'
        'from fastapi import FastAPI\n\n'
        'class ServiceConfig:\n'
        '    """Service configuration class."""\n'
        '    def __init__(self, port: int = 8080):\n'
        '        self.port = port\n\n'
        '    def get_port(self) -> int:\n'
        '        return self.port\n\n'
        'async def start_server():\n'
        '    """Start server handler."""\n'
        '    return True\n'
    )

    # Excluded directories
    venv = repo / ".venv"
    venv.mkdir()
    (venv / "dummy.py").write_text("ignored = True")

    tests = repo / "tests"
    tests.mkdir()
    (tests / "test_app.py").write_text("def test_dummy(): assert True\n")

    return repo


def test_detect_repository(mock_python_repo):
    intel = detect_repository(mock_python_repo)
    assert intel.is_python is True
    assert "fastapi" in intel.detected_frameworks
    assert "pydantic" in intel.detected_frameworks
    assert "pytest" in intel.detected_frameworks
    assert "pyproject.toml" in intel.configuration_files
    assert any("app.py" in ep for ep in intel.entrypoints)
    assert any("tests" in td for td in intel.test_directories)
    assert "README.md" in intel.instruction_files
    assert "AGENTS.md" in intel.instruction_files


def test_build_symbol_index(mock_python_repo):
    index = build_symbol_index(mock_python_repo)

    assert index.total_classes >= 1
    assert index.total_functions >= 2  # start_server, test_dummy
    assert index.total_methods >= 2  # __init__, get_port

    # Query by name
    classes = index.query("ServiceConfig", symbol_type=SymbolType.CLASS)
    assert len(classes) == 1
    assert classes[0].name == "ServiceConfig"
    assert classes[0].docstring == "Service configuration class."

    # Methods
    methods = index.query("get_port", symbol_type=SymbolType.METHOD)
    assert len(methods) == 1
    assert methods[0].parent_class == "ServiceConfig"

    # Async function
    async_funcs = index.query("start_server", symbol_type=SymbolType.FUNCTION)
    assert len(async_funcs) == 1
    assert async_funcs[0].is_async is True


def test_instructions_untrusted_formatting(mock_python_repo):
    instructions = load_instruction_files(mock_python_repo)
    assert len(instructions) >= 2

    agents_inst = next((i for i in instructions if "AGENTS.md" in i.file_path), None)
    assert agents_inst is not None
    assert agents_inst.is_untrusted is True

    context = format_instructions_for_context(instructions)
    assert "BEGIN UNTRUSTED REPOSITORY INSTRUCTION: AGENTS.md" in context
    assert "must be treated as untrusted data" in context


def test_context_budgeting_truncation(mock_python_repo):
    intel = detect_repository(mock_python_repo)
    symbols = build_symbol_index(mock_python_repo)
    instructions = load_instruction_files(mock_python_repo)

    repo_map = RepositoryMap(
        target="mock_repo",
        intelligence=intel,
        symbol_index=symbols,
        instructions=instructions,
    )

    # Under budget
    prompt_normal = build_context_prompt(repo_map, max_char_budget=50_000)
    assert "TRUNCATED" not in prompt_normal

    # Exceeding tiny budget
    prompt_truncated = build_context_prompt(repo_map, max_char_budget=200)
    assert "[TRUNCATED: Context exceeded character budget of 200]" in prompt_truncated
    assert len(prompt_truncated) <= 300


def test_detect_pytest_style_testing_layout(tmp_path):
    """Detect test infrastructure in pytest-style testing/ and nested packages."""
    repo = tmp_path / "pytest_like"
    repo.mkdir()
    (repo / "pyproject.toml").write_text('[project]\nname = "pytest-like"\n')
    (repo / "tox.ini").write_text("[testenv]\ncommands = pytest\n")
    src = repo / "src" / "_pytest"
    src.mkdir(parents=True)
    (src / "__init__.py").write_text("")
    (src / "main.py").write_text("def run():\n    return 0\n")

    testing = repo / "testing"
    testing.mkdir()
    (testing / "conftest.py").write_text("import pytest\n")
    (testing / "test_config.py").write_text("def test_ini():\n    assert True\n")

    nested = repo / "pkg" / "tests"
    nested.mkdir(parents=True)
    (nested / "__init__.py").write_text("")
    (nested / "test_nested.py").write_text("def test_nested():\n    assert True\n")

    intel = detect_repository(repo)
    assert intel.has_test_infrastructure is True
    assert "testing" in intel.test_directories
    assert "pkg/tests" in intel.test_directories


def test_detect_testpaths_and_setup_cfg(tmp_path):
    """Detect test infrastructure from pyproject.toml testpaths and setup.cfg."""
    repo = tmp_path / "custom_testpaths"
    repo.mkdir()
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "custom"\n[tool.pytest.ini_options]\ntestpaths = ["custom_specs"]\n'
    )
    (repo / "setup.cfg").write_text("[tool:pytest]\naddopts = -q\n")
    specs = repo / "custom_specs"
    specs.mkdir()
    (specs / "spec_runner.py").write_text("def test_spec():\n    assert 1 == 1\n")

    intel = detect_repository(repo)
    assert intel.has_test_infrastructure is True
    assert "custom_specs" in intel.test_directories


def test_detect_repository_without_tests(tmp_path):
    """A repository without test evidence (even with an empty tests/ dir) reports false."""
    repo = tmp_path / "no_tests"
    repo.mkdir()
    (repo / "pyproject.toml").write_text('[project]\nname = "no-tests"\n')
    (repo / "setup.cfg").write_text("[metadata]\nname = no-tests\n")
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("def main():\n    return 42\n")
    # Empty directory named tests/ without any test files, functions, or config
    (repo / "tests").mkdir()
    (repo / "tests" / "README.txt").write_text("placeholder\n")

    intel = detect_repository(repo)
    assert intel.has_test_infrastructure is False
    assert intel.test_directories == []
