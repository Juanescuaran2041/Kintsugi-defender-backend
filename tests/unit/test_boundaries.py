"""R13.1: domain/ and application/ import neither AWS nor the adapters."""

import ast
from pathlib import Path

import pytest

SRC = Path(__file__).parents[2] / "src"
FORBIDDEN = ("boto3", "botocore", "aws_cdk", "adapters")


def imported(path: Path):
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            yield from (f"{module}.{alias.name}" for alias in node.names)


@pytest.mark.parametrize(
    "path", [p for layer in ("domain", "application") for p in (SRC / layer).rglob("*.py")], ids=str
)
def test_no_forbidden_imports(path):
    bad = [name for name in imported(path) if set(name.split(".")) & set(FORBIDDEN)]
    assert not bad
