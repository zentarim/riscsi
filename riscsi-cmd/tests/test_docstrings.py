import ast
import unittest
from collections.abc import Iterator
from pathlib import Path

import riscsi_cmd

_DEFINITIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


def _public(
    nodes: list[ast.stmt],
    prefix: str,
) -> Iterator[tuple[str, ast.AST]]:
    for node in nodes:
        if not isinstance(node, _DEFINITIONS) or node.name.startswith("_"):
            continue
        yield f"{prefix}{node.name}", node
        if isinstance(node, ast.ClassDef):
            yield from _public(node.body, f"{prefix}{node.name}.")


class DocstringTest(unittest.TestCase):
    def test_every_public_function_method_and_class_has_a_docstring(self):
        package = Path(riscsi_cmd.__file__).parent
        missing = [
            f"{source.name}: {name}"
            for source in sorted(package.glob("*.py"))
            for [name, node] in _public(ast.parse(source.read_text()).body, "")
            if ast.get_docstring(node) is None
        ]
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()
