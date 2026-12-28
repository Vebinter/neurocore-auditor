import ast
from dataclasses import dataclass
from typing import List

@dataclass
class CodeFinding:
    rule_id: str
    rule_name: str
    severity: str
    file_path: str
    line_num: int
    snippet: str

class PythonASTAuditor(ast.NodeVisitor):
    DANGEROUS_CALLS = {
        "eval": ("PY-001", "Использование небезопасной функции eval()", "CRITICAL"),
        "exec": ("PY-002", "Использование небезопасной функции exec()", "CRITICAL"),
        "pickle.loads": ("PY-003", "Небезопасная десериализация pickle.loads()", "HIGH"),
        "yaml.load": ("PY-004", "Небезопасный yaml.load() без SafeLoader", "HIGH"),
        "os.system": ("PY-005", "Выполнение системной команды через os.system()", "HIGH"),
    }

    def __init__(self, file_path: str, source_lines: List[str]):
        self.file_path = file_path
        self.source_lines = source_lines
        self.findings: List[CodeFinding] = []

    def _get_line(self, lineno: int) -> str:
        if 1 <= lineno <= len(self.source_lines):
            return self.source_lines[lineno - 1].strip()[:200]
        return ""

    def _get_func_name(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            prefix = self._get_func_name(node.value)
            return f"{prefix}.{node.attr}" if prefix else node.attr
        return ""

    def visit_Call(self, node: ast.Call):
        func_name = self._get_func_name(node.func)
        if func_name in self.DANGEROUS_CALLS:
            rule_id, name, sev = self.DANGEROUS_CALLS[func_name]
            self.findings.append(CodeFinding(rule_id, name, sev, self.file_path, node.lineno, self._get_line(node.lineno)))

        # Проверка subprocess.*(..., shell=True)
        if func_name.startswith("subprocess."):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self.findings.append(CodeFinding(
                        "PY-006", "Вызов subprocess с параметром shell=True (риск Command Injection)",
                        "HIGH", self.file_path, node.lineno, self._get_line(node.lineno)
                    ))
        self.generic_visit(node)

def audit_python_file(file_path: str) -> List[CodeFinding]:
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            source = f.read()
        tree = ast.parse(source, filename=file_path)
        auditor = PythonASTAuditor(file_path, source.splitlines())
        auditor.visit(tree)
        return auditor.findings
    except SyntaxError:
        return []
