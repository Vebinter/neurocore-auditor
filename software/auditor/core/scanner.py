import json, os, re, subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import List

@dataclass
class Finding:
    rule_id: str
    rule_name: str
    severity: str
    file_path: str
    line_num: int
    snippet: str
    category: str

class StaticScanner:
    def __init__(self, rules_path: str):
        with open(rules_path, "r", encoding="utf-8") as f:
            self.rules = json.load(f)

    def _detect_category(self, file_path: str) -> List[str]:
        name = os.path.basename(file_path).lower()
        cats = ["secrets"]
        if "dockerfile" in name or name.endswith(".dockerfile"):
            cats.append("dockerfile")
        if "nginx" in name or name.endswith(".conf"):
            cats.append("nginx")
        return cats

    def scan_text(self, content: str, file_path: str) -> List[Finding]:
        findings = []
        cats = self._detect_category(file_path)
        for line_num, line in enumerate(content.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("//"):
                continue
            for cat in cats:
                for rule in self.rules.get(cat, []):
                    if re.search(rule["regex"], line):
                        findings.append(Finding(
                            rule["id"], rule["name"], rule["severity"],
                            file_path, line_num, stripped[:200], cat
                        ))
        return findings

    def scan_directory(self, target_path: str) -> List[Finding]:
        findings = []
        ignore = {".git", ".venv", "venv", "__pycache__", "node_modules"}
        p = Path(target_path)
        if p.is_file():
            return self.scan_text(p.read_text(encoding="utf-8", errors="ignore"), str(p))
        for root, dirs, files in os.walk(target_path):
            dirs[:] = [d for d in dirs if d not in ignore]
            for file in files:
                fp = os.path.join(root, file)
                if os.path.getsize(fp) <= 1_000_000:
                    with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                        findings.extend(self.scan_text(f.read(), fp))
        return findings

    def scan_git_diff(self, repo_path: str = ".", commit_range: str = "HEAD~1..HEAD") -> List[Finding]:
        findings = []
        res = subprocess.run(["git", "-C", repo_path, "diff", "-U0", commit_range], capture_output=True, text=True)
        if res.returncode != 0:
            res = subprocess.run(["git", "-C", repo_path, "diff", "--cached", "-U0"], capture_output=True, text=True)
        cur_file, line_num = "unknown", 0
        for raw in res.stdout.splitlines():
            if raw.startswith("+++ b/"):
                cur_file = raw[6:]
            elif raw.startswith("@@ "):
                m = re.search(r"\+(\d+)", raw)
                if m: line_num = int(m.group(1)) - 1
            elif raw.startswith("+") and not raw.startswith("+++"):
                line_num += 1
                for item in self.scan_text(raw[1:], cur_file):
                    item.line_num = line_num
                    findings.append(item)
        return findings
