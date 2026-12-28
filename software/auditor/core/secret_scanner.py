"""
NeuroCore Auditor: Secret Scanner
Сканирует код на наличие секретов (ключи, токены, пароли)
"""

import re
import json
from pathlib import Path
from typing import List, Dict, Optional
from dataclasses import dataclass


@dataclass
class SecretFinding:
    """Найденный секрет"""
    rule_id: str
    rule_name: str
    file_path: str
    line_number: int
    line_content: str
    severity: str
    description: str
    
    def to_dict(self) -> Dict:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "file": self.file_path,
            "line": self.line_number,
            "content": self.line_content.strip(),
            "severity": self.severity,
            "description": self.description
        }


class SecretScanner:
    """Сканер секретов в коде"""
    
    def __init__(self, patterns_file: str = "software/auditor/rules/patterns.json"):
        self.patterns = self._load_patterns(patterns_file)
        self.compiled_patterns = self._compile_patterns()
    
    def _load_patterns(self, patterns_file: str) -> Dict:
        """Загрузка паттернов из JSON"""
        with open(patterns_file, 'r', encoding='utf-8') as f:
            return json.load(f)
    
    def _compile_patterns(self) -> List[Dict]:
        """Компиляция regex-паттернов"""
        compiled = []
        for pattern in self.patterns.get('patterns', []):
            try:
                compiled.append({
                    'id': pattern['id'],
                    'name': pattern['name'],
                    'regex': re.compile(pattern['pattern']),
                    'severity': pattern['severity'],
                    'description': pattern['description']
                })
            except re.error as e:
                print(f"⚠️  Ошибка в паттерне {pattern['id']}: {e}")
        return compiled
    
    def scan_file(self, file_path: str) -> List[SecretFinding]:
        """Сканирование одного файла"""
        findings = []
        path = Path(file_path)
        
        # Проверяем расширение
        if path.suffix not in self.patterns.get('file_extensions', []):
            return findings
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                for line_num, line in enumerate(f, 1):
                    for pattern in self.compiled_patterns:
                        if pattern['regex'].search(line):
                            findings.append(SecretFinding(
                                rule_id=pattern['id'],
                                rule_name=pattern['name'],
                                file_path=file_path,
                                line_number=line_num,
                                line_content=line,
                                severity=pattern['severity'],
                                description=pattern['description']
                            ))
        except Exception as e:
            print(f"⚠️  Ошибка чтения {file_path}: {e}")
        
        return findings
    
    def scan_directory(self, dir_path: str) -> List[SecretFinding]:
        """Сканирование директории"""
        findings = []
        path = Path(dir_path)
        exclude_dirs = set(self.patterns.get('exclude_dirs', []))
        
        for file_path in path.rglob('*'):
            if file_path.is_file():
                # Пропускаем исключённые директории
                if any(part in exclude_dirs for part in file_path.parts):
                    continue
                
                findings.extend(self.scan_file(str(file_path)))
        
        return findings
    
    def generate_report(self, findings: List[SecretFinding]) -> Dict:
        """Генерация отчёта"""
        report = {
            "total_findings": len(findings),
            "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "findings": [f.to_dict() for f in findings]
        }
        
        for finding in findings:
            report["by_severity"][finding.severity] += 1
        
        return report


if __name__ == "__main__":
    # Тестовый запуск
    scanner = SecretScanner()
    findings = scanner.scan_directory(".")
    report = scanner.generate_report(findings)
    
    print(f"\n{'='*60}")
    print(f"NeuroCore Auditor: Secret Scanner Report")
    print(f"{'='*60}")
    print(f"Найдено секретов: {report['total_findings']}")
    print(f"По критичности:")
    for severity, count in report['by_severity'].items():
        if count > 0:
            print(f"  {severity.upper()}: {count}")
    print(f"{'='*60}\n")
    
    for finding in report['findings'][:10]:  # Показываем первые 10
        print(f"[{finding['severity'].upper()}] {finding['rule_name']}")
        print(f"  Файл: {finding['file']}:{finding['line']}")
        print(f"  Строка: {finding['content'][:80]}...")
        print()
