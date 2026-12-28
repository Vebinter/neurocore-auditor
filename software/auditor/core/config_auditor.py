"""
NeuroCore Auditor: Config Auditor
Аудит конфигураций Dockerfile и Nginx на опасные настройки
"""

import re
from pathlib import Path
from typing import List, Dict
from dataclasses import dataclass


@dataclass
class ConfigFinding:
    """Найденная проблема в конфигурации"""
    rule_id: str
    rule_name: str
    file_path: str
    line_number: int
    line_content: str
    severity: str
    recommendation: str
    
    def to_dict(self) -> Dict:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "file": self.file_path,
            "line": self.line_number,
            "content": self.line_content.strip(),
            "severity": self.severity,
            "recommendation": self.recommendation
        }


class DockerfileAuditor:
    """Аудит Dockerfile"""
    
    RULES = [
        {
            "id": "docker-root-user",
            "name": "Container runs as root",
            "pattern": r"^USER\s+root",
            "severity": "high",
            "recommendation": "Используйте непривилегированного пользователя: USER appuser"
        },
        {
            "id": "docker-latest-tag",
            "name": "Using :latest tag",
            "pattern": r"^FROM\s+\S+:latest",
            "severity": "medium",
            "recommendation": "Используйте конкретную версию: FROM python:3.11-slim"
        },
        {
            "id": "docker-curl-pipe",
            "name": "Curl pipe to shell",
            "pattern": r"RUN.*curl.*\|\s*(ba)?sh",
            "severity": "high",
            "recommendation": "Скачивайте файл, проверяйте хеш, затем выполняйте"
        },
        {
            "id": "docker-chmod-777",
            "name": "chmod 777",
            "pattern": r"chmod\s+(-R\s+)?777",
            "severity": "high",
            "recommendation": "Используйте минимальные права: chmod 755 или 644"
        },
        {
            "id": "docker-no-healthcheck",
            "name": "No HEALTHCHECK defined",
            "pattern": None,
            "severity": "medium",
            "recommendation": "Добавьте HEALTHCHECK для мониторинга контейнера"
        },
        {
            "id": "docker-secrets-in-env",
            "name": "Secrets in ENV",
            "pattern": r"^ENV\s+\S*(PASSWORD|SECRET|KEY|TOKEN)\S*=",
            "severity": "critical",
            "recommendation": "Используйте Docker secrets или переменные окружения при запуске"
        },
    ]
    
    def audit_file(self, file_path: str) -> List[ConfigFinding]:
        """Аудит одного файла"""
        findings = []
        path = Path(file_path)
        
        if path.name != "Dockerfile" and not path.name.startswith("Dockerfile."):
            return findings
        
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()
                lines = content.split('\n')
                
                # Проверяем наличие HEALTHCHECK
                if 'HEALTHCHECK' not in content:
                    findings.append(ConfigFinding(
                        rule_id="docker-no-healthcheck",
                        rule_name="No HEALTHCHECK defined",
                        file_path=file_path,
                        line_number=0,
                        line_content="",
                        severity="medium",
                        recommendation="Добавьте HEALTHCHECK для мониторинга контейнера"
                    ))
                
                # Проверяем остальные правила
                for line_num, line in enumerate(lines, 1):
                    for rule in self.RULES:
                        if rule['pattern'] and re.search(rule['pattern'], line, re.IGNORECASE):
                            findings.append(ConfigFinding(
                                rule_id=rule['id'],
                                rule_name=rule['name'],
                                file_path=file_path,
                                line_number=line_num,
                                line_content=line,
                                severity=rule['severity'],
                                recommendation=rule['recommendation']
                            ))
        except Exception as e:
            print(f"⚠️  Ошибка чтения {file_path}: {e}")
        
        return findings
    
    def audit_directory(self, dir_path: str) -> List[ConfigFinding]:
        """Аудит директории"""
        findings = []
        path = Path(dir_path)
        
        for file_path in path.rglob('*'):
            if file_path.is_file() and (file_path.name == "Dockerfile" or file_path.name.startswith("Dockerfile.")):
                findings.extend(self.audit_file(str(file_path)))
        
        return findings
    
    # Для обратной совместимости
    def audit(self, file_path: str) -> List[ConfigFinding]:
        return self.audit_file(file_path)


class NginxAuditor:
    """Аудит Nginx конфигурации"""
    
    RULES = [
        {
            "id": "nginx-server-tokens",
            "name": "Server tokens enabled",
            "pattern": r"server_tokens\s+on",
            "severity": "medium",
            "recommendation": "Отключите: server_tokens off;"
        },
        {
            "id": "nginx-ssl-protocols",
            "name": "Insecure SSL protocols",
            "pattern": r"ssl_protocols.*(?:SSLv2|SSLv3|TLSv1[^.]|TLSv1\.1)",
            "severity": "high",
            "recommendation": "Используйте только: ssl_protocols TLSv1.2 TLSv1.3;"
        },
        {
            "id": "nginx-weak-ciphers",
            "name": "Weak SSL ciphers",
            "pattern": r"ssl_ciphers.*(?:RC4|DES|MD5|EXPORT)",
            "severity": "high",
            "recommendation": "Используйте современные шифры"
        },
        {
            "id": "nginx-no-hsts",
            "name": "No HSTS header",
            "pattern": None,
            "severity": "medium",
            "recommendation": "Добавьте: add_header Strict-Transport-Security"
        },
        {
            "id": "nginx-autoindex",
            "name": "Autoindex enabled",
            "pattern": r"autoindex\s+on",
            "severity": "high",
            "recommendation": "Отключите листинг директорий: autoindex off;"
        },
    ]
    
    def audit_file(self, file_path: str) -> List[ConfigFinding]:
        """Аудит одного файла"""
        findings = []
        path = Path(file_path)
        
        if not (path.suffix == '.conf' or 'nginx' in str(path).lower()):
            return findings
        
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()
                lines = content.split('\n')
                
                # Проверяем наличие HSTS
                if 'Strict-Transport-Security' not in content and 'server {' in content:
                    findings.append(ConfigFinding(
                        rule_id="nginx-no-hsts",
                        rule_name="No HSTS header",
                        file_path=file_path,
                        line_number=0,
                        line_content="",
                        severity="medium",
                        recommendation="Добавьте: add_header Strict-Transport-Security"
                    ))
                
                # Проверяем остальные правила
                for line_num, line in enumerate(lines, 1):
                    for rule in self.RULES:
                        if rule['pattern'] and re.search(rule['pattern'], line, re.IGNORECASE):
                            findings.append(ConfigFinding(
                                rule_id=rule['id'],
                                rule_name=rule['name'],
                                file_path=file_path,
                                line_number=line_num,
                                line_content=line,
                                severity=rule['severity'],
                                recommendation=rule['recommendation']
                            ))
        except Exception as e:
            print(f"⚠️  Ошибка чтения {file_path}: {e}")
        
        return findings
    
    def audit_directory(self, dir_path: str) -> List[ConfigFinding]:
        """Аудит директории"""
        findings = []
        path = Path(dir_path)
        
        for file_path in path.rglob('*'):
            if file_path.is_file() and (file_path.suffix == '.conf' or 'nginx' in str(file_path).lower()):
                findings.extend(self.audit_file(str(file_path)))
        
        return findings
    
    # Для обратной совместимости
    def audit(self, file_path: str) -> List[ConfigFinding]:
        return self.audit_file(file_path)


class ConfigAuditor:
    """Общий аудитор конфигураций"""
    
    def __init__(self):
        self.docker_auditor = DockerfileAuditor()
        self.nginx_auditor = NginxAuditor()
    
    def audit_file(self, file_path: str) -> List[ConfigFinding]:
        """Аудит одного файла"""
        path = Path(file_path)
        if path.name.startswith('Dockerfile'):
            return self.docker_auditor.audit_file(file_path)
        elif path.suffix == '.conf' or 'nginx' in str(path).lower():
            return self.nginx_auditor.audit_file(file_path)
        return []
    
    def audit_directory(self, dir_path: str) -> List[ConfigFinding]:
        """Аудит директории"""
        findings = []
        findings.extend(self.docker_auditor.audit_directory(dir_path))
        findings.extend(self.nginx_auditor.audit_directory(dir_path))
        return findings
    
    def generate_report(self, findings: List[ConfigFinding]) -> Dict:
        """Генерация отчёта"""
        report = {
            "total_findings": len(findings),
            "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "findings": [f.to_dict() for f in findings]
        }
        
        for finding in findings:
            if finding.severity in report["by_severity"]:
                report["by_severity"][finding.severity] += 1
        
        return report


if __name__ == "__main__":
    # Тестовый запуск
    auditor = ConfigAuditor()
    findings = auditor.audit_directory(".")
    report = auditor.generate_report(findings)
    
    print(f"\n{'='*60}")
    print(f"NeuroCore Auditor: Config Audit Report")
    print(f"{'='*60}")
    print(f"Найдено проблем: {report['total_findings']}")
    print(f"По критичности:")
    for severity, count in report['by_severity'].items():
        if count > 0:
            print(f"  {severity.upper()}: {count}")
    print(f"{'='*60}\n")
