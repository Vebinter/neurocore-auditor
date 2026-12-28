import argparse
import os
import subprocess
from pathlib import Path
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from software.auditor.core.secret_scanner import SecretScanner
from software.auditor.core.config_auditor import DockerfileAuditor, NginxAuditor
from software.auditor.core.llm_analyzer import LocalLLMAnalyzer
from software.auditor.core.scanner import Finding
from software.auditor.core.python_ast_auditor import audit_python_file

console = Console()


def collect_findings(target_path: str) -> list[Finding]:
    unified: list[Finding] = []
    secret_scanner = SecretScanner("software/auditor/rules/patterns.json")
    docker_auditor = DockerfileAuditor()
    nginx_auditor = NginxAuditor()

    p = Path(target_path)
    files = [p] if p.is_file() else [
        f for f in p.rglob("*")
        if f.is_file() and not any(part in {".git", ".venv", "__pycache__"} for part in f.parts)
    ]

    for file_path in files:
        fp_str = str(file_path)
        name = file_path.name.lower()

        # 1. Поиск секретов во всех файлах
        for s in secret_scanner.scan_file(fp_str):
            unified.append(Finding(
                rule_id=s.rule_id,
                rule_name=s.rule_name,
                severity=s.severity.upper(),
                file_path=s.file_path,
                line_num=s.line_number,
                snippet=s.line_content.strip()[:200],
                category="secrets"
            ))

        # 2. Аудит Dockerfile
        if "dockerfile" in name or name.endswith(".dockerfile"):
            fn = getattr(docker_auditor, "audit_file", None) or getattr(docker_auditor, "audit", None) or getattr(docker_auditor, "scan_file", None)
            if fn:
                for d in fn(fp_str):
                    unified.append(Finding(
                        rule_id=d.rule_id,
                        rule_name=d.rule_name,
                        severity=d.severity.upper(),
                        file_path=d.file_path,
                        line_num=d.line_number,
                        snippet=d.line_content.strip()[:200],
                        category="dockerfile"
                    ))

        # 3. Аудит Nginx
        if "nginx" in name or name.endswith(".conf"):
            fn = getattr(nginx_auditor, "audit_file", None) or getattr(nginx_auditor, "audit", None) or getattr(nginx_auditor, "scan_file", None)
            if fn:
                for n in fn(fp_str):
                    unified.append(Finding(
                        rule_id=n.rule_id,
                        rule_name=n.rule_name,
                        severity=n.severity.upper(),
                        file_path=n.file_path,
                        line_num=n.line_number,
                        snippet=n.line_content.strip()[:200],
                        category="nginx"
                    ))

        # 4. AST-анализ уязвимостей Python-кода
        if name.endswith(".py"):
            for py_item in audit_python_file(fp_str):
                unified.append(Finding(
                    rule_id=py_item.rule_id,
                    rule_name=py_item.rule_name,
                    severity=py_item.severity,
                    file_path=py_item.file_path,
                    line_num=py_item.line_num,
                    snippet=py_item.snippet,
                    category="python-sast"
                ))

    return unified


def get_git_changed_files() -> list[str]:
    res = subprocess.run(["git", "diff", "--name-only", "HEAD~1..HEAD"], capture_output=True, text=True)
    if res.returncode != 0 or not res.stdout.strip():
        res = subprocess.run(["git", "diff", "--cached", "--name-only"], capture_output=True, text=True)
    return [line.strip() for line in res.stdout.splitlines() if line.strip() and os.path.exists(line.strip())]


def main():
    parser = argparse.ArgumentParser(description="NeuroCore DevSecOps Auditor v0.2")
    parser.add_argument("--path", type=str, help="Путь к файлу или папке для аудита")
    parser.add_argument("--git", action="store_true", help="Проверить файлы из последнего коммита / staged")
    parser.add_argument("--no-ai", action="store_true", help="Отключить анализ локальной нейросетью")
    parser.add_argument("--limit-ai", type=int, default=3, help="Максимум находок для ИИ-разбора за один запуск (по умолчанию 3)")
    args = parser.parse_args()

    console.print(Panel.fit("[bold cyan]NeuroCore DevSecOps Auditor v0.2[/bold cyan]\nГибридный статический и локальный ИИ-аудит (Qwen2.5-Coder)"))

    findings: list[Finding] = []
    if args.git:
        changed = get_git_changed_files()
        console.print(f"[yellow]Проверка измененных в Git файлов ({len(changed)})...[/yellow]")
        for f in changed:
            findings.extend(collect_findings(f))
    elif args.path:
        console.print(f"[yellow]Сканирование: {args.path}...[/yellow]")
        findings = collect_findings(args.path)
    else:
        console.print("[red]Укажите --path <путь> или --git[/red]")
        return

    if not findings:
        console.print("[bold green]Уязвимостей и утечек не обнаружено![/bold green]")
        return

    table = Table(title=f"Итоговый отчет: найдено {len(findings)} проблем")
    table.add_column("ID", style="cyan")
    table.add_column("Критичность", style="bold red")
    table.add_column("Файл : Строка", style="magenta")
    table.add_column("Проблема", style="white")
    for f in findings:
        table.add_row(f.rule_id, f.severity, f"{f.file_path}:{f.line_num}", f.rule_name)
    console.print(table)

    if args.no_ai:
        return

    llm = LocalLLMAnalyzer(base_url="http://172.17.0.1:11434")
    if not llm.is_available():
        console.print("[red]Ollama недоступна на 172.17.0.1:11434[/red]")
        return

    # Сортируем по критичности, чтобы ИИ в первую очередь разобрал самые опасные
    priority = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda x: priority.get(x.severity, 9))

    to_analyze = findings[:args.limit_ai]
    console.print(f"\n[bold cyan]Запуск локального ИИ-разбора топ-{len(to_analyze)} самых критичных находок...[/bold cyan]\n")

    for idx, f in enumerate(to_analyze, start=1):
        console.print(f"[bold]#{idx} [{f.severity}] {f.rule_name} ({f.file_path}:{f.line_num})[/bold]")
        verdict = llm.analyze_finding(f)
        console.print(Panel(verdict, border_style="blue"))


if __name__ == "__main__":
    main()
