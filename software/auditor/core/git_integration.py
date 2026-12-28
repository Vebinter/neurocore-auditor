"""
NeuroCore Auditor: Git Integration
Интеграция с Git для анализа коммитов и PR
"""

import subprocess
from typing import List, Tuple
from pathlib import Path


class GitIntegration:
    """Работа с Git для анализа изменений"""
    
    def __init__(self, repo_path: str = "."):
        self.repo_path = Path(repo_path)
    
    def get_last_commit_diff(self) -> List[Tuple[str, str]]:
        """Получить diff последнего коммита"""
        try:
            result = subprocess.run(
                ["git", "diff", "HEAD~1", "HEAD", "--name-only"],
                cwd=self.repo_path,
                capture_output=True,
                text=True,
                check=True
            )
            files = result.stdout.strip().split('\n')
            return [(f, "modified") for f in files if f]
        except subprocess.CalledProcessError:
            return []
    
    def get_staged_changes(self) -> List[Tuple[str, str]]:
        """Получить staged изменения"""
        try:
            result = subprocess.run(
                ["git", "diff", "--cached", "--name-only"],
                cwd=self.repo_path,
                capture_output=True,
                text=True,
                check=True
            )
            files = result.stdout.strip().split('\n')
            return [(f, "staged") for f in files if f]
        except subprocess.CalledProcessError:
            return []
    
    def get_uncommitted_changes(self) -> List[Tuple[str, str]]:
        """Получить uncommitted изменения"""
        try:
            result = subprocess.run(
                ["git", "status", "--porcelain"],
                cwd=self.repo_path,
                capture_output=True,
                text=True,
                check=True
            )
            changes = []
            for line in result.stdout.strip().split('\n'):
                if line:
                    status = line[0]
                    file = line[3:]
                    changes.append((file, status))
            return changes
        except subprocess.CalledProcessError:
            return []
    
    def scan_commit(self, commit_hash: str = "HEAD") -> List[str]:
        """Сканировать конкретный коммит"""
        try:
            result = subprocess.run(
                ["git", "diff-tree", "--no-commit-id", "--name-only", "-r", commit_hash],
                cwd=self.repo_path,
                capture_output=True,
                text=True,
                check=True
            )
            files = result.stdout.strip().split('\n')
            return [f for f in files if f]
        except subprocess.CalledProcessError:
            return []
