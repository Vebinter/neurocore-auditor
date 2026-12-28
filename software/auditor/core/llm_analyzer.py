import os
import requests
from software.auditor.core.models import Finding

class LocalLLMAnalyzer:
    def __init__(self, model: str = "qwen2.5-coder:1.5b", base_url: str | None = None):
        self.model = model
        self.base_url = base_url or os.getenv("OLLAMA_HOST") or self._detect_url()

    def _detect_url(self) -> str:
        for url in ("http://127.0.0.1:11434", "http://172.17.0.1:11434", "http://docker.internal"):
            try:
                if requests.get(f"{url}/api/tags", timeout=1).status_code == 200:
                    return url
            except Exception:
                continue
        return "http://127.0.0.1:11434"

    def is_available(self) -> bool:
        try:
            r = requests.get(f"{self.base_url}/api/tags", timeout=2)
            return r.status_code == 200 and any(m.get("name", "").startswith(self.model) for m in r.json().get("models", []))
        except Exception:
            return False

    def analyze_finding(self, finding: Finding) -> str:
        prompt = (
            f"Ты эксперт DevSecOps. Проанализируй проблему в коде:\n"
            f"Файл: {finding.file_path} (строка {finding.line_num})\n"
            f"Правило: [{finding.rule_id}] {finding.rule_name} ({finding.severity})\n"
            f"Код: `{finding.snippet}`\n\n"
            f"Ответь кратко на русском языке (3 пункта):\n"
            f"1. Вердикт (реальная угроза или тестовая заглушка)\n"
            f"2. Риск для компании\n"
            f"3. Безопасное исправление (1-2 строки)."
        )
        try:
            r = requests.post(
                f"{self.base_url}/api/generate",
                json={"model": self.model, "prompt": prompt, "stream": False, "options": {"temperature": 0.1, "num_predict": 220}},
                timeout=60
            )
            return r.json().get("response", "").strip() if r.status_code == 200 else f"Ошибка HTTP {r.status_code}"
        except Exception as e:
            return f"Ошибка Ollama: {e}"
