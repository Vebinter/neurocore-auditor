import os
import requests
from software.auditor.core.models import Finding

NO_PROXY = {"http": None, "https": None}

class LocalLLMAnalyzer:
    def __init__(self, model: str = "qwen2.5-coder:1.5b", base_url: str | None = None):
        self.model = model
        raw_url = base_url or os.getenv("OLLAMA_HOST") or "http://127.0.0.1:11434"
        if raw_url and not raw_url.startswith("http"):
            raw_url = f"http://{raw_url}"
        self.base_url = raw_url.rstrip("/")

    def is_available(self) -> bool:
        for candidate in dict.fromkeys([self.base_url, "http://127.0.0.1:11434", "http://172.17.0.1:11434"]):
            try:
                r = requests.get(f"{candidate}/api/tags", timeout=2, proxies=NO_PROXY)
                if r.status_code == 200:
                    models = [m.get("name", "") for m in r.json().get("models", []) if m.get("name")]
                    if not models:
                        continue
                    self.base_url = candidate
                    # Если целевой модели нет в этом инстансе Ollama — берём лучшую доступную (приоритет qwen/llama)
                    if not any(m.startswith(self.model) for m in models):
                        preferred = next((m for m in models if "qwen" in m or "coder" in m or "llama" in m), models[0])
                        self.model = preferred
                    return True
            except Exception:
                continue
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
                timeout=90,
                proxies=NO_PROXY
            )
            return r.json().get("response", "").strip() if r.status_code == 200 else f"Ошибка HTTP {r.status_code}"
        except Exception as e:
            return f"Ошибка Ollama: {e}"
