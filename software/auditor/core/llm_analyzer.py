import requests
from software.auditor.core.scanner import Finding

class LocalLLMAnalyzer:
    def __init__(self, model: str = "qwen2.5-coder:1.5b", base_url: str = "http://172.17.0.1:11434"):
        self.model = model
        self.base_url = base_url

    def is_available(self) -> bool:
        try:
            return requests.get(f"{self.base_url}/api/tags", timeout=2).status_code == 200
        except Exception:
            return False

    def analyze_finding(self, finding: Finding) -> str:
        prompt = (
            f"Ты эксперт DevSecOps. Проанализируй проблему в коде:\n"
            f"Файл: {finding.file_path} (строка {finding.line_num})\n"
            f"Правило: [{finding.rule_id}] {finding.rule_name} ({finding.severity})\n"
            f"Код: `{finding.snippet}`\n\n"
            f"Ответь кратко на русском языке (3 пункта):\n"
            f"1. Вердикт (реальная угроза или тест/заглушка)\n"
            f"2. Риск для бизнеса\n"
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
