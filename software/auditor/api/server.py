from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from typing import List, Optional
import tempfile
import os

from software.auditor.cli.main import collect_findings
from software.auditor.core.llm_analyzer import LocalLLMAnalyzer

app = FastAPI(
    title="NeuroCore DevSecOps Auditor API",
    description="Локальный ИИ-аудитор кода, секретов и конфигураций (Dockerfile / Nginx)",
    version="0.3.0"
)

class ScanRequest(BaseModel):
    filename: str = Field(..., example="Dockerfile")
    content: str = Field(..., example="FROM ubuntu:latest\nUSER root")
    use_ai: bool = Field(default=False, description="Включить анализ через локальную Qwen2.5-Coder")

class FindingResponse(BaseModel):
    rule_id: str
    rule_name: str
    severity: str
    line_num: int
    snippet: str
    ai_verdict: Optional[str] = None

@app.get("/health")
def health_check():
    llm = LocalLLMAnalyzer(base_url="http://172.17.0.1:11434")
    return {"status": "ok", "ollama_connected": llm.is_available()}

@app.post("/api/v1/scan", response_model=List[FindingResponse])
def scan_snippet(req: ScanRequest):
    suffix = os.path.basename(req.filename)
    with tempfile.TemporaryDirectory() as tmpdir:
        target_file = os.path.join(tmpdir, suffix)
        with open(target_file, "w", encoding="utf-8") as f:
            f.write(req.content)

        findings = collect_findings(target_file)
        llm = LocalLLMAnalyzer(base_url="http://172.17.0.1:11434") if req.use_ai else None

        results: List[FindingResponse] = []
        for idx, item in enumerate(findings):
            verdict = None
            if llm and llm.is_available() and idx < 3:
                verdict = llm.analyze_finding(item)
            results.append(FindingResponse(
                rule_id=item.rule_id,
                rule_name=item.rule_name,
                severity=item.severity,
                line_num=item.line_num,
                snippet=item.snippet,
                ai_verdict=verdict
            ))
        return results
