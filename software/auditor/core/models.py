from dataclasses import dataclass

@dataclass
class Finding:
    rule_id: str
    rule_name: str
    severity: str
    file_path: str
    line_num: int
    snippet: str
    category: str
