"""Модуль классификации оповещений SecurNet."""
SEVERITY_MAP = {"SQLI": "CRITICAL", "BRUTEFORCE": "HIGH", "XSS": "MEDIUM"}

def build_alert(source_ip: str, threats: list[str]) -> dict:
    if not threats:
        return {"status": "OK", "severity": "NONE", "ip": source_ip}
    levels = [SEVERITY_MAP.get(t, "LOW") for t in threats]
    priority = "CRITICAL" if "CRITICAL" in levels else ("HIGH" if "HIGH" in levels else "MEDIUM")
    return {"status": "ALERT", "severity": priority, "ip": source_ip, "threats": threats}
