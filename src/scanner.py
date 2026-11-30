"""Модуль сигнатурного анализа сетевого трафика SecurNet."""

def scan_traffic(payload: str) -> list[str]:
    threats = []
    u = payload.upper()
    if "UNION SELECT" in u or "DROP TABLE" in u:
        threats.append("SQLI")
    if "<SCRIPT>" in u:
        threats.append("XSS")
    if "SSH_AUTH_FLOOD" in u:
        threats.append("BRUTEFORCE")
    return threats
