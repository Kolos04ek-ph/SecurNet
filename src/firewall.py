"""Модуль динамической фильтрации IP-адресов SecurNet."""
import ipaddress

class FirewallManager:
    def __init__(self):
        self.blocked_ips = set()
    def block_ip(self, ip: str):
        ipaddress.ip_address(ip)
        self.blocked_ips.add(ip)
    def unblock_ip(self, ip: str):
        self.blocked_ips.discard(ip)
