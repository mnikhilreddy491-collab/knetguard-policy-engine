# KNetGuard Network Ports Auditor
from typing import List, Dict, Any

class PortAuditor:
    def __init__(self) -> None:
        pass

    def is_port_allowed(self, port: int, allowed_ports_rule: List[int]) -> bool:
        """Verify target port matches limits in baseline configurations."""
        if not allowed_ports_rule:
            return False
        # If -1 is present, allow all ports
        if -1 in allowed_ports_rule:
            return True
        return port in allowed_ports_rule
