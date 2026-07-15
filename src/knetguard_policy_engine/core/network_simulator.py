# KNetGuard Pod Network Routing Simulator
from typing import Dict, Any, List

class NetworkSimulator:
    def __init__(self) -> None:
        pass

    def simulate_traffic(self, src_pod: Dict[str, Any], dest_pod: Dict[str, Any], port: int, resolved_policy: Dict[str, Any]) -> bool:
        """Simulate ingress/egress network communication policies checking pod selector labels."""
        src_labels = src_pod.get("labels", {})
        dest_labels = dest_pod.get("labels", {})
        src_ns = src_pod.get("namespace", "default")
        dest_ns = dest_pod.get("namespace", "default")
        
        rules = resolved_policy.get("rules", [])
        if not rules:
            return False
            
        allowed = False
        
        # Simple policy simulation: scan matched patterns
        for rule in rules:
            resource = rule.get("resource", "")
            effect = rule.get("effect", "deny")
            
            # Form: namespace.pod_label_key.pod_label_value
            # E.g. "default.app.frontend" -> matches namespace=default, label app=frontend
            parts = resource.split('.')
            if len(parts) >= 3:
                r_ns, r_key, r_val = parts[0], parts[1], parts[2]
                if r_ns in (dest_ns, "*") and dest_labels.get(r_key) == r_val:
                    if effect == "allow":
                        allowed = True
                    else:
                        allowed = False
                        
        return allowed
