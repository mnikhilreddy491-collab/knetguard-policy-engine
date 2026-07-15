# KNetGuard Network Policy Engine

KNetGuard is an enterprise-grade Kubernetes NetworkPolicy simulation and pod communication auditing engine.

## Features
- **Baseline Inheritance**: Compile baseline security templates with C3 Method Resolution Order (MRO) and tie-breakers.
- **Traffic Routing Simulator**: Run ingress/egress tests on Pod labels and namespaces context.
- **Port Constraints Auditor**: Enforce allowed/blocked communication port limits.
- **25 compliance plugins**: Audit setups for networks, pods, databases, and gateways.
- **Visualizer Layouts**: Render baseline inheritance structure to ASCII, DOT, and Cytoscape.js layouts.

## Installation
```bash
pip install -r requirements.txt
pip install -e .
```

## CLI Usage
```bash
# Reconcile baseline security settings
knetguard reconcile -d baselines/ -p prod_namespace_policy

# Simulate network connection check
knetguard simulate -d baselines/ -p prod_namespace_policy --from frontend --to backend --port 80
```
