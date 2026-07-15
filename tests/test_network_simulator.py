import pytest
from knetguard_policy_engine.core.network_simulator import NetworkSimulator

def test_network_simulator_allowed():
    sim = NetworkSimulator()
    src = {"name": "pod-a", "namespace": "default", "labels": {"app": "frontend"}}
    dest = {"name": "pod-b", "namespace": "default", "labels": {"app": "backend"}}
    policy = {"rules": [{"resource": "default.app.backend", "effect": "allow"}]}
    
    assert sim.simulate_traffic(src, dest, 80, policy) is True

def test_network_simulator_blocked():
    sim = NetworkSimulator()
    src = {"name": "pod-a", "namespace": "default", "labels": {"app": "frontend"}}
    dest = {"name": "pod-b", "namespace": "default", "labels": {"app": "backend"}}
    policy = {"rules": [{"resource": "default.app.backend", "effect": "deny"}]}
    
    assert sim.simulate_traffic(src, dest, 80, policy) is False
