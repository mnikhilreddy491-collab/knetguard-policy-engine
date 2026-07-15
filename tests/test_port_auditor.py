import pytest
from knetguard_policy_engine.core.port_auditor import PortAuditor

def test_port_auditor_ports():
    auditor = PortAuditor()
    assert auditor.is_port_allowed(80, [80, 443]) is True
    assert auditor.is_port_allowed(8080, [80, 443]) is False
    assert auditor.is_port_allowed(8080, [-1]) is True
