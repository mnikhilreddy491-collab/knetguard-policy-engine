# Exceptions for KNetGuard Network Policy Engine

class KNetGuardError(Exception):
    """Base exception for KNetGuard operations."""
    pass

class PolicyError(KNetGuardError):
    """Raised when policy/baseline syntax or structure rules fail."""
    pass

class CycleError(PolicyError):
    """Raised when circular baseline inheritance is detected."""
    pass

class SecretCycleError(PolicyError):
    """Raised when circular secret interpolations are detected."""
    pass

class DepthError(PolicyError):
    """Raised when secret interpolation depth limit is exceeded."""
    pass

class ResolutionError(PolicyError):
    """Raised when a baseline variable or resource path is unresolved."""
    pass

class InconsistentMROError(CycleError):
    """Raised when C3 baseline linearization order is inconsistent."""
    pass

class NetworkBlockError(KNetGuardError):
    """Raised when pod-to-pod network traffic check is blocked by NetworkPolicies rules."""
    pass

class PortMismatchError(KNetGuardError):
    """Raised when communication port is blocked by firewall rules constraints."""
    pass
