"""bastion-vm zero-dependency Python ctypes SDK (v1.0.0)."""

from .abi import (
    BVM_OK,
    BVM_VERDICT_ALLOW,
    BVM_VERDICT_DENY,
    BVM_VERDICT_REQUIRE_APPROVAL,
    load_lib,
    status_str,
    version,
)
from .governance import CapabilityTokens, LicenseEngine, QuorumMultisig, ShadowReplay
from .ops import AuditLedger, CircuitBreaker, CoWTransaction, SubprocessSandbox
from .security import (
    AnomalyGuard,
    BastionVM,
    CanaryKillSwitch,
    EncryptedVault,
    IFCTaintEngine,
    InjectionGuard,
    PolicyBundle,
    PolicyProver,
)

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "BVM_OK",
    "BVM_VERDICT_ALLOW",
    "BVM_VERDICT_DENY",
    "BVM_VERDICT_REQUIRE_APPROVAL",
    "load_lib",
    "status_str",
    "version",
    "BastionVM",
    "PolicyBundle",
    "PolicyProver",
    "IFCTaintEngine",
    "InjectionGuard",
    "EncryptedVault",
    "CanaryKillSwitch",
    "AnomalyGuard",
    "CapabilityTokens",
    "QuorumMultisig",
    "ShadowReplay",
    "LicenseEngine",
    "CoWTransaction",
    "SubprocessSandbox",
    "AuditLedger",
    "CircuitBreaker",
]
