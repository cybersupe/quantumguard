"""Role-based access control. The only place that says who may do what."""

from enum import Enum


class Perm(str, Enum):
    ORG_READ = "org:read"
    SCAN_READ = "scan:read"
    SCAN_RUN = "scan:run"
    MEMBER_INVITE = "member:invite"
    MEMBER_REMOVE = "member:remove"
    ADMIN_MANAGE = "admin:manage"      # grant, change or remove the admin role
    APIKEY_MANAGE = "apikey:manage"
    AUDIT_READ = "audit:read"
    BILLING_MANAGE = "billing:manage"
    SSO_MANAGE = "sso:manage"          # only the owner: it decides who can get in
    COLLECTOR_MANAGE = "collector:manage"  # connect and remove collectors, and say what they scan
    INTEGRATION_MANAGE = "integration:manage"
    RISK_ACCEPT = "risk:accept"        # decide to live with a finding for now


_VIEWER = {Perm.ORG_READ, Perm.SCAN_READ}
_MEMBER = _VIEWER | {Perm.SCAN_RUN}
_AUDITOR = _VIEWER | {Perm.AUDIT_READ}
_ADMIN = _MEMBER | {Perm.MEMBER_INVITE, Perm.MEMBER_REMOVE, Perm.APIKEY_MANAGE, Perm.AUDIT_READ, Perm.RISK_ACCEPT, Perm.COLLECTOR_MANAGE, Perm.INTEGRATION_MANAGE}

ROLE_PERMISSIONS: dict[str, frozenset[Perm]] = {
    "viewer": frozenset(_VIEWER),
    "auditor": frozenset(_AUDITOR),
    "member": frozenset(_MEMBER),
    "admin": frozenset(_ADMIN),
    "owner": frozenset(Perm),
}
ASSIGNABLE_ROLES = frozenset(ROLE_PERMISSIONS) - {"owner"}


def can(role: str | None, permission: Perm) -> bool:
    """Unknown or missing roles have no permissions."""
    return permission in ROLE_PERMISSIONS.get(role or "", frozenset())
