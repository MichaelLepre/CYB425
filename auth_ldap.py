"""Windows Server 2025 Active Directory authentication via LDAP/LDAPS."""

from __future__ import annotations

import ssl
from dataclasses import dataclass, field

from flask_login import UserMixin
from ldap3 import ALL, Connection, NTLM, SIMPLE, Server, Tls
from ldap3.core.exceptions import LDAPException
from ldap3.utils.conv import escape_filter_chars

# LDAP_MATCHING_RULE_IN_CHAIN — nested group membership in Active Directory
NESTED_MEMBER_OF = "1.2.840.113556.1.4.1941"


@dataclass
class DirectoryUser(UserMixin):
    username: str
    display_name: str = ""
    email: str = ""
    upn: str = ""
    groups: list[str] = field(default_factory=list)

    def get_id(self) -> str:
        return self.username

    def to_session(self) -> dict:
        return {
            "username": self.username,
            "display_name": self.display_name,
            "email": self.email,
            "upn": self.upn,
            "groups": self.groups[:40],
        }

    @classmethod
    def from_session(cls, data: dict | None) -> DirectoryUser | None:
        if not data or not data.get("username"):
            return None
        return cls(
            username=data["username"],
            display_name=data.get("display_name") or data["username"],
            email=data.get("email") or "",
            upn=data.get("upn") or "",
            groups=list(data.get("groups") or []),
        )


class AuthError(Exception):
    """Failed authentication or directory lookup."""


def _split_identity(username: str, upn_suffix: str) -> tuple[str, str]:
    raw = username.strip()
    if "\\" in raw:
        raw = raw.split("\\", 1)[1]
    if "@" in raw:
        sam = raw.split("@", 1)[0]
        upn = raw
    else:
        sam = raw
        upn = f"{sam}@{upn_suffix}"
    return sam, upn


def _tls_config(config) -> Tls | None:
    if not (config.LDAP_USE_SSL or config.LDAP_START_TLS):
        return None
    validate = ssl.CERT_REQUIRED if config.LDAP_VALIDATE_CERT else ssl.CERT_NONE
    kwargs = {"validate": validate, "version": ssl.PROTOCOL_TLS_CLIENT}
    if config.LDAP_CA_CERT_FILE:
        kwargs["ca_certs_file"] = config.LDAP_CA_CERT_FILE
    return Tls(**kwargs)


def _server(config) -> Server:
    return Server(
        config.LDAP_HOST,
        port=config.LDAP_PORT,
        use_ssl=config.LDAP_USE_SSL,
        tls=_tls_config(config),
        get_info=ALL,
        connect_timeout=config.LDAP_TIMEOUT,
    )


def _bind(config, user: str, password: str, authentication) -> Connection:
    conn = Connection(
        _server(config),
        user=user,
        password=password,
        authentication=authentication,
        auto_bind=False,
        raise_exceptions=True,
        receive_timeout=config.LDAP_TIMEOUT,
    )
    conn.open()
    if config.LDAP_START_TLS and not config.LDAP_USE_SSL:
        conn.start_tls()
    if not conn.bind():
        raise AuthError("Invalid username or password.")
    return conn


def authenticate_ldap(config, username: str, password: str) -> DirectoryUser:
    if not username or not password:
        raise AuthError("Username and password are required.")

    sam, upn = _split_identity(username, config.LDAP_UPN_SUFFIX)
    last_error = "Invalid username or password."

    bind_attempts = [
        (upn, SIMPLE),
        (f"{config.LDAP_DOMAIN}\\{sam}", NTLM),
    ]

    for bind_user, auth_type in bind_attempts:
        conn = None
        try:
            conn = _bind(config, bind_user, password, auth_type)
            user = _lookup_user(config, conn, sam, upn)
            _assert_group(config, conn, user)
            return user
        except AuthError:
            raise
        except LDAPException as exc:
            last_error = _friendly_ldap_error(exc)
        except OSError as exc:
            last_error = f"Cannot reach the domain controller ({exc})."
        finally:
            if conn is not None:
                try:
                    conn.unbind()
                except LDAPException:
                    pass

    raise AuthError(last_error)


def _lookup_user(config, conn: Connection, sam: str, upn: str) -> DirectoryUser:
    search_filter = config.LDAP_USER_FILTER.format(
        username=escape_filter_chars(sam),
        upn=escape_filter_chars(upn),
    )
    conn.search(
        search_base=config.LDAP_BASE_DN,
        search_filter=search_filter,
        attributes=[
            "displayName",
            "mail",
            "sAMAccountName",
            "userPrincipalName",
            "memberOf",
        ],
        size_limit=1,
    )
    if not conn.entries:
        # Bind succeeded, so the account exists — use bind identity.
        return DirectoryUser(username=sam, display_name=sam, upn=upn)

    entry = conn.entries[0]
    groups = []
    if "memberOf" in entry and entry.memberOf:
        groups = [str(g) for g in entry.memberOf.values]
    return DirectoryUser(
        username=str(entry.sAMAccountName) if "sAMAccountName" in entry else sam,
        display_name=str(entry.displayName) if "displayName" in entry else sam,
        email=str(entry.mail) if "mail" in entry else "",
        upn=str(entry.userPrincipalName) if "userPrincipalName" in entry else upn,
        groups=groups,
    )


def _assert_group(config, conn: Connection, user: DirectoryUser) -> None:
    required = config.LDAP_REQUIRED_GROUP
    if not required:
        return

    already = any(required.lower() == g.lower() for g in user.groups)
    if already:
        return

    nested_filter = (
        f"(&(objectClass=user)(sAMAccountName={escape_filter_chars(user.username)})"
        f"(memberOf:{NESTED_MEMBER_OF}:={required}))"
    )
    conn.search(
        search_base=config.LDAP_BASE_DN,
        search_filter=nested_filter,
        attributes=["distinguishedName"],
        size_limit=1,
    )
    if not conn.entries:
        raise AuthError("Your account is not in the authorized analyst group.")


def _friendly_ldap_error(exc: LDAPException) -> str:
    text = str(exc).lower()
    if "invalidcredentials" in text or "invalid credentials" in text:
        return "Invalid username or password."
    if "accountlocked" in text or "data 775" in text:
        return "This account is locked in Active Directory."
    if "accountexpired" in text or "data 701" in text:
        return "This account has expired."
    if "logonfailure" in text:
        return "Invalid username or password."
    if "unavailable" in text or "timeout" in text:
        return "The domain controller did not respond. Check LDAP host, port, and LDAPS."
    if "certificate" in text or "ssl" in text or "tls" in text:
        return "LDAPS certificate validation failed. Install the AD CS CA or set LDAP_CA_CERT_FILE."
    return "Could not authenticate against Active Directory."


def authenticate_dev(config, username: str, password: str) -> DirectoryUser:
    if username.strip() == config.DEV_USERNAME and password == config.DEV_PASSWORD:
        return DirectoryUser(
            username=config.DEV_USERNAME,
            display_name="Local Analyst",
            email="analyst@localhost",
            upn=f"{config.DEV_USERNAME}@localhost",
        )
    raise AuthError("Invalid username or password.")


def authenticate(config, username: str, password: str) -> DirectoryUser:
    if config.AUTH_MODE == "dev":
        return authenticate_dev(config, username, password)
    return authenticate_ldap(config, username, password)
