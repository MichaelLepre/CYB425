"""Active Directory authentication: SIMPLE bind over LDAPS (same as ldapwhoami -x)."""

from __future__ import annotations

import logging
import os
import ssl
from dataclasses import dataclass, field
from pathlib import Path

from flask_login import UserMixin
from ldap3 import NONE, Connection, SIMPLE, Server, Tls
from ldap3.core.exceptions import LDAPException, LDAPSocketOpenError
from ldap3.utils.conv import escape_filter_chars

log = logging.getLogger(__name__)

NESTED_MEMBER_OF = "1.2.840.113556.1.4.1941"
UBUNTU_CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
LDAP_CONF = "/etc/ldap/ldap.conf"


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


def _upn_identity(username: str, upn_suffix: str) -> tuple[str, str]:
    """Normalize typed input to sAMAccountName + UPN (user@cyb425.net)."""
    raw = username.strip()
    if "\\" in raw:
        raw = raw.split("\\", 1)[1]
    sam = raw.split("@", 1)[0].strip()
    if not sam:
        raise AuthError("Username and password are required.")
    return sam, f"{sam}@{upn_suffix}"


def _tls_cacert_from_ldap_conf() -> str | None:
    """Use the same TLS_CACERT OpenLDAP ldapwhoami reads, when present."""
    path = Path(LDAP_CONF)
    if not path.is_file():
        return None
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return None
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        key, _, value = stripped.partition(" ")
        if key.upper() == "TLS_CACERT" and value.strip():
            return value.strip()
    return None


def _ca_certs_file(config) -> str | None:
    if config.LDAP_CA_CERT_FILE:
        return config.LDAP_CA_CERT_FILE
    ldap_conf_ca = _tls_cacert_from_ldap_conf()
    if ldap_conf_ca and os.path.isfile(ldap_conf_ca):
        return ldap_conf_ca
    if os.path.isfile(UBUNTU_CA_BUNDLE):
        return UBUNTU_CA_BUNDLE
    return None


def _tls_config(config) -> Tls:
    """CERT_REQUIRED, with CA material ldap3 will actually load (unlike a bare PROTOCOL_TLS_CLIENT context)."""
    ca_file = _ca_certs_file(config)
    kwargs = {
        "validate": ssl.CERT_REQUIRED,
        "sni": config.LDAP_HOST,
        "valid_names": [config.LDAP_HOST],
    }
    if ca_file:
        kwargs["ca_certs_file"] = ca_file
        log.info("LDAPS certificate validation enabled using CA file %s", ca_file)
    else:
        log.warning(
            "LDAPS certificate validation is on but no CA bundle was found; "
            "set LDAP_CA_CERT_FILE or install the AD CS CA"
        )
    return Tls(**kwargs)


def _ldaps_server(config) -> Server:
    return Server(
        config.LDAP_HOST,
        port=int(config.LDAP_PORT),
        use_ssl=True,
        tls=_tls_config(config),
        get_info=NONE,
        connect_timeout=config.LDAP_TIMEOUT,
    )


def _result_fields(conn: Connection | None) -> dict:
    result = getattr(conn, "result", None) or {}
    return {
        "result": result.get("result"),
        "description": result.get("description"),
        "message": result.get("message"),
        "dn": result.get("dn"),
    }


def _redact(text: str, password: str) -> str:
    if password and password in text:
        return text.replace(password, "********")
    return text


def _simple_bind(config, upn: str, password: str) -> Connection:
    """SIMPLE bind over LDAPS, equivalent to: ldapwhoami -x -H ldaps://host:636 -D upn -W"""
    host = config.LDAP_HOST
    port = int(config.LDAP_PORT)
    log.info(
        "LDAPS SIMPLE bind starting host=%s port=%s use_ssl=true bind_dn=%s",
        host,
        port,
        upn,
    )
    conn = Connection(
        _ldaps_server(config),
        user=upn,
        password=password,
        authentication=SIMPLE,
        auto_bind=False,
        raise_exceptions=False,
        read_server_info=False,
        receive_timeout=config.LDAP_TIMEOUT,
    )
    if not conn.bind():
        fields = _result_fields(conn)
        log.warning(
            "LDAPS SIMPLE bind rejected bind_dn=%s host=%s:%s result=%s description=%s message=%s",
            upn,
            host,
            port,
            fields["result"],
            fields["description"],
            _redact(str(fields["message"] or ""), password),
        )
        raise AuthError("Invalid username or password.")

    whoami = None
    try:
        whoami = conn.extend.standard.who_am_i()
    except LDAPException as exc:
        log.info(
            "LDAPS bind succeeded but whoami failed bind_dn=%s error=%s",
            upn,
            _redact(str(exc), password),
        )
    log.info(
        "LDAPS SIMPLE bind succeeded bind_dn=%s host=%s:%s whoami=%s",
        upn,
        host,
        port,
        whoami or "(unavailable)",
    )
    return conn


def authenticate_ldap(config, username: str, password: str) -> DirectoryUser:
    if not username or not password:
        raise AuthError("Username and password are required.")

    sam, upn = _upn_identity(username, config.LDAP_UPN_SUFFIX)
    log.info(
        "AD login attempt sam=%s upn=%s host=%s base_dn=%s",
        sam,
        upn,
        config.LDAP_HOST,
        config.LDAP_BASE_DN,
    )
    conn = None
    try:
        conn = _simple_bind(config, upn, password)
        try:
            user = _lookup_user(config, conn, sam, upn)
        except LDAPException as exc:
            log.warning(
                "Post-bind user search failed bind_dn=%s; using UPN identity. error=%s",
                upn,
                _redact(str(exc), password),
            )
            user = DirectoryUser(username=sam, display_name=sam, upn=upn)
        _assert_group(config, conn, user)
        return user
    except AuthError:
        raise
    except LDAPSocketOpenError as exc:
        log.warning(
            "LDAPS socket/TLS error host=%s:%s bind_dn=%s error=%s",
            config.LDAP_HOST,
            config.LDAP_PORT,
            upn,
            _redact(str(exc), password),
        )
        raise AuthError(_friendly_ldap_error(exc)) from exc
    except LDAPException as exc:
        log.warning(
            "LDAPS error bind_dn=%s type=%s error=%s",
            upn,
            type(exc).__name__,
            _redact(str(exc), password),
        )
        raise AuthError(_friendly_ldap_error(exc)) from exc
    except OSError as exc:
        log.warning(
            "Cannot reach DC host=%s:%s bind_dn=%s error=%s",
            config.LDAP_HOST,
            config.LDAP_PORT,
            upn,
            _redact(str(exc), password),
        )
        raise AuthError(f"Cannot reach the domain controller ({exc}).") from exc
    finally:
        if conn is not None:
            try:
                conn.unbind()
            except LDAPException:
                pass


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
    )
    if not conn.entries:
        log.info("User search returned no entries for sam=%s; continuing with bind identity", sam)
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
    )
    if not conn.entries:
        log.warning(
            "Authenticated user %s is not in required group %s",
            user.username,
            required,
        )
        raise AuthError("Your account is not in the authorized analyst group.")


def _friendly_ldap_error(exc: Exception) -> str:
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
        return "LDAPS certificate validation failed. Trust the AD CS CA or set LDAP_CA_CERT_FILE."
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
    mode = (config.AUTH_MODE or "").strip().lower()
    log.info("Authentication mode=%s", mode)
    if mode == "dev":
        log.warning("AUTH_MODE=dev; Active Directory LDAPS is not being used")
        return authenticate_dev(config, username, password)
    return authenticate_ldap(config, username, password)
