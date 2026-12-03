"""Конфигурация SNMPv3 USM и шифрование ключей устройств."""
import base64
import os
import re

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


SECURITY_LEVELS = ("noAuthNoPriv", "authNoPriv", "authPriv")
AUTH_PROTOCOLS = ("NONE", "MD5", "SHA", "SHA224", "SHA256", "SHA384", "SHA512")
PRIV_PROTOCOLS = (
    "NONE", "DES", "3DES", "AES128", "AES192", "AES256",
    "AES192BLMT", "AES256BLMT",
)
_PREFIX = "smv1."
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


class SnmpCredentialError(ValueError):
    """Ошибка конфигурации или расшифровки без раскрытия ключей."""


def _root_key():
    root = os.environ.get("SNMPV3_KEY", "").strip()
    if not root:
        root = os.environ.get("SECRET_KEY", "").strip()
    if len(root) < 16 or root == "change-me-please":
        raise SnmpCredentialError(
            "для SNMPv3 задайте постоянный SNMPV3_KEY длиной не меньше 32 символов; "
            "в HA он должен совпадать на обоих узлах"
        )
    return root.encode("utf-8")


def _fernet():
    material = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None,
        info=b"switch-monitor/snmpv3/credential-encryption/v1",
    ).derive(_root_key())
    return Fernet(base64.urlsafe_b64encode(material))


def encrypt_secret(value):
    """Возвращает версионированный Fernet-token; пустое значение не шифруется."""
    if not value:
        return ""
    token = _fernet().encrypt(str(value).encode("utf-8")).decode("ascii")
    return _PREFIX + token


def decrypt_secret(value):
    """Расшифровывает только наш формат; plaintext в БД не принимается."""
    if not value:
        return ""
    if not str(value).startswith(_PREFIX):
        raise SnmpCredentialError("ключ SNMPv3 в БД имеет неподдерживаемый формат")
    try:
        raw = _fernet().decrypt(str(value)[len(_PREFIX):].encode("ascii"))
        return raw.decode("utf-8")
    except (InvalidToken, ValueError, UnicodeDecodeError) as exc:
        raise SnmpCredentialError(
            "не удалось расшифровать ключ SNMPv3: проверьте SNMPV3_KEY "
            "и его совпадение на узлах HA"
        ) from exc


def _get(row, key, default=""):
    if row is None:
        return default
    if isinstance(row, dict):
        return row.get(key, default)
    try:
        return row[key]
    except (IndexError, KeyError):
        return default


def normalize_v3_config(values, existing=None, allow_missing_keys=False):
    """Проверяет USM-параметры и шифрует новые ключи.

    Пустые key-поля сохраняют существующие зашифрованные значения. При снижении
    security level ненужные ключи удаляются, а не остаются неиспользуемыми в БД.
    """
    user = " ".join(str(values.get("snmp_v3_user", "") or "").split())
    level = str(values.get("snmp_v3_level", "noAuthNoPriv") or "noAuthNoPriv")
    auth_protocol = str(values.get("snmp_v3_auth_protocol", "SHA") or "SHA").upper()
    priv_protocol = str(values.get("snmp_v3_priv_protocol", "AES128") or "AES128").upper()
    context = str(values.get("snmp_v3_context", "") or "").strip()
    if not 1 <= len(user) <= 64 or _CONTROL_RE.search(user):
        raise SnmpCredentialError("укажите имя пользователя SNMPv3 длиной 1–64 символа")
    if level not in SECURITY_LEVELS:
        raise SnmpCredentialError("неподдерживаемый уровень безопасности SNMPv3")
    if auth_protocol not in AUTH_PROTOCOLS or priv_protocol not in PRIV_PROTOCOLS:
        raise SnmpCredentialError("неподдерживаемый алгоритм SNMPv3")
    if len(context) > 64 or _CONTROL_RE.search(context):
        raise SnmpCredentialError("SNMP context должен содержать не больше 64 символов")

    old_auth = _get(existing, "snmp_v3_auth_key", "") or ""
    old_priv = _get(existing, "snmp_v3_priv_key", "") or ""
    auth_raw = str(values.get("snmp_v3_auth_key", "") or "")
    priv_raw = str(values.get("snmp_v3_priv_key", "") or "")
    if len(auth_raw) > 256 or len(priv_raw) > 256:
        raise SnmpCredentialError("ключ SNMPv3 слишком длинный")

    if level == "noAuthNoPriv":
        auth_protocol = priv_protocol = "NONE"
        auth_key = priv_key = ""
    else:
        if auth_protocol == "NONE":
            raise SnmpCredentialError("выберите алгоритм аутентификации SNMPv3")
        auth_key = encrypt_secret(auth_raw) if auth_raw else old_auth
        if not auth_key and not allow_missing_keys:
            raise SnmpCredentialError("введите ключ аутентификации SNMPv3 (не короче 8 символов)")
        check_key = (auth_raw or decrypt_secret(auth_key)) if auth_key else ""
        if check_key and len(check_key.encode("utf-8")) < 8:
            raise SnmpCredentialError("ключ аутентификации SNMPv3 должен быть не короче 8 символов")
        if level == "authNoPriv":
            priv_protocol, priv_key = "NONE", ""
        else:
            if priv_protocol == "NONE":
                raise SnmpCredentialError("выберите алгоритм шифрования SNMPv3")
            priv_key = encrypt_secret(priv_raw) if priv_raw else old_priv
            if not priv_key and not allow_missing_keys:
                raise SnmpCredentialError("введите ключ шифрования SNMPv3 (не короче 8 символов)")
            check_key = (priv_raw or decrypt_secret(priv_key)) if priv_key else ""
            if check_key and len(check_key.encode("utf-8")) < 8:
                raise SnmpCredentialError("ключ шифрования SNMPv3 должен быть не короче 8 символов")
    return {
        "snmp_v3_user": user,
        "snmp_v3_level": level,
        "snmp_v3_auth_protocol": auth_protocol,
        "snmp_v3_auth_key": auth_key,
        "snmp_v3_priv_protocol": priv_protocol,
        "snmp_v3_priv_key": priv_key,
        "snmp_v3_context": context,
    }


def empty_v3_config():
    return {
        "snmp_v3_user": "", "snmp_v3_level": "noAuthNoPriv",
        "snmp_v3_auth_protocol": "SHA", "snmp_v3_auth_key": "",
        "snmp_v3_priv_protocol": "AES128", "snmp_v3_priv_key": "",
        "snmp_v3_context": "",
    }


def credentials_for_switch(sw):
    """Возвращает plaintext-ключи только в памяти непосредственно для опроса."""
    level = _get(sw, "snmp_v3_level", "noAuthNoPriv") or "noAuthNoPriv"
    auth_key = decrypt_secret(_get(sw, "snmp_v3_auth_key", "")) if level != "noAuthNoPriv" else ""
    priv_key = decrypt_secret(_get(sw, "snmp_v3_priv_key", "")) if level == "authPriv" else ""
    user = _get(sw, "snmp_v3_user", "")
    if not user:
        raise SnmpCredentialError("для устройства не задан пользователь SNMPv3")
    if level != "noAuthNoPriv" and len(auth_key.encode("utf-8")) < 8:
        raise SnmpCredentialError("не задан ключ аутентификации SNMPv3 — введите его в настройках устройства")
    if level == "authPriv" and len(priv_key.encode("utf-8")) < 8:
        raise SnmpCredentialError("не задан ключ шифрования SNMPv3 — введите его в настройках устройства")
    return {
        "user": user, "level": level,
        "auth_protocol": _get(sw, "snmp_v3_auth_protocol", "SHA") or "SHA",
        "auth_key": auth_key,
        "priv_protocol": _get(sw, "snmp_v3_priv_protocol", "AES128") or "AES128",
        "priv_key": priv_key,
        "context": _get(sw, "snmp_v3_context", "") or "",
    }


def safe_v3_view(sw):
    """Несекретные значения и признаки наличия ключей для HTML."""
    level = _get(sw, "snmp_v3_level", "noAuthNoPriv") or "noAuthNoPriv"
    return {
        "user": _get(sw, "snmp_v3_user", "") or "",
        "level": level,
        "auth_protocol": _get(sw, "snmp_v3_auth_protocol", "SHA") or "SHA",
        "priv_protocol": _get(sw, "snmp_v3_priv_protocol", "AES128") or "AES128",
        "context": _get(sw, "snmp_v3_context", "") or "",
        "has_auth_key": bool(_get(sw, "snmp_v3_auth_key", "")),
        "has_priv_key": bool(_get(sw, "snmp_v3_priv_key", "")),
    }
