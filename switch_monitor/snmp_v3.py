"""SNMPv3 USM через высокоуровневый asyncio API PySNMP."""
import asyncio

from pyasn1.type import univ


class SnmpV3Error(Exception):
    """Безопасная ошибка SNMPv3 для общего SNMP-слоя."""


def _safe_text(value, credentials):
    text = " ".join(str(value or "").split())
    for key in ("auth_key", "priv_key"):
        secret = credentials.get(key) or ""
        if secret:
            text = text.replace(secret, "[скрыто]")
    return text[:220]


def _error_message(error, credentials):
    raw = _safe_text(error, credentials)
    lowered = raw.lower()
    hints = (
        (("requesttimedout", "timeout"), "нет ответа SNMPv3 — проверьте адрес, UDP-порт и доступ с этого сервера"),
        (("unknownusername",), "пользователь SNMPv3 не найден на устройстве"),
        (("wrongdigest", "authenticationerror"), "ошибка аутентификации SNMPv3 — проверьте ключ и алгоритм"),
        (("decryptionerror",), "ошибка шифрования SNMPv3 — проверьте priv key и алгоритм"),
        (("unsupportedsecuritylevel",), "устройство не принимает выбранный security level SNMPv3"),
        (("authorizationerror", "unknowncontextname"), "SNMPv3-доступ запрещён — проверьте права пользователя и context"),
        (("notintimewindow",), "не удалось синхронизировать время SNMPv3 engine; повторите проверку"),
    )
    for needles, message in hints:
        if any(needle in lowered for needle in needles):
            return message + (f" ({raw})" if raw else "")
    return "ошибка SNMPv3" + (f": {raw}" if raw else "")


def _auth_data(credentials, api):
    level = credentials.get("level", "noAuthNoPriv")
    auth_names = {
        "MD5": "usmHMACMD5AuthProtocol", "SHA": "usmHMACSHAAuthProtocol",
        "SHA224": "usmHMAC128SHA224AuthProtocol",
        "SHA256": "usmHMAC192SHA256AuthProtocol",
        "SHA384": "usmHMAC256SHA384AuthProtocol",
        "SHA512": "usmHMAC384SHA512AuthProtocol",
    }
    priv_names = {
        "DES": "usmDESPrivProtocol", "3DES": "usm3DESEDEPrivProtocol",
        "AES128": "usmAesCfb128Protocol", "AES192": "usmAesCfb192Protocol",
        "AES256": "usmAesCfb256Protocol",
        "AES192BLMT": "usmAesBlumenthalCfb192Protocol",
        "AES256BLMT": "usmAesBlumenthalCfb256Protocol",
    }
    try:
        auth_protocol = api.usmNoAuthProtocol
        priv_protocol = api.usmNoPrivProtocol
        if level != "noAuthNoPriv":
            auth_protocol = getattr(api, auth_names[credentials.get("auth_protocol", "SHA")])
        if level == "authPriv":
            priv_protocol = getattr(api, priv_names[credentials.get("priv_protocol", "AES128")])
    except (KeyError, AttributeError) as exc:
        raise SnmpV3Error("выбранный алгоритм SNMPv3 не поддерживается установленным PySNMP") from exc
    return api.UsmUserData(
        credentials["user"],
        authKey=(credentials.get("auth_key") or None) if level != "noAuthNoPriv" else None,
        privKey=(credentials.get("priv_key") or None) if level == "authPriv" else None,
        authProtocol=auth_protocol,
        privProtocol=priv_protocol,
    )


def _convert_varbinds(varbinds):
    from .snmp import SnmpStr, decode_text

    result = []
    for name, value in varbinds:
        oid = name.prettyPrint()
        class_name = value.__class__.__name__
        if class_name in ("NoSuchObject", "NoSuchInstance", "EndOfMibView", "Null"):
            converted = None
        elif class_name == "IpAddress":
            converted = value.prettyPrint()
        elif isinstance(value, univ.OctetString):
            raw = value.asOctets()
            converted = SnmpStr(decode_text(raw))
            converted.raw = raw
        elif isinstance(value, univ.ObjectIdentifier):
            converted = value.prettyPrint()
        elif isinstance(value, univ.Integer):
            converted = int(value)
        else:
            try:
                converted = int(value)
            except (TypeError, ValueError, OverflowError):
                converted = value.prettyPrint()
        result.append((oid, converted))
    return result


async def _request_async(host, port, oids, credentials, pdu, timeout, retries, bulk):
    from pysnmp.hlapi.v3arch import asyncio as api

    engine = api.SnmpEngine()
    try:
        target = await api.UdpTransportTarget.create(
            (host, int(port)), timeout=float(timeout), retries=int(retries)
        )
        context = api.ContextData(contextName=(credentials.get("context") or "").encode("utf-8"))
        objects = [api.ObjectType(api.ObjectIdentity(oid)) for oid in oids]
        command = {0xA0: api.get_cmd, 0xA1: api.next_cmd, 0xA5: api.bulk_cmd}.get(pdu)
        if command is None:
            raise SnmpV3Error("неподдерживаемый тип SNMPv3-запроса")
        kwargs = {"nonRepeaters": 0, "maxRepetitions": max(1, int(bulk or 10))} if pdu == 0xA5 else {}
        error_indication, error_status, error_index, varbinds = await command(
            engine, _auth_data(credentials, api), target, context, *objects, **kwargs
        )
        if error_indication:
            raise SnmpV3Error(_error_message(error_indication, credentials))
        if error_status:
            status = error_status.prettyPrint() if hasattr(error_status, "prettyPrint") else str(error_status)
            raise SnmpV3Error(f"агент SNMPv3 вернул ошибку {_safe_text(status, credentials)}, индекс {int(error_index or 0)}")
        return _convert_varbinds(varbinds)
    except SnmpV3Error:
        raise
    except Exception as exc:  # PySNMP/pyasn1 ошибки не должны раскрывать ключи
        raise SnmpV3Error(_error_message(exc, credentials)) from exc
    finally:
        engine.close_dispatcher()


def request(host, port, oids, credentials, pdu=0xA0, timeout=2.0, retries=1, bulk=0):
    """Синхронная граница для Flask/Gunicorn и существующего BER API."""
    try:
        return asyncio.run(_request_async(
            host, port, oids, credentials, pdu, timeout, retries, bulk
        ))
    except SnmpV3Error:
        raise
    except RuntimeError as exc:
        raise SnmpV3Error("не удалось запустить SNMPv3 asyncio transport") from exc
