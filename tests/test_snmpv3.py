"""SNMPv3 USM, encrypted credentials, адаптер PySNMP и отсутствие утечек."""
import json

import pytest
from pyasn1.type import univ
from pysnmp.hlapi.v3arch import asyncio as hlapi
from pysnmp.proto import rfc1902

from switch_monitor import monitoring, network, snmp, snmp_v3, snmpv3
from switch_monitor.db import q
from switch_monitor.routes.main import import_config


TEST_AUTH = "auth-test-password"
TEST_PRIV = "priv-test-password"


def _form(level="authPriv", user="monitor", auth_protocol="SHA256",
          priv_protocol="AES128", auth_key=TEST_AUTH, priv_key=TEST_PRIV):
    return {
        "snmp_v3_user": user, "snmp_v3_level": level,
        "snmp_v3_auth_protocol": auth_protocol,
        "snmp_v3_priv_protocol": priv_protocol,
        "snmp_v3_auth_key": auth_key, "snmp_v3_priv_key": priv_key,
        "snmp_v3_context": "",
    }


def test_credentials_are_encrypted_and_wrong_key_fails_safely(monkeypatch):
    monkeypatch.setenv("SNMPV3_KEY", "first-test-root-key-0123456789abcdef")
    encrypted = snmpv3.encrypt_secret(TEST_AUTH)
    assert encrypted.startswith("smv1.")
    assert TEST_AUTH not in encrypted
    assert snmpv3.decrypt_secret(encrypted) == TEST_AUTH
    monkeypatch.setenv("SNMPV3_KEY", "second-test-root-key-0123456789abcde")
    with pytest.raises(snmpv3.SnmpCredentialError) as error:
        snmpv3.decrypt_secret(encrypted)
    assert TEST_AUTH not in str(error.value)
    assert "SNMPV3_KEY" in str(error.value)


@pytest.mark.parametrize("level,auth_saved,priv_saved", [
    ("noAuthNoPriv", False, False),
    ("authNoPriv", True, False),
    ("authPriv", True, True),
])
def test_security_levels_encrypt_only_required_keys(level, auth_saved, priv_saved):
    config = snmpv3.normalize_v3_config(_form(level=level))
    assert bool(config["snmp_v3_auth_key"]) is auth_saved
    assert bool(config["snmp_v3_priv_key"]) is priv_saved
    if level == "noAuthNoPriv":
        assert config["snmp_v3_auth_protocol"] == "NONE"
        assert config["snmp_v3_priv_protocol"] == "NONE"
    credentials = snmpv3.credentials_for_switch(config)
    assert credentials["level"] == level
    assert (credentials["auth_key"] == TEST_AUTH) is auth_saved
    assert (credentials["priv_key"] == TEST_PRIV) is priv_saved


def test_blank_keys_preserve_existing_and_lower_level_erases_unused():
    original = snmpv3.normalize_v3_config(_form())
    preserved = snmpv3.normalize_v3_config(_form(auth_key="", priv_key=""), original)
    assert preserved["snmp_v3_auth_key"] == original["snmp_v3_auth_key"]
    assert preserved["snmp_v3_priv_key"] == original["snmp_v3_priv_key"]
    auth_only = snmpv3.normalize_v3_config(
        _form(level="authNoPriv", auth_key="", priv_key=""), preserved)
    assert auth_only["snmp_v3_auth_key"] == original["snmp_v3_auth_key"]
    assert auth_only["snmp_v3_priv_key"] == ""
    clear = snmpv3.normalize_v3_config(
        _form(level="noAuthNoPriv", auth_key="", priv_key=""), auth_only)
    assert clear["snmp_v3_auth_key"] == clear["snmp_v3_priv_key"] == ""


@pytest.mark.parametrize("changes,message", [
    ({"snmp_v3_user": ""}, "имя пользователя"),
    ({"snmp_v3_level": "authNoPriv", "snmp_v3_auth_key": ""}, "ключ аутентификации"),
    ({"snmp_v3_auth_key": "short"}, "не короче 8"),
    ({"snmp_v3_priv_key": "short"}, "не короче 8"),
    ({"snmp_v3_level": "authNoPriv", "snmp_v3_auth_protocol": "NONE"}, "алгоритм аутентификации"),
    ({"snmp_v3_priv_protocol": "NONE"}, "алгоритм шифрования"),
])
def test_invalid_usm_configuration_is_rejected(changes, message):
    values = _form()
    values.update(changes)
    with pytest.raises(snmpv3.SnmpCredentialError, match=message):
        snmpv3.normalize_v3_config(values)


@pytest.mark.parametrize("level", ["noAuthNoPriv", "authNoPriv", "authPriv"])
def test_real_pysnmp_usm_objects_support_all_security_levels(level):
    credentials = {
        "user": "monitor", "level": level,
        "auth_protocol": "SHA512", "auth_key": TEST_AUTH,
        "priv_protocol": "AES256", "priv_key": TEST_PRIV,
    }
    user = snmp_v3._auth_data(credentials, hlapi)
    assert user.userName == "monitor"


def test_v3_get_next_bulk_use_async_transport_and_convert_values(monkeypatch):
    calls = []

    async def transport_create(address, **kwargs):
        return {"address": address, **kwargs}

    async def command(engine, auth_data, target, context, *objects, **kwargs):
        calls.append((auth_data, target, context, objects, kwargs))
        oid = [snmp.OID_UPTIME, "1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.1.0"][len(calls) - 1]
        if kwargs:
            value = rfc1902.Counter64(123456)
        elif oid == snmp.OID_UPTIME:
            value = rfc1902.TimeTicks(4567)
        else:
            value = univ.OctetString("Test SNMPv3 switch")
        return None, 0, 0, ((univ.ObjectIdentifier(oid), value),)

    monkeypatch.setattr(hlapi.UdpTransportTarget, "create", transport_create)
    monkeypatch.setattr(hlapi, "get_cmd", command)
    monkeypatch.setattr(hlapi, "next_cmd", command)
    monkeypatch.setattr(hlapi, "bulk_cmd", command)
    credentials = snmpv3.credentials_for_switch(snmpv3.normalize_v3_config(_form()))
    result = snmp_v3.request("192.0.2.10", 161, [snmp.OID_UPTIME], credentials)
    assert result == [(snmp.OID_UPTIME, 4567)]
    result = snmp_v3.request(
        "192.0.2.10", 161, ["1.3.6.1.2.1.1.1.0"], credentials, pdu=0xA1)
    assert result[0][1] == "Test SNMPv3 switch"
    result = snmp_v3.request(
        "192.0.2.10", 1161, ["1.3.6.1.2.1.1.1.0"], credentials,
        pdu=0xA5, bulk=7, timeout=3.5, retries=0)
    assert result[0][1] == 123456
    assert calls[-1][1]["address"] == ("192.0.2.10", 1161)
    assert calls[-1][1]["timeout"] == 3.5
    assert calls[-1][1]["retries"] == 0
    assert calls[-1][-1] == {"nonRepeaters": 0, "maxRepetitions": 7}


def test_v3_errors_are_actionable_and_mask_keys():
    credentials = {"auth_key": TEST_AUTH, "priv_key": TEST_PRIV}
    message = snmp_v3._error_message(
        Exception(f"wrongDigest while processing {TEST_AUTH} and {TEST_PRIV}"), credentials)
    assert "проверьте ключ и алгоритм" in message
    assert TEST_AUTH not in message and TEST_PRIV not in message
    assert "[скрыто]" in message


def test_legacy_ber_versions_unchanged_and_v3_walk_uses_bulk(monkeypatch):
    assert snmp._build(10, "public", [snmp.OID_UPTIME], version=0) == snmp._build(
        10, "public", [snmp.OID_UPTIME], version=0)
    assert b"\x02\x01\x00" in snmp._build(10, "public", [snmp.OID_UPTIME], version=0)
    assert b"\x02\x01\x01" in snmp._build(10, "public", [snmp.OID_UPTIME], version=1)
    calls = []

    def fake_request(host, community, oids, port, version, **kwargs):
        calls.append((version, kwargs))
        if len(calls) == 1:
            return [("1.3.6.1.2.1.2.2.1.2.8", "Gi1/0/8")]
        return [("1.3.6.1.2.1.2.1.0", 24)]

    monkeypatch.setattr(snmp, "snmp_request", fake_request)
    credentials = {"user": "monitor", "level": "noAuthNoPriv"}
    rows, partial = snmp.snmp_walk_cols(
        "192.0.2.10", "", ["1.3.6.1.2.1.2.2.1.2"], version=3, v3=credentials)
    assert rows == {"8": ["Gi1/0/8"]} and partial is False
    assert all(call[0] == 3 and call[1]["pdu"] == 0xA5 for call in calls)
    assert all(call[1]["v3"] is credentials for call in calls)


@pytest.mark.parametrize("version", [1, 3])
def test_monitoring_uses_hc_counters_for_v2c_and_v3(switch_factory, monkeypatch, version):
    from switch_monitor.db import set_setting
    set_setting("port_counters", "1")
    sw = switch_factory(snmp_version=version, watch_ports="8", name="Named switch")
    requests = []

    def fake_request(device, oids, **kwargs):
        requests.append(oids)
        if oids == [snmp.OID_UPTIME]:
            return [(snmp.OID_UPTIME, 1234)]
        if oids == [snmp.UBNT_OID_SYSDESCR]:
            return [(snmp.UBNT_OID_SYSDESCR, "Generic test switch")]
        values = []
        for oid in oids:
            if oid.startswith(snmp.OID_IFSTATUS):
                value = 1
            elif oid.startswith(snmp.OID_IFDESCR):
                value = "Port 8"
            elif oid.startswith(snmp.OID_IFHCINOCT):
                value = 5_000_000_000
            elif oid.startswith(snmp.OID_IFHCOUTOCT):
                value = 6_000_000_000
            elif oid.startswith(snmp.OID_IFHIGHSPEED):
                value = 1000
            else:
                value = 10
            values.append((oid, value))
        return values

    monkeypatch.setattr(monitoring, "snmp_request_for", fake_request)
    ok, extra = monitoring.check_snmp(sw)
    assert ok and extra["counters"][8]["in_oct"] == 5_000_000_000
    assert extra["counters"][8]["out_oct"] == 6_000_000_000
    assert extra["counters"][8]["speed"] == 1_000_000_000
    assert extra["counters"][8]["in_oct_bits"] == 64
    assert extra["counters"][8]["out_oct_bits"] == 64
    assert any(any(oid.startswith(snmp.OID_IFHCINOCT) for oid in batch) for batch in requests)


def test_fast_v3_diagnostic_returns_safe_connection_details(switch_factory, monkeypatch):
    stored = snmpv3.normalize_v3_config(_form())
    sw = switch_factory(snmp_version=3, **stored)
    monkeypatch.setattr(network, "snmp_request_for", lambda device, oids, **kwargs: [
        (oids[0], "Test SNMPv3 switch" if oids[0] != snmp.OID_UPTIME else 1234)])
    probes = network.snmp_diag(sw, connection_only=True)
    raw = json.dumps(probes, ensure_ascii=False)
    assert "authPriv" in raw and "SHA256" in raw and "AES128" in raw
    assert "SNMPv3 switch" in raw
    assert TEST_AUTH not in raw and TEST_PRIV not in raw
    assert stored["snmp_v3_auth_key"] not in raw


def test_edit_encrypts_preserves_and_never_renders_snmpv3_keys(
        client, auth_headers, switch_factory):
    sw = switch_factory(snmp_version=1, snmp_community="public")
    response = client.post(f"/edit/{sw['id']}", headers=auth_headers, data={
        "name": sw["name"], "ip": sw["ip"], "check_type": "snmp", "port": "161",
        "enabled": "1", "snmp_version": "3", **_form(),
    })
    assert response.status_code == 302
    stored = q("SELECT * FROM switches WHERE id=?", (sw["id"],), one=True)
    assert stored["snmp_version"] == 3 and stored["snmp_community"] is None
    assert TEST_AUTH not in stored["snmp_v3_auth_key"]
    assert TEST_PRIV not in stored["snmp_v3_priv_key"]
    old_auth, old_priv = stored["snmp_v3_auth_key"], stored["snmp_v3_priv_key"]

    page = client.get(f"/edit/{sw['id']}", headers=auth_headers)
    html = page.get_data(as_text=True)
    assert page.headers["Cache-Control"] == "no-store"
    assert "сохранён — пусто = не менять" in html
    for secret in (TEST_AUTH, TEST_PRIV, old_auth, old_priv):
        assert secret not in html
    response = client.post(f"/edit/{sw['id']}", headers=auth_headers, data={
        "name": sw["name"], "ip": sw["ip"], "check_type": "snmp", "port": "161",
        "enabled": "1", "snmp_version": "3", **_form(auth_key="", priv_key=""),
    })
    assert response.status_code == 302
    unchanged = q("SELECT * FROM switches WHERE id=?", (sw["id"],), one=True)
    assert unchanged["snmp_v3_auth_key"] == old_auth
    assert unchanged["snmp_v3_priv_key"] == old_priv

    switches = client.get("/api/switches", headers=auth_headers).get_data(as_text=True)
    exported = client.get("/config/export", headers=auth_headers)
    export_text = exported.get_data(as_text=True)
    for secret in (TEST_AUTH, TEST_PRIV, old_auth, old_priv):
        assert secret not in switches and secret not in export_text
    exported_row = exported.get_json()["switches"][0]
    assert exported_row["snmp_v3_level"] == "authPriv"
    assert "snmp_v3_auth_key" not in exported_row
    assert "snmp_v3_priv_key" not in exported_row


def test_import_authpriv_has_no_keys_and_diagnostic_reports_configuration(switch_factory):
    data = {"app": "switch-monitor", "switches": [{
        "name": "Imported v3", "ip": "192.0.2.33", "check_type": "snmp",
        "snmp_version": 3, "snmp_v3_user": "imported", "snmp_v3_level": "authPriv",
        "snmp_v3_auth_protocol": "SHA", "snmp_v3_priv_protocol": "AES128",
        "snmp_v3_auth_key": "must-not-be-imported", "snmp_v3_priv_key": "must-not-be-imported",
    }]}
    assert import_config(data, "merge", False) == (1, 0, 0, False)
    sw = q("SELECT * FROM switches WHERE ip='192.0.2.33'", one=True)
    assert sw["snmp_v3_auth_key"] == sw["snmp_v3_priv_key"] == ""
    with pytest.raises(snmp.SnmpError, match="не задан ключ аутентификации"):
        snmp.snmp_request_for(sw, [snmp.OID_UPTIME])


def test_fdb_and_ubiquiti_use_device_adapter_for_v3(switch_factory, monkeypatch):
    sw = switch_factory(snmp_version=3)
    calls = []

    def fake_walk(device, bases, **kwargs):
        calls.append((device, bases, kwargs))
        if bases == [snmp.OID_BPORT_IF]:
            return {"8": [8]}, False
        if bases and bases[0] == snmp.OID_QFDB_PORT:
            return {"1.0.17.34.3.69.103": [8, 3]}, False
        if len(bases) == 10:
            return {"1": [1, 5180, "Lab", -50, 95, 20, -95, 400, 400, "00:11:22:33:44:55"]}, False
        return {}, False

    monkeypatch.setattr(network, "snmp_walk_cols_for", fake_walk)
    fdb = network.get_fdb(sw, force=True)
    assert fdb["ports"] == {8: [("00:11:22:03:45:67", 1)]}
    assert fdb["total"] == 1
    wireless = network.read_ubnt_wireless(sw)
    assert wireless["type"] == "airmax"
    assert wireless["radios"][0]["essid"] == "Lab"
    assert wireless["radios"][0]["rssi_dbm"] == -50
    assert calls and all(device["id"] == sw["id"] for device, _bases, _kwargs in calls)
