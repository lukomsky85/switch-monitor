"""Настоящий Chromium: мобильная/desktop аналитика, tooltip и автообновление."""
from datetime import datetime, timedelta
import json
import os

import pytest
from playwright.sync_api import sync_playwright

from switch_monitor.analytics import record_port_link, record_port_sample
from switch_monitor.config import TS_FMT
from switch_monitor.users import create_user

pytestmark = pytest.mark.browser


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as p:
        options = {"headless": True, "args": ["--no-sandbox"]}
        if os.path.exists("/usr/bin/chromium"):
            options["executable_path"] = "/usr/bin/chromium"
        instance = p.chromium.launch(**options)
        try:
            yield instance
        finally:
            instance.close()


@pytest.fixture
def analytics_switch(switch_factory):
    sw = switch_factory(port_state=json.dumps({
        "3": {"descr": "GigabitEthernet1/0/3"},
        "8": {"descr": "GigabitEthernet1/0/8"},
    }))
    now = datetime.now().replace(microsecond=0)
    for hours in range(72, -1, -1):
        ts = (now - timedelta(hours=hours)).strftime(TS_FMT)
        for if_index, factor in ((3, 0.4), (8, 1.0)):
            record_port_sample(
                sw["id"], if_index, ts,
                10_000_000 * factor + hours * 1000,
                4_000_000 * factor + hours * 500,
                1 if if_index == 8 and hours % 17 == 0 else 0,
                4 if if_index == 8 and hours % 11 == 0 else 0,
                1_000_000_000,
            )
    record_port_link(sw["id"], 8, "GigabitEthernet1/0/8", "up", 1_000_000_000,
                     now.strftime(TS_FMT))
    return sw


def _viewport_metrics(page, width):
    return page.evaluate("""width => ({
        scrollWidth: document.documentElement.scrollWidth,
        offenders: [...document.querySelectorAll('body *')].map(element => {
            const rect = element.getBoundingClientRect();
            return {
                tag: element.tagName,
                id: element.id,
                class: typeof element.className === 'string' ? element.className : '',
                left: Math.round(rect.left),
                right: Math.round(rect.right),
                text: (element.textContent || '').trim().slice(0, 60),
            };
        }).filter(item => item.right > width + 1 || item.left < -1).slice(0, 20),
    })""", width)


def _open_analytics(browser, live_server, sw, width):
    context = browser.new_context(viewport={"width": width, "height": 1000})
    page = context.new_page()
    page.goto(f"{live_server}/login")
    page.get_by_label("Логин").fill("tester")
    page.get_by_label("Пароль", exact=True).fill("test-password")
    page.get_by_role("button", name="Войти").click()
    page.wait_for_load_state("networkidle")
    page.goto(
        f"{live_server}/analytics?switch_id={sw['id']}&if_index=8&period=30d",
        wait_until="networkidle",
    )
    page.wait_for_selector("#trafficChart svg path")
    return context, page


def test_mobile_charts_have_no_overlap_and_refresh_every_five_seconds(
        browser, live_server, analytics_switch):
    context, page = _open_analytics(browser, live_server, analytics_switch, 390)
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    try:
        assert page.evaluate("document.documentElement.scrollWidth") == 390
        assert page.locator(".chart-box svg").count() == 3
        assert page.locator("#trafficChart svg .chart-x-axis").count() == 3
        axis_labels = page.locator("#trafficChart svg .chart-x-axis").all_text_contents()
        assert len(set(axis_labels)) == 3
        assert all("." in text for text in axis_labels)
        overlaps = page.evaluate("""() => {
            const labels = [...document.querySelectorAll('#trafficChart svg .chart-x-axis')];
            const boxes = labels.map(x => x.getBoundingClientRect());
            return boxes.slice(1).filter((box, i) => box.left < boxes[i].right - 1).length;
        }""")
        assert overlaps == 0
        assert page.locator(".ranking-card tbody tr").first.evaluate(
            "element => getComputedStyle(element).display") == "grid"

        page.locator("#trafficChart svg").focus()
        page.keyboard.press("ArrowRight")
        page.wait_for_selector("#trafficChart .chart-tooltip.show")
        assert "Inbound" in page.locator("#trafficChart .chart-tooltip").inner_text()

        with page.expect_response(
                lambda response: "/api/analytics/port" in response.url, timeout=10_000):
            pass
        assert page.locator("#refreshState").inner_text().startswith("Обновлено")
        assert errors == []
    finally:
        context.close()


def test_desktop_analytics_uses_wide_chart_and_table_layout(
        browser, live_server, analytics_switch):
    context, page = _open_analytics(browser, live_server, analytics_switch, 1280)
    try:
        metrics = _viewport_metrics(page, 1280)
        assert metrics["scrollWidth"] == 1280, metrics["offenders"]
        assert page.locator("#trafficChart svg .chart-x-axis").count() == 5
        assert page.locator(".ranking-card tbody tr").first.evaluate(
            "element => getComputedStyle(element).display") == "table-row"
        assert page.locator(".an-chart-grid").evaluate(
            "element => getComputedStyle(element).gridTemplateColumns.split(' ').length") == 2
    finally:
        context.close()


def test_browser_login_logout_and_viewer_controls(browser, live_server):
    create_user("browser-viewer", "browser-viewer-password", "viewer")
    context = browser.new_context(viewport={"width": 390, "height": 900})
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    try:
        page.goto(f"{live_server}/", wait_until="networkidle")
        assert page.url.endswith("/login?next=/")
        page.get_by_label("Логин").fill("tester")
        page.get_by_label("Пароль", exact=True).fill("test-password")
        page.get_by_role("button", name="Войти").click()
        page.wait_for_load_state("networkidle")
        assert page.locator(".user-menu").count() == 1
        cookies = context.cookies(live_server)
        session = next(cookie for cookie in cookies if cookie["name"] == "sm_session")
        assert session["httpOnly"] is True
        assert session["sameSite"] == "Lax"

        page.locator(".user-menu > summary").click()
        page.get_by_role("button", name="Выйти").click()
        page.wait_for_load_state("networkidle")
        assert page.url.endswith("/login")

        page.get_by_label("Логин").fill("browser-viewer")
        page.get_by_label("Пароль", exact=True).fill("browser-viewer-password")
        page.get_by_role("button", name="Войти").click()
        page.wait_for_load_state("networkidle")
        assert page.get_by_role("link", name="Настройки").count() == 0
        assert page.locator("#checknow").count() == 0
        assert page.locator("#addbox").count() == 0
        assert page.evaluate("document.documentElement.scrollWidth") == 390
        assert errors == []
    finally:
        context.close()


def _open_operations(browser, live_server, width, errors):
    context = browser.new_context(viewport={"width": width, "height": 1000})
    page = context.new_page()
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.goto(f"{live_server}/login")
    page.get_by_label("Логин").fill("tester")
    page.get_by_label("Пароль", exact=True).fill("test-password")
    page.get_by_role("button", name="Войти").click()
    page.wait_for_load_state("networkidle")
    page.goto(f"{live_server}/operations", wait_until="networkidle")
    page.wait_for_selector('[data-check-id="database"]')
    return context, page


def test_mobile_operations_layout_and_manual_database_check(browser, live_server):
    errors = []
    context, page = _open_operations(browser, live_server, 390, errors)
    try:
        assert page.evaluate("document.documentElement.scrollWidth") == 390
        assert page.locator(".operations-summary").evaluate(
            "element => getComputedStyle(element).gridTemplateColumns.split(' ').length") == 1
        assert page.locator("#operations-auto").is_checked()
        assert "Фоновые задачи не запускались" in page.locator("#runtime-tasks").inner_text()

        with page.expect_response(
                lambda response: "/api/operations/database-check" in response.url,
                timeout=10_000):
            page.get_by_role("button", name="Проверить БД").click()
        page.wait_for_function(
            "() => document.querySelector('#database-check-result').textContent.includes("
            "'Целостность подтверждена')")
        assert "integrity_check: ok" in page.locator("#database-check-result").inner_text()
        assert errors == []
    finally:
        context.close()


def test_desktop_operations_cards_and_manual_refresh(browser, live_server):
    errors = []
    context, page = _open_operations(browser, live_server, 1280, errors)
    try:
        metrics = _viewport_metrics(page, 1280)
        assert metrics["scrollWidth"] == 1280, metrics["offenders"]
        assert page.locator(".operation-check").count() == 6
        assert page.locator(".operations-summary").evaluate(
            "element => getComputedStyle(element).gridTemplateColumns.split(' ').length") == 3
        with page.expect_response(
                lambda response: "/api/operations/status" in response.url,
                timeout=10_000):
            page.locator("#operations-refresh").click()
        assert page.locator("#operations-error").is_hidden()
        assert page.locator("#ha-content").inner_text().find("SINGLE") >= 0
        assert errors == []
    finally:
        context.close()


@pytest.mark.parametrize("width", [390, 1280])
def test_snmpv3_auth_priv_form_and_fast_diagnostic(
        browser, live_server, switch_factory, monkeypatch, width):
    from switch_monitor import network, snmp
    from switch_monitor.db import q

    sw = switch_factory(
        name="SNMPv3 browser", snmp_version=3, snmp_v3_user="monitor",
        snmp_v3_level="noAuthNoPriv", snmp_v3_auth_protocol="NONE",
        snmp_v3_priv_protocol="NONE")

    def fake_request(device, oids, **kwargs):
        oid = oids[0]
        return [(oid, 12345 if oid == snmp.OID_UPTIME else "Browser SNMPv3 switch")]

    monkeypatch.setattr(network, "snmp_request_for", fake_request)
    context = browser.new_context(viewport={"width": width, "height": 1100})
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    try:
        page.goto(f"{live_server}/login")
        page.get_by_label("Логин").fill("tester")
        page.get_by_label("Пароль", exact=True).fill("test-password")
        page.get_by_role("button", name="Войти").click()
        page.wait_for_load_state("networkidle")
        page.goto(f"{live_server}/edit/{sw['id']}", wait_until="networkidle")
        assert page.locator("#v3cfg").is_visible()
        assert page.locator("#v12").is_hidden()
        page.get_by_label("Уровень безопасности").select_option("authPriv")
        assert page.locator("#v3auth").is_visible()
        assert page.locator("#v3priv").is_visible()
        page.get_by_label("Алгоритм аутентификации").select_option("SHA256")
        page.get_by_label("Алгоритм шифрования").select_option("AES128")
        page.get_by_label("Ключ аутентификации").fill("browser-auth-password")
        page.get_by_label("Ключ шифрования").fill("browser-priv-password")
        metrics = _viewport_metrics(page, width)
        assert metrics["scrollWidth"] == width, metrics["offenders"]
        page.get_by_role("button", name="Сохранить").click()
        page.wait_for_load_state("networkidle")
        stored = q("SELECT * FROM switches WHERE id=?", (sw["id"],), one=True)
        assert stored["snmp_v3_level"] == "authPriv"
        assert stored["snmp_v3_auth_protocol"] == "SHA256"
        assert stored["snmp_v3_priv_protocol"] == "AES128"
        assert "browser-auth-password" not in stored["snmp_v3_auth_key"]
        assert "browser-priv-password" not in stored["snmp_v3_priv_key"]
        assert page.get_by_label("Ключ аутентификации").input_value() == ""
        assert page.get_by_label("Ключ шифрования").input_value() == ""

        page.get_by_role("button", name="Проверить SNMP-соединение").click()
        page.wait_for_function(
            "document.querySelector('#snmp-test-result').textContent.includes('SNMP-соединение установлено')")
        result = page.locator("#snmp-test-result").inner_text()
        assert "Browser SNMPv3 switch" in result
        body = page.locator("body").inner_text()
        html = page.content()
        assert "browser-auth-password" not in body and "browser-auth-password" not in html
        assert "browser-priv-password" not in body and "browser-priv-password" not in html
        assert stored["snmp_v3_auth_key"] not in html
        assert stored["snmp_v3_priv_key"] not in html
        assert errors == []
    finally:
        context.close()
