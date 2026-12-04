"""Настоящий Chromium: адаптивная навигация, аналитика, эксплуатация, SNMPv3 и Syslog."""
from datetime import datetime, timedelta
import json
import os

import pytest
from playwright.sync_api import sync_playwright

from switch_monitor.analytics import record_port_link, record_port_sample
from switch_monitor.config import TS_FMT
from switch_monitor import syslog as syslog_service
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
        assert page.locator(".operation-check").count() == 7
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


@pytest.mark.parametrize("width", [390, 1280])
def test_syslog_journal_filters_and_settings_have_no_dead_controls(
        browser, live_server, switch_factory, width):
    sw = switch_factory(name="Browser Syslog", ip="192.0.2.120")
    known = syslog_service.parse_syslog(
        b"<11>Oct 11 22:14:15 browser-sw daemon[12]: needle <script>alert(1)</script>",
        sw["ip"])
    unknown = syslog_service.parse_syslog(
        b"<14>1 2026-12-04T10:00:00Z unknown-host app - - - Unknown message",
        "198.51.100.120", "tcp")
    syslog_service.store_messages([known, unknown])

    context = browser.new_context(viewport={"width": width, "height": 1000})
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    try:
        page.goto(f"{live_server}/login")
        page.get_by_label("Логин").fill("tester")
        page.get_by_label("Пароль", exact=True).fill("test-password")
        page.get_by_role("button", name="Войти").click()
        page.wait_for_load_state("networkidle")
        page.goto(f"{live_server}/syslog?period=all", wait_until="networkidle")
        assert page.locator(".syslog-table tbody tr").count() == 2
        assert page.locator(".syslog-details").count() == 2
        metrics = _viewport_metrics(page, width)
        assert metrics["scrollWidth"] == width, metrics["offenders"]
        if width == 390:
            assert page.locator(".syslog-table").evaluate(
                "element => getComputedStyle(element).display") == "block"
            assert page.locator(".syslog-filters").evaluate(
                "element => getComputedStyle(element).gridTemplateColumns.split(' ').length") == 1
        else:
            assert page.locator(".syslog-table").evaluate(
                "element => getComputedStyle(element).display") == "table"

        page.locator("#syslog-device").select_option(str(sw["id"]))
        page.get_by_role("button", name="Применить").click()
        page.wait_for_load_state("networkidle")
        assert page.locator(".syslog-table tbody tr").count() == 1
        assert "Browser Syslog" in page.locator(".syslog-source").inner_text()
        assert "needle <script>alert(1)</script>" in page.locator(".syslog-text").inner_text()
        assert errors == []

        page.goto(f"{live_server}/settings#panel-integrations", wait_until="networkidle")
        assert page.locator("#panel-integrations").is_visible()
        page.get_by_label("IP прослушивания").fill("127.0.0.1")
        page.locator("#syslog-port").fill("15140")
        page.locator("#syslog-protocol").select_option("both")
        page.get_by_label("Хранить сообщений, дней").fill("14")
        page.get_by_label("Максимум строк в журнале").fill("50000")
        page.get_by_label("Отправлять важные Syslog-сообщения в Telegram").check()
        page.locator("#syslog-notify-level").select_option("3")
        page.get_by_label("Уведомлять также о сообщениях без привязки к устройству").check()
        page.get_by_label("Не более уведомлений в минуту").fill("7")
        metrics = _viewport_metrics(page, width)
        assert metrics["scrollWidth"] == width, metrics["offenders"]
        page.get_by_role("button", name="Сохранить настройки").click()
        page.wait_for_load_state("networkidle")
        assert page.locator("#syslog-port").input_value() == "15140"
        assert page.locator("#syslog-protocol").input_value() == "both"
        assert page.get_by_label("Отправлять важные Syslog-сообщения в Telegram").is_checked()
        assert errors == []
    finally:
        context.close()


@pytest.mark.parametrize("width", [390, 1024, 1280, 1382, 1440])
def test_header_navigation_is_ordered_and_system_menu_is_keyboard_accessible(
        browser, live_server, width):
    context = browser.new_context(viewport={"width": width, "height": 900})
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    try:
        page.goto(f"{live_server}/login")
        page.get_by_label("Логин").fill("tester")
        page.get_by_label("Пароль", exact=True).fill("test-password")
        page.get_by_role("button", name="Войти").click()
        page.wait_for_load_state("networkidle")
        assert page.evaluate("document.documentElement.scrollWidth") == width

        system_menu = page.locator(".nav-menu")
        utility_links = page.locator("header nav > .nav-utility")
        if width == 390:
            assert system_menu.is_hidden()
            assert utility_links.count() == 5
            assert page.locator("header nav > a:not(.nav-utility)").count() == 6
            page.locator('header nav > a[aria-label="Syslog"]').click()
            page.wait_for_load_state("networkidle")
            assert page.url.endswith("/syslog")
            assert 'on' in (page.locator(
                'header nav > a[aria-label="Syslog"]').get_attribute("class") or "")
        else:
            assert system_menu.is_visible()
            assert page.locator("header nav > .nav-utility:visible").count() == 0
            assert page.locator("header nav > a:not(.nav-utility)").count() == 6
            assert page.locator(".nav-pop a").count() == 5
            layout = page.evaluate("""() => {
                const nav = document.querySelector('header nav');
                const items = [...document.querySelectorAll(
                    'header nav > a, header nav > details > summary'
                )].filter(item => item.getClientRects().length).map(item => {
                    const box = item.getBoundingClientRect();
                    return {left: box.left, right: box.right, top: box.top, bottom: box.bottom};
                });
                return {
                    clientWidth: nav.clientWidth,
                    scrollWidth: nav.scrollWidth,
                    overlaps: items.slice(1).filter((box, index) =>
                        box.left < items[index].right - 1).length,
                    navLeft: nav.getBoundingClientRect().left,
                    navRight: nav.getBoundingClientRect().right,
                    itemLeft: Math.min(...items.map(box => box.left)),
                    itemRight: Math.max(...items.map(box => box.right)),
                };
            }""")
            assert layout["scrollWidth"] <= layout["clientWidth"] + 1, layout
            assert layout["overlaps"] == 0, layout
            assert layout["itemLeft"] >= layout["navLeft"] - 1, layout
            assert layout["itemRight"] <= layout["navRight"] + 1, layout
            if width >= 1321:
                assert page.locator(".nav-menu > summary .nav-t").is_visible()

            summary = page.locator(".nav-menu > summary")
            summary.focus()
            page.keyboard.press("Enter")
            assert system_menu.get_attribute("open") is not None
            page.keyboard.press("Tab")
            assert page.locator(".nav-pop a").first.evaluate(
                "element => element === document.activeElement")
            page.keyboard.press("Escape")
            assert system_menu.get_attribute("open") is None
            assert summary.evaluate("element => element === document.activeElement")

            summary.click()
            page.locator('.nav-pop a[href$="/syslog"]').click()
            page.wait_for_load_state("networkidle")
            assert page.url.endswith("/syslog")
            assert "on" in (page.locator(".nav-menu > summary").get_attribute("class") or "")
            page.locator(".nav-menu > summary").click()
            page.locator("main").click()
            assert system_menu.get_attribute("open") is None
        assert errors == []
    finally:
        context.close()


@pytest.mark.parametrize("width", [390, 1280])
def test_topology_map_interactions_manual_confirmation_and_responsive_layout(
        browser, live_server, switch_factory, monkeypatch, width):
    from switch_monitor import topology_map
    from switch_monitor.db import q

    first = switch_factory(name="Browser Core", ip="192.0.2.61", status="up",
                           port_state=json.dumps({"24": {"state": "up", "descr": "Gi1/0/24"}}))
    second = switch_factory(name="Browser Access", ip="192.0.2.62", status="up")
    link_id = topology_map.add_manual_link(first["id"], 24, "", second["id"], 8, "", "seed")
    q("UPDATE topology_links SET source='mac',status='candidate',confirmed_by='',confirmed_at=NULL,"
      "confidence=75 WHERE id=?", (link_id,))
    ts = datetime.now().strftime(TS_FMT)
    q("INSERT INTO topology_neighbors(switch_id,if_index,local_port,source,remote_id,remote_name,"
      "remote_port,first_seen,last_seen) VALUES(?,?,?,?,?,?,?,?,?)",
      (second["id"], 8, "Gi1/0/8", "lldp", "unknown-chassis", "Unknown <script>neighbor",
       "Port 1", ts, ts))
    monkeypatch.setattr(topology_map, "snmp_walk_cols_for", lambda *args, **kwargs: ({}, False))

    context = browser.new_context(viewport={"width": width, "height": 950})
    page = context.new_page()
    errors, api_requests = [], []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on("request", lambda request: api_requests.append(request.url) if request.url.endswith("/api/topology") else None)
    try:
        page.goto(f"{live_server}/login")
        page.get_by_label("Логин").fill("tester")
        page.get_by_label("Пароль", exact=True).fill("test-password")
        page.get_by_role("button", name="Войти").click()
        page.wait_for_load_state("networkidle")
        page.goto(f"{live_server}/topology", wait_until="networkidle")
        assert page.locator(".topology-node").count() == 3
        assert page.locator(".topology-edge").count() == 2
        assert page.locator("#metricCandidates").inner_text() == "1"
        assert page.locator("#metricUnknown").inner_text() == "1"
        assert page.evaluate("document.documentElement.scrollWidth") == width
        assert page.locator("#topologyCanvas").bounding_box()["height"] >= 480

        # Выборочный набор сохраняется в браузере и управляет видимыми узлами.
        page.locator("#devicePanel > summary").click()
        page.locator("#deviceSearch").fill("Browser Core")
        page.locator("#devicesNone").click()
        page.locator(f'[data-device-check][value="{first["id"]}"]').check()
        page.locator("#devicesApply").click()
        assert page.locator(".topology-node").count() == 1
        assert page.locator(".topology-edge").count() == 0
        assert page.locator("#deviceSelectionSummary").inner_text() == "1 из 2"
        page.locator("#devicePanel > summary").click()
        page.locator("#devicesAll").click()
        page.locator("#devicesApply").click()
        assert page.locator(".topology-node").count() == 3

        page.locator("#fullscreenBtn").click()
        page.wait_for_function("document.fullscreenElement || document.querySelector('#topologyWorkspace').classList.contains('is-expanded')")
        assert page.locator("#fullscreenBtn").inner_text() == "Свернуть"
        page.locator("#fullscreenBtn").click()
        page.wait_for_function("!document.fullscreenElement && !document.querySelector('#topologyWorkspace').classList.contains('is-expanded')")

        page.locator(f'[data-node="s:{first["id"]}"]').click()
        assert "Browser Core" in page.locator("#topologyInspector").inner_text()
        page.locator(".topology-edge").first.focus()
        page.keyboard.press("Enter")
        assert "MAC-кандидат" in page.locator("#topologyInspector").inner_text()
        assert "Unknown <script>neighbor" in page.locator("#topologyNeighborsBody").inner_text()
        assert page.locator("#topologyNeighborsBody script").count() == 0

        page.locator('[data-filter="candidates"]').click()
        assert page.locator(".topology-edge").count() == 1
        page.locator('[data-filter="all"]').click()
        with page.expect_response(lambda response: f"/api/topology/links/{link_id}/confirm" in response.url):
            page.locator(f'#topologyLinksBody [data-link-action="confirm"][data-link-id="{link_id}"]').click()
        page.wait_for_function("document.querySelector('#metricCandidates').textContent === '0'")
        assert q("SELECT status,confirmed_by FROM topology_links WHERE id=?", (link_id,), one=True)[0] == "confirmed"

        page.locator("#manualLinkPanel > summary").click()
        page.locator("#aSwitch").select_option(str(first["id"]))
        page.locator("#aIf").fill("23")
        page.locator("#bSwitch").select_option(str(second["id"]))
        page.locator("#bIf").fill("0")
        page.locator("#bPort").fill("Ручной аплинк")
        with page.expect_response(lambda response: response.url.endswith("/api/topology/links") and response.request.method == "POST"):
            page.locator("#manualLinkForm button[type=submit]").click()
        page.wait_for_function("document.querySelectorAll('#topologyLinksBody tr').length === 2")
        assert q("SELECT COUNT(*) n FROM topology_links WHERE source='manual'", one=True)["n"] == 1

        with page.expect_response(lambda response: response.url.endswith("/api/topology/positions")):
            page.locator("#layoutBtn").click()
        page.wait_for_function("document.querySelector('#topologyToast').classList.contains('show')")
        assert q("SELECT COUNT(*) n FROM topology_positions", one=True)["n"] == 2

        with page.expect_response(lambda response: response.url.endswith("/api/topology/discover")):
            page.locator("#discoverBtn").click()
        page.wait_for_function("!document.querySelector('#discoverBtn').disabled")
        assert "Устройств: 2" in page.locator("#discoverySummary").inner_text()
        assert page.locator("#discoveryPanel").evaluate("element => element.classList.contains('failed')") is False
        assert page.evaluate("document.documentElement.scrollWidth") == width
        assert errors == []
        if width == 1280:
            # Начальные данные пришли в HTML; следующий запрос — настоящий цикл 15 секунд.
            page.wait_for_timeout(15800)
            assert len(api_requests) >= 1
    finally:
        context.close()


def test_topology_dense_grid_has_no_node_overlaps(browser, live_server, switch_factory):
    for index in range(40):
        switch_factory(name=f"Dense switch {index + 1:02d}",
                       ip=f"192.0.2.{index + 1}", status="up")
    context = browser.new_context(viewport={"width": 1440, "height": 1000})
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    try:
        page.goto(f"{live_server}/login")
        page.get_by_label("Логин").fill("tester")
        page.get_by_label("Пароль", exact=True).fill("test-password")
        page.get_by_role("button", name="Войти").click()
        page.wait_for_load_state("networkidle")
        page.goto(f"{live_server}/topology", wait_until="networkidle")
        assert page.locator(".topology-node").count() == 40
        overlaps = page.locator(".topology-node .node-box").evaluate_all("""rects => {
            const boxes = rects.map(rect => {
                const b = rect.getBoundingClientRect();
                return {left:b.left,right:b.right,top:b.top,bottom:b.bottom};
            });
            let count = 0;
            for (let i=0;i<boxes.length;i++) for (let j=i+1;j<boxes.length;j++) {
                if (Math.min(boxes[i].right,boxes[j].right)-Math.max(boxes[i].left,boxes[j].left)>1 &&
                    Math.min(boxes[i].bottom,boxes[j].bottom)-Math.max(boxes[i].top,boxes[j].top)>1) count++;
            }
            return count;
        }""")
        assert overlaps == 0
        assert page.evaluate("document.documentElement.scrollWidth") == 1440
        assert errors == []
    finally:
        context.close()
