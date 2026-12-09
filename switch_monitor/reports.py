"""Telegram-бот, ежедневный отчёт и обнаружение петель."""
from datetime import datetime
from datetime import timedelta
import re
import requests
import time
from .cluster import cluster_am_i_primary
from .config import TS_FMT
from .db import get_settings, now, q
from .network import LOOP_QUIET, NOT_UPLINK_SQL, _client_label, _switch_label, switch_title
from .notifications import build_proxies, notify, send_telegram
from .oui import oui_lookup
from .state import task_heartbeat
from .routes.clients import _norm_mac_query

def _tg_allowed_chats():
    """Список chat_id, которым разрешено слать команды боту."""
    s = get_settings()
    allowed = [c.strip() for c in (s.get("tg_bot_allowed") or "").split(",") if c.strip()]
    if not allowed and s.get("tg_chat"):
        allowed = [s["tg_chat"].strip()]
    return set(allowed)


def tg_command_status():
    """Текст для /status — краткая сводка."""
    rows = q("SELECT name, ip, status, last_latency_ms, check_type FROM switches WHERE enabled=1")
    up = sum(1 for r in rows if r["status"] == "up")
    down = [r for r in rows if r["status"] == "down"]
    paused = sum(1 for r in rows if r["status"] == "paused" or r["status"] == "unknown")
    out = [f"📊 Статус сети: ✅ {up} работают, 🔴 {len(down)} недоступны, ⏸ {paused} прочих (всего {len(rows)})"]
    if down:
        out.append("🔴 Недоступны:")
        for r in down[:15]:
            out.append(f"  • {switch_title(r['name'], r['ip'])}")
        if len(down) > 15:
            out.append(f"  …и ещё {len(down) - 15}")
    else:
        out.append("Всё в порядке 👍")
    return "\n".join(out)


def tg_command_down():
    """Текст для /down — список упавших."""
    rows = q("SELECT name, ip, status, last_error, last_change FROM switches "
             "WHERE enabled=1 AND status='down' ORDER BY last_change DESC")
    if not rows:
        return "✅ Сейчас все отслеживаемые свичи доступны."
    out = [f"🔴 Недоступны {len(rows)} свичей:"]
    for r in rows[:20]:
        line = f"  • {switch_title(r['name'], r['ip'])}"
        if r["last_change"]:
            try:
                mins = int((datetime.now() - datetime.strptime(r["last_change"], TS_FMT)).total_seconds() // 60)
                line += f" — {mins} мин."
            except (ValueError, TypeError):
                pass
        out.append(line)
    if len(rows) > 20:
        out.append(f"  …и ещё {len(rows) - 20}")
    return "\n".join(out)


def tg_command_find(query):
    """Текст для /find <mac|ip|name> — только АКТУАЛЬНОЕ местоположение.
    Показывает 1 запись на устройство (где оно сейчас), плюс краткую сводку истории."""
    if not query or not query.strip():
        return "Использование: /find MAC или /find IP или /find имя\nПример: /find 10.0.0.5"
    q_str = query.strip()
    mac_q = _norm_mac_query(q_str)
    # Шаг 1: находим уникальные MAC, соответствующие запросу
    if mac_q:
        macs = [r["mac"] for r in q(
            "SELECT DISTINCT p.mac FROM port_clients p LEFT JOIN switches s ON s.id = p.switch_id "
            "WHERE p.mac=? AND " + NOT_UPLINK_SQL, (mac_q,))]
    else:
        like = f"%{q_str.lower()}%"
        macs = [r["mac"] for r in q(
            "SELECT DISTINCT p.mac FROM port_clients p "
            "LEFT JOIN clients c ON c.mac = p.mac "
            "LEFT JOIN switches s ON s.id = p.switch_id "
            "WHERE (LOWER(c.ip) LIKE ? OR LOWER(c.name) LIKE ? OR LOWER(c.comment) LIKE ?) "
            "AND " + NOT_UPLINK_SQL + " LIMIT 5", (like, like, like))]
    if not macs:
        return f"Ничего не найдено по «{q_str}»."
    # Шаг 2: для каждого MAC берём только свежайшую запись
    out = [f"🔎 Поиск «{q_str}» — {len(macs)} устройств:"]
    for mac in macs[:5]:
        r = q("SELECT p.switch_id, p.if_index, p.mac, p.last_seen, p.first_seen, "
              "c.ip, c.name, c.comment, s.name AS sw_name, s.ip AS sw_ip "
              "FROM port_clients p "
              "LEFT JOIN clients c ON c.mac = p.mac "
              "LEFT JOIN switches s ON s.id = p.switch_id "
              "WHERE p.mac = ? AND " + NOT_UPLINK_SQL + " "
              "ORDER BY p.last_seen DESC LIMIT 1", (mac,), one=True)
        if not r:
            continue
        who = " ".join(x for x in (r["comment"] or r["name"] or "", r["ip"] or "", f"[{r['mac']}]") if x)
        vendor = oui_lookup(r["mac"])
        if vendor:
            who += f" ({vendor})"
        hist = q("SELECT COUNT(*) AS cnt, COUNT(DISTINCT switch_id) AS sw_cnt "
                 "FROM port_clients WHERE mac=?", (r["mac"],), one=True)
        hist_line = ""
        if hist and hist["cnt"] > 1:
            hist_line = f"\n    📊 ранее: {hist['cnt']} записей на {hist['sw_cnt']} свичах"
        out.append(f"  • {who}\n    📍 сейчас: {r['sw_name']} ({r['sw_ip']}), порт {r['if_index']}, {r['last_seen']}{hist_line}")
    return "\n".join(out)


def tg_handle_message(text, chat_id):
    """Маршрутизатор команд бота. Возвращает текст ответа или '' (не отвечаем)."""
    if not text or not text.startswith("/"):
        return ""
    cmd, _, arg = text.partition(" ")
    cmd = cmd.lower().split("@")[0]   # /status@mybot → /status
    allowed = _tg_allowed_chats()
    if allowed and str(chat_id) not in allowed:
        return ""   # чужой чат — молча игнорируем
    if cmd == "/status":
        return tg_command_status()
    if cmd == "/down":
        return tg_command_down()
    if cmd == "/find":
        return tg_command_find(arg)
    if cmd in ("/help", "/start"):
        return ("Команды Switch Monitor:\n"
                "  /status — краткая сводка по сети\n"
                "  /down — список упавших свичей\n"
                "  /find MAC — найти устройство по MAC/IP/имени\n"
                "  /help — эта подсказка")
    return ""


def tg_bot_loop():
    """Polling getUpdates и обработка команд."""
    time.sleep(20)
    last_offset = 0
    while True:
        task_heartbeat("telegram_bot")
        try:
            s = get_settings()
            if s.get("tg_bot_enabled") != "1" or not cluster_am_i_primary():
                # На standby не опрашиваем — primary забирает offset себе
                time.sleep(60)
                continue
            token = s["tg_token"].strip()
            if not token:
                time.sleep(60)
                continue
            r = requests.get(f"https://api.telegram.org/bot{token}/getUpdates",
                             params={"offset": last_offset, "timeout": 0},
                             proxies=build_proxies(s["tg_proxy"]), timeout=15)
            data = r.json()
            if not data.get("ok"):
                time.sleep(30)
                continue
            for u in data.get("result", []):
                last_offset = max(last_offset, u.get("update_id", 0) + 1)
                msg = u.get("message") or u.get("edited_message") or u.get("channel_post")
                if not msg:
                    continue
                chat = msg.get("chat") or {}
                text = (msg.get("text") or "").strip()
                if not text:
                    continue
                reply = tg_handle_message(text, chat.get("id"))
                if reply:
                    send_telegram(reply, s)
        except Exception as e:  # noqa: BLE001
            task_heartbeat("telegram_bot", str(e))
            print("tg_bot error:", e)
        try:
            time.sleep(max(2, int(get_settings().get("tg_bot_poll", "5") or 5)))
        except (ValueError, TypeError):
            time.sleep(5)


def daily_report_text():
    """Сводка за последние 24 часа для отправки в Telegram."""
    since = (datetime.now() - timedelta(hours=24)).strftime(TS_FMT)
    sections = []
    # 1. Упавшие свичи за сутки
    downs = q("SELECT text FROM events WHERE ts >= ? AND text LIKE '🔴 Свич недоступен:%' "
              "ORDER BY id", (since,))
    # Группируем по имени свича (могут быть повторы от флаппинга)
    seen = {}
    for r in downs:
        # Извлекаем имя из «🔴 Свич недоступен: NAME (IP)»
        m = re.match(r"🔴 Свич недоступен: (.+?)(?:\n|$)", r["text"])
        key = m.group(1) if m else r["text"][:60]
        seen[key] = seen.get(key, 0) + 1
    if seen:
        sections.append(f"🔻 Падали за сутки ({len(seen)} свичей):")
        for k, n in list(sorted(seen.items(), key=lambda kv: -kv[1]))[:15]:
            extra = f" ({n} раз)" if n > 1 else ""
            sections.append(f"  • {k}{extra}")
        if len(seen) > 15:
            sections.append(f"  …и ещё {len(seen) - 15}")
    # 2. Сейчас недоступны
    cur_down = q("SELECT name, ip FROM switches WHERE enabled=1 AND status='down' ORDER BY name")
    if cur_down:
        sections.append(f"\n🔴 Сейчас недоступны ({len(cur_down)}):")
        for r in cur_down[:10]:
            sections.append(f"  • {switch_title(r['name'], r['ip'])}")
    # 3. Нестабильные порты (по событиям «порт упал»)
    port_falls = q("SELECT text FROM events WHERE ts >= ? AND text LIKE '🔌 Порт% упал%' ORDER BY id", (since,))
    if port_falls:
        ports_seen = {}
        for r in port_falls:
            m = re.search(r"🔌 Порт (\S+).*на (.+?):", r["text"])
            if m:
                key = f"{m.group(2)} #{m.group(1)}"
                ports_seen[key] = ports_seen.get(key, 0) + 1
        unstable = [(k, n) for k, n in ports_seen.items() if n >= 2]
        if unstable:
            sections.append(f"\n🔌 Нестабильные порты ({len(unstable)}):")
            for k, n in sorted(unstable, key=lambda kv: -kv[1])[:10]:
                sections.append(f"  • {k} — упал {n} раз за сутки")
    # 4. Новые MAC
    new_macs = q("SELECT text FROM events WHERE ts >= ? AND text LIKE '🆕 Новый MAC%' ORDER BY id", (since,))
    if new_macs:
        sections.append(f"\n🆕 Новые устройства ({len(new_macs)}):")
        for r in new_macs[:10]:
            sections.append("  • " + r["text"].replace("🆕 Новый MAC на ", "").split("\n")[0])
        if len(new_macs) > 10:
            sections.append(f"  …и ещё {len(new_macs) - 10}")
    # 5. Переехавшие MAC
    moves = q("SELECT text FROM events WHERE ts >= ? AND text LIKE '🔀 Устройство переехало%' ORDER BY id", (since,))
    if moves:
        sections.append(f"\n🔀 Переезды ({len(moves)}):")
        for r in moves[:8]:
            sections.append("  • " + r["text"].replace("🔀 Устройство переехало: ", "").split("\n")[0])
    # 6. Подозрения на петли
    loops = q("SELECT text FROM events WHERE ts >= ? AND text LIKE '♻️%' ORDER BY id", (since,))
    if loops:
        sections.append(f"\n♻️ Подозрения на петли ({len(loops)}):")
        for r in loops[:5]:
            sections.append("  • " + r["text"].replace("♻️ Подозрение на петлю: ", "").split("\n")[0])
    # 7. Доступность за сутки по всем свичам
    sws = q("SELECT id, name, ip FROM switches WHERE enabled=1")
    ups_summary = []
    for sw in sws:
        rows = q("SELECT ok, COUNT(*) AS c FROM uptime_log WHERE switch_id=? AND ts >= ? "
                 "GROUP BY ok", (sw["id"], since))
        total = sum(r["c"] for r in rows)
        ok = sum(r["c"] for r in rows if r["ok"] == 1)
        if total > 0:
            pct = round(100 * ok / total, 1)
            ups_summary.append((sw["name"], pct, total))
    if ups_summary:
        low = [(n, p, t) for n, p, t in ups_summary if p < 99]
        if low:
            sections.append(f"\n📉 Доступность < 99% ({len(low)} свичей):")
            for n, p, t in sorted(low, key=lambda x: x[1])[:10]:
                sections.append(f"  • {n}: {p}% за {t} замеров")
    if not sections:
        sections.append("✅ За сутки ничего не падало, новых устройств и петель не обнаружено.")
    sections.insert(0, f"📅 Ежедневный отчёт за {now()}:")
    return "\n".join(sections)


_LAST_DAILY_SEND = {"date": None}


def daily_report_loop():
    """Раз в день в заданный час отправляет сводку в Telegram."""
    time.sleep(60)
    while True:
        task_heartbeat("daily_report")
        try:
            s = get_settings()
            if s.get("daily_report") == "1" and cluster_am_i_primary():
                try:
                    hour = max(0, min(23, int(s.get("daily_report_hour", "9") or 9)))
                except (ValueError, TypeError):
                    hour = 9
                today = datetime.now().strftime("%Y-%m-%d")
                if _LAST_DAILY_SEND["date"] != today and datetime.now().hour == hour:
                    text = daily_report_text()
                    send_telegram(text, s)
                    _LAST_DAILY_SEND["date"] = today
        except Exception as e:  # noqa: BLE001
            task_heartbeat("daily_report", str(e))
            print("daily_report error:", e)
        # Проверяем раз в 30 минут — час ровно ловим с задержкой не более 30 мин
        time.sleep(1800)


def detect_loops():
    """Ищет MAC, которые за последние loop_window_min минут переключались между >= 2 портами
    одного свича >= loop_jumps раз. Это почти всегда петля в сети."""
    s = get_settings()
    if s.get("loop_detect") != "1":
        return
    try:
        window_min = max(5, int(s.get("loop_window_min", "60") or 60))
        jumps = max(2, int(s.get("loop_jumps", "4") or 4))
        quiet_h = max(1, int(s.get("loop_quiet_h", "6") or 6))
    except (ValueError, TypeError):
        window_min, jumps, quiet_h = 60, 4, 6
    since = (datetime.now() - timedelta(minutes=window_min)).strftime(TS_FMT)
    quiet_cutoff = time.time() - quiet_h * 3600
    # Группируем mac_moves по (switch_id, mac): считаем число записей и уникальных портов
    rows = q("""
        SELECT switch_id, mac, COUNT(*) as cnt, COUNT(DISTINCT if_index) as ports,
               GROUP_CONCAT(DISTINCT if_index) as ifxs
        FROM mac_moves
        WHERE ts >= ?
        GROUP BY switch_id, mac
        HAVING ports >= 2 AND cnt >= ?
    """, (since, jumps))
    if not rows:
        return
    now_t = time.time()
    for r in rows:
        sid = r["switch_id"]
        if now_t < LOOP_QUIET.get(sid, 0):
            continue
        who = _client_label(r["mac"])
        sw_label = _switch_label(sid)
        ports_list = r["ifxs"] or ""
        notify(f"♻️ Подозрение на петлю: {who}\n"
               f"   {sw_label}: MAC мелькал на {r['ports']} портах ({ports_list[:60]}), "
               f"{r['cnt']} перемещений за {window_min} мин — проверьте STP/кабель")
        LOOP_QUIET[sid] = now_t + quiet_h * 3600
