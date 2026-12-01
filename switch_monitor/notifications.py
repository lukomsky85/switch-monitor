"""Telegram-уведомления, очередь и пакетная доставка."""
import re
import requests
from .config import STORM_N
from .db import get_settings, now, q, set_setting

def build_proxies(proxy):
    proxy = (proxy or "").strip()
    if not proxy:
        return None
    # socks5h — DNS-запросы тоже идут через прокси
    if proxy.startswith("socks5://"):
        proxy = "socks5h://" + proxy[len("socks5://"):]
    return {"http": proxy, "https": proxy}


TOKEN_RE = re.compile(r"/bot[^/\s'\"]+")


def redact(text):
    """Прячет токен бота в тексте ошибок (requests пишет полный URL с токеном)."""
    return TOKEN_RE.sub("/bot***", str(text))


def mask_token(t):
    t = (t or "").strip()
    return ("•" * 8 + t[-4:]) if t else ""


def mask_pass(t):
    return "•" * 8 if t else ""


def send_telegram(text, s=None):
    """Возвращает (ok, error)."""
    s = s or get_settings()
    token, chat = s["tg_token"].strip(), s["tg_chat"].strip()
    if not token or not chat:
        return False, "Не заданы токен бота или chat id"
    try:
        r = requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": chat, "text": text},
            proxies=build_proxies(s["tg_proxy"]),
            timeout=15,
        )
        if r.status_code == 200 and r.json().get("ok"):
            return True, ""
        return False, redact(f"HTTP {r.status_code}: {r.text[:200]}")
    except Exception as e:  # noqa: BLE001
        return False, _tg_error(e)


def _tg_error(e):
    if "SOCKS" in str(e):
        return ("для SOCKS-прокси нужна библиотека PySocks. Установите: "
                "pip install pysocks (Windows: py -m pip install pysocks), "
                "затем перезапустите программу")
    return redact(e)[:300]


def find_chats(s=None):
    """Чаты, из которых боту писали (getUpdates). Возвращает (список, ошибка)."""
    s = s or get_settings()
    token = s["tg_token"].strip()
    if not token:
        return [], "Не задан токен бота"
    try:
        r = requests.get(f"https://api.telegram.org/bot{token}/getUpdates",
                         proxies=build_proxies(s["tg_proxy"]), timeout=15)
        data = r.json()
    except Exception as e:  # noqa: BLE001
        return [], _tg_error(e)
    if not data.get("ok"):
        return [], f"HTTP {r.status_code}: {data.get('description', r.text[:200])}"
    chats = {}
    for u in data.get("result", []):
        for key in ("message", "edited_message", "channel_post", "edited_channel_post", "my_chat_member"):
            chat = (u.get(key) or {}).get("chat")
            if chat:
                title = (chat.get("title")
                         or " ".join(x for x in (chat.get("first_name"), chat.get("last_name")) if x)
                         or chat.get("username") or "без названия")
                chats[chat["id"]] = {"id": chat["id"], "title": title, "type": chat.get("type", "")}
    return list(chats.values()), ""


def enqueue(text):
    q("INSERT INTO outbox(ts, text) VALUES(?, ?)", (now(), text))
    q("DELETE FROM outbox WHERE id NOT IN (SELECT id FROM outbox ORDER BY id DESC LIMIT 200)")


def notify(text, send=True):
    """Пишем в журнал и (если send) в очередь на отправку — при недоступном Telegram повторим позже."""
    q("INSERT INTO events(ts, text) VALUES(?, ?)", (now(), text))
    if send:
        enqueue(text)


def emit(kind, text, pend, send=True):
    """kind: 'down' | 'up'. Если передан pend — события копятся, чтобы при массовом падении
    отправить одно сводное сообщение вместо десятков."""
    if pend is None:
        notify(text, send)
        return
    notify(text, send=False)                  # в журнал — сразу, по каждому свичу
    if send:
        pend[kind].append(text)


def flush_pending(pend):
    titles = {"down": "🔴 Массовое падение: недоступно {n} свичей одновременно\n"
                      "(вероятно, отказ аплинка, питания или проблема на самом мониторе)",
              "up": "✅ Восстановились {n} свичей"}
    for kind in ("down", "up"):
        items = pend[kind]
        if len(items) <= STORM_N:
            for t in items:
                enqueue(t)
            continue
        lines = [t.split("\n")[0] for t in items]
        body = "\n".join(lines[:15]) + (f"\n…и ещё {len(lines) - 15}" if len(lines) > 15 else "")
        enqueue(titles[kind].format(n=len(items)) + "\n" + body)


def flush_outbox():
    rows = q("SELECT * FROM outbox ORDER BY id")
    if not rows:
        return
    s = get_settings()
    if len(rows) > 5:
        # накопилось много (Telegram был недоступен) — шлём дайджестами, чтобы не упереться в лимиты API
        batches, cur, size = [], [], 0
        for r in rows:
            line = f"{r['text'].splitlines()[0]}  🕒 {r['ts']}"
            if cur and size + len(line) + 1 > 3500:
                batches.append(cur)
                cur, size = [], 0
            cur.append((r["id"], line))
            size += len(line) + 1
        if cur:
            batches.append(cur)
        header = f"📦 Накопленные уведомления ({len(rows)}):\n"
    else:
        batches = [[(r["id"], f"{r['text']}\n🕒 {r['ts']}")] for r in rows]
        header = ""
    for b in batches:
        ok, err = send_telegram(header + "\n".join(line for _i, line in b), s)
        if ok:
            for rid, _line in b:
                q("DELETE FROM outbox WHERE id=?", (rid,))
            set_setting("tg_last_error", "")
        else:
            set_setting("tg_last_error", f"{now()} — {err}")
            break  # Telegram недоступен — попробуем в следующем цикле
