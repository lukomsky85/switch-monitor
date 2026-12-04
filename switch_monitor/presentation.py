"""SVG-иконки и вспомогательные функции отображения."""
from markupsafe import Markup
from urllib.parse import quote
from .cluster import cluster_am_i_primary
from .config import CLUSTER_ENABLED
from .extensions import app
from .oui import oui_lookup

ICONS = {
    "switch": '<rect x="2" y="7" width="20" height="10" rx="2"/><path d="M6 11v2M10 11v2M14 11v2M18 11v2"/>',
    "scroll": '<path d="M8 21h12a2 2 0 002-2v-2H10v2a2 2 0 11-4 0V5a2 2 0 10-4 0v3h4"/><path d="M19 17V5a2 2 0 00-2-2H4M15 8h-5M15 12h-5"/>',
    "sliders": '<path d="M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6"/>',
    "check-circle": '<circle cx="12" cy="12" r="10"/><path d="M9 12l2 2 4-4"/>',
    "x-circle": '<circle cx="12" cy="12" r="10"/><path d="M15 9l-6 6M9 9l6 6"/>',
    "clock": '<circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/>',
    "pause-circle": '<circle cx="12" cy="12" r="10"/><path d="M10 15V9M14 15V9"/>',
    "activity": '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
    "topology": '<circle cx="12" cy="5" r="3"/><circle cx="5" cy="19" r="3"/><circle cx="19" cy="19" r="3"/><path d="M10.7 7.6L6.3 16.4M13.3 7.6l4.4 8.8M8 19h8"/>',
    "plug": '<path d="M12 22v-5M9 8V2M15 8V2M18 8v5a4 4 0 01-4 4h-4a4 4 0 01-4-4V8z"/>',
    "gauge": '<path d="M12 14l4-4"/><path d="M3.34 19a10 10 0 1117.32 0"/>',
    "refresh": '<path d="M21 12a9 9 0 11-3-6.7L21 8"/><path d="M21 3v5h-5"/>',
    "zap": '<polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>',
    "plus": '<path d="M12 5v14M5 12h14"/>',
    "search": '<circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3"/>',
    "send": '<path d="M22 2L11 13"/><path d="M22 2l-7 20-4-9-9-4 20-7z"/>',
    "download": '<path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4M7 10l5 5 5-5M12 15V3"/>',
    "upload": '<path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4M17 8l-5-5-5 5M12 3v12"/>',
    "alert-triangle": '<path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0zM12 9v4M12 17h.01"/>',
    "arrow-down": '<path d="M12 5v14M19 12l-7 7-7-7"/>',
    "bell": '<path d="M18 8a6 6 0 10-12 0c0 7-3 9-3 9h18s-3-2-3-9M13.73 21a2 2 0 01-3.46 0"/>',
    "repeat": '<path d="M17 1l4 4-4 4"/><path d="M3 11V9a4 4 0 014-4h14M7 23l-4-4 4-4"/><path d="M21 13v2a4 4 0 01-4 4H3"/>',
    "save": '<path d="M19 21H5a2 2 0 01-2-2V5a2 2 0 012-2h11l5 5v11a2 2 0 01-2 2z"/><path d="M17 21v-8H7v8M7 3v5h8"/>',
    "info": '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/>',
    "router": '<rect x="2" y="14" width="20" height="7" rx="2"/><path d="M6 18h.01M10 18h.01M15 10v4M17.84 7.17a4 4 0 00-5.66 0M20.66 4.34a8 8 0 00-11.31 0"/>',
    "list": '<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>',
    "edit": '<path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 013 3L7 19l-4 1 1-4z"/>',
    "copy": '<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1"/>',
    "trash": '<path d="M3 6h18"/><path d="M8 6V4h8v2"/><path d="M19 6l-1 14H6L5 6"/>',
}


_SVG = ('<svg class="ic{c}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
        'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{p}</svg>')


def icon(name, cls=""):
    return Markup(_SVG.format(c=(" " + cls) if cls else "", p=ICONS[name]))


_EVENT_KINDS = (("🔴", "x-circle", "bad"), ("✅", "check-circle", "ok"), ("🔄", "refresh", "warn"),
                ("🔌", "plug", "warn"), ("⚠", "alert-triangle", "warn"),
                ("🆕", "plus", "info"), ("🔀", "repeat", "info"), ("♻️", "repeat", "warn"),
                ("📈", "activity", "info"))


def event_view(text):
    """(иконка, цвет, текст без ведущего эмодзи) — для журнала; в Telegram эмодзи остаются."""
    for emo, ic, cls in _EVENT_KINDS:
        if text.startswith(emo):
            return ic, cls, text[len(emo):].lstrip("\ufe0f").strip()
    return "info", "muted", text


_FAV = ("<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'><defs><linearGradient id='g' x1='0' y1='0' "
        "x2='1' y2='1'><stop offset='0' stop-color='#3b82f6'/><stop offset='1' stop-color='#1d4ed8'/></linearGradient>"
        "</defs><rect width='32' height='32' rx='8' fill='url(#g)'/><g transform='translate(4 4)' fill='none' "
        "stroke='white' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'>"
        "<rect x='2' y='7' width='20' height='10' rx='2'/><path d='M6 11v2M10 11v2M14 11v2M18 11v2'/></g></svg>")

app.jinja_env.globals.update(
    icon=icon, event_view=event_view, oui_lookup=oui_lookup,
    cluster_enabled=CLUSTER_ENABLED,
    cluster_am_i_primary=cluster_am_i_primary,
    favicon="data:image/svg+xml," + quote(_FAV))
