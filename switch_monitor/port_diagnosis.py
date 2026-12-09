"""Диагностика проблем порта: по счётчикам, нагрузке и контексту определяет вероятную причину.

Модуль не обращается ни к БД, ни к SNMP: всё нужное приходит в словаре контекста `c`, поэтому логику
легко проверять таблицей сценариев. Результат — не «список всего, что может быть», а вывод с доводами:
что именно показывают цифры, что они исключают и что проверить в первую очередь.

Ключи контекста (необязательные могут отсутствовать или быть None):
  dt                      секунд между замерами
  d_in_err, d_out_err     прирост ошибок
  d_in_disc, d_out_disc   прирост отброшенных кадров
  d_in_packets/d_out_packets  прирост пакетов (ucast+nucast) — для процента потерь
  in_load, out_load       загрузка направления, % от скорости порта
  speed, max_speed        текущая и максимальная известная скорость порта, бит/с
  steady, burst           характер потерь по последним интервалам (см. steadiness)
  recurrence              сколько таких эпизодов было на порту за 7 дней
  affected_ports, up_ports  сколько портов свича одновременно с проблемой / сколько всего поднято
  clients, clients_total  устройства на порту (готовые подписи) и их число
  neighbor                имя свича на другом конце порта (из топологии), если известен
  is_uplink               порт назначен аплинком/транком
  deep                    {"d_mcast","d_bcast","d_unknown","dt"} — дельты дополнительных счётчиков
  port_label              подпись порта, заданная оператором
"""
from statistics import median

# Пороги. Все значения подобраны так, чтобы фоновый шум не выглядел аварией, а реальные проблемы — выглядели.
BACKGROUND_PCT = 0.05     # доля отброшенных среди входящих, ниже которой потери считаем фоновыми, %
BACKGROUND_FPS = 5.0      # …и частота потерь, кадров/с
BACKGROUND_LOAD = 20.0    # …и загрузка порта, %
QUIET_FPS = 1.0           # почти пустой порт: при потерях реже 1 кадра/с процент шумит (16 из 6000 — это 0,26%), судит частота
LOW_LOAD = 25.0           # ниже — порт заведомо не перегружен
HIGH_LOAD = 70.0          # выше — перегрузка вполне объясняет потери
HEAVY_PCT = 1.0           # доля потерь, при которой «фон» уже исключён, %
HEAVY_FPS = 100.0
STORM_SHARE = 50.0        # доля broadcast+multicast среди входящих пакетов, %
STORM_PPS = 1000.0
UNKNOWN_SHARE = 0.8       # доля отброшенных, объяснимая ifInUnknownProtos
SYSTEMIC_MIN_PORTS = 3
SYSTEMIC_SHARE = 0.25

ICONS = {"info": "ℹ️", "warning": "⚠️", "critical": "🚨"}


def num(value, digits=1):
    return f"{value:.{digits}f}".replace(".", ",")


def discard_pct(discards, packets):
    """Доля отброшенных среди всех кадров, пришедших на интерфейс (принятые + отброшенные), %."""
    if not discards or discards <= 0 or packets is None:
        return None
    return discards * 100 / (packets + discards)


def mbit(bps):
    return f"{bps / 1_000_000:.0f}".replace(".", ",")


def steadiness(rates):
    """По скоростям потерь последних интервалов (кадров/с) возвращает (steady, burst).

    steady — потери в каждом интервале и разброс не более чем в 3 раза (ровный поток);
    burst  — потери не ровные, а максимум сильно выше обычного уровня (>= 5 медиан или медиана 0);
    (None, False) — интервалов меньше трёх, вывода не делаем."""
    values = [float(r) for r in rates if r is not None]
    if len(values) < 3:
        return None, False
    nonzero = [v for v in values if v > 0]
    steady = len(nonzero) == len(values) and max(nonzero) / min(nonzero) <= 3.0
    typical = median(values)
    burst = (not steady) and max(values) > 0 and (typical == 0 or max(values) >= 5 * typical)
    return steady, burst


def is_background(c):
    """Только входящие потери на ничтожном уровне при низкой загрузке и без ошибок — шум, а не авария.

    Два признака шума: (1) доля меньше 0,05% и меньше 5 кадров/с; (2) реже 1 кадра/с при доле до 1%: на почти
    пустом порту несколько кадров дают «большой» процент, и по нему судить нельзя."""
    if c.get("d_in_err") or c.get("d_out_err") or c.get("d_out_disc"):
        return False
    in_d = c.get("d_in_disc") or 0
    if in_d <= 0:
        return False
    pct = discard_pct(in_d, c.get("d_in_packets"))
    if pct is None:
        return False
    load = c.get("in_load")
    if load is not None and load >= BACKGROUND_LOAD:
        return False
    fps = in_d / max(c.get("dt") or 1, 1)
    if pct < BACKGROUND_PCT and fps < BACKGROUND_FPS:
        return True
    return fps < QUIET_FPS and pct < HEAVY_PCT


def _load_text(load):
    return "менее 1%" if load < 1 else f"{num(load, 0)}%"


def _speed_degraded(c):
    speed, top = c.get("speed") or 0, c.get("max_speed") or 0
    return speed > 0 and top > 0 and speed * 2 <= top


def _verdict(code, severity, title, confidence, evidence, checks, excluded=None):
    return {"code": code, "severity": severity, "title": title, "confidence": confidence,
            "evidence": [e for e in evidence if e], "checks": checks, "excluded": excluded or []}


def _link_hint(c):
    """Первая проверка для порта, который ведёт к другому свичу."""
    if c.get("neighbor"):
        return (f"Порт ведёт к «{c['neighbor']}»: сверьте allowed VLAN, native VLAN и скорость/duplex "
                f"на обоих концах")
    if c.get("is_uplink"):
        return "Порт назначен аплинком/транком: сверьте allowed VLAN и native VLAN на обоих концах"
    return None


def classify_discards(c):
    dt = max(c.get("dt") or 1, 1)
    in_d, out_d = c.get("d_in_disc") or 0, c.get("d_out_disc") or 0
    incoming = in_d >= out_d
    fps = (in_d + out_d) / dt
    in_pct = discard_pct(in_d, c.get("d_in_packets"))
    out_pct = discard_pct(out_d, c.get("d_out_packets"))
    pct = in_pct if incoming else out_pct
    load = c.get("in_load") if incoming else c.get("out_load")
    side = "входа" if incoming else "выхода"
    steady, burst = c.get("steady"), c.get("burst")
    deep = c.get("deep") or {}
    evidence, excluded = [], []

    if load is not None:
        evidence.append(f"загрузка {side} {_load_text(load)}")
    only = "только входящие" if incoming and not out_d else "только исходящие" if not incoming and not in_d else None
    if only:
        evidence.append(f"потери {only}")
    if pct is not None:
        evidence.append(f"доля потерь {num(pct, 2)}% ({num(fps)} кадров/с)")
    else:
        evidence.append(f"{num(fps)} кадров/с")
    if steady:
        evidence.append("потери идут ровным потоком")
    elif burst:
        evidence.append("потери приходят всплесками")
    if _speed_degraded(c):
        evidence.append(f"порт работает на {mbit(c['speed'])} Мбит/с, раньше было {mbit(c['max_speed'])}")
    if c.get("recurrence", 0) >= 2:
        evidence.append(f"повторяется: уже {c['recurrence']} эпизода за 7 дней")

    have_cast = bool(deep) and (deep.get("d_mcast") is not None or deep.get("d_bcast") is not None)
    mcast = (deep.get("d_mcast") or 0) + (deep.get("d_bcast") or 0) if have_cast else None
    in_pk = c.get("d_in_packets")
    share = (mcast * 100 / in_pk) if have_cast and in_pk and in_pk > 0 else None
    pps = (in_pk / max(deep.get("dt") or dt, 1)) if in_pk else None
    if share is not None:
        evidence.append(f"broadcast+multicast — {num(share, 0)}% входящих пакетов")

    affected, up_ports = c.get("affected_ports") or 0, c.get("up_ports") or 0
    link = _link_hint(c)

    # 1. Проблема не одного порта, а свича или его окружения.
    if affected >= SYSTEMIC_MIN_PORTS and up_ports and affected >= up_ports * SYSTEMIC_SHARE:
        return _verdict(
            "systemic", "critical",
            f"массовые потери: {affected} из {up_ports} портов свича одновременно", "средняя",
            [f"затронуто {affected} из {up_ports} портов"] + evidence,
            ["Петли и шторм: страница «Петли», broadcast-шторм, недавние изменения STP",
             "загрузка CPU и памяти свича, нагрузка на его аплинк",
             "не перезагружался ли вышестоящий свич, нет ли смены топологии"])

    # 2. Шторм broadcast/multicast.
    if incoming and share is not None and share >= STORM_SHARE and pps and pps >= STORM_PPS:
        return _verdict(
            "storm", "critical", "broadcast/multicast-шторм или петля", "высокая", evidence,
            ["Найдите источник на порту: страница «Петли», зациклённый патч-корд, неисправная сетевая карта",
             "Проверьте Storm Control и STP/BPDU guard на порту",
             "Отключите порт на минуту: если потери исчезли, источник за этим портом"])

    # 3. Неизвестный протокол: счётчик ifInUnknownProtos объясняет потери.
    unknown = deep.get("d_unknown") if deep else None
    if incoming and unknown and in_d and unknown >= in_d * UNKNOWN_SHARE:
        shown = [f"ifInUnknownProtos вырос на {unknown} — это {num(min(100, unknown * 100 / in_d), 0)}% потерь"]
        return _verdict(
            "unknown_proto", "warning",
            "неизвестный или неподдерживаемый протокол: чаще всего tagged-кадры чужой VLAN или нестандартный EtherType",
            "высокая", shown + evidence,
            [link or "VLAN: какие VLAN приходят на порт (allowed VLAN, native VLAN, PVID)",
             "Access-порт не должен получать tagged-кадры: проверьте сетевую карту, виртуальные машины, IP-телефон",
             "Служебные и вендорные протоколы без поддержки на свиче"],
            excluded=["перегрузку", "физические ошибки"] if (load is not None and load < HIGH_LOAD) else [])

    # 4. Исходящие потери.
    if not incoming:
        if _speed_degraded(c):
            return _verdict(
                "egress_slow_link", "warning",
                f"порт работает на пониженной скорости ({mbit(c['speed'])} Мбит/с вместо {mbit(c['max_speed'])}): "
                f"исходящая очередь переполняется", "высокая", evidence,
                ["Кабель и разъёмы: пара могла выйти из строя, поэтому согласовалась меньшая скорость",
                 "Согласование скорости/duplex на обоих концах (авто или жёстко на обоих)",
                 "Если скорость снижена намеренно, учтите её в QoS и нагрузке"])
        if load is not None and load >= HIGH_LOAD:
            return _verdict(
                "egress_congestion", "warning", "перегрузка исходящей очереди порта", "высокая", evidence,
                ["Узкое место: переведите порт на большую скорость или агрегируйте линки (LACP)",
                 "Найдите источник трафика на графике порта (страница «Аналитика»)",
                 "QoS: приоритезация и размер очередей"])
        if load is not None:
            return _verdict(
                "egress_microburst", "warning",
                "микровсплески или ограничение скорости на выходе (перегрузка исключена по средней загрузке)",
                "средняя" if load < LOW_LOAD else "низкая", evidence,
                ["Вход выше выхода по скорости: 10G → 1G или 1G → 100M склеивают всплески в потери",
                 "Shaper/rate limit и размер очереди на порту, pause-кадры от получателя",
                 "Медленный или «залипающий» получатель: сетевая карта, режим энергосбережения"],
                excluded=["постоянную перегрузку"])
        return _verdict(
            "egress_unknown", "warning", "переполнение исходящей очереди (загрузка порта неизвестна)", "низкая",
            evidence,
            ["Загрузка порта: счётчики октетов не дали достоверной дельты, смотрите график в «Аналитике»",
             "Скорость порта и согласование duplex",
             "QoS и ограничения скорости на порту"])

    # 5. Входящие потери.
    if load is not None and load >= HIGH_LOAD:
        return _verdict(
            "ingress_congestion", "warning", "перегрузка входа: свич не успевает принимать трафик", "высокая",
            evidence,
            ["Источник трафика на порту: график в «Аналитике», нетипичный поток, backup, широковещание",
             "Скорость порта и аплинка, QoS и размеры очередей",
             "Нагрузка на CPU свича, если трафик идёт через процессор"])
    heavy = (pct is not None and pct >= HEAVY_PCT) or fps >= HEAVY_FPS
    if heavy:
        if burst:
            title, why = "ограничение скорости или Storm Control (потери приходят всплесками)", "Storm Control"
        elif steady:
            title, why = "постоянная фильтрация входящих кадров: VLAN, ACL, port-security или 802.1X", "ACL"
        else:
            title, why = ("значительная доля входящих кадров отбрасывается при невысокой нагрузке: "
                          "фильтрация или ограничение (VLAN, ACL, Storm Control, rate limit)"), "ACL"
        checks = [link or "VLAN: какие VLAN приходят на порт (allowed VLAN, native VLAN, PVID)",
                  "Storm Control, rate limit и policer на порту",
                  "ACL, port-security, 802.1X и MAC-фильтры"]
        return _verdict("ingress_heavy", "warning", title, "средняя" if load is not None else "низкая",
                        evidence, checks, excluded=["перегрузку"] if load is not None else [])
    if is_background(c):
        excluded = (["перегрузку"] if load is not None else []) + ["физические ошибки"] + \
                   (["broadcast-шторм"] if share is not None and share < 10 else [])
        if (c.get("recurrence") or 0) >= 3:
            return _verdict(
                "background_recurring", "info",
                "регулярные фоновые отбрасывания входящих кадров: эпизоды повторяются, но объём ничтожен",
                "средняя", evidence,
                ["Скорее всего один и тот же источник: устройство с tagged-кадрами или служебным трафиком "
                 "(VLAN-драйвер, виртуальная машина, IP-телефон, BPDU)",
                 "Найти его: сопоставьте время эпизодов с работой устройства за портом или отключите его на время",
                 "Мешают уведомления: включите «Не уведомлять о фоновых discards» в настройках"],
                excluded=excluded)
        return _verdict(
            "background", "info",
            "фоновые отбрасывания входящих кадров (VLAN, STP и служебные кадры): скорее всего безвредно",
            "средняя", evidence,
            ["Если уровень не растёт, можно ничего не делать",
             "Хотите меньше таких сообщений: включите «Не уведомлять о фоновых discards» в настройках",
             link or "Если растёт, проверьте VLAN на порту: нет ли tagged-кадров чужой VLAN"],
            excluded=excluded)
    checks = [link or "VLAN: нет ли на порту tagged-кадров VLAN, которой нет в allowed list/PVID "
                      "(для access-порта клиент не должен слать теги)",
              "STP и BPDU guard: порт в blocking, чужой свич или петля рядом",
              "Port-security, 802.1X, ACL и Storm Control на этом порту"]
    return _verdict(
        "ingress_filtering", "warning", "фильтрация входящих кадров: VLAN, STP, ACL или port-security",
        "средняя" if load is not None and load < LOW_LOAD and pct is not None else "низкая", evidence, checks,
        excluded=(["перегрузку"] if load is not None and load < HIGH_LOAD else []))


def classify_errors(c):
    dt = max(c.get("dt") or 1, 1)
    in_e, out_e = c.get("d_in_err") or 0, c.get("d_out_err") or 0
    in_d, out_d = c.get("d_in_disc") or 0, c.get("d_out_disc") or 0
    pct = discard_pct(in_e, c.get("d_in_packets"))
    evidence = []
    if in_e and pct is not None:
        evidence.append(f"ошибки составляют {num(pct, 2)}% принятых кадров")
    if in_e and not out_e:
        evidence.append("ошибки только на приёме")
    elif out_e and not in_e:
        evidence.append("ошибки только на передаче")
    if c.get("in_load") is not None or c.get("out_load") is not None:
        evidence.append(f"загрузка порта до {num(max(c.get('in_load') or 0, c.get('out_load') or 0), 0)}%")
    if _speed_degraded(c):
        evidence.append(f"порт работает на {mbit(c['speed'])} Мбит/с, раньше было {mbit(c['max_speed'])}")
    if c.get("recurrence", 0) >= 2:
        evidence.append(f"повторяется: уже {c['recurrence']} эпизода за 7 дней")
    if in_d or out_d:
        evidence.append("отброшенные кадры вторичны: их порождают испорченные кадры")
    if _speed_degraded(c):
        return _verdict(
            "link_degraded", "warning",
            "порт согласовался на пониженной скорости и даёт ошибки: типичный признак повреждённого кабеля",
            "высокая", evidence,
            ["Замените патч-корд и проверьте разъёмы, розетку, кроссовую панель",
             "Проверьте длину линии и качество категории кабеля",
             "Для оптики: SFP/DOM, уровень сигнала, чистота коннекторов"])
    if out_e and not in_e:
        return _verdict(
            "tx_errors", "warning", "ошибки передачи: чаще всего несовпадение duplex (коллизии) или неисправный порт/SFP",
            "средняя", evidence,
            ["Согласование скорости/duplex на обоих концах: оба в авто или оба жёстко одинаково",
             "Проверьте порт и SFP, переключите линк на другой порт",
             "Кабель и разъёмы"])
    if in_e and not out_e:
        return _verdict(
            "rx_errors", "warning", "ошибки приёма (CRC/FCS): кабель, разъёмы, SFP или помехи; возможен duplex mismatch",
            "средняя", evidence,
            ["Замените патч-корд и проверьте разъёмы и розетку",
             "Согласование скорости/duplex на обоих концах",
             "Источники помех рядом с трассой; для оптики — SFP и уровень сигнала"])
    return _verdict(
        "link_errors", "warning", "ошибки в обе стороны: физическая проблема линка", "средняя", evidence,
        ["Кабель, разъёмы и розетки по всей трассе",
         "Порты и SFP с обеих сторон: переключите на соседний порт",
         "Согласование скорости/duplex на обоих концах"])


def _context_lines(c):
    lines = []
    if c.get("clients"):
        more = max(0, (c.get("clients_total") or len(c["clients"])) - len(c["clients"]))
        lines.append("👥 На порту: " + "; ".join(c["clients"]) + (f" и ещё {more}" if more else ""))
    elif c.get("neighbor"):
        lines.append(f"🔗 Порт ведёт к свичу «{c['neighbor']}»")
    elif c.get("is_uplink"):
        lines.append("🔗 Порт назначен аплинком/транком")
    return lines


def build_alert(kind, descr, ifx, label, c, cycles=1):
    """Полный текст уведомления. kind: 'errors' | 'discards' | 'mixed'."""
    dt = max(c.get("dt") or 1, 1)
    elapsed = int(dt)
    d_in_err, d_out_err = c.get("d_in_err") or 0, c.get("d_out_err") or 0
    d_in_disc, d_out_disc = c.get("d_in_disc") or 0, c.get("d_out_disc") or 0
    errors, discards = d_in_err + d_out_err, d_in_disc + d_out_disc
    pl = f" «{c['port_label']}»" if c.get("port_label") else ""
    load = max(x for x in (c.get("in_load"), c.get("out_load"), 0) if x is not None)
    context = []
    if load >= 0.5:
        context.append(f"Загрузка порта до {num(load, 0)}%.")
    if cycles > 1:
        context.append(f"Число проблемных циклов подряд: {cycles}.")
    suffix = (" " + " ".join(context)) if context else ""
    if kind == "errors":
        diag = classify_errors(c)
        head = (f"{ICONS[diag['severity']]} Ошибки приёма/передачи на порту {descr} (#{ifx}){pl} свича {label}: "
                f"+{errors} за {elapsed} с (in=+{d_in_err}, out=+{d_out_err}; "
                f"{num(errors / dt)} ошибок/с).{suffix}")
    elif kind == "discards":
        diag = classify_discards(c)
        if d_in_disc and not d_out_disc:
            direction, counters = "входящие", f"in=+{d_in_disc}"
        elif d_out_disc and not d_in_disc:
            direction, counters = "исходящие", f"out=+{d_out_disc}"
        else:
            direction, counters = "входящие и исходящие", f"in=+{d_in_disc}, out=+{d_out_disc}"
        rates = [f"{num(discards / dt)} кадров/с"]
        in_pct, out_pct = discard_pct(d_in_disc, c.get("d_in_packets")), discard_pct(d_out_disc, c.get("d_out_packets"))
        if in_pct is not None:
            rates.append(f"in {num(in_pct, 2)}%")
        if out_pct is not None:
            rates.append(f"out {num(out_pct, 2)}%")
        head = (f"{ICONS[diag['severity']]} Коммутатор отбрасывает {direction} кадры на порту {descr} (#{ifx}){pl} "
                f"свича {label}: +{discards} за {elapsed} с ({counters}; {', '.join(rates)}).{suffix} "
                f"Отдельная тревога по ошибкам приёма/передачи не подтверждена.")
    else:
        diag = classify_errors(c)
        head = (f"{ICONS[diag['severity']]} Ошибки и отброшенные кадры на порту {descr} (#{ifx}){pl} свича {label}: "
                f"ошибки +{errors}, отброшено +{discards} за {elapsed} с "
                f"(in_err=+{d_in_err}, out_err=+{d_out_err}, in_disc=+{d_in_disc}, out_disc=+{d_out_disc}; "
                f"{num(errors / dt)} ошибок/с, {num(discards / dt)} отброшено/с).{suffix}")
    lines = [head, f"🔎 Вероятная причина: {diag['title']} (уверенность: {diag['confidence']})."]
    if diag["evidence"]:
        lines.append("Почему так: " + "; ".join(diag["evidence"]) + ".")
    if diag["excluded"]:
        lines.append("Не похоже на: " + ", ".join(diag["excluded"]) + ".")
    lines.append("Проверьте: " + " ".join(f"{i}) {text}." for i, text in enumerate(diag["checks"], 1)))
    lines.extend(_context_lines(c))
    return "\n".join(lines)
