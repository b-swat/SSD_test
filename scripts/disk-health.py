#!/usr/bin/env python3
"""
disk-health.py — еженедельная проверка всех дисков (Linux, macOS).

Что делает:
  1. Находит все диски (SATA, NVMe, USB через мост) и снимает SMART через smartctl.
  2. Сравнивает с прошлой проверкой этого же диска (по серийному номеру) и
     показывает, что изменилось к худшему.
  3. Просматривает системный журнал с прошлого запуска на ошибки дисков:
     ввод-вывод, сбросы и таймауты SATA/USB/NVMe, ошибки файловых систем.
  4. Linux: счётчики ошибок файловых систем ext4.

Запуск:
  sudo python3 disk-health.py              # обычная еженедельная проверка
  sudo python3 disk-health.py --long       # плюс запустить длинную самопроверку на всех дисках
  sudo python3 disk-health.py --days 30    # журнал за 30 дней (а не с прошлого запуска)
  python3 disk-health.py                   # без root: только журнал, без SMART

Результаты: папка logs/ рядом со скриптом (история по каждому диску, отчёты, выборка из журнала).
Формат истории общий со скриптом disk-health.ps1 для Windows.

Код выхода: 0 — норма, 1 — есть предупреждения, 2 — есть тревожные изменения, 3 — ошибка.
Нужно: Python 3.6+, smartmontools 7+ (Linux: apt install smartmontools; macOS: brew install smartmontools).
"""

import argparse
import csv
import datetime as dt
import glob
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
OS_NAME = {"Linux": "Linux", "Darwin": "macOS"}.get(platform.system(), platform.system())
HOST = socket.gethostname().split(".")[0]

CSV_COLS = [
    "date", "host", "os", "device", "model", "serial", "protocol", "health",
    "temp_c", "power_on_h", "power_cycles", "unsafe_shutdowns", "wear_pct", "spare_pct",
    "written_gib", "read_gib", "realloc", "pending", "uncorrectable", "reported_uncorrect",
    "crc_errors", "media_errors", "error_log", "critical_warning", "selftest",
]

LABELS = [
    ("health", "Общая оценка SMART"),
    ("temp_c", "Температура, °C"),
    ("power_on_h", "Часы работы"),
    ("power_cycles", "Включения"),
    ("unsafe_shutdowns", "Аварийные отключения питания"),
    ("wear_pct", "Износ, %"),
    ("spare_pct", "Резерв (NVMe), %"),
    ("written_gib", "Записано, ГиБ"),
    ("read_gib", "Прочитано, ГиБ"),
    ("realloc", "Переназначенные секторы"),
    ("pending", "Ожидающие секторы"),
    ("uncorrectable", "Неисправимые секторы"),
    ("reported_uncorrect", "Неисправимые ошибки чтения"),
    ("crc_errors", "Ошибки CRC на линии"),
    ("media_errors", "Ошибки носителя (NVMe)"),
    ("error_log", "Записей в журнале ошибок диска"),
    ("critical_warning", "Критическое предупреждение (NVMe)"),
    ("selftest", "Последняя самопроверка"),
]

# Атрибуты ATA, рост сырого значения которых — тревога
CRITICAL_ATTR = re.compile(
    r"Realloc|Pending|Uncorrect|Program_Fail|Erase_Fail|Runtime_Bad|Used_Rsvd|End-to-End|Reported_Uncorrect",
    re.I)
# Нормализованное значение этих атрибутов меняется само по себе — не сравниваем
NOISY_ATTR_IDS = {"1", "7", "9", "12", "190", "194", "195", "241", "242", "245", "246"}

# ---------- журнал: шаблоны ошибок ----------
LOG_PATTERNS = {
    "Linux": [
        ("Ошибка ввода-вывода",
         r"I/O error|blk_update_request|critical medium error|Medium Error|Unrecovered read error|\bUNC\b"),
        ("SATA: сброс / ошибка линии",
         r"ata\d+(\.\d+)?: .*(exception Emask|hard resetting|SError|failed command|limiting SATA link|link is slow|COMRESET failed)"),
        ("USB-накопитель: сброс / таймаут",
         r"uas_eh|uas.*(abort|reset|timed out)|usb-storage.*reset|Device offlined|rejecting I/O to offline device"),
        ("NVMe: сброс / таймаут / ошибка",
         r"nvme\d*.*(timeout|reset|controller is down|aborting|I/O \d+ QID|failed|error)"),
        ("SCSI: ошибка команды",
         r"sd \d+:\d+:\d+:\d+: .*(FAILED Result|Sense Key|Add\. Sense|tag#\d+ CDB)"),
        ("Файловая система",
         r"EXT4-fs (error|warning)|EXT4-fs.*(corrupt|remount.*read-only)|BTRFS (error|warning|critical)|"
         r"XFS .*(error|corrupt|shutdown)|FAT-fs .*error|ntfs3?.*(error|corrupt)|Buffer I/O error|"
         r"exfat.*error|Remounting filesystem read-only"),
    ],
    "macOS": [
        ("Ошибка ввода-вывода",
         r"I/O error|\berror 5\b|EIO\b|disk\d+s?\d*.*(error|fail)"),
        ("USB-накопитель: сброс / таймаут",
         r"IOUSBMassStorage|USBMassStorage|will be reset|terminateDevice|AppleUSBIORequest::complete.*timeout|"
         r"UASDriver|failed to create device"),
        ("NVMe: ошибка / таймаут",
         r"(AppleNVMe|IONVMe|NVMe).*(error|timeout|fail|reset)"),
        ("APFS / файловая система",
         r"apfs.*(error|fail|corrupt|invalid)|nx_.*(error|fail)|hfs.*(error|corrupt)|exfat.*error|msdosfs.*error"),
        ("TRIM / UNMAP",
         r"(trim|unmap).*fail"),
    ],
}
MAC_PREDICATE = ('process == "kernel" AND (eventMessage CONTAINS[c] "error" OR eventMessage CONTAINS[c] "fail" '
                 'OR eventMessage CONTAINS[c] "timeout" OR eventMessage CONTAINS[c] "reset" '
                 'OR eventMessage CONTAINS[c] "terminat" OR eventMessage CONTAINS[c] "corrupt" '
                 'OR eventMessage CONTAINS[c] "invalid" OR eventMessage CONTAINS[c] "MassStorage")')

# ---------- вывод ----------
TTY = sys.stdout.isatty()
def c(code, s):
    return "\033[%sm%s\033[0m" % (code, s) if TTY else s
RED = lambda s: c("31", s)
YEL = lambda s: c("33", s)
GRN = lambda s: c("32", s)
BLD = lambda s: c("1", s)
DIM = lambda s: c("2", s)


def run(cmd, timeout=180):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           universal_newlines=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 255, "", str(e)


def find_smartctl():
    for p in [shutil.which("smartctl"), "/usr/sbin/smartctl", "/usr/local/sbin/smartctl",
              "/opt/homebrew/sbin/smartctl", "/opt/homebrew/bin/smartctl", "/usr/local/bin/smartctl"]:
        if p and os.path.exists(p):
            return p
    return None


def smartctl_json(smartctl, args):
    rc, out, _ = run([smartctl, "-j"] + args)
    try:
        return rc, json.loads(out)
    except ValueError:
        return rc, None


# ---------- SMART ----------
def scan_devices(smartctl):
    _, data = smartctl_json(smartctl, ["--scan-open"])
    devs = []
    for d in (data or {}).get("devices", []):
        devs.append((d.get("name"), d.get("type") or "auto"))
    if OS_NAME == "Linux":  # на случай, если --scan-open пропустил USB-диск
        known = {n for n, _ in devs}
        for n in sorted(glob.glob("/dev/sd?")):
            if n not in known:
                devs.append((n, "sat"))
    return devs


def read_device(smartctl, name, dtype):
    tried = []
    for t in [dtype, "sat", "auto"]:
        if t in tried:
            continue
        tried.append(t)
        rc, data = smartctl_json(smartctl, ["-x", "-d", t, name])
        if data is None or rc & 0b11:
            continue
        proto = data.get("device", {}).get("protocol", "")
        has_smart = "ata_smart_attributes" in data or "nvme_smart_health_information_log" in data
        if proto == "SCSI" and not has_smart and t != "sat":
            continue  # USB-мост: попробовать через SAT
        return t, data
    return None, None


def devstat(d, name):
    for page in d.get("ata_device_statistics", {}).get("pages", []):
        for e in page.get("table", []):
            if e.get("name") == name:
                return e.get("value")
    return None


def ata_attrs(d):
    out = {}
    for a in d.get("ata_smart_attributes", {}).get("table", []):
        out[str(a.get("id"))] = {
            "name": a.get("name", ""),
            "value": a.get("value"),
            "raw": (a.get("raw") or {}).get("value"),
            "when_failed": a.get("when_failed", "") or "",
        }
    return out


def raw(attrs, aid):
    a = attrs.get(str(aid))
    return a["raw"] if a else None


def gib(nbytes):
    return None if nbytes is None else int(round(nbytes / 2 ** 30))


def units_to_bytes(attr):
    """Перевести 241/242 в байты по имени атрибута; None, если единица неизвестна."""
    if not attr or attr["raw"] is None:
        return None
    n = attr["name"]
    if "32MiB" in n:
        return attr["raw"] * 32 * 2 ** 20
    if "GiB" in n or "_GB" in n:
        return attr["raw"] * 2 ** 30
    if "LBA" in n:
        return attr["raw"] * 512
    return None


def extract(d):
    m = {k: None for k in CSV_COLS}
    dev = d.get("device", {})
    m["model"] = d.get("model_name") or d.get("scsi_model_name") or d.get("model_family") or "?"
    m["serial"] = d.get("serial_number") or ""
    m["protocol"] = dev.get("protocol", "")
    if "smart_status" in d:
        m["health"] = "PASSED" if d["smart_status"].get("passed") else "FAILED"
    m["temp_c"] = d.get("temperature", {}).get("current")
    m["power_on_h"] = d.get("power_on_time", {}).get("hours")
    m["power_cycles"] = d.get("power_cycle_count")
    attrs = {}

    nv = d.get("nvme_smart_health_information_log")
    if nv:
        m["temp_c"] = nv.get("temperature", m["temp_c"])
        m["power_on_h"] = nv.get("power_on_hours", m["power_on_h"])
        m["power_cycles"] = nv.get("power_cycles", m["power_cycles"])
        m["unsafe_shutdowns"] = nv.get("unsafe_shutdowns")
        m["wear_pct"] = nv.get("percentage_used")
        m["spare_pct"] = nv.get("available_spare")
        if nv.get("data_units_written") is not None:
            m["written_gib"] = gib(nv["data_units_written"] * 512000)
        if nv.get("data_units_read") is not None:
            m["read_gib"] = gib(nv["data_units_read"] * 512000)
        m["media_errors"] = nv.get("media_errors")
        m["error_log"] = nv.get("num_err_log_entries")
        m["critical_warning"] = nv.get("critical_warning")
        st = d.get("nvme_self_test_log", {})
        if st.get("current_self_test_operation", {}).get("value"):
            m["selftest"] = "идёт (%s%%)" % st.get("current_self_test_completion_percent", "?")
        elif st.get("table"):
            m["selftest"] = st["table"][0].get("self_test_result", {}).get("string", "")
        else:
            m["selftest"] = "нет"
        m["_spare_thresh"] = nv.get("available_spare_threshold")
    elif "ata_smart_attributes" in d:
        attrs = ata_attrs(d)
        for aid in (174, 192, 235):  # Unexpect_Power_Loss / Power-Off_Retract / POR_Recovery
            if raw(attrs, aid) is not None:
                m["unsafe_shutdowns"] = raw(attrs, aid)
                break
        m["wear_pct"] = devstat(d, "Percentage Used Endurance Indicator")
        if m["wear_pct"] is None:
            for aid in ("177", "233", "231", "202"):
                a = attrs.get(aid)
                if a and re.search(r"Wear|Life|Media_Wearout", a["name"], re.I) and a["value"] is not None:
                    m["wear_pct"] = max(0, 100 - a["value"])
                    break
        w = devstat(d, "Logical Sectors Written")
        r = devstat(d, "Logical Sectors Read")
        m["written_gib"] = gib(w * 512) if w is not None else gib(units_to_bytes(attrs.get("241")))
        m["read_gib"] = gib(r * 512) if r is not None else gib(units_to_bytes(attrs.get("242")))
        m["realloc"] = raw(attrs, 5)
        m["pending"] = raw(attrs, 197)
        m["uncorrectable"] = raw(attrs, 198)
        m["reported_uncorrect"] = raw(attrs, 187)
        m["crc_errors"] = raw(attrs, 199)
        el = d.get("ata_smart_error_log", {})
        m["error_log"] = (el.get("extended") or el.get("summary") or {}).get("count")
        stl = d.get("ata_smart_self_test_log", {})
        tab = (stl.get("extended") or stl.get("standard") or {}).get("table") or []
        cur = d.get("ata_smart_data", {}).get("self_test", {}).get("status", {})
        if cur.get("remaining_percent"):
            m["selftest"] = "идёт (осталось %s%%)" % cur["remaining_percent"]
        elif tab:
            m["selftest"] = "%s: %s" % (tab[0].get("type", {}).get("string", ""),
                                        tab[0].get("status", {}).get("string", ""))
        else:
            m["selftest"] = "нет"
    return m, attrs


def selftest_failed(s):
    s = (s or "").lower()
    return bool(s) and not any(x in s for x in ("without error", "нет", "идёт", "aborted", "interrupted"))


def compare(m, attrs, prev):
    """Вернуть (alerts, warns, infos)."""
    alerts, warns, infos = [], [], []
    pm = prev.get("metrics", {}) if prev else {}
    pa = prev.get("attrs", {}) if prev else {}

    def grew(k):
        return prev and m.get(k) is not None and pm.get(k) is not None and m[k] > pm[k]

    # Счётчики «Logical Sectors Written/Read» у некоторых прошивок 32-битные и переполняются
    # (HP S750: 2^32 секторов = 2048 ГиБ). Счётчик не может уменьшаться — добавляем переполнения.
    if prev and m["protocol"] == "ATA":
        for k, label in (("written_gib", "записи"), ("read_gib", "чтения")):
            if m.get(k) is not None and pm.get(k) is not None and m[k] < pm[k]:
                n = 0
                while m[k] < pm[k]:
                    m[k] += 2048
                    n += 1
                infos.append("Счётчик %s в прошивке переполнился (32 бита): добавлено %d × 2048 ГиБ" % (label, n))

    if m["health"] == "FAILED":
        alerts.append("SMART: общая оценка FAILED — диск сам сообщает о скорой неисправности")
    for k, label in (("pending", "Ожидающие секторы"), ("uncorrectable", "Неисправимые секторы")):
        if not m.get(k):
            continue
        if prev and pm.get(k) is not None and m[k] <= pm[k]:
            infos.append("%s: %s — без изменений с прошлой проверки" % (label, m[k]))
        else:
            alerts.append("%s: %s%s — есть нечитаемые данные"
                          % (label, m[k], " (было %s)" % pm[k] if prev and pm.get(k) is not None else ""))
    for k, label in (("realloc", "Переназначенные секторы"), ("reported_uncorrect", "Неисправимые ошибки чтения"),
                     ("media_errors", "Ошибки носителя NVMe")):
        if grew(k):
            alerts.append("%s: %s → %s" % (label, pm[k], m[k]))
    if m.get("critical_warning"):
        alerts.append("NVMe critical_warning = %s" % m["critical_warning"])
    if m.get("spare_pct") is not None:
        th = m.get("_spare_thresh")
        if th is not None and m["spare_pct"] <= th:
            alerts.append("Резерв NVMe %s%% — на пороге (%s%%)" % (m["spare_pct"], th))
        elif prev and pm.get("spare_pct") is not None and m["spare_pct"] < pm["spare_pct"]:
            warns.append("Резерв NVMe: %s%% → %s%%" % (pm["spare_pct"], m["spare_pct"]))
    if m.get("wear_pct") is not None:
        if m["wear_pct"] >= 90:
            alerts.append("Износ %s%%" % m["wear_pct"])
        elif m["wear_pct"] >= 70:
            warns.append("Износ %s%%" % m["wear_pct"])
    if grew("error_log"):
        msg = "Журнал ошибок диска: %s → %s" % (pm["error_log"], m["error_log"])
        # у NVMe этот счётчик часто растёт от безобидных команд
        (infos if m["protocol"] == "NVMe" else alerts).append(msg)
    if selftest_failed(m.get("selftest")):
        alerts.append("Самопроверка: %s" % m["selftest"])
    if grew("crc_errors"):
        warns.append("Ошибки CRC: %s → %s (кабель, разъём или USB-мост)" % (pm["crc_errors"], m["crc_errors"]))
    if grew("unsafe_shutdowns"):
        warns.append("Аварийные отключения питания: %s → %s (отваливался или выдернут без извлечения)"
                     % (pm["unsafe_shutdowns"], m["unsafe_shutdowns"]))
    if prev and m.get("power_cycles") is not None and pm.get("power_cycles") is not None \
            and m["power_cycles"] - pm["power_cycles"] > 30:
        warns.append("Включения: +%s с прошлой проверки — много (диск отваливается или мост снимает питание)"
                     % (m["power_cycles"] - pm["power_cycles"]))
    t = m.get("temp_c")
    if t is not None and t >= (70 if m["protocol"] == "NVMe" else 60):
        warns.append("Температура %s °C" % t)

    # атрибуты ATA
    for aid, a in sorted(attrs.items(), key=lambda x: int(x[0])):
        if a["when_failed"]:
            alerts.append("Атрибут %s %s ниже порога (%s)" % (aid, a["name"], a["when_failed"]))
        p = pa.get(aid)
        if not p:
            continue
        if CRITICAL_ATTR.search(a["name"]) and a["raw"] is not None and p.get("raw") is not None \
                and a["raw"] > p["raw"] and aid not in ("5", "187", "197", "198"):
            alerts.append("Атрибут %s %s: %s → %s" % (aid, a["name"], p["raw"], a["raw"]))
        if aid not in NOISY_ATTR_IDS and a["value"] is not None and p.get("value") is not None \
                and a["value"] < p["value"]:
            infos.append("Атрибут %s %s: нормализованное значение %s → %s"
                         % (aid, a["name"], p["value"], a["value"]))
    return alerts, warns, infos


def fmt(v):
    if v is None:
        return ""
    if isinstance(v, int) and abs(v) >= 10000:
        return "{:,}".format(v).replace(",", " ")
    return str(v)


def print_disk(m, dev_label, prev, alerts, warns, infos):
    print(BLD("■ %s  S/N %s" % (m["model"], m["serial"])) + DIM("  %s, %s" % (dev_label, m["protocol"])))
    pm = prev.get("metrics", {}) if prev else {}
    if prev:
        print(DIM("  прошлая проверка: %s (%s)" % (prev.get("date"), prev.get("host"))))
    else:
        print(DIM("  первая проверка этого диска — сравнивать пока не с чем"))
    for k, label in LABELS:
        now = m.get(k)
        old = pm.get(k)
        if now is None and old is None:
            continue
        if k == "selftest":
            extra = "  (было: %s)" % old if prev and old != now else ""
            print("  %-34s %s%s" % (label, now or "", extra))
            continue
        delta = ""
        if isinstance(now, (int, float)) and isinstance(old, (int, float)) and now != old:
            delta = "%+d" % (now - old)
        line = "  %-34s %14s %14s %8s" % (label, fmt(old) if prev else "", fmt(now), delta)
        print(line)
    for a in alerts:
        print(RED("  ✖ " + a))
    for w in warns:
        print(YEL("  ▲ " + w))
    for i in infos:
        print(DIM("  · " + i))
    if not alerts and not warns:
        print(GRN("  ✔ без изменений к худшему"))
    print()


def safe_name(s):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s).strip("_") or "unknown"


def save_disk(m, attrs, data, stamp, now_str):
    folder = os.path.join(SCRIPT_DIR, "logs", "disks", safe_name("%s_%s" % (m["model"], m["serial"])))
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, "%s_%s.json" % (stamp, HOST)), "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    hist = os.path.join(folder, "history.csv")
    new = not os.path.exists(hist)
    with open(hist, "a", newline="", encoding="utf-8") as f:
        w = csv.writer(f, lineterminator="\n")
        if new:
            w.writerow(CSV_COLS)
        w.writerow(["" if m.get(k) is None else str(m[k]).replace(",", ";") for k in CSV_COLS])
    with open(os.path.join(folder, "last.json"), "w", encoding="utf-8") as f:
        json.dump({"date": now_str, "host": HOST, "os": OS_NAME, "device": m["device"],
                   "metrics": {k: m.get(k) for k in CSV_COLS}, "attrs": attrs}, f, ensure_ascii=False, indent=1)
    return folder


def load_prev(m):
    p = os.path.join(SCRIPT_DIR, "logs", "disks", safe_name("%s_%s" % (m["model"], m["serial"])), "last.json")
    try:
        with open(p, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


# ---------- журнал ----------
def read_kernel_log(since):
    s = since.strftime("%Y-%m-%d %H:%M:%S")
    if OS_NAME == "Linux":
        rc, out, err = run(["journalctl", "-k", "--no-pager", "-o", "short-iso", "--since", s], timeout=300)
        if rc == 0:
            return out.splitlines(), None
        rc, out, err2 = run(["dmesg", "--time-format=iso"])
        if rc == 0:
            return out.splitlines(), "journalctl недоступен (%s), использован dmesg — только с последней загрузки" \
                                     % err.strip()[:80]
        return [], "журнал не прочитан: %s" % (err.strip() or err2.strip())[:200]
    if OS_NAME == "macOS":
        rc, out, err = run(["/usr/bin/log", "show", "--style", "syslog", "--start", s,
                            "--predicate", MAC_PREDICATE], timeout=900)
        if rc == 0:
            return out.splitlines(), None
        return [], "журнал не прочитан: %s" % err.strip()[:200]
    return [], "ОС %s не поддерживается" % OS_NAME


def split_line(line):
    """(время, сообщение)"""
    if OS_NAME == "Linux":
        parts = line.split(" ", 1)
        msg = parts[1] if len(parts) > 1 else line
        msg = re.sub(r"^\S+ kernel: ", "", msg)
        return parts[0][:19].replace("T", " "), msg
    m = re.match(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\S*\s+\S+\s+\S+?:\s*(.*)", line)
    return (m.group(1), m.group(2)) if m else ("", line)


def scan_logs(since):
    lines, note = read_kernel_log(since)
    pats = [(cat, re.compile(rx, re.I)) for cat, rx in LOG_PATTERNS.get(OS_NAME, [])]
    groups, matched = {}, []
    for line in lines:
        for cat, rx in pats:
            if rx.search(line):
                ts, msg = split_line(line)
                key = (cat, re.sub(r"0x[0-9a-f]+|\d+", "#", msg.lower())[:200])
                g = groups.setdefault(key, {"cat": cat, "count": 0, "first": ts, "last": ts, "sample": msg})
                g["count"] += 1
                g["last"] = ts
                matched.append(line)
                break
    return groups, matched, note


def check_ext4():
    """Linux: счётчик ошибок смонтированных ext4."""
    res = []
    if OS_NAME != "Linux" or not shutil.which("dumpe2fs"):
        return res
    seen = set()
    try:
        mounts = open("/proc/mounts").read().splitlines()
    except OSError:
        return res
    for ln in mounts:
        dev, mnt, fs = ln.split()[:3]
        if fs != "ext4" or not dev.startswith("/dev/") or dev in seen:
            continue
        seen.add(dev)
        rc, out, _ = run(["dumpe2fs", "-h", dev])
        if rc != 0:
            continue
        cnt = re.search(r"FS Error count:\s*(\d+)", out)
        last = re.search(r"Last error time:\s*(.+)", out)
        state = re.search(r"Filesystem state:\s*(.+)", out)
        res.append((dev, mnt, int(cnt.group(1)) if cnt else 0, last.group(1).strip() if last else "",
                    state.group(1).strip() if state else ""))
    return res


# ---------- main ----------
def main():
    ap = argparse.ArgumentParser(description="Проверка всех дисков: SMART + системный журнал.")
    ap.add_argument("--days", type=int, help="смотреть журнал за N дней (по умолчанию — с прошлого запуска, "
                                             "а при первом запуске — за 7 дней)")
    ap.add_argument("--long", action="store_true", help="запустить длинную самопроверку на всех дисках")
    ap.add_argument("--no-logs", action="store_true", help="не смотреть системный журнал")
    args = ap.parse_args()

    now = dt.datetime.now()
    now_str = now.strftime("%Y-%m-%d %H:%M")
    stamp = now.strftime("%Y%m%d_%H%M")
    logs_root = os.path.join(SCRIPT_DIR, "logs")
    os.makedirs(os.path.join(logs_root, "system"), exist_ok=True)
    state_file = os.path.join(logs_root, "system", "last_run_%s.txt" % safe_name(HOST))

    print(BLD("Проверка дисков — %s, %s (%s)" % (now_str, HOST, OS_NAME)))
    print()

    is_root = os.geteuid() == 0
    worst = 0
    summary = []

    # --- SMART ---
    smartctl = find_smartctl()
    if not smartctl:
        print(RED("smartctl не найден. Linux: sudo apt install smartmontools; macOS: brew install smartmontools"))
        worst = 3
    elif not is_root:
        print(YEL("Без root SMART не читается — проверяется только журнал. Запустите: sudo python3 %s" % sys.argv[0]))
        print()
        worst = max(worst, 1)
    else:
        seen = set()
        found_serials = set()
        for name, dtype in scan_devices(smartctl):
            t, data = read_device(smartctl, name, dtype)
            if not data:
                continue
            m, attrs = extract(data)
            ident = m["serial"] or name
            if ident in seen:
                continue
            seen.add(ident)
            found_serials.add(safe_name("%s_%s" % (m["model"], m["serial"])))
            m.update({"date": now_str, "host": HOST, "os": OS_NAME, "device": "%s (%s)" % (name, t)})
            no_smart = "ata_smart_attributes" not in data and "nvme_smart_health_information_log" not in data
            prev = load_prev(m)
            alerts, warns, infos = compare(m, attrs, prev)
            if no_smart:
                warns.append("SMART недоступен через этот контроллер/мост")
            print_disk(m, m["device"], prev, alerts, warns, infos)
            save_disk(m, attrs, data, stamp, now_str)
            lvl = 2 if alerts else 1 if warns else 0
            worst = max(worst, lvl)
            summary.append((lvl, "%s (%s)" % (m["model"], m["serial"]), name))
            if args.long and not no_smart:
                rc, out, _ = run([smartctl, "-t", "long", "-d", t, name])
                mt = re.search(r"(Please wait \d+ minutes|complete after .*)", out)
                print(DIM("  длинная самопроверка %s: %s" % (name, mt.group(1) if mt else "см. вывод smartctl")))
        if not summary:
            print(YEL("Ни одного диска с SMART не найдено."))
            if OS_NAME == "macOS":
                print(YEL("На macOS SMART через USB-мосты обычно недоступен (нет сквозной передачи ATA-команд)."))
            print()
        # диски, которые раньше проверялись на этом компьютере, а сейчас не найдены
        missing = []
        for lj in glob.glob(os.path.join(logs_root, "disks", "*", "last.json")):
            folder = os.path.basename(os.path.dirname(lj))
            if folder in found_serials:
                continue
            try:
                with open(lj, encoding="utf-8") as f:
                    p = json.load(f)
            except (OSError, ValueError):
                continue
            if p.get("host") == HOST:
                missing.append("%s — последняя проверка %s" % (folder, p.get("date")))
        if missing:
            print(DIM("Раньше проверялись здесь, сейчас не найдены:"))
            for x in missing:
                print(DIM("  " + x))
            print()

    # --- журнал ---
    if not args.no_logs:
        since = None
        if args.days:
            since = now - dt.timedelta(days=args.days)
        else:
            try:
                since = dt.datetime.strptime(open(state_file).read().strip(), "%Y-%m-%d %H:%M:%S")
            except (OSError, ValueError):
                since = now - dt.timedelta(days=7)
        print(BLD("Системный журнал с %s" % since.strftime("%Y-%m-%d %H:%M")))
        groups, matched, note = scan_logs(since)
        if note:
            print(YEL("  " + note))
            worst = max(worst, 1)
        if matched:
            path = os.path.join(logs_root, "system", "%s_%s.log" % (stamp, safe_name(HOST)))
            with open(path, "w", encoding="utf-8") as f:
                f.write("\n".join(matched) + "\n")
            bycat = {}
            for g in groups.values():
                bycat.setdefault(g["cat"], []).append(g)
            for cat, gs in bycat.items():
                total = sum(g["count"] for g in gs)
                is_alert = cat.startswith(("Ошибка ввода-вывода", "Файловая система", "APFS"))
                head = "  %s: %d" % (cat, total)
                print(RED(head) if is_alert else YEL(head))
                for g in sorted(gs, key=lambda g: -g["count"])[:6]:
                    print("    %4d×  %s … %s  %s" % (g["count"], g["first"][5:16], g["last"][5:16], g["sample"][:150]))
                if len(gs) > 6:
                    print(DIM("    … и ещё %d видов сообщений" % (len(gs) - 6)))
                worst = max(worst, 2 if is_alert else 1)
            print(DIM("  все найденные строки: %s" % path))
        elif not note:
            print(GRN("  ✔ ошибок дисков в журнале нет"))
        if not note or matched:
            with open(state_file, "w") as f:
                f.write(now.strftime("%Y-%m-%d %H:%M:%S"))
        print()

    # --- ext4 ---
    if is_root:
        ext = check_ext4()
        if ext:
            print(BLD("Файловые системы ext4"))
            for dev, mnt, cnt, last, state in ext:
                line = "  %-16s %-24s ошибок: %d  состояние: %s" % (dev, mnt, cnt, state)
                if cnt:
                    print(RED(line + "  последняя: " + last))
                    worst = max(worst, 2)
                else:
                    print(line)
            print()

    # --- итог ---
    if summary:
        print(BLD("Итог"))
        for lvl, name, dev in summary:
            mark = RED("✖ тревога     ") if lvl == 2 else YEL("▲ внимание    ") if lvl == 1 else GRN("✔ норма       ")
            print("  %s %s  %s" % (mark, name, DIM(dev)))
        print()
    print(DIM("История и отчёты: %s" % logs_root))

    if os.environ.get("SUDO_UID"):
        uid, gid = int(os.environ["SUDO_UID"]), int(os.environ.get("SUDO_GID", os.environ["SUDO_UID"]))
        for root, dirs, files in os.walk(logs_root):
            for n in [root] + [os.path.join(root, x) for x in files]:
                try:
                    os.chown(n, uid, gid)
                except OSError:
                    pass
    return worst


if __name__ == "__main__":
    sys.exit(main())
