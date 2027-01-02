#!/usr/bin/env python3
"""Bounded UI automation loop for the ARM64 trace workflow.

Drives the emulator through first-run dialogs and the guest/tap-to-begin flow
using uiautomator XML (when available) plus coordinate fallback taps.

Redaction: prints only UI|tap group+coordinates and UI|focus lines. Never
dumps XML, screenshots, guest files, tokens, or raw payloads.
"""
import os
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

ADB = os.environ.get("ADB", "adb")
RAW_LOG = os.environ.get("RAW_LOG", "/tmp/frida_raw.log")
CAP_SECS = float(os.environ.get("CAP_SECS", "900"))
POLL = float(os.environ.get("POLL", "2.0"))
W, H = int(os.environ.get("UI_W", "540")), int(os.environ.get("UI_H", "960"))
PKG = os.environ.get("TARGET_PKG", "com.dts.freefiremax")
COMPONENT = os.environ.get("TARGET_COMPONENT", "").strip()

# (priority, group, [regex/substring keywords])
KEYWORD_GROUPS = [
    (0, "anr-wait", [r"isn't responding", r"not responding", r"\bwait\b"]),
    (0, "allow-permission", [r"\ballow\b", r"while using the app", r"only this time", r"\baccept\b", r"\bagree\b"]),
    (1, "start", [r"tap to begin", r"tap to start", r"tap to login", r"tap to enter", r"\bstart\b", r"\bbegin\b", "�<o�z'", "��?��<", "�'��'�Ɵ�Ɵ^"]),
    (2, "guest", [r"\bguest\b", r"login with guest", r"continue as guest", r"play as guest", "������", "�'��'�Ɵ^", "��O�SϡS�"]),
    (3, "confirm", [r"\bconfirm\b", r"\bok\b", r"\bcontinue\b", r"\benter\b", r"\bnext\b", r"got it", r"\byes\b", "�T�?�", "�����s", "�����?"]),
    (4, "dismiss", [r"\bclose\b", r"\bskip\b", r"no thanks", r"not now", r"\blater\b", r"\brefresh\b", r"\bretry\b", "�<����", "�.��-�", "�-%�?~�'<"]),
]


def adb(args, timeout=20):
    cmd = [ADB] + args
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except Exception as e:
        return -1, "", str(e)


def detect_orientation():
    global W, H
    rc, out, _ = adb(["shell", "wm", "size"], timeout=12)
    nat_w, nat_h = 540, 960
    if rc == 0:
        m = re.search(r"(\d+)x(\d+)", out)
        if m:
            nat_w, nat_h = int(m.group(1)), int(m.group(2))
    rc, out, _ = adb(["shell", "dumpsys", "input"], timeout=18)
    rot = None
    if rc == 0:
        for pat in (r"SurfaceOrientation:\s*([0-3])", r"orientation=([0-3])"):
            m = re.search(pat, out)
            if m:
                rot = int(m.group(1))
                break
    if rot in (1, 3):
        W, H = max(nat_w, nat_h), min(nat_w, nat_h)
    elif rot in (0, 2):
        W, H = nat_w, nat_h
    return rot


def focused():
    global W, H
    rc, out, _ = adb(["shell", "dumpsys", "window"], timeout=18)
    if rc != 0:
        return "-", "-"
    m = re.search(r"\bcur=(\d+)x(\d+)", out)
    if m:
        w, h = int(m.group(1)), int(m.group(2))
        if 100 <= w <= 4000 and 100 <= h <= 4000:
            W, H = w, h
    current = "-"
    focused_app = "-"
    for ln in out.splitlines():
        if "mCurrentFocus" in ln:
            current = ln.strip()
        elif "mFocusedApp" in ln:
            focused_app = ln.strip()
        if current != "-" and focused_app != "-":
            break
    return current, focused_app


def focus_state():
    """Parse focus strings into simple booleans for the main loop."""
    current, focused_app = focused()
    cur = current.lower()
    foc = focused_app.lower()
    pkg = PKG.lower()
    is_anr = ("not responding" in cur) or ("isn't responding" in cur)
    blocking_overlay = is_anr or any(k in cur for k in (
        "has stopped", "keeps stopping", "permissioncontroller", "grantpermissions",
        "com.android.packageinstaller", "android.app.alertactivity"))
    # Transient system decorations can become mCurrentFocus while the game remains
    # the focused app. They must not trigger repeated am-start/refocus loops.
    harmless_overlay = any(k in cur for k in (
        "immersivemodeconfirmation", "screenshot", "toast", "inputmethod",
        "navigationbar", "statusbar", "dockedstackdivider"))
    app_foreground = (pkg in cur) or ((pkg in foc) and not blocking_overlay)
    dialog_overlay = blocking_overlay
    app_dialog = (not app_foreground) and dialog_overlay and (
        (pkg in foc) or ("launcher" not in cur))
    return current, focused_app, app_foreground, app_dialog, is_anr


def app_alive():
    rc, out, _ = adb(["shell", "pidof", PKG], timeout=10)
    return rc == 0 and bool(out.strip())


def refocus_app():
    """Bring the target app to the front without force-stopping it."""
    if COMPONENT:
        rc, _, _ = adb(["shell", "am", "start", "-n", COMPONENT], timeout=25)
    else:
        rc, _, _ = adb(["shell", "monkey", "-p", PKG, "-c", "android.intent.category.LAUNCHER", "1"], timeout=25)
    print(f"UI|refocus rc={rc} comp={COMPONENT or PKG}", flush=True)
    return rc == 0


def clear_anr():
    """Dismiss a SystemUI/ANR dialog that would otherwise steal focus."""
    adb(["shell", "input", "keyevent", "4"], timeout=10)
    time.sleep(0.5)
    cur, _ = focused()
    lc = cur.lower()
    if "not responding" in lc or "isn't responding" in lc:
        adb(["shell", "input", "keyevent", "61"], timeout=10)
        time.sleep(0.2)
        adb(["shell", "input", "keyevent", "66"], timeout=10)
        time.sleep(1.5)
    cur, _ = focused()
    lc = cur.lower()
    if "not responding" in lc or "isn't responding" in lc:
        rc, out, _ = adb(["shell", "pidof", "com.android.systemui"], timeout=10)
        pids = [p for p in out.strip().split() if p.isdigit()]
        for p in pids:
            adb(["shell", "kill", "-9", p], timeout=10)
        print("UI|anr_kill_systemui pids=" + ",".join(pids), flush=True)
        time.sleep(8)
        adb(["shell", "wm", "dismiss-keyguard"], timeout=10)
        adb(["shell", "input", "keyevent", "82"], timeout=10)
        time.sleep(2)


def dismiss_dialog():
    """Best-effort dismissal of a permission/error dialog overlay."""
    xml = dump_ui()
    ok, _ = parse_and_tap(xml) if xml else (False, "no-xml")
    if not ok:
        adb(["shell", "input", "keyevent", "4"], timeout=10)
        adb(["shell", "input", "keyevent", "66"], timeout=10)
    return ok


def dump_ui():
    rc, _, _ = adb(["shell", "uiautomator", "dump", "/sdcard/ui.xml"], timeout=12)
    if rc != 0:
        return ""
    rc, out, _ = adb(["exec-out", "cat", "/sdcard/ui.xml"], timeout=10)
    if rc != 0 or not out.strip():
        return ""
    return out


def hit_check():
    """Return (magic94, magic108, stop) from recent TRACE lines only."""
    try:
        with open(RAW_LOG, "r", errors="replace") as f:
            try:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                f.seek(max(0, size - 2000000))
            except Exception:
                pass
            data = f.read()
    except FileNotFoundError:
        return False, False, False
    has94 = "SUMMARY|MAGIC94|KALBAKOLACF" in data
    has108 = "SUMMARY|MAGIC108|FBFCOJBFBFP" in data
    stop = ("SUMMARY|STOP" in data) or ("TRACE|HOST|stop_received" in data) or (has94 and has108)
    return has94, has108, stop


def parse_and_tap(xml):
    global W, H
    try:
        root = ET.fromstring(xml)
    except Exception:
        return False, "parse-fail"

    candidates = []  # (priority, click_rank, cx, cy, group)
    max_x, max_y = 0, 0
    for node in root.iter():
        attrs = node.attrib
        if attrs.get("enabled", "true") == "false":
            continue
        bounds = attrs.get("bounds", "")
        m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", bounds)
        if not m:
            continue
        x1, y1, x2, y2 = map(int, m.groups())
        if x2 <= x1 or y2 <= y1:
            continue
        if x2 > max_x:
            max_x = x2
        if y2 > max_y:
            max_y = y2
        cx, cy = (x1 + x2) // 2, (y1 + y2) // 2
        text = " ".join(v for k, v in attrs.items() if k in ("text", "content-desc", "resource-id")).lower()
        if not text.strip():
            continue
        for prio, group, patterns in KEYWORD_GROUPS:
            matched = False
            for pat in patterns:
                if not pat:
                    continue
                if any(ord(ch) > 127 for ch in pat):
                    if pat in text:
                        matched = True
                        break
                elif "\\b" in pat or (pat.isalpha() and len(pat) <= 5):
                    if re.search(pat, text):
                        matched = True
                        break
                elif pat in text:
                    matched = True
                    break
            if matched:
                click_rank = 0 if attrs.get("clickable", "false") == "true" else 1
                candidates.append((prio, click_rank, cx, cy, group))
                break

    if 100 <= max_x <= 4000 and 100 <= max_y <= 4000:
        W, H = max_x, max_y

    if not candidates:
        return False, "no-match"

    candidates.sort(key=lambda c: (c[0], c[1]))
    prio, _, cx, cy, group = candidates[0]
    rc, _, _ = adb(["shell", "input", "tap", str(cx), str(cy)], timeout=12)
    return rc == 0, f"xml {group} {cx},{cy} p{prio} screen={W}x{H}"


# Fallback cycle for Unity/WebView surfaces not exposed via uiautomator.
# Fractions are relative to the current rotated display size.
FALLBACK_FRACS = [
    (0.5, 0.781), (0.5, 0.844), (0.5, 0.906), (0.5, 0.948),
    (0.5, 0.703), (0.5, 0.599), (0.5, 0.5), (0.5, 0.885),
    (0.5, 0.8125), (0.5, 0.65), (0.5, 0.75),
]


def fallback_tap(index):
    fx, fy = FALLBACK_FRACS[index % len(FALLBACK_FRACS)]
    x, y = int(W * fx), int(H * fy)
    rc, _, _ = adb(["shell", "input", "tap", str(x), str(y)], timeout=12)
    return rc == 0, f"fallback {x},{y} screen={W}x{H}"


def main():
    deadline = time.time() + CAP_SECS
    idx = 0
    loop_i = 0
    last = ""
    last_focus = ""
    last_refocus = 0.0
    gone_checks = 0
    print(f"UI|init screen={W}x{H} cap={CAP_SECS}", flush=True)

    app_seen = False
    launch_deadline = time.time() + 240.0

    while time.time() < deadline:
        has94, has108, stop = hit_check()
        if stop:
            time.sleep(4)
            print(f"UI|stop done has94={has94} has108={has108} stop={stop}", flush=True)
            return 0

        current, foc_app, app_foreground, app_dialog, is_anr = focus_state()
        cur = current.lower()

        # Focus lines only when they change.
        foc_line = current + " ; " + foc_app
        if foc_line != last_focus:
            print("UI|focus " + foc_line, flush=True)
            last_focus = foc_line

        if is_anr:
            clear_anr()
            print("UI|anr_cleared", flush=True)
            time.sleep(POLL)
            loop_i += 1
            continue

        if app_dialog:
            dismiss_dialog()
            print("UI|dialog", flush=True)
            time.sleep(POLL)
            loop_i += 1
            continue

        alive = app_alive()
        if alive:
            app_seen = True
            gone_checks = 0
        else:
            if not app_seen:
                if time.time() > launch_deadline:
                    print("UI|stop app-launch-timeout", flush=True)
                    return 0
                time.sleep(POLL)
                loop_i += 1
                continue
            gone_checks += 1
            if gone_checks >= 2:
                print("UI|stop app-not-running", flush=True)
                return 0
            time.sleep(POLL)
            loop_i += 1
            continue

        # App is alive. Ensure it is foreground; refocus (never force-stop) if not.
        # Software TCG/SystemUI can report mCurrentFocus=null even while the game
        # Activity is alive and rendering, so do not block automation forever on it.
        focus_unknown = ("mcurrentfocus=null" in cur) or (current.strip() in ("-", ""))
        if (not app_foreground) and (not focus_unknown):
            if time.time() - last_refocus >= 8.0:
                refocus_app()
                last_refocus = time.time()
            time.sleep(POLL)
            loop_i += 1
            continue
        if focus_unknown and (not app_foreground) and time.time() - last_refocus >= 10.0:
            refocus_app()
            last_refocus = time.time()

        # App foreground/focus-unknown: check stop condition and tap.
        ok = False
        detail = ""
        if loop_i % 12 == 0:
            xml = dump_ui()
            if xml:
                ok, detail = parse_and_tap(xml)
            else:
                detail = "dump-fail"

        if not ok:
            ok, detail = fallback_tap(idx)
            idx += 1

        line = ("UI|tap " if ok else "UI|tap-fail ") + detail
        if line != last:
            print(line, flush=True)
            last = line

        loop_i += 1
        time.sleep(POLL)

    has94, has108, stop = hit_check()
    print(f"UI|stop cap-reached has94={has94} has108={has108} stop={stop}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
