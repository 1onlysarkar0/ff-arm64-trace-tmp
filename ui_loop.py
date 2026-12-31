#!/usr/bin/env python3
"""Bounded UI automation loop for the ARM64 trace workflow.

Drives the emulator through first-run dialogs and the guest/tap-to-begin flow
using uiautomator XML (when available) plus coordinate fallback taps.

Redaction: prints only UI|tap / UI|focus / UI|stop lines. Never dumps XML,
screenshots, guest files, tokens, or raw payloads.
"""
import os
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

ADB = os.environ.get("ADB", "adb")
RAW_LOG = os.environ.get("RAW_LOG", "/tmp/frida_raw.log")
CAP_SECS = float(os.environ.get("CAP_SECS", "330"))
POLL = float(os.environ.get("POLL", "3.0"))
W, H = int(os.environ.get("UI_W", "1080")), int(os.environ.get("UI_H", "1920"))
PKG = os.environ.get("TARGET_PKG", "com.dts.freefiremax")

# (priority, group, [regex/substring keywords])
KEYWORD_GROUPS = [
    (0, "allow-permission", [r"\ballow\b", r"while using the app", r"only this time", r"\baccept\b", r"\bagree\b"]),
    (1, "start", [r"tap to begin", r"tap to start", r"tap to login", r"tap to enter", r"\bstart\b", r"\bbegin\b", r"开始", r"开始游戏"]),
    (2, "guest", [r"\bguest\b", r"login with guest", r"continue as guest", r"play as guest", r"游客", r"游客登录"]),
    (3, "confirm", [r"\bconfirm\b", r"\bok\b", r"\bcontinue\b", r"\benter\b", r"\bnext\b", r"got it", r"\bconfirm\b", r"\byes\b", r"确定"]),
    (4, "dismiss", [r"\bclose\b", r"\bskip\b", r"no thanks", r"not now", r"\blater\b", r"\bwait\b", r"\brefresh\b", r"\bretry\b", r"取消"]),
]


def adb(args, timeout=25):
    cmd = [ADB] + args
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except Exception as e:
        return -1, "", str(e)


def focused():
    rc, out, _ = adb(["shell", "dumpsys", "window"], timeout=15)
    if rc != 0:
        return "-"
    lines = []
    for ln in out.splitlines():
        if "mCurrentFocus" in ln or "mFocusedApp" in ln:
            s = ln.strip()
            if s not in lines:
                lines.append(s)
        if len(lines) >= 2:
            break
    return " ; ".join(lines)[:220] if lines else "-"


def app_alive():
    rc, out, _ = adb(["shell", "pidof", PKG], timeout=10)
    return rc == 0 and bool(out.strip())


def dump_ui():
    rc, _, _ = adb(["shell", "uiautomator", "dump", "/sdcard/ui.xml"], timeout=25)
    if rc != 0:
        return ""
    rc, out, _ = adb(["exec-out", "cat", "/sdcard/ui.xml"], timeout=25)
    if rc != 0 or not out.strip():
        return ""
    return out


def hit_check():
    """Return (has94, has108) from TRACE lines only."""
    try:
        with open(RAW_LOG, "r", errors="replace") as f:
            data = f.read()
    except FileNotFoundError:
        return False, False
    has94 = ("ENTER|KALBAKOLACF" in data) or ("MAGIC94" in data)
    has108 = ("ENTER|FBFCOJBFBFP" in data) or ("MAGIC108" in data)
    return has94, has108


def parse_and_tap(xml):
    try:
        root = ET.fromstring(xml)
    except Exception:
        return False, "parse-fail"

    candidates = []  # (priority, clickable_rank, cx, cy, group, text60)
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
        cx, cy = (x1 + x2) // 2, (y1 + y2) // 2
        text = " ".join(v for k, v in attrs.items() if k in ("text", "content-desc", "resource-id")).lower()
        if not text.strip():
            continue
        for prio, group, patterns in KEYWORD_GROUPS:
            matched = False
            for pat in patterns:
                if pat.startswith("\\b") or "\\b" in pat or pat.isascii() and pat.replace("\\b", "").isalpha() and len(pat.replace("\\b", "")) <= 5:
                    if re.search(pat, text):
                        matched = True
                        break
                elif pat in text:
                    matched = True
                    break
            if matched:
                click_rank = 0 if attrs.get("clickable", "false") == "true" else 1
                candidates.append((prio, click_rank, cx, cy, group, text[:60].replace("\n", " ")))
                break

    if not candidates:
        return False, "no-match"

    candidates.sort(key=lambda c: (c[0], c[1]))
    prio, _, cx, cy, group, desc = candidates[0]
    rc, _, _ = adb(["shell", "input", "tap", str(cx), str(cy)], timeout=15)
    return rc == 0, f"{group} {cx},{cy} ({desc})"


# Fallback cycle for Unity/WebView surfaces not exposed via uiautomator (portrait fractions)
FALLBACK_FRACS = [
    (0.5, 0.781), (0.5, 0.844), (0.5, 0.906), (0.5, 0.948),
    (0.5, 0.703), (0.5, 0.599), (0.5, 0.5), (0.5, 0.885), (0.5, 0.8125),
]


def fallback_tap(index):
    fx, fy = FALLBACK_FRACS[index % len(FALLBACK_FRACS)]
    x, y = int(W * fx), int(H * fy)
    rc, _, _ = adb(["shell", "input", "tap", str(x), str(y)], timeout=15)
    return rc == 0, f"fallback {x},{y}"


def main():
    deadline = time.time() + CAP_SECS
    idx = 0
    last = ""
    last_focus = ""
    gone_checks = 0

    while time.time() < deadline:
        has94, has108 = hit_check()
        if has94 and has108:
            time.sleep(4)
            print("UI|stop both-wrapper-hits", flush=True)
            return 0

        foc = focused()
        if foc != last_focus:
            print("UI|focus " + foc, flush=True)
            last_focus = foc

        if not app_alive():
            gone_checks += 1
            if gone_checks >= 2:
                print("UI|stop app-not-running", flush=True)
                return 0
            time.sleep(POLL)
            continue
        gone_checks = 0

        xml = dump_ui()
        if xml:
            ok, detail = parse_and_tap(xml)
        else:
            ok, detail = False, "dump-fail"

        if not ok:
            ok, detail = fallback_tap(idx)
            idx += 1

        line = ("UI|tap " if ok else "UI|tap-fail ") + detail
        if line != last:
            print(line, flush=True)
            last = line

        time.sleep(POLL)

    has94, has108 = hit_check()
    print(f"UI|stop cap-reached has94={has94} has108={has108}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
