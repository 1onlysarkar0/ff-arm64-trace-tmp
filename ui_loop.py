#!/usr/bin/env python3
"""UI automation loop for the ARM64 trace workflow.

Runs on the macOS runner, drives the Android emulator via adb, taps through
the Free Fire MAX first-run/guest-login flow, and stops early once the Frida
raw log contains both wrapper hits.

Redaction: only logs `UI|tap x y (reason)` and `UI|stop ...` lines. Never
dumps XML contents, guest files, tokens, or raw payloads.
"""
import os
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

ADB = os.environ.get("ADB", "adb")
RAW_LOG = os.environ.get("RAW_LOG", "/tmp/frida_raw.log")
CAP_SECS = float(os.environ.get("CAP_SECS", "240"))
POLL = float(os.environ.get("POLL", "3.0"))
W, H = int(os.environ.get("UI_W", "1080")), int(os.environ.get("UI_H", "1920"))

KEYWORD_GROUPS = [
    # allow-permission
    (["allow", "while using the app", "only this time"], "allow-permission"),
    # start / begin
    (["tap to begin", "tap to start", "tap to login", "start"], "start"),
    # guest login
    (["guest", "login with guest", "continue as guest"], "guest"),
    # confirm/ok/continue/accept/agree/got it/next
    (["confirm", "ok", "continue", "accept", "agree", "got it", "next"], "confirm"),
    # close/skip/no thanks/not now/later
    (["close", "skip", "no thanks", "not now", "later"], "dismiss"),
]


def adb(args, timeout=30):
    cmd = [ADB] + args
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except Exception as e:
        return -1, "", str(e)


def dump_ui():
    rc, out, err = adb(["shell", "uiautomator", "dump", "/sdcard/ui.xml"], timeout=30)
    if rc != 0:
        return ""
    rc, out, err = adb(["exec-out", "cat", "/sdcard/ui.xml"], timeout=30)
    if rc != 0 or not out.strip():
        return ""
    return out


def hit_check():
    """Return (has94, has108) by inspecting the Frida raw log."""
    try:
        with open(RAW_LOG, "r", errors="replace") as f:
            data = f.read()
    except FileNotFoundError:
        return False, False
    has94 = ("KALBAKOLACF" in data) or ("m94" in data)
    has108 = ("FBFCOJBFBFP" in data) or ("m108" in data)
    return has94, has108


def parse_and_tap(xml):
    """Parse UI XML and tap the highest-priority matching clickable node."""
    try:
        root = ET.fromstring(xml)
    except Exception:
        return False, "parse-fail"

    candidates = []  # (priority, group, cx, cy, desc)
    for prio, (kwds, group) in enumerate(KEYWORD_GROUPS):
        for node in root.iter():
            attrs = node.attrib
            clickable = attrs.get("clickable", "false") == "true"
            enabled = attrs.get("enabled", "true") != "false"
            if not (clickable and enabled):
                continue
            bounds = attrs.get("bounds", "")
            m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", bounds)
            if not m:
                continue
            x1, y1, x2, y2 = map(int, m.groups())
            cx, cy = (x1 + x2) // 2, (y1 + y2) // 2
            text = " ".join(
                v for k, v in attrs.items() if k in ("text", "content-desc", "resource-id")
            ).lower()
            if any(k in text for k in kwds):
                candidates.append((prio, group, cx, cy, text[:60]))

    if not candidates:
        return False, "no-match"

    candidates.sort(key=lambda c: (c[0], c[1]))
    _, group, cx, cy, desc = candidates[0]
    rc, _, err = adb(["shell", "input", "tap", str(cx), str(cy)], timeout=20)
    ok = rc == 0
    return ok, f"{group} cx={cx} cy={cy} ({desc})"


def fallback_tap(index):
    cycle = [(540, 1400), (540, 1600), (540, 1750), (540, 960), (540, 1850), (540, 1700)]
    x, y = cycle[index % len(cycle)]
    rc, _, err = adb(["shell", "input", "tap", str(x), str(y)], timeout=20)
    return rc == 0, f"fallback cx={x} cy={y}"


def main():
    deadline = time.time() + CAP_SECS
    idx = 0
    last = ""
    while time.time() < deadline:
        has94, has108 = hit_check()
        if has94 and has108:
            print("UI|stop both-wrapper-hits")
            return 0

        xml = dump_ui()
        if xml:
            ok, detail = parse_and_tap(xml)
        else:
            ok, detail = False, "dump-fail"

        if not ok:
            ok, detail = fallback_tap(idx)
            idx += 1

        line = f"UI|tap {detail}" if ok else f"UI|tap-fail {detail}"
        if line != last:
            print(line)
            last = line

        time.sleep(POLL)

    has94, has108 = hit_check()
    print(f"UI|stop cap-reached has94={has94} has108={has108}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
