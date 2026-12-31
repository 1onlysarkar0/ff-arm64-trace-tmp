#!/usr/bin/env python3
"""Host-side Frida launcher for trace_arm64_ggp.js.

Modes (FRIDA_MODE env):
  spawn  (default) spawn app suspended, attach, load script, resume.
  attach           force-stop + launch app via adb monkey, poll pidof, attach,
                   load script, keep session live (no resume).

Prints every script log line to stdout. No secrets handled.
"""
import os
import signal
import subprocess
import sys
import time

import frida

PKG = os.environ.get("TARGET_PKG", "com.dts.freefiremax")
SCRIPT_PATH = os.environ.get("FRIDA_SCRIPT", "trace_arm64_ggp.js")
MODE = os.environ.get("FRIDA_MODE", "spawn").strip().lower()
ADB = os.environ.get("ADB", "adb")


def adb(*args, timeout=15):
    return subprocess.run(
        [ADB, *args],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def find_pid(timeout=45.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            r = adb("shell", "pidof", PKG, timeout=10)
            out = (r.stdout or "").strip()
            if out:
                parts = out.split()
                try:
                    return int(parts[0])
                except ValueError:
                    pass
        except Exception:
            pass
        time.sleep(0.2)
    return None


def launch_attach(dev):
    try:
        adb("shell", "am", "force-stop", PKG, timeout=15)
    except Exception:
        pass
    print("TRACE|HOST|launching_via_monkey pkg=" + PKG, flush=True)
    try:
        r = adb(
            "shell", "monkey", "-p", PKG,
            "-c", "android.intent.category.LAUNCHER", "1",
            timeout=20,
        )
        print("TRACE|HOST|monkey_rc=" + str(r.returncode), flush=True)
    except Exception as e:
        print("TRACE|HOST|monkey_err=" + type(e).__name__ + ": " + str(e), flush=True)
    pid = find_pid(timeout=45.0)
    if pid is None:
        raise RuntimeError("pidof_empty")
    print("TRACE|HOST|pid_found pid=" + str(pid), flush=True)
    return pid


def main():
    print("TRACE|HOST|frida_py=" + frida.__version__ + " mode=" + MODE, flush=True)
    with open(SCRIPT_PATH, "r", encoding="utf-8") as f:
        source = f.read()

    dev = frida.get_usb_device(timeout=45)
    print("TRACE|HOST|device=" + str(dev.id) + " name=" + str(dev.name), flush=True)

    detached = {"flag": False}

    if MODE == "attach":
        pid = launch_attach(dev)
        print("TRACE|HOST|attaching pid=" + str(pid), flush=True)
        session = dev.attach(pid)
        print("TRACE|HOST|attached pid=" + str(pid) + " mode=attach", flush=True)
    else:
        print("TRACE|HOST|spawning pkg=" + PKG, flush=True)
        pid = dev.spawn([PKG], timeout=90)
        print("TRACE|HOST|spawned pid=" + str(pid), flush=True)
        session = dev.attach(pid)
        print("TRACE|HOST|attached pid=" + str(pid) + " mode=spawn", flush=True)

    def on_detached(reason, crash=None):
        detached["flag"] = True
        print("TRACE|HOST|detached reason=" + str(reason), flush=True)
        if crash is not None:
            try:
                print("TRACE|HOST|crash=" + str(crash), flush=True)
            except Exception:
                pass

    session.on("detached", on_detached)

    def on_message(message, data):
        try:
            mtype = message.get("type")
            if mtype == "log":
                payload = message.get("payload", "")
                print(payload, flush=True)
            elif mtype == "error":
                desc = message.get("description", "")
                stack = (message.get("stack") or "").replace("\n", " | ")
                print("TRACE|JSERR|" + str(desc) + " :: " + stack[:1200], flush=True)
            elif mtype == "send":
                print("TRACE|SEND|" + str(message.get("payload", ""))[:400], flush=True)
        except Exception as e:
            print("TRACE|HOST|msg_err=" + str(e), flush=True)

    script = session.create_script(source)
    script.on("message", on_message)
    print("TRACE|HOST|loading_script", flush=True)
    script.load()
    print("TRACE|HOST|script_loaded", flush=True)
    if MODE != "attach":
        dev.resume(pid)
        print("TRACE|HOST|resumed pid=" + str(pid) + " resumed=1", flush=True)
    else:
        print("TRACE|HOST|attach_mode_no_resume pid=" + str(pid), flush=True)

    def handle_term(signum, frame):
        print("TRACE|HOST|signal=" + str(signum), flush=True)
        try:
            session.detach()
        except Exception:
            pass
        sys.exit(0)

    signal.signal(signal.SIGTERM, handle_term)
    signal.signal(signal.SIGINT, handle_term)

    # Keep the session alive until killed or app detaches/exits.
    while not detached["flag"]:
        time.sleep(1.0)
    print("TRACE|HOST|exiting_on_detach", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print("TRACE|HOST|fatal=" + type(e).__name__ + ": " + str(e), flush=True)
        sys.exit(1)
