#!/usr/bin/env python3
"""Host-side Frida launcher for trace_arm64_ggp.js.

Modes (FRIDA_MODE env):
  spawn_extend (default) attach to system_server, load extend_ams_timeout.js to
                       extend the AMS start timeout, then spawn the target app
                       (suspended), attach, resume, load script.
  spawn                spawn app suspended, attach, load script, resume.
  attach               force-stop + launch app via adb monkey, poll pidof,
                       attach, load script, keep session live (no resume).

Spawn flow minimizes the AMS start-timeout window:
  dev.spawn([PKG]) -> dev.attach(pid) -> register detached -> create_script ->
  register message -> print TRACE|HOST|resuming -> dev.resume(pid) ->
  print TRACE|HOST|resumed -> script.load() -> print TRACE|HOST|script_loaded ->
  print TRACE|HOST|ready.

Handles JS send {type:"stop"} cleanly: detach trace session and exit 0.
Prints phase timestamps/elapsed to host lines. No secrets handled.
"""
import os
import signal
import subprocess
import sys
import time

import frida

PKG = os.environ.get("TARGET_PKG", "com.dts.freefiremax")
SCRIPT_PATH = os.environ.get("FRIDA_SCRIPT", "trace_arm64_ggp.js")
MODE = os.environ.get("FRIDA_MODE", "spawn_extend").strip().lower()
ADB = os.environ.get("ADB", "adb")
AMS_HOOK_SCRIPT = os.environ.get("AMS_HOOK_SCRIPT", "extend_ams_timeout.js")
AMS_HOOK_WAIT = float(os.environ.get("AMS_HOOK_WAIT", "30"))


def adb(*args, timeout=15):
    return subprocess.run(
        [ADB, *args],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def now():
    return time.time()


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


def attach_ams_timeout_hook(dev, t0):
    """Attach to system_server and load extend_ams_timeout.js.

    Returns (session, script) on success, or (None, None) on failure (caller
    continues without the hook). Prints compact TRACE|SYS lines.
    """
    session = None
    script = None
    ready = {"flag": False}
    try:
        r = adb("shell", "pidof", "system_server", timeout=10)
        out = (r.stdout or "").strip()
        if not out:
            print("TRACE|SYS|hook_fail=system_server_pid_empty", flush=True)
            return None, None
        ss_pid = None
        for tok in out.split():
            try:
                ss_pid = int(tok)
                break
            except ValueError:
                pass
        if ss_pid is None:
            print("TRACE|SYS|hook_fail=system_server_pid_unparseable", flush=True)
            return None, None
        print("TRACE|SYS|system_server_pid=" + str(ss_pid) + " elapsed=%.1f" % (now() - t0), flush=True)
        try:
            with open(AMS_HOOK_SCRIPT, "r", encoding="utf-8") as f:
                ams_source = f.read()
        except Exception as e:
            print("TRACE|SYS|hook_fail=read_script_err=" + type(e).__name__, flush=True)
            return None, None
        try:
            session = dev.attach(ss_pid)
        except Exception as e:
            print("TRACE|SYS|hook_fail=attach_err=" + type(e).__name__, flush=True)
            return None, None
        print("TRACE|SYS|attached_system_server pid=" + str(ss_pid) + " elapsed=%.1f" % (now() - t0), flush=True)
        script = session.create_script(ams_source)

        def on_ams_message(message, data):
            try:
                if message.get("type") == "log":
                    payload = message.get("payload", "")
                    s = str(payload)
                    print("TRACE|SYS|" + s, flush=True)
                    if "SYS|AMS_HOOK_READY" in s:
                        ready["flag"] = True
                elif message.get("type") == "error":
                    print("TRACE|SYS|JSERR=" + str(message.get("description", ""))[:200], flush=True)
            except Exception:
                pass

        script.on("message", on_ams_message)
        try:
            script.load()
        except Exception as e:
            print("TRACE|SYS|hook_fail=load_err=" + type(e).__name__, flush=True)
            try:
                session.detach()
            except Exception:
                pass
            return None, None
        deadline = time.time() + AMS_HOOK_WAIT
        while time.time() < deadline and not ready["flag"]:
            time.sleep(0.2)
        if not ready["flag"]:
            print("TRACE|SYS|hook_fail=ready_timeout elapsed=%.1f" % (now() - t0), flush=True)
            try:
                session.detach()
            except Exception:
                pass
            return None, None
        print("TRACE|SYS|hook_ready elapsed=%.1f" % (now() - t0), flush=True)
        return session, script
    except Exception as e:
        print("TRACE|SYS|hook_fail=" + type(e).__name__ + ": " + str(e)[:200], flush=True)
        try:
            if session is not None:
                session.detach()
        except Exception:
            pass
        return None, None


def main():
    t0 = now()
    print("TRACE|HOST|frida_py=" + frida.__version__ + " mode=" + MODE + " t=0.0", flush=True)
    with open(SCRIPT_PATH, "r", encoding="utf-8") as f:
        source = f.read()

    dev = frida.get_usb_device(timeout=45)
    print("TRACE|HOST|device=" + str(dev.id) + " name=" + str(dev.name) + " elapsed=%.1f" % (now() - t0), flush=True)

    ams_session = None
    ams_script = None
    if MODE == "spawn_extend":
        ams_session, ams_script = attach_ams_timeout_hook(dev, t0)

    detached = {"flag": False}
    stop = {"flag": False}

    if MODE == "attach":
        pid = launch_attach(dev)
        print("TRACE|HOST|attaching pid=" + str(pid) + " elapsed=%.1f" % (now() - t0), flush=True)
        session = dev.attach(pid)
        print("TRACE|HOST|attached pid=" + str(pid) + " mode=attach elapsed=%.1f" % (now() - t0), flush=True)
    else:
        print("TRACE|HOST|spawning pkg=" + PKG + " elapsed=%.1f" % (now() - t0), flush=True)
        pid = dev.spawn([PKG], timeout=90)
        print("TRACE|HOST|spawned pid=" + str(pid) + " elapsed=%.1f" % (now() - t0), flush=True)
        session = dev.attach(pid)
        print("TRACE|HOST|attached pid=" + str(pid) + " mode=spawn elapsed=%.1f" % (now() - t0), flush=True)

    def on_detached(reason, crash=None):
        detached["flag"] = True
        print("TRACE|HOST|detached reason=" + str(reason) + " elapsed=%.1f" % (now() - t0), flush=True)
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
                payload = message.get("payload", "")
                if isinstance(payload, dict) and payload.get("type") == "stop":
                    stop["flag"] = True
                    print("TRACE|HOST|stop_received detaching", flush=True)
                else:
                    print("TRACE|SEND|" + str(payload)[:400], flush=True)
        except Exception as e:
            print("TRACE|HOST|msg_err=" + str(e), flush=True)

    script = session.create_script(source)
    script.on("message", on_message)
    print("TRACE|HOST|loading_script elapsed=%.1f" % (now() - t0), flush=True)
    script.load()
    print("TRACE|HOST|script_loaded pid=" + str(pid) + " elapsed=%.1f" % (now() - t0), flush=True)
    if MODE != "attach":
        print("TRACE|HOST|resuming pid=" + str(pid) + " elapsed=%.1f" % (now() - t0), flush=True)
        dev.resume(pid)
        print("TRACE|HOST|resumed pid=" + str(pid) + " resumed=1 elapsed=%.1f" % (now() - t0), flush=True)
    else:
        print("TRACE|HOST|attach_mode_no_resume pid=" + str(pid) + " elapsed=%.1f" % (now() - t0), flush=True)
    print("TRACE|HOST|ready pid=" + str(pid) + " elapsed=%.1f" % (now() - t0), flush=True)

    def handle_term(signum, frame):
        print("TRACE|HOST|signal=" + str(signum) + " elapsed=%.1f" % (now() - t0), flush=True)
        try:
            session.detach()
        except Exception:
            pass
        try:
            if ams_session is not None:
                ams_session.detach()
        except Exception:
            pass
        sys.exit(0)

    signal.signal(signal.SIGTERM, handle_term)
    signal.signal(signal.SIGINT, handle_term)

    # Keep the session alive until killed, app detaches/exits, or JS stop.
    while not detached["flag"] and not stop["flag"]:
        time.sleep(1.0)
    try:
        session.detach()
    except Exception:
        pass
    try:
        if ams_session is not None:
            ams_session.detach()
    except Exception:
        pass
    if stop["flag"]:
        print("TRACE|HOST|exiting_on_stop exit=0", flush=True)
        sys.exit(0)
    print("TRACE|HOST|exiting_on_detach", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print("TRACE|HOST|fatal=" + type(e).__name__ + ": " + str(e), flush=True)
        sys.exit(1)
