#!/usr/bin/env python3
"""Host-side Frida launcher for trace_arm64_ggp.js.

Modes (FRIDA_MODE env):
  spawn (default)   spawn app suspended, attach (with retry), resume,
                    load script. Hook failure is non-fatal.
  spawn_extend      alias to spawn (no AMS timeout hook is installed).
  attach            force-stop + launch app via adb monkey, poll pidof,
                    attach, load script, keep session live (no resume).
  attach_existing   attach to an already-running app pid (ATTACH_PID env or
                    adb pidof). No force-stop, no launch, no resume.

Spawn flow minimizes the AMS start-timeout window:
  dev.spawn([PKG]) -> (brief settle) -> dev.attach(pid) [retry] ->
  register detached -> create_script -> register message ->
  print TRACE|HOST|resuming -> dev.resume(pid) -> print TRACE|HOST|resumed ->
  script.load() -> print TRACE|HOST|script_loaded ->
  print TRACE|HOST|ready.

attach_existing flow: find/verify pid -> dev.attach(pid) -> create_script ->
  register message -> script.load() -> print TRACE|HOST|ready (no resume).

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
MODE = os.environ.get("FRIDA_MODE", "spawn").strip().lower()
ADB = os.environ.get("ADB", "adb")
AMS_HOOK_SCRIPT = os.environ.get("AMS_HOOK_SCRIPT", "extend_ams_timeout.js")
AMS_HOOK_WAIT = float(os.environ.get("AMS_HOOK_WAIT", "15"))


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


def restart_frida_server():
    """Restart frida-server on the device to guarantee a clean connection."""
    try:
        adb("shell", "pkill", "frida-server", timeout=10)
    except Exception:
        pass
    try:
        adb("shell", "pkill", "frida-helper", timeout=10)
    except Exception:
        pass
    time.sleep(1.0)
    try:
        adb(
            "shell",
            "nohup",
            "/data/local/tmp/frida-server",
            ">/data/local/tmp/fs.log",
            "2>&1",
            "</dev/null",
            "&",
            timeout=10,
        )
    except Exception:
        pass
    # wait for frida-server to appear
    for _ in range(20):
        try:
            ps = adb("shell", "ps", "-A", timeout=10).stdout or ""
        except Exception:
            ps = ""
        if "frida-server" in ps:
            return True
        time.sleep(0.5)
    return False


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

    Returns (session, script) on success; the caller MUST keep the references
    alive for the lifetime of the host process so the AMS hook stays installed.
    Prints compact TRACE|SYS lines. Non-fatal.
    """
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
        session = None
        try:
            session = dev.attach(ss_pid)
        except Exception as e:
            print("TRACE|SYS|hook_fail=attach_err=" + type(e).__name__, flush=True)
            return None, None
        print("TRACE|SYS|attached_system_server pid=" + str(ss_pid) + " elapsed=%.1f" % (now() - t0), flush=True)
        script = session.create_script(ams_source)
        ready = {"flag": False}

        def on_ams_message(message, data):
            try:
                mtype = message.get("type")
                if mtype == "log":
                    s = str(message.get("payload", ""))
                    line = ("TRACE|" + s) if s.startswith("SYS|") else ("TRACE|SYS|" + s)
                    print(line, flush=True)
                    if "SYS|AMS_HOOK_READY" in s:
                        ready["flag"] = True
                elif mtype == "send":
                    payload = message.get("payload", "")
                    if isinstance(payload, dict) and payload.get("type") == "sys":
                        s = str(payload.get("msg", ""))
                        line = ("TRACE|" + s) if s.startswith("SYS|") else ("TRACE|SYS|" + s)
                        print(line, flush=True)
                        if "SYS|AMS_HOOK_READY" in s:
                            ready["flag"] = True
                elif mtype == "error":
                    print("TRACE|SYS|JSERR=" + str(message.get("description", ""))[:200], flush=True)
            except Exception:
                pass

        script.on("message", on_ams_message)
        try:
            script.load()
        except Exception as e:
            print("TRACE|SYS|hook_fail=load_err=" + type(e).__name__, flush=True)
            return None, None
        deadline = time.time() + AMS_HOOK_WAIT
        while time.time() < deadline and not ready["flag"]:
            time.sleep(0.2)
        if not ready["flag"]:
            print("TRACE|SYS|hook_fail=ready_timeout elapsed=%.1f" % (now() - t0), flush=True)
        else:
            print("TRACE|SYS|hook_ready elapsed=%.1f" % (now() - t0), flush=True)
        return session, script
    except Exception as e:
        print("TRACE|SYS|hook_fail=" + type(e).__name__ + ": " + str(e)[:200], flush=True)
        return None, None


def attach_with_retry(dev, pid, retries=7, delay=1.0, t0=None):
    last = None
    for i in range(retries):
        try:
            return dev.attach(pid)
        except Exception as e:
            last = e
            if i < retries - 1:
                time.sleep(delay)
    raise last


def attach_retry_refresh(dev, pid, t0, attempts=6, delay=3.0):
    """Retry attach to a running pid, refreshing the USB device on each failure."""
    last = None
    cur_dev = dev
    for i in range(attempts):
        try:
            session = cur_dev.attach(pid)
            print("TRACE|HOST|attach_ok pid=" + str(pid) + " attempt=" + str(i + 1) + " elapsed=%.1f" % (now() - t0), flush=True)
            return cur_dev, session
        except Exception as e:
            last = e
            print("TRACE|HOST|attach_retry n=" + str(i + 1) + " err=" + type(e).__name__ + ": " + str(e)[:160] + " elapsed=%.1f" % (now() - t0), flush=True)
            if i < attempts - 1:
                time.sleep(delay)
                try:
                    cur_dev = frida.get_usb_device(timeout=30)
                except Exception:
                    pass
    raise last


def spawn_flow(dev, t0):
    print("TRACE|HOST|spawning pkg=" + PKG + " elapsed=%.1f" % (now() - t0), flush=True)
    pid = dev.spawn([PKG], timeout=90)
    print("TRACE|HOST|spawned pid=" + str(pid) + " elapsed=%.1f" % (now() - t0), flush=True)
    time.sleep(0.5)
    session = attach_with_retry(dev, pid, t0=t0)
    print("TRACE|HOST|attached pid=" + str(pid) + " mode=spawn elapsed=%.1f" % (now() - t0), flush=True)
    return pid, session


def main():
    t0 = now()
    print("TRACE|HOST|frida_py=" + frida.__version__ + " mode=" + MODE + " t=0.0", flush=True)
    with open(SCRIPT_PATH, "r", encoding="utf-8") as f:
        source = f.read()

    dev = frida.get_usb_device(timeout=45)
    print("TRACE|HOST|device=" + str(dev.id) + " name=" + str(dev.name) + " elapsed=%.1f" % (now() - t0), flush=True)

    ams_session = None
    ams_script = None
    # spawn_extend behaves like plain spawn (no attach_ams_timeout_hook call).

    detached = {"flag": False}
    stop = {"flag": False}

    if MODE in ("attach", "attach_existing"):
        if MODE == "attach":
            pid = launch_attach(dev)
        else:
            apid = os.environ.get("ATTACH_PID", "").strip()
            if apid:
                try:
                    pid = int(apid)
                except ValueError:
                    pid = None
            else:
                pid = None
            if pid is None:
                pid = find_pid(timeout=float(os.environ.get("ATTACH_PID_WAIT", "45")))
            if pid is None:
                raise RuntimeError("attach_existing_pid_missing")
        print("TRACE|HOST|attaching pid=" + str(pid) + " mode=" + MODE + " elapsed=%.1f" % (now() - t0), flush=True)
        dev, session = attach_retry_refresh(dev, pid, t0, attempts=int(os.environ.get("ATTACH_RETRIES", "6")))
        print("TRACE|HOST|attached pid=" + str(pid) + " mode=" + MODE + " elapsed=%.1f" % (now() - t0), flush=True)
    else:
        pid, session = spawn_flow(dev, t0)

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
    if MODE not in ("attach", "attach_existing"):
        # Spawn gating: install hooks before the app executes any code, then resume.
        script.load()
        print("TRACE|HOST|script_loaded_pre_resume pid=" + str(pid) + " elapsed=%.1f" % (now() - t0), flush=True)
        print("TRACE|HOST|resuming pid=" + str(pid) + " elapsed=%.1f" % (now() - t0), flush=True)
        dev.resume(pid)
        print("TRACE|HOST|resumed pid=" + str(pid) + " resumed=1 elapsed=%.1f" % (now() - t0), flush=True)
    else:
        script.load()
        print("TRACE|HOST|script_loaded pid=" + str(pid) + " elapsed=%.1f" % (now() - t0), flush=True)
    if MODE in ("attach", "attach_existing"):
        print("TRACE|HOST|attach_mode_no_resume pid=" + str(pid) + " mode=" + MODE + " elapsed=%.1f" % (now() - t0), flush=True)
    print("TRACE|HOST|ready pid=" + str(pid) + " elapsed=%.1f" % (now() - t0), flush=True)

    def handle_term(signum, frame):
        print("TRACE|HOST|signal=" + str(signum) + " elapsed=%.1f" % (now() - t0), flush=True)
        try:
            session.detach()
        except Exception:
            pass
        sys.exit(0)

    signal.signal(signal.SIGTERM, handle_term)
    signal.signal(signal.SIGINT, handle_term)

    while not detached["flag"] and not stop["flag"]:
        time.sleep(1.0)
    try:
        session.detach()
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
