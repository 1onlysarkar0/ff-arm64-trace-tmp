// =============================================================================
// extend_ams_timeout.js - Frida Java script injected into system_server.
//
// Hooks com.android.server.am.ProcessList.handleProcessStartedLocked
// (ProcessRecord, int pid, boolean usingWrapper, long expectedStartSeq,
//  boolean procAttached) and forces usingWrapper=true for
// com.dts.freefiremax so AMS uses PROC_START_TIMEOUT_WITH_WRAPPER (1200s)
// instead of PROC_START_TIMEOUT (10s), giving the Frida spawn injector time to
// attach/load before the app is killed.
//
// Redaction: logs only pkg names + pids + marker lines. No payloads/tokens.
// =============================================================================
"use strict";

var PKG_PREFIX = "com.dts.freefiremax";
var installed = false;

function emit(s) {
  try { send({ type: "sys", msg: String(s) }); } catch (e) {}
  try { console.log(String(s)); } catch (e) {}
}

emit("SYS|AMS_SCRIPT_TOP");

function installHook() {
  if (installed) return;
  try {
    var ProcessList = Java.use("com.android.server.am.ProcessList");
    var target = null;
    try {
      target = ProcessList.handleProcessStartedLocked.overload(
        "com.android.server.am.ProcessRecord", "int", "boolean", "long", "boolean"
      );
    } catch (e1) {
      // Fallback: enumerate overloads and pick the 5-arg one.
      var ovs = ProcessList.handleProcessStartedLocked.overloads;
      for (var i = 0; i < ovs.length; i++) {
        if (ovs[i].argumentTypes.length === 5) { target = ovs[i]; break; }
      }
    }
    if (!target) {
      emit("SYS|AMS_HOOK_FAIL|no_5arg_overload");
      return;
    }
    target.implementation = function (record, pid, usingWrapper, expectedStartSeq, procAttached) {
      try {
        var pn = null;
        try { pn = record.processName.value; } catch (e1) {}
        if (!pn || typeof pn !== "string") {
          try { pn = String(record.processName); } catch (e2) {}
        }
        if (pn && pn.indexOf(PKG_PREFIX) === 0) {
          var oldVal = usingWrapper;
          usingWrapper = true;
          emit("SYS|AMS_TIMEOUT_EXTENDED|pkg=" + pn + " pid=" + pid +
            " oldUsingWrapper=" + oldVal + " newUsingWrapper=true");
        }
      } catch (e) {
        emit("SYS|AMS_HOOK_ERR|" + String(e));
      }
      return this.handleProcessStartedLocked(record, pid, usingWrapper, expectedStartSeq, procAttached);
    };
    installed = true;
    emit("SYS|AMS_HOOK_READY");
  } catch (e) {
    emit("SYS|AMS_HOOK_FAIL|" + String(e));
  }
}

try {
  var avail = false;
  try { avail = Java.available; } catch (e0) {}
  emit("SYS|AMS_JAVA_AVAILABLE|" + avail);
  if (avail) {
    try {
      Java.performNow(function () {
        emit("SYS|AMS_PERFORM_NOW");
        installHook();
      });
    } catch (e1) {
      emit("SYS|AMS_PERFORM_NOW_ERR|" + String(e1));
      Java.perform(function () {
        emit("SYS|AMS_PERFORM");
        installHook();
      });
    }
  } else {
    Java.perform(function () {
      emit("SYS|AMS_PERFORM");
      installHook();
    });
  }
} catch (e) {
  emit("SYS|AMS_HOOK_FAIL|" + String(e));
}
