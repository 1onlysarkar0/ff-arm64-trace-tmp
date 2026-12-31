// =============================================================================
// extend_ams_timeout.js - Frida Java script injected into system_server.
//
// Hooks com.android.server.am.ProcessList.handleProcessStartedLocked
// (ProcessRecord, int, boolean, long, boolean) and forces usingWrapper=true for
// com.dts.freefiremax so AMS uses PROC_START_TIMEOUT_WITH_WRAPPER (1200s)
// instead of PROC_START_TIMEOUT (10s), giving the Frida spawn injector time to
// attach/load before the app is killed.
//
// Redaction: logs only pkg names + pids + marker lines. No payloads/tokens.
// =============================================================================
"use strict";

var PKG_PREFIX = "com.dts.freefiremax";
var installed = false;

function tryInstall() {
  if (installed) return;
  try {
    Java.perform(function () {
      var ProcessList = Java.use("com.android.server.am.ProcessList");
      var target = null;
      try {
        target = ProcessList.handleProcessStartedLocked.overload(
          "com.android.server.am.ProcessRecord", "int", "boolean", "long", "boolean"
        );
      } catch (e) {
        // Fallback: enumerate overloads and pick the 5-arg one.
        var ovs = ProcessList.handleProcessStartedLocked.overloads;
        for (var i = 0; i < ovs.length; i++) {
          if (ovs[i].argumentTypes.length === 5) { target = ovs[i]; break; }
        }
      }
      if (!target) {
        console.log("SYS|AMS_HOOK_FAIL|no_5arg_overload");
        return;
      }
      target.implementation = function (record, uid, boolFlag, time, usingWrapper) {
        try {
          if (record && record.processName) {
            var pn = record.processName;
            if (typeof pn === "string" && pn.indexOf(PKG_PREFIX) === 0) {
              usingWrapper = true;
              console.log("SYS|AMS_TIMEOUT_EXTENDED|pkg=" + pn + " pid=" + (record.pid ? record.pid : "-") + " uid=" + uid);
            }
          }
        } catch (e) {
          console.log("SYS|AMS_HOOK_ERR|" + String(e));
        }
        return this.handleProcessStartedLocked(record, uid, boolFlag, time, usingWrapper);
      };
      installed = true;
      console.log("SYS|AMS_HOOK_READY");
    });
  } catch (e) {
    console.log("SYS|AMS_HOOK_FAIL|" + String(e));
  }
}

setImmediate(tryInstall);
