// =============================================================================
// trace_arm64_ggp.js - ARM64 native Frida tracer for com.dts.freefiremax 2.136.1
//
// Redaction: logs ONLY lengths, small ints, 4-8 byte non-secret magic prefixes,
// module+RVA, opcodes and IsPatched booleans. Never logs full payloads, base64
// strings, tokens, or credentials.
// =============================================================================
"use strict";

const CFG = {
  // libil2cpp.so RVAs (2.136.1)
  IL2CPP_KALBAKOLACF: 0x40cbdf8,      // Tag94 wrapper
  IL2CPP_FBFCOJBFBFP: 0x40ccf3c,      // Tag108 wrapper
  IL2CPP_SYM86_DISP: 0x40cac14,       // sym86 dispatcher -> slot base+0xae30e98
  IL2CPP_SYM87_DISP: 0x40c9ecc,       // sym87 dispatcher -> slot base+0xae30ea0
  IL2CPP_ISPATCHED: 0x8de1088,        // IsPatched(id) -> bool
  IL2CPP_GETPATCH: 0x8de113c,         // GetPatch(id) -> patch ptr
  IL2CPP_PATCHED_TAIL_94: 0x89914ac,  // patched tag94 tail
  IL2CPP_PATCHED_TAIL_108: 0x8992710, // patched tag108 tail
  IL2CPP_SLOT_SYM86: 0xae30e98,
  IL2CPP_SLOT_SYM87: 0xae30ea0,
  // libGGP.so RVAs
  GGP_SYM86: 0x367d4,                 // cxa_current_primary_mal_exception
  GGP_SYM87: 0x3c978,                 // cxa_current_primary_set_exception
  GGP_SYM89: 0x41d08,                 // cxa_current_primary_free_exception
  GGP_JNI_ONLOAD: 0x4db50,
  SUMMARY_MS: 5000,
  MAX_SYS_RING: 40,
  PROBE_MS: 1000,
  BACKTRACE_FRAMES: 12,
};

const MAGIC94 = [0x2a, 0xab, 0x07, 0x4f];
const MAGIC_GGRE = [0x47, 0x47, 0x52, 0x45];
const MAGIC_GGRE_TAIL = [0x01, 0x01, 0x01, 0x00];
const MAGIC_KQSH_ASCII = "KqsH";

const state = {
  arch: Process.arch,
  pid: Process.id,
  seq: 0,
  start: Date.now(),
  il2cppBase: null,
  ggpBase: null,
  hookedIl2cpp: false,
  hookedGgp: false,
  hookedThorGfp: false,
  hookedDlopen: false,
  modulesSeen: {},
  gfpCalls: {},
  counts: {
    tag94: 0, tag108: 0, sym86: 0, sym87: 0,
    isPatched: 0, getPatch: 0, patchedTail94: 0, patchedTail108: 0,
    dlopenTarget: 0, dlopenAll: 0,
  },
  heartbeat: 0,
  probeScheduled: false,
  sym86Ops: {},
  sym87Ops: {},
  isPatchedIds: {},
  getPatchIds: {},
  magicHits: [],
  execRangesSeen: {},
  sysRing: [],
  tag94Hit: false,
  tag108Hit: false,
  stopSent: false,
};

/* ---------------- byte helpers ---------------- */
function toU8(buf) {
  if (!buf) return null;
  try { return new Uint8Array(buf); } catch (e) { return null; }
}
function readU8(addr, n) {
  try {
    if (!addr || addr.isNull()) return null;
    return toU8(Memory.readByteArray(addr, n));
  } catch (e) { return null; }
}
function hex(u8, maxN) {
  if (!u8) return "-";
  const n = Math.min(u8.length, maxN || 8);
  let s = "";
  for (let i = 0; i < n; i++) s += ("0" + u8[i].toString(16)).slice(-2);
  return s || "-";
}
function ascii(u8, maxN) {
  if (!u8) return "-";
  const n = Math.min(u8.length, maxN || 8);
  let s = "";
  for (let i = 0; i < n; i++) {
    const c = u8[i];
    s += (c >= 32 && c < 127) ? String.fromCharCode(c) : ".";
  }
  return s;
}
function startsWith(u8, pat) {
  if (!u8 || u8.length < pat.length) return false;
  for (let i = 0; i < pat.length; i++) if (u8[i] !== pat[i]) return false;
  return true;
}
function u32le(u8, off) {
  if (!u8 || u8.length < off + 4) return -1;
  return (u8[off] | (u8[off + 1] << 8) | (u8[off + 2] << 16) | (u8[off + 3] << 24)) >>> 0;
}
function log(line) {
  try { console.log(line); } catch (e) {}
}
function modTag(addr) {
  try {
    if (!addr || addr.isNull()) return "null";
    const m = Process.findModuleByAddress(addr);
    if (m) return m.name + "+0x" + addr.sub(m.base).toString(16);
  } catch (e) {}
  return addr.toString();
}
function sysRingPush(s) {
  try {
    state.sysRing.push(s);
    if (state.sysRing.length > CFG.MAX_SYS_RING) state.sysRing.shift();
  } catch (e) {}
}
function flushSysRing(tag) {
  try {
    for (let i = 0; i < state.sysRing.length; i++) {
      log("TRACE|SYSRING|" + tag + "|" + state.sysRing[i]);
    }
  } catch (e) {}
}

/* ---------------- pointer classifier (safe, read-only, no payload dump) ---------------- */
function classifyPtr(addr) {
  const out = {
    ptr: addr ? addr.toString() : "null",
    kind: "unknown",
    hdr: "-",
    nativeLen: -1, nativePrefixHex: "-", nativePrefixAscii: "-",
    il2StrLen: -1, il2StrHead4: "-",
    arrLen: -1, arrPrefixHex: "-", arrPrefixAscii: "-",
    magic94: false, magicGGRE: false, magicGGREFull: false, magicKqsH: false,
  };
  try {
    if (!addr || addr.isNull()) { out.kind = "null"; return out; }
    const b = readU8(addr, 0x30);
    if (!b) { out.kind = "unreadable"; return out; }
    out.hdr = hex(b, 8);

    // (1) native [u32 len][data...]; prefix reads capped at 8 bytes
    const n = u32le(b, 0);
    if (n > 0 && n <= 0x400000) {
      const d = readU8(addr.add(4), Math.min(8, n));
      if (d) {
        out.nativeLen = n;
        out.nativePrefixHex = hex(d, 8);
        out.nativePrefixAscii = ascii(d, 8);
        if (startsWith(d, MAGIC94)) out.magic94 = true;
        if (startsWith(d, MAGIC_GGRE)) {
          out.magicGGRE = true;
          if (d.length >= 8 &&
              d[4] === MAGIC_GGRE_TAIL[0] && d[5] === MAGIC_GGRE_TAIL[1] &&
              d[6] === MAGIC_GGRE_TAIL[2] && d[7] === MAGIC_GGRE_TAIL[3]) {
            out.magicGGREFull = true;
          }
        }
        if (startsWith(d, [0x4b, 0x71, 0x73, 0x48])) out.magicKqsH = true;
      }
    }

    // (2) Il2CppString: +0x10 int32 length, +0x14 UTF-16LE chars
    const slen = u32le(b, 0x10);
    if (slen > 0 && slen <= 4096) {
      const want = Math.min(4, slen);
      const sb = readU8(addr.add(0x14), want * 2);
      if (sb) {
        let s = "";
        let printable = true;
        for (let i = 0; i + 1 < sb.length; i += 2) {
          const c = sb[i] | (sb[i + 1] << 8);
          if (c < 32 || c > 126) { printable = false; break; }
          s += String.fromCharCode(c);
        }
        if (printable && s.length === want) {
          out.il2StrLen = slen;
          out.il2StrHead4 = s;
          if (want >= 4 && s === MAGIC_KQSH_ASCII) out.magicKqsH = true;
          out.kind = "il2cpp_string";
        }
      }
    }

    // (3) Il2CppArray: +0x18 u32 length, +0x20 elements ptr
    const alen = u32le(b, 0x18);
    if (alen > 0 && alen <= 0x400000) {
      let el = null;
      try { el = addr.add(0x20).readPointer(); } catch (e) { el = null; }
      if (el && !el.isNull()) {
        const d = readU8(el, Math.min(8, alen));
        if (d) {
          out.arrLen = alen;
          out.arrPrefixHex = hex(d, 8);
          out.arrPrefixAscii = ascii(d, 8);
          if (startsWith(d, MAGIC94)) out.magic94 = true;
          if (startsWith(d, MAGIC_GGRE)) {
            out.magicGGRE = true;
            if (d.length >= 8 &&
                d[4] === MAGIC_GGRE_TAIL[0] && d[5] === MAGIC_GGRE_TAIL[1] &&
                d[6] === MAGIC_GGRE_TAIL[2] && d[7] === MAGIC_GGRE_TAIL[3]) {
              out.magicGGREFull = true;
            }
          }
          if (startsWith(d, [0x4b, 0x71, 0x73, 0x48])) out.magicKqsH = true;
          if (out.kind === "unknown") out.kind = "il2cpp_array";
        }
      }
    }

    if (out.kind === "unknown" && out.nativeLen > 0) out.kind = "native_buf";
    return out;
  } catch (e) {
    out.kind = "err";
    return out;
  }
}
function fmtClassify(c) {
  if (!c) return "null";
  let s = "kind=" + c.kind + " hdr=" + c.hdr;
  if (c.nativeLen > 0) s += " nativeLen=" + c.nativeLen + " nativePrefixHex=" + c.nativePrefixHex + " nativePrefixAscii=" + c.nativePrefixAscii;
  if (c.il2StrLen > 0) s += " il2StrLen=" + c.il2StrLen + " il2StrHead4=" + c.il2StrHead4;
  if (c.arrLen > 0) s += " arrLen=" + c.arrLen + " arrPrefixHex=" + c.arrPrefixHex + " arrPrefixAscii=" + c.arrPrefixAscii;
  s += " m94=" + (c.magic94 ? 1 : 0) + " mGGRE=" + (c.magicGGRE ? 1 : 0) + " mGGREFull=" + (c.magicGGREFull ? 1 : 0) + " mKqsH=" + (c.magicKqsH ? 1 : 0);
  return s;
}
function isMagic94(c) {
  if (!c) return false;
  const hasBytes = c.magic94 || c.magicKqsH;
  const lenOk = (c.nativeLen === 68 || c.nativeLen === 92 ||
                 c.arrLen === 68 || c.arrLen === 92 ||
                 c.il2StrLen === 92);
  return hasBytes && lenOk;
}
function isMagic108(c) {
  if (!c) return false;
  const lenOk = (c.nativeLen >= 672 && c.nativeLen <= 683) ||
                (c.arrLen >= 672 && c.arrLen <= 683);
  return c.magicGGREFull && lenOk;
}

/* ---------------- executable maps / module probes ---------------- */
function snapshotExecMaps(tag) {
  try {
    let ranges = null;
    try { ranges = Process.enumerateRanges({ protection: "r-x", coalesce: true }); }
    catch (e1) { ranges = Process.enumerateRanges("r-x"); }
    for (let i = 0; i < ranges.length; i++) {
      const r = ranges[i];
      const key = r.base.toString() + ":" + r.size;
      if (state.execRangesSeen[key]) continue;
      state.execRangesSeen[key] = 1;
      if (r.size < 0x1000) continue;
      let mn = "anon";
      try {
        const m = Process.findModuleByAddress(r.base);
        if (m) mn = m.name;
      } catch (e) {}
      log("TRACE|MAPS|" + tag + "|base=" + r.base + " size=0x" + r.size.toString(16) + " prot=r-x file=" + mn);
    }
  } catch (e) {}
}

function onInterestingModule(name, m) {
  if (state.modulesSeen[name]) return;
  state.modulesSeen[name] = { base: m.base.toString(), size: m.size };
  log("TRACE|MODLOAD|name=" + name + " base=" + m.base + " size=0x" + m.size.toString(16) + " path=" + (m.path || "-"));
  const lname = name.toLowerCase();
  if (lname.indexOf("thor") !== -1) {
    installThorGfpHooks(m);
  }
  if (lname.indexOf("libggp") !== -1) {
    state.ggpBase = m.base;
    log("TRACE|GGP_BASE|base=" + m.base + " size=0x" + m.size.toString(16) +
      " sym86=" + m.base.add(CFG.GGP_SYM86) + " sym87=" + m.base.add(CFG.GGP_SYM87) +
      " sym89=" + m.base.add(CFG.GGP_SYM89) + " jni=" + m.base.add(CFG.GGP_JNI_ONLOAD));
    try {
      const syms = m.enumerateSymbols();
      log("TRACE|GGP_SYMS|total=" + syms.length);
      let shown = 0;
      for (let i = 0; i < syms.length && shown < 30; i++) {
        const sn = syms[i].name || "";
        if (/cxa|exception|mal_|GGP|ggp/i.test(sn)) {
          log("TRACE|GGP_SYM|name=" + sn + " addr=" + syms[i].address + " mod=" + modTag(syms[i].address));
          shown++;
        }
      }
      try {
        let rs = null;
        try { rs = m.enumerateRanges("r-x"); } catch (eA) { rs = m.enumerateRanges("---"); }
        if (rs) for (let j = 0; j < rs.length; j++) {
          log("TRACE|GGP_RANGE|base=" + rs[j].base + " size=0x" + rs[j].size.toString(16) + " prot=" + rs[j].protection);
        }
      } catch (eB) {}
    } catch (e) {}
    installGgpHooks(m.base);
  }
  if (lname.indexOf("libil2cpp") !== -1) {
    state.il2cppBase = m.base;
    log("TRACE|IL2CPP_BASE|base=" + m.base + " size=0x" + m.size.toString(16));
    installIl2cppHooks(m.base);
  }
}

function probeModules() {
  try {
    const mods = Process.enumerateModules();
    for (let i = 0; i < mods.length; i++) {
      const m = mods[i];
      const ln = m.name.toLowerCase();
      if (ln.indexOf("il2cpp") !== -1 || ln.indexOf("ggp") !== -1 || ln.indexOf("bifrost") !== -1 ||
          ln.indexOf("thor") !== -1 || ln.indexOf("anti") !== -1 || ln.indexOf("guard") !== -1 ||
          ln === "libmain.so" || ln === "libunity.so") {
        onInterestingModule(m.name, m);
      }
    }
  } catch (e) {}
}

// Lightweight lookup used by timers/dlopen callbacks. Unlike enumerateModules(),
// this avoids walking the complete linker module list while a constructor may
// still hold the linker lock.
const KNOWN_MODULE_NAMES = [
  "libil2cpp.so", "libGGP.so", "libggp.so", "libBifrost.so", "libbifrost.so",
  "libthor_utils.so", "libmain.so", "libunity.so",
];
function probeKnownModules() {
  for (let i = 0; i < KNOWN_MODULE_NAMES.length; i++) {
    const name = KNOWN_MODULE_NAMES[i];
    try {
      const m = Process.findModuleByName(name);
      if (m) onInterestingModule(m.name, m);
    } catch (e) {}
  }
}

function scheduleProbeKnown(delayMs) {
  if (state.probeScheduled) return;
  state.probeScheduled = true;
  setTimeout(function () {
    state.probeScheduled = false;
    try { probeKnownModules(); } catch (e) {}
  }, delayMs || 100);
}

/* ---------------- dlopen hooks ---------------- */
function hookDlopen() {
  if (state.hookedDlopen) return;
  try {
    const linker = Process.findModuleByName("linker64") || Process.findModuleByName("linker");
    const libc = Process.findModuleByName("libc.so");
    const targets = [];
    function add(mod, sym, label) {
      if (!mod) return;
      try {
        const a = mod.findExportByName(sym);
        if (a) targets.push({ label: label, addr: a });
      } catch (e) {}
    }
    if (linker) {
      add(linker, "android_dlopen_ext", "linker:android_dlopen_ext");
      add(linker, "__loader_dlopen", "linker:__loader_dlopen");
      add(linker, "dlopen", "linker:dlopen");
    }
    if (libc) add(libc, "dlopen", "libc:dlopen");
    if (targets.length === 0) return;
    state.hookedDlopen = true;
    for (let i = 0; i < targets.length; i++) {
      const t = targets[i];
      try {
        Interceptor.attach(t.addr, {
          onEnter: function (args) {
            try {
              this.p = args[0].readCString() || "";
              state.counts.dlopenAll++;
              if (state.counts.dlopenAll <= 160) {
                const base = this.p.split("/").pop();
                log("TRACE|DLOPEN_ENTER|n=" + state.counts.dlopenAll + " via=" + t.label + " base=" + base);
              }
            } catch (e) { this.p = ""; }
          },
          onLeave: function (rv) {
            try {
              const p = this.p || "";
              const lp = p.toLowerCase();
              if (lp.indexOf("il2cpp") !== -1 || lp.indexOf("ggp") !== -1 || lp.indexOf("bifrost") !== -1 ||
                  lp.indexOf("thor") !== -1 || lp.indexOf("anti") !== -1 || lp.indexOf("unity") !== -1 ||
                  lp.indexOf("main") !== -1) {
                if (lp.indexOf("il2cpp") !== -1 || lp.indexOf("ggp") !== -1 || lp.indexOf("bifrost") !== -1 ||
                    lp.indexOf("thor") !== -1 || lp.indexOf("anti") !== -1) {
                  state.counts.dlopenTarget++;
                  log("TRACE|DLOPEN|" + t.label + "|path=" + p + " ret=" + rv + " mod=" + modTag(rv));
                }
                scheduleProbeKnown(120);
              }
            } catch (e) {}
          }
        });
      } catch (e) {
        log("TRACE|ERR|dlopen_hook|" + t.label + " " + String(e));
      }
    }
    const labels = [];
    for (let i = 0; i < targets.length; i++) {
      labels.push(targets[i].label + "@" + targets[i].addr);
      log("TRACE|HOOK|dlopen_target|label=" + targets[i].label + " addr=" + targets[i].addr);
    }
    log("TRACE|HOOKS|dlopen=" + targets.length + " targets=" + labels.join(","));
  } catch (e) {}
}

/* ---------------- libil2cpp hooks ---------------- */
function installIl2cppHooks(base) {
  if (state.hookedIl2cpp) return;
  state.hookedIl2cpp = true;

  function attach(off, label, onEnter, onLeave) {
    try {
      Interceptor.attach(base.add(off), {
        onEnter: function (args) {
          try { if (onEnter) onEnter.call(this, args); } catch (e) {}
        },
        onLeave: function (rv) {
          try { if (onLeave) onLeave.call(this, rv); } catch (e) {}
        }
      });
    } catch (e) {
      log("TRACE|ERR|attach|" + label + " " + String(e));
    }
  }
  function readSlot(off) {
    try { return base.add(off).readPointer(); } catch (e) { return ptr(0); }
  }
  function a32(args, i) {
    try { return args[i].toInt32() >>> 0; } catch (e) { return 0; }
  }

  // IsPatched(id) -> bool
  attach(CFG.IL2CPP_ISPATCHED, "IsPatched", function (args) {
    this.id = a32(args, 0);
    state.counts.isPatched++;
    state.isPatchedIds[this.id] = state.isPatchedIds[this.id] || 0;
    state.isPatchedIds[this.id]++;
    this.logIt = (this.id === 0x32 || this.id === 0x3f || state.counts.isPatched <= 120);
  }, function (rv) {
    try {
      if (!this.logIt) return;
      const r = rv.toInt32();
      log("TRACE|ISPATCHED|id=0x" + this.id.toString(16) + " ret=" + r + " tid=" + Process.getCurrentThreadId());
    } catch (e) {}
  });

  // GetPatch(id) -> ptr
  attach(CFG.IL2CPP_GETPATCH, "GetPatch", function (args) {
    this.id = a32(args, 0);
    state.counts.getPatch++;
    state.getPatchIds[this.id] = (state.getPatchIds[this.id] || 0) + 1;
    this.logIt = (this.id === 0x32 || this.id === 0x3f || state.counts.getPatch <= 80);
    if (this.logIt) log("TRACE|GETPATCH|id=0x" + this.id.toString(16));
  }, function (rv) {
    try {
      if (!this.logIt) return;
      log("TRACE|GETPATCH_RET|id=0x" + this.id.toString(16) + " x0=" + rv + " mod=" + modTag(rv));
    } catch (e) {}
  });

  // patched tails removed (inline-hook footprint minimization).
  // lazy resolver removed (direct branch thunk only, unstable).

  function compactBacktrace(ctx) {
    try {
      const bt = Thread.backtrace(ctx, Backtracer.ACCURATE);
      const frames = [];
      for (let i = 0; i < bt.length && i < CFG.BACKTRACE_FRAMES; i++) frames.push(modTag(bt[i]));
      return frames.join(" <- ");
    } catch (e) { return "bt-err"; }
  }

  // KALBAKOLACF: Tag94 wrapper
  attach(CFG.IL2CPP_KALBAKOLACF, "KALBAKOLACF", function (args) {
    this.seq = ++state.seq;
    state.counts.tag94++;
    log("TRACE|ENTER|KALBAKOLACF|seq=" + this.seq + " w0=0x" + a32(args, 0).toString(16) +
      " w1=0x" + a32(args, 1).toString(16) + " x2=" + args[2] + " x3=" + args[3] +
      " x4=" + args[4] + " x5=" + args[5] + " x5mod=" + modTag(args[5]) +
      " x19=" + this.context.x19 + " x19mod=" + modTag(this.context.x19));
  }, function (rv) {
    try {
      const c = classifyPtr(rv);
      log("TRACE|LEAVE|KALBAKOLACF|seq=" + this.seq + " ret=" + rv + " " + fmtClassify(c) + " bt=" + compactBacktrace(this.context));
      if (isMagic94(c)) {
        state.tag94Hit = true;
        state.magicHits.push({ tag: "KALBAKOLACF", seq: this.seq, c: c });
        flushSysRing("MAGIC94_KALBAKOLACF");
        log("SUMMARY|MAGIC94|KALBAKOLACF|seq=" + this.seq + " " + fmtClassify(c));
        try {
          const bt = Thread.backtrace(this.context, Backtracer.ACCURATE);
          for (let i = 0; i < bt.length && i < CFG.BACKTRACE_FRAMES; i++) log("TRACE|BT|KALBAKOLACF|frame=" + i + " " + modTag(bt[i]));
        } catch (e) {}
        maybeStopBoth();
      }
    } catch (e) {}
  });

  // FBFCOJBFBFP: Tag108 wrapper
  attach(CFG.IL2CPP_FBFCOJBFBFP, "FBFCOJBFBFP", function (args) {
    this.seq = ++state.seq;
    state.counts.tag108++;
    log("TRACE|ENTER|FBFCOJBFBFP|seq=" + this.seq + " w0=0x" + a32(args, 0).toString(16) +
      " w1=0x" + a32(args, 1).toString(16) + " x2=" + args[2] + " x3=" + args[3] +
      " w19=0x" + (this.context.x19.toInt32() >>> 0).toString(16));
  }, function (rv) {
    try {
      const c = classifyPtr(rv);
      log("TRACE|LEAVE|FBFCOJBFBFP|seq=" + this.seq + " ret=" + rv + " " + fmtClassify(c) + " bt=" + compactBacktrace(this.context));
      if (isMagic108(c)) {
        state.tag108Hit = true;
        state.magicHits.push({ tag: "FBFCOJBFBFP", seq: this.seq, c: c });
        flushSysRing("MAGIC108_FBFCOJBFBFP");
        log("SUMMARY|MAGIC108|FBFCOJBFBFP|seq=" + this.seq + " " + fmtClassify(c));
        try {
          const bt = Thread.backtrace(this.context, Backtracer.ACCURATE);
          for (let i = 0; i < bt.length && i < CFG.BACKTRACE_FRAMES; i++) log("TRACE|BT|FBFCOJBFBFP|frame=" + i + " " + modTag(bt[i]));
        } catch (e) {}
        maybeStopBoth();
      }
    } catch (e) {}
  });

  // sym86 dispatcher
  attach(CFG.IL2CPP_SYM86_DISP, "Sym86Disp", function (args) {
    this.seq = ++state.seq;
    state.counts.sym86++;
    const op = a32(args, 0);
    const md = a32(args, 1);
    state.sym86Ops[op] = (state.sym86Ops[op] || 0) + 1;
    const sv = readSlot(CFG.IL2CPP_SLOT_SYM86);
    log("TRACE|ENTER|SYM86_DISP|seq=" + this.seq + " w0=0x" + op.toString(16) + " w1=0x" + md.toString(16) +
      " w2=0x" + a32(args, 2).toString(16) + " w3=0x" + a32(args, 3).toString(16) +
      " x4=" + args[4] + " x5=" + args[5] + " x5mod=" + modTag(args[5]) + " x6=" + args[6] +
      " slot=0x" + sv.toString() + " slotmod=" + modTag(sv));
  }, function (rv) {
    try {
      const c = classifyPtr(rv);
      log("TRACE|LEAVE|SYM86_DISP|seq=" + this.seq + " ret=" + rv + " " + fmtClassify(c));
      if (isMagic94(c) || isMagic108(c)) {
        state.magicHits.push({ tag: "SYM86_DISP", seq: this.seq, c: c });
        log("SUMMARY|MAGIC|SYM86_DISP|seq=" + this.seq + " " + fmtClassify(c));
        flushSysRing("MAGIC_SYM86_DISP");
      }
    } catch (e) {}
  });

  // sym87 dispatcher
  attach(CFG.IL2CPP_SYM87_DISP, "Sym87Disp", function (args) {
    this.seq = ++state.seq;
    state.counts.sym87++;
    const op = a32(args, 0);
    const md = a32(args, 1);
    state.sym87Ops[op] = (state.sym87Ops[op] || 0) + 1;
    const sv = readSlot(CFG.IL2CPP_SLOT_SYM87);
    log("TRACE|ENTER|SYM87_DISP|seq=" + this.seq + " w0=0x" + op.toString(16) + " w1=0x" + md.toString(16) +
      " w2=0x" + a32(args, 2).toString(16) + " w3=0x" + a32(args, 3).toString(16) +
      " x4=" + args[4] + " x5=" + args[5] + " x6=" + args[6] + " x7=" + args[7] +
      " slot=0x" + sv.toString() + " slotmod=" + modTag(sv));
  }, function (rv) {
    try {
      const c = classifyPtr(rv);
      log("TRACE|LEAVE|SYM87_DISP|seq=" + this.seq + " ret=" + rv + " " + fmtClassify(c));
    } catch (e) {}
  });

  // release opcode 0x69 dispatcher removed (bytes decode as garbage).

  log("TRACE|HOOKS|il2cpp=installed base=" + base);
}

function maybeStopBoth() {
  try {
    if (state.tag94Hit && state.tag108Hit && !state.stopSent) {
      state.stopSent = true;
      log("SUMMARY|STOP|both_wrappers_hit tag94=1 tag108=1");
      try { send({ type: "stop", tag94: 1, tag108: 1 }); } catch (e) {}
    }
  } catch (e) {}
}

/* ---------------- libthor_utils global_func_ptr table ---------------- */
function installThorGfpHooks(m) {
  if (state.hookedThorGfp) return;
  let table = null;
  try { table = m.findExportByName("global_func_ptr"); } catch (e) {}
  if (!table) {
    try { table = Module.findExportByName("libthor_utils.so", "global_func_ptr"); } catch (e) {}
  }
  if (!table) {
    log("TRACE|GFP|export_missing mod=" + m.name + " base=" + m.base);
    return;
  }
  state.hookedThorGfp = true;
  log("TRACE|GFP_TABLE|table=" + table + " mod=" + modTag(table));
  for (let i = 0; i < 10; i++) {
    let fp = null;
    try { fp = table.add(i * 8).readPointer(); } catch (e) { fp = null; }
    if (!fp || fp.isNull()) {
      log("TRACE|GFP_SLOT|i=" + i + " target=null");
      continue;
    }
    log("TRACE|GFP_SLOT|i=" + i + " target=" + modTag(fp));
    (function (idx, addr) {
      try {
        Interceptor.attach(addr, {
          onEnter: function (args) {
            const n = (state.gfpCalls[idx] || 0) + 1;
            state.gfpCalls[idx] = n;
            this.gfpSeq = n;
            this.logIt = n <= 160;
            if (this.logIt) {
              log("TRACE|ENTER|GFP" + idx + "|n=" + n +
                " x0=" + args[0] + " x0mod=" + modTag(args[0]) +
                " x1=" + args[1] + " x1mod=" + modTag(args[1]) +
                " x2=" + args[2] + " x2mod=" + modTag(args[2]) +
                " x3=" + args[3] + " x3mod=" + modTag(args[3]) +
                " x4=" + args[4] + " x5=" + args[5]);
              if (idx === 4 && n <= 2) {
                try {
                  const bt = Thread.backtrace(this.context, Backtracer.ACCURATE);
                  const frames = [];
                  for (let bi = 0; bi < bt.length && bi < 12; bi++) frames.push(modTag(bt[bi]));
                  log("TRACE|BT|GFP4|frames=" + frames.join(" <- "));
                } catch (eBt) {}
              }
            }
          },
          onLeave: function (rv) {
            if (!this.logIt) return;
            try {
              const c = classifyPtr(rv);
              log("TRACE|LEAVE|GFP" + idx + "|n=" + this.gfpSeq +
                " rv=" + rv + " rvmod=" + modTag(rv) + " " + fmtClassify(c));
            } catch (e) {}
          }
        });
      } catch (e) {
        log("TRACE|ERR|attach_gfp" + idx + " " + String(e));
      }
    })(i, fp);
  }
}

/* ---------------- libGGP direct hooks ---------------- */
function installGgpHooks(base) {
  if (state.hookedGgp) return;
  state.hookedGgp = true;
  const items = [
    { name: "GGP_SYM86", off: CFG.GGP_SYM86 },
    { name: "GGP_SYM87", off: CFG.GGP_SYM87 },
    { name: "GGP_SYM89", off: CFG.GGP_SYM89 },
    { name: "GGP_JNI", off: CFG.GGP_JNI_ONLOAD },
  ];
  for (let i = 0; i < items.length; i++) {
    const it = items[i];
    try {
      Interceptor.attach(base.add(it.off), {
        onEnter: function (args) {
          try {
            this.seq = ++state.seq;
            log("TRACE|ENTER|" + it.name + "|seq=" + this.seq + " addr=" + base.add(it.off) +
              " w0=0x" + (args[0].toInt32() >>> 0).toString(16) +
              " w1=0x" + (args[1].toInt32() >>> 0).toString(16) +
              " x2=" + args[2] + " x3=" + args[3] + " x5=" + args[5]);
          } catch (e) {}
        },
        onLeave: function (rv) {
          try {
            const c = classifyPtr(rv);
            log("TRACE|LEAVE|" + it.name + "|seq=" + this.seq + " x0=" + rv + " " + fmtClassify(c));
          } catch (e) {}
        }
      });
    } catch (e) {
      log("TRACE|ERR|attach_ggp|" + it.name + " " + String(e));
    }
  }
  log("TRACE|HOOKS|ggp=installed base=" + base);
}

/* ---------------- periodic ---------------- */
function emitSummary() {
  try {
    function opStr(o) {
      return Object.keys(o).map(function (k) { return "0x" + Number(k).toString(16) + ":" + o[k]; }).join(",");
    }
    log("SUMMARY|tick|tag94=" + state.counts.tag94 + " tag108=" + state.counts.tag108 +
      " sym86=" + state.counts.sym86 + " sym87=" + state.counts.sym87 +
      " isPatched=" + state.counts.isPatched +
      " getPatch=" + state.counts.getPatch + " tail94=" + state.counts.patchedTail94 +
      " tail108=" + state.counts.patchedTail108 + " dlopenTarget=" + state.counts.dlopenTarget +
      " magicHits=" + state.magicHits.length +
      " dlopenAll=" + state.counts.dlopenAll +
      " il2cpp=" + (state.il2cppBase ? state.il2cppBase : "null") +
      " ggp=" + (state.ggpBase ? state.ggpBase : "null") +
      " thorGfp=" + (state.hookedThorGfp ? 1 : 0) +
      " execRanges=" + Object.keys(state.execRangesSeen).length);
    log("SUMMARY|ops86|" + opStr(state.sym86Ops));
    log("SUMMARY|ops87|" + opStr(state.sym87Ops));
    const ip = [];
    const keys = Object.keys(state.isPatchedIds);
    for (let i = 0; i < keys.length && i < 60; i++) ip.push("0x" + Number(keys[i]).toString(16) + ":" + state.isPatchedIds[keys[i]]);
    log("SUMMARY|isPatchedIds|" + ip.join(","));
    const gfp = [];
    const gkeys = Object.keys(state.gfpCalls);
    for (let i = 0; i < gkeys.length; i++) gfp.push("g" + gkeys[i] + ":" + state.gfpCalls[gkeys[i]]);
    log("SUMMARY|gfpCalls|" + gfp.join(","));
  } catch (e) {}
}

function emitHeartbeat() {
  try {
    state.heartbeat++;
    log("SUMMARY|heartbeat|n=" + state.heartbeat +
      " dlopenAll=" + state.counts.dlopenAll +
      " dlopenTarget=" + state.counts.dlopenTarget +
      " il2cppHook=" + (state.hookedIl2cpp ? 1 : 0) +
      " ggpHook=" + (state.hookedGgp ? 1 : 0) +
      " gfpHook=" + (state.hookedThorGfp ? 1 : 0) +
      " tag94=" + state.counts.tag94 + " tag108=" + state.counts.tag108 +
      " sym86=" + state.counts.sym86 + " sym87=" + state.counts.sym87);
  } catch (e) {}
}

/* ---------------- init ---------------- */
log("TRACE|START|arch=" + state.arch + " pid=" + state.pid + " frida_runtime=js");
log("TRACE|CONFIG|il2cpp_w94=0x" + CFG.IL2CPP_KALBAKOLACF.toString(16) +
  " il2cpp_w108=0x" + CFG.IL2CPP_FBFCOJBFBFP.toString(16) +
  " disp86=0x" + CFG.IL2CPP_SYM86_DISP.toString(16) +
  " disp87=0x" + CFG.IL2CPP_SYM87_DISP.toString(16) +
  " slot86=0x" + CFG.IL2CPP_SLOT_SYM86.toString(16) +
  " slot87=0x" + CFG.IL2CPP_SLOT_SYM87.toString(16) +
  " isPatched=0x" + CFG.IL2CPP_ISPATCHED.toString(16));

probeModules();
hookDlopen();
probeKnownModules();
snapshotExecMaps("init");

// Heartbeat is deliberately independent of module enumeration. It proves the
// Frida JS event loop is alive even while the linker lock is held.
setInterval(emitHeartbeat, 2000);
setInterval(function () {
  try {
    if (!state.hookedDlopen) hookDlopen();
    probeKnownModules();
  } catch (e) {}
}, CFG.PROBE_MS);

setInterval(function () {
  try { emitSummary(); } catch (e) {}
}, CFG.SUMMARY_MS);

setInterval(function () {
  try { snapshotExecMaps("tick"); } catch (e) {}
}, 30000);
