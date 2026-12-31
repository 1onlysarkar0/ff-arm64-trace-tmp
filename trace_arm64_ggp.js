// =============================================================================
// trace_arm64_ggp.js — Frida 16/17-compatible ARM64 native tracer for
// com.dts.freefiremax (Free Fire MAX 2.136.1), native ARM64.
//
// Reads from / writes nothing secret: logs only lengths, small ints, 4-8 byte
// magic prefixes, module+RVA, opcodes. No credentials/tokens/payloads ever.
//
// Host launch:
//   frida -U -f com.dts.freefiremax -l trace_arm64_ggp.js -o /path/trace.log
//   frida -U -F -l trace_arm64_ggp.js -o /path/trace.log   (attach to running app)
//
// Requires rooted android-arm64 AVD with frida-server (android-arm64).
// =============================================================================

"use strict";

/* ---------- config ---------- */
const CFG = {
  LOG_FILE: "/data/local/tmp/trace_arm64_ggp.log", // host redirects frida stdout; kept as hint
  SUMMARY_INTERVAL_MS: 5000,
  RING_CAP: 2000,
  // libil2cpp.so RVAs (2.136.1)
  IL2CPP_KALBAKOLACF: 0x40cbdf8,  // Tag94 wrapper DAPAGLLINEL.KALBAKOLACF (0x40CBDF8)
  IL2CPP_FBFCOJBFBFP: 0x40ccf3c,  // Tag108 wrapper FBFCOJBFBFP (0x40CCF3C)
  IL2CPP_SYM86_DISP: 0x40cac14,   // libil2cpp sym86 dispatcher
  IL2CPP_SYM87_DISP: 0x40c9ecc,   // libil2cpp sym87 dispatcher
  IL2CPP_RELEASE_69: 0x40c9554,   // JBPJKKEJPMM release
  // libGGP.so RVAs (base-relative, ELF PIE)
  GGP_SYM86: 0x367d4,             // GHBAAOMLKEI / cxa_current_primary_mal_exception
  GGP_SYM87: 0x3c978,             // DNICBHNDCJL / cxa_current_primary_set_exception
  GGP_SYM89: 0x41d08,             // cxa_current_primary_free_exception
  GGP_JNI_ONLOAD: 0x4db50,
  GGP_INIT_ARRAY_0: 0x1254a0,     // -> 0x71f74
};
const MAGIC_TAG94_PREFIX = [0x2a, 0xab, 0x07, 0x4f]; // base64 wire prefix "KqsH"
const MAGIC_TAG108_PREFIX = [0x47, 0x47, 0x52, 0x45]; // "GGRE"

/* ---------- tiny ring + utils ---------- */
const ring = [];
let ringIdx = 0;
function ringPush(line) {
  if (ring.length < CFG.RING_CAP) ring.push(line);
  else ring[ringIdx % CFG.RING_CAP] = line;
  ringIdx++;
}
function log(line) {
  try { console.log(line); } catch (e) {}
  ringPush(line);
}
function safeReadBytes(addr, maxLen) {
  try {
    if (addr.isNull()) return null;
    const len = Math.min(maxLen || 16, 16);
    return Memory.readByteArray(addr, len);
  } catch (e) { return null; }
}
function hex(b) {
  if (!b) return "";
  let s = "";
  for (let i = 0; i < b.length; i++) s += ("0" + b[i].toString(16)).slice(-2) + " ";
  return s.trim();
}
function ascii(b) {
  if (!b) return "";
  let s = "";
  for (let i = 0; i < b.length; i++) {
    const c = b[i];
    s += (c >= 32 && c < 127) ? String.fromCharCode(c) : ".";
  }
  return s;
}
function hasMagic(buf, magic) {
  if (!buf || buf.length < magic.length) return false;
  for (let i = 0; i < magic.length; i++) if (buf[i] !== magic[i]) return false;
  return true;
}
function moduleBase(name) {
  const m = Process.findModuleByName(name);
  return m ? m.base : null;
}
function moduleSize(name) {
  const m = Process.findModuleByName(name);
  return m ? m.size : 0;
}

/* ---------- state ---------- */
const state = {
  arch: Process.arch,
  pid: Process.getCurrentThreadId ? Process.getCurrentThreadId() : -1,
  startTime: Date.now(),
  mods: { il2cpp: null, ggp: null },
  counts: { tag94: 0, tag108: 0, sym86: 0, sym87: 0, dlopen: 0, mmap: 0 },
  magicHits: [],
  execRegions: [],
  modulesSeen: [],
  sym86Opcodes: {},
  sym87Opcodes: {},
  ggpBase: null,
  il2cppBase: null,
  hookSeq: 0,
};

/* ---------- maps snapshot diff ---------- */
function readMaps() {
  try {
    const txt = File.read("/proc/self/maps"); // may not exist on all frida builds; fallback below
    return txt;
  } catch (e) {
    return "";
  }
}
function parseMapsLine(line) {
  const m = /^([0-9a-fA-F]+)-([0-9a-fA-F]+)\s+([rwxsp-]{4})\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+:\s*[0-9a-fA-F]+\s+\d+\s*(.*)$/.exec(line.trim());
  if (!m) return null;
  return {
    start: ptr("0x" + m[1]),
    end: ptr("0x" + m[2]),
    perms: m[3],
    pathname: m[4].trim(),
    exec: m[3].indexOf("x") !== -1,
  };
}
function snapshotMaps() {
  const out = [];
  try {
    const ranges = Process.enumerateRanges({ protection: "r-x", coalesce: true });
    for (const r of ranges) {
      const info = { base: r.base, size: r.size, file: "" };
      try { info.file = Module.findBaseAddress(r.base) ? Module.findBaseAddress(r.base).toString() : ""; } catch (_) {}
      out.push(info);
    }
  } catch (e) {}
  return out;
}
function logMapsDiff(tag) {
  try {
    const cur = snapshotMaps();
    const seen = new Set(state.execRegions.map(r => r.base.toString()));
    for (const r of cur) {
      if (!seen.has(r.base.toString())) {
        state.execRegions.push(r);
        log("TRACE|MAPS|" + tag + "|base=" + r.base + " size=" + r.size + " file=" + r.file + " exec=1");
      }
    }
  } catch (e) {}
}

/* ---------- module load / dlopen hook ---------- */
function onModuleLoaded(name, base, size) {
  const key = name.toLowerCase();
  const isGgp = key.indexOf("ggp") !== -1 || key.indexOf("bifrost") !== -1;
  const isIl2cpp = key.indexOf("il2cpp") !== -1;
  if (isIl2cpp) state.mods.il2cpp = { base, size, name };
  if (isGgp) state.mods.ggp = { base, size, name };
  log("TRACE|MODLOAD|" + name + "|base=" + base + " size=" + size + " ggp=" + (isGgp ? 1 : 0) + " il2cpp=" + (isIl2cpp ? 1 : 0));
  if (isGgp) {
    state.ggpBase = base;
    log("TRACE|GGP_BASE|base=" + base + " size=" + size +
      " sym86=" + base.add(CFG.GGP_SYM86) +
      " sym87=" + base.add(CFG.GGP_SYM87) +
      " sym89=" + base.add(CFG.GGP_SYM89) +
      " jni_onload=" + base.add(CFG.GGP_JNI_ONLOAD));
    attachGgpHooks(base);
  }
  if (isIl2cpp) {
    state.il2cppBase = base;
    log("TRACE|IL2CPP_BASE|base=" + base + " size=" + size);
    attachIl2cppHooks(base);
  }
  state.modulesSeen.push({ name, base: base.toString(), size });
  logMapsDiff("modload");
}

function hookDlopen() {
  const libc = Process.getModuleByName("libc.so") || Process.findModuleByName("libc.so");
  const linker = Process.getModuleByName("linker64") || Process.findModuleByName("linker64") ||
                 Process.getModuleByName("linker") || Process.findModuleByName("linker");
  const targets = [];
  if (linker) {
    ["android_dlopen_ext", "__loader_dlopen", "dlopen"].forEach(function (s) {
      const a = linker.getExportByName(s);
      if (a) targets.push({ name: "linker:" + s, addr: a });
    });
  }
  if (libc) {
    const a = libc.getExportByName("dlopen");
    if (a) targets.push({ name: "libc:dlopen", addr: a });
  }
  targets.forEach(function (t) {
    try {
      Interceptor.attach(t.addr, {
        onEnter: function (args) {
          state.counts.dlopen++;
          try { this.path = args[0].readCString ? args[0].readCString() : "<ptr>"; } catch (e) { this.path = "<err>"; }
        },
        onLeave: function (retval) {
          try {
            const p = this.path || "";
            const isTarget = p.indexOf("libil2cpp") !== -1 || p.indexOf("libGGP") !== -1 || p.indexOf("libggp") !== -1 || p.indexOf("bifrost") !== -1;
            log("TRACE|DLOPEN|" + t.name + "|path=" + p.replace(/\n/g, " ") + " ret=" + retval + " target=" + (isTarget ? 1 : 0));
            if (isTarget && !retval.isNull()) {
              // poll for module appearance shortly after
              setTimeout(function () { probeModules(); }, 200);
            }
          } catch (e) {}
        }
      });
    } catch (e) { log("TRACE|ERR|dlopen_hook=" + t.name + " " + String(e)); }
  });
}

/* ---------- safe memory read for pointers ---------- */
function readPtrLenAndMagic(addr) {
  // returns {len, prefixHex, prefixAscii, magicTag94, magicTag108} or null
  try {
    if (addr.isNull()) return null;
    const hdr = Memory.readByteArray(addr, 8);
    if (!hdr) return null;
    const len = hdr[0] | (hdr[1] << 8) | (hdr[2] << 16) | (hdr[3] << 24);
    const sane = len >= 0 && len <= 0x400000;
    const m94 = hasMagic(hdr, MAGIC_TAG94_PREFIX);
    const m108 = hasMagic(hdr, MAGIC_TAG108_PREFIX);
    return { len, sane, prefixHex: hex(hdr), prefixAscii: ascii(hdr), m94, m108 };
  } catch (e) { return null; }
}

/* ---------- il2cpp hooks ---------- */
function attachIl2cppHooks(base) {
  if (state._il2cppHooked) return;
  state._il2cppHooked = true;

  // KALBAKOLACF tag94 wrapper
  Interceptor.attach(base.add(CFG.IL2CPP_KALBAKOLACF), {
    onEnter: function (args) {
      this.tid = Process.getCurrentThreadId();
      this.seq = state.hookSeq++;
      this.start = Date.now();
      state.counts.tag94++;
      try { this.w0 = args[0].toInt32(); } catch (e) { this.w0 = -1; }
      try { this.w1 = args[1].toInt32(); } catch (e) { this.w1 = -1; }
      try { this.x5 = args[4]; } catch (e) { this.x5 = ptr(0); }
      try { this.x5raw = this.x5.readUInt ? this.x5.readUInt() : -1; } catch (e) { this.x5raw = -1; }
      log("TRACE|ENTER|KALBAKOLACF|seq=" + this.seq + " w0=0x" + this.w0.toString(16) +
        " w1=0x" + this.w1.toString(16) + " x5=" + this.x5 + " x5raw=" + this.x5raw);
    },
    onLeave: function (retval) {
      try {
        const info = readPtrLenAndMagic(retval);
        const line = "TRACE|LEAVE|KALBAKOLACF|seq=" + this.seq + " ret=" + retval +
          " len=" + (info ? info.len : -1) + " sane=" + (info ? info.sane : 0) +
          " prefix=" + (info ? info.prefixHex : "-") + " ascii=" + (info ? info.prefixAscii : "-") +
          " m94=" + (info ? info.m94 : 0) + " m108=" + (info ? info.m108 : 0);
        log(line);
        if (info && (info.m94 || info.m108 || (info.sane && info.len >= 64))) {
          state.magicHits.push({ wrapper: "KALBAKOLACF", seq: this.seq, ret: retval.toString(), len: info.len });
          log("SUMMARY|MAGIC|KALBAKOLACF|seq=" + this.seq + " len=" + info.len + " prefix=" + info.prefixHex);
        }
        // backtrace only on interesting returns
        if (info && (info.m94 || info.m108)) {
          try {
            const bt = Thread.backtrace(this.context, Backtracer.ACCURATE).map(DebugSymbol.fromAddress);
            bt.forEach(function (s) { log("TRACE|BT|KALBAKOLACF|seq=" + this.seq + " " + s.moduleName + "+" + (s.offset ? s.offset.toString(16) : "?")); }, this);
          } catch (e) {}
        }
      } catch (e) {}
    }
  });

  // FBFCOJBFBFP tag108 wrapper
  Interceptor.attach(base.add(CFG.IL2CPP_FBFCOJBFBFP), {
    onEnter: function (args) {
      this.tid = Process.getCurrentThreadId();
      this.seq = state.hookSeq++;
      this.start = Date.now();
      state.counts.tag108++;
      try { this.w0 = args[0].toInt32(); } catch (e) { this.w0 = -1; }
      try { this.w1 = args[1].toInt32(); } catch (e) { this.w1 = -1; }
      log("TRACE|ENTER|FBFCOJBFBFP|seq=" + this.seq + " w0=0x" + this.w0.toString(16) +
        " w1=0x" + this.w1.toString(16));
    },
    onLeave: function (retval) {
      try {
        const info = readPtrLenAndMagic(retval);
        const line = "TRACE|LEAVE|FBFCOJBFBFP|seq=" + this.seq + " ret=" + retval +
          " len=" + (info ? info.len : -1) + " sane=" + (info ? info.sane : 0) +
          " prefix=" + (info ? info.prefixHex : "-") + " ascii=" + (info ? info.prefixAscii : "-") +
          " m94=" + (info ? info.m94 : 0) + " m108=" + (info ? info.m108 : 0);
        log(line);
        if (info && (info.m94 || info.m108 || (info.sane && info.len >= 64))) {
          state.magicHits.push({ wrapper: "FBFCOJBFBFP", seq: this.seq, ret: retval.toString(), len: info.len });
          log("SUMMARY|MAGIC|FBFCOJBFBFP|seq=" + this.seq + " len=" + info.len + " prefix=" + info.prefixHex);
        }
        if (info && (info.m94 || info.m108)) {
          try {
            const bt = Thread.backtrace(this.context, Backtracer.ACCURATE).map(DebugSymbol.fromAddress);
            bt.forEach(function (s) { log("TRACE|BT|FBFCOJBFBFP|seq=" + this.seq + " " + s.moduleName + "+" + (s.offset ? s.offset.toString(16) : "?")); }, this);
          } catch (e) {}
        }
      } catch (e) {}
    }
  });

  // sym86 dispatcher (libil2cpp -> libGGP cxa_current_primary_mal_exception)
  Interceptor.attach(base.add(CFG.IL2CPP_SYM86_DISP), {
    onEnter: function (args) {
      this.seq = state.hookSeq++;
      state.counts.sym86++;
      try { this.w0 = args[0].toInt32(); } catch (e) { this.w0 = -1; }
      try { this.w1 = args[1].toInt32(); } catch (e) { this.w1 = -1; }
      try { this.x5 = args[4]; } catch (e) { this.x5 = ptr(0); }
      try { this.x5raw = this.x5.readUInt ? this.x5.readUInt() : -1; } catch (e) { this.x5raw = -1; }
      state.sym86Opcodes[this.w0] = (state.sym86Opcodes[this.w0] || 0) + 1;
      log("TRACE|ENTER|SYM86_DISP|seq=" + this.seq + " w0_opcode=0x" + this.w0.toString(16) +
        " w1_mode=0x" + this.w1.toString(16) + " x5=" + this.x5 + " x5raw=" + this.x5raw);
    },
    onLeave: function (retval) {
      try {
        const info = readPtrLenAndMagic(retval);
        log("TRACE|LEAVE|SYM86_DISP|seq=" + this.seq + " ret=" + retval +
          " len=" + (info ? info.len : -1) + " sane=" + (info ? info.sane : 0) +
          " prefix=" + (info ? info.prefixHex : "-"));
        if (info && (info.m94 || info.m108)) {
          state.magicHits.push({ target: "sym86_disp", seq: this.seq, ret: retval.toString(), len: info.len });
          log("SUMMARY|MAGIC|SYM86_DISP|seq=" + this.seq + " len=" + info.len + " prefix=" + info.prefixHex);
        }
      } catch (e) {}
    }
  });

  // sym87 dispatcher
  Interceptor.attach(base.add(CFG.IL2CPP_SYM87_DISP), {
    onEnter: function (args) {
      this.seq = state.hookSeq++;
      state.counts.sym87++;
      try { this.w0 = args[0].toInt32(); } catch (e) { this.w0 = -1; }
      try { this.w1 = args[1].toInt32(); } catch (e) { this.w1 = -1; }
      state.sym87Opcodes[this.w0] = (state.sym87Opcodes[this.w0] || 0) + 1;
      log("TRACE|ENTER|SYM87_DISP|seq=" + this.seq + " w0_opcode=0x" + this.w0.toString(16) +
        " w1_mode=0x" + this.w1.toString(16));
    },
    onLeave: function (retval) {
      try {
        const info = readPtrLenAndMagic(retval);
        log("TRACE|LEAVE|SYM87_DISP|seq=" + this.seq + " ret=" + retval +
          " len=" + (info ? info.len : -1) + " sane=" + (info ? info.sane : 0));
      } catch (e) {}
    }
  });

  // release opcode 0x69
  Interceptor.attach(base.add(CFG.IL2CPP_RELEASE_69), {
    onLeave: function (retval) {
      try { log("TRACE|LEAVE|RELEASE_69|ret=" + retval); } catch (e) {}
    }
  });
}

/* ---------- ggp direct hooks ---------- */
function attachGgpHooks(base) {
  if (state._ggpHooked) return;
  state._ggpHooked = true;
  ["sym86", "sym87", "sym89", "jni_onload"].forEach(function (n) {
    const rva = n === "sym86" ? CFG.GGP_SYM86 : n === "sym87" ? CFG.GGP_SYM87 : n === "sym89" ? CFG.GGP_SYM89 : CFG.GGP_JNI_ONLOAD;
    Interceptor.attach(base.add(rva), {
      onEnter: function (args) {
        try {
          const a0 = args[0].toInt32();
          const a1 = args[1].toInt32();
          log("TRACE|ENTER|GGP_" + n.toUpperCase() + "|addr=" + base.add(rva) + " w0=0x" + a0.toString(16) + " w1=0x" + a1.toString(16));
        } catch (e) {}
      },
      onLeave: function (retval) {
        try { log("TRACE|LEAVE|GGP_" + n.toUpperCase() + "|addr=" + base.add(rva) + " x0=" + retval); } catch (e) {}
      }
    });
  });
}

/* ---------- openat / property_get / cxa exception hooks ---------- */
function hookSystem() {
  const libc = Process.getModuleByName("libc.so") || Process.findModuleByName("libc.so");
  if (!libc) return;
  ["openat", "__system_property_get"].forEach(function (s) {
    const a = libc.getExportByName(s);
    if (!a) return;
    Interceptor.attach(a, {
      onEnter: function (args) {
        try {
          const p = s === "openat" ? (args[1] ? args[1].readCString() : "<null>") : (args[0] ? args[0].readCString() : "<null>");
          log("TRACE|SYS|" + s + "|path=" + (p || "").replace(/\n/g, " ").slice(0, 120));
        } catch (e) {}
      }
    });
  });
  // cxa_current_primary_mal_exception / set_exception if exported by name in libGGP dynsym (0 named syms, so resolve by RVA instead - done above)
}

/* ---------- module polling ---------- */
function probeModules() {
  ["libil2cpp.so", "libGGP.so", "libBifrost.so", "libmain.so", "libunity.so"].forEach(function (name) {
    const m = Process.findModuleByName(name);
    if (m && !state.modulesSeen.some(s => s.name === name)) {
      onModuleLoaded(name, m.base, m.size);
    }
  });
}

/* ---------- init ---------- */
log("TRACE|START|arch=" + state.arch + " pid=" + state.pid + " frida=16/17-compatible");
log("TRACE|CONFIG|il2cpp_tag94=0x" + CFG.IL2CPP_KALBAKOLACF.toString(16) +
  " il2cpp_tag108=0x" + CFG.IL2CPP_FBFCOJBFBFP.toString(16) +
  " il2cpp_sym86=0x" + CFG.IL2CPP_SYM86_DISP.toString(16) +
  " il2cpp_sym87=0x" + CFG.IL2CPP_SYM87_DISP.toString(16) +
  " ggp_sym86=0x" + CFG.GGP_SYM86.toString(16) + " ggp_sym87=0x" + CFG.GGP_SYM87.toString(16));

hookDlopen();
hookSystem();
probeModules();

// periodic maps diff + summary
setInterval(function () {
  try {
    probeModules();
    logMapsDiff("interval");
  } catch (e) {}
}, 2000);

setInterval(function () {
  try {
    const m94Hits = state.magicHits.filter(h => h.wrapper === "KALBAKOLACF" || h.target === "sym86_disp").length;
    const m108Hits = state.magicHits.filter(h => h.wrapper === "FBFCOJBFBFP").length;
    const sym86Op = Object.entries(state.sym86Opcodes).map(e => e[0] + ":" + e[1]).join(",");
    const sym87Op = Object.entries(state.sym87Opcodes).map(e => e[0] + ":" + e[1]).join(",");
    log("SUMMARY|tick|tag94=" + state.counts.tag94 + " tag108=" + state.counts.tag108 +
      " sym86=" + state.counts.sym86 + " sym87=" + state.counts.sym87 +
      " dlopen=" + state.counts.dlopen + " mmap=" + state.counts.mmap +
      " magic94=" + m94Hits + " magic108=" + m108Hits +
      " sym86op=[" + sym86Op + "] sym87op=[" + sym87Op + "]");
    log("SUMMARY|mods|il2cpp=" + (state.il2cppBase ? state.il2cppBase : "null") +
      " ggp=" + (state.ggpBase ? state.ggpBase : "null") +
      " execRegions=" + state.execRegions.length + " modules=" + state.modulesSeen.length);
  } catch (e) {}
}, CFG.SUMMARY_INTERVAL_MS);
