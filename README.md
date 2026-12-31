# ff-arm64-trace-tmp

Ephemeral private repo for Free Fire MAX ARM64 cloud trace (Stage 2).

Contents:
- `.github/workflows/arm64-trace.yml` — GitHub Actions workflow running an Android ARM64 emulator on `macos-14` (Apple Silicon M1) with a Frida 17 native trace of `com.dts.freefiremax`.
- `trace_arm64_ggp.js` — Frida tracer script (redacted: lengths + 4-8 byte magic prefixes + module+RVA only).

This repo is deleted after the trace artifact is downloaded. No secrets, credentials, or guest files are stored here.
