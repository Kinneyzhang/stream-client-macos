# StreamClient for macOS

Native macOS client for `0WD0/stream-host` over QUIC (`sunshine-pair/1` + `sunshine-stream/1`).

## Architecture

- **Rust protocol & transport core** (`rust/`, crate `stream-client-core`):
  - Reuses `stream-wire` directly for framing, Cauchy Reed-Solomon GF(256) video/audio FEC, and input validation.
  - Pure-Rust QUIC v1 + RFC 9221 Datagram transport via `quinn` + `rustls` (custom canonical SPKI SHA-256 pinning, RFC 8446 TLS keying material exporter `EXPORTER-Sunshine-Client-Auth-v1`, volatile single-use 0-RTT ticket cache, Happy-Eyeballs route racing, live UDP rebind path migration).
  - Static `libopus.a` integration for 48 kHz stereo 4+2 FEC Opus playout (with PLC + reset) and 48 kHz mono VoIP Opus microphone uplink.
  - Clean C ABI in `rust/include/stream_client_core.h`.
- **Native Swift frontend** (`swift/`, SwiftPM macOS 15+):
  - **Video**: `VideoToolbox` hardware decode (`H.264`, `HEVC Main`, `HEVC Main 10` HDR10) -> zero-copy `CVPixelBuffer` (NV12 / P010) -> `Metal` (`CAMetalLayer` with `rgba16Float` + `itur_2100_PQ` EDR for HDR10) + same-pass hardware cursor compositing (`0x0334` premultiplied BGRA) with 120 ms local prediction.
  - **Audio**: `CoreAudio` `AudioUnit` (`DefaultOutput`) 48 kHz stereo low-latency ring buffer + `AVAudioEngine` VoiceProcessingIO (AEC/NS/AGC) 48 kHz mono 20 ms microphone capture.
  - **Security & Storage**: macOS Keychain ECDSA P-256 identity with 91-byte canonical DER SPKI and low-S DER signature normalization; `HostStore` persists paired hosts, up to 8 prioritized routes with `readySequence`, last display, and preferences.
  - **Input**: Complete macOS `CGKeyCode` -> USB HID Usage Page `0x07` translation, configurable Cmd/Ctrl/Option remapping presets, strict post-edge modifier mask consistency, mouse button remapping (`L=1, M=2, R=3, X1=4, X2=5`), smooth trackpad/wheel scroll accumulator, focus-loss auto-release, and optional `CGEventTap` global shortcut capture (release hotkey: `Ctrl+Option+Shift+Esc`).
  - **Networking**: `NWPathMonitor` triggers debounced QUIC UDP rebind migration on interface changes.

## Build, Test, and Package `.app`

Prerequisites on macOS 15+ (Apple Silicon or Intel, CommandLineTools only — no Xcode.app required):
- Rust toolchain (`cargo`)
- Swift 6.1+ (Xcode CommandLineTools)
- Homebrew `opus` (`brew install opus`, linked statically from `libopus.a`)

```bash
# Run Rust protocol/QUIC integration tests + Swift/VideoToolbox hardware tests
make test

# Build release StreamClient.app bundle (ad-hoc signed, statically linked libopus)
make app

# Launch the app
open build/StreamClient.app
```

## Pairing with `stream-host`

On your Linux host:
```bash
stream-host invite --state-dir "${XDG_STATE_HOME:-$HOME/.local/state}/stream-host" \
  --host "<HOST_IP>" --port 47990
```
Paste the printed `sunshine://pair/v1/...` URI into **Pair Host…** (or open it directly via the registered `sunshine://` URL scheme), review the Host UUID and SPKI fingerprint, and click **Confirm & Pair**.
