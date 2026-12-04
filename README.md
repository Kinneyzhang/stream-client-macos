# stream-client-macos

[![CI](https://github.com/gegenbild/stream-client-macos/actions/workflows/ci.yml/badge.svg)](https://github.com/gegenbild/stream-client-macos/actions/workflows/ci.yml)
[![Platform: macOS 15+](https://img.shields.io/badge/platform-macOS%2015%2B-lightgrey.svg)](https://www.apple.com/macos/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Native macOS remote desktop client implementing the [`gegenbild/stream-wire`](https://github.com/gegenbild/stream-wire) v1 QUIC protocol. Connects to [`gegenbild/stream-host-linux`](https://github.com/gegenbild/stream-host-linux) and [`gegenbild/stream-host-niri`](https://github.com/gegenbild/stream-host-niri).

## Features

- **Hardware-accelerated video**: Decodes H.264, HEVC Main (SDR), and HEVC Main 10 (HDR10) with `VideoToolbox` and presents zero-copy frames over `Metal` synced to `CADisplayLink`, with separate hardware cursor compositing.
- **Low-latency audio and microphone**: Plays 48 kHz stereo Opus audio (4+2 RS-FEC with packet-loss concealment) via `CoreAudio` and captures 48 kHz mono microphone input via `AVAudioEngine` VoiceProcessingIO.
- **Full macOS input**: Translates macOS keyboard, mouse, and smooth trackpad scrolling to USB HID events, with customizable Cmd/Ctrl/Option presets and optional global shortcut capture.
- **Secure pairing and roaming**: Stores ECDSA P-256 client credentials in the macOS Keychain, verifies host SPKI SHA-256 fingerprints, supports TLS 1.3 0-RTT reconnection, Happy-Eyeballs multi-route racing, and automatic QUIC migration on network changes.

## Requirements

- macOS 15+ (Apple Silicon or Intel; Xcode Command Line Tools only)
- Rust toolchain (`cargo`)
- Swift 6.1+
- Homebrew `opus` (`brew install opus`)

`libopus.a` is auto-detected from `OPUS_LIB_DIR`, `/opt/homebrew/opt/opus/lib`, and `/usr/local/opt/opus/lib`.

## Building

```bash
git clone https://github.com/gegenbild/stream-client-macos.git
cd stream-client-macos

# Run Rust protocol tests and Swift/VideoToolbox hardware tests
make test

# Build and ad-hoc sign build/StreamClient.app
make app

# Launch the app
open build/StreamClient.app
```

## Usage

### Pairing with a Host

Generate a single-use invitation on your Linux host:

```bash
stream-host-linux invite --host <HOST_IP_OR_DOMAIN> --port 47990 --qr
```

In **StreamClient**, click **Pair Host…** and paste the `sunshine://pair/v1/...` URI (or open the URI directly with macOS), verify the host UUID and fingerprint, and confirm pairing.

### Controls and Shortcuts

- **Display & quality**: Select displays, resolution, frame rate, and bitrate from the host picker or live stream toolbar.
- **Input capture**: Enable global shortcut capture in preferences to forward system shortcuts to the remote host; press `Ctrl+Option+Shift+Esc` to release capture.

## Project Layout

| Path | Responsibility |
| --- | --- |
| `rust/` | Rust protocol & QUIC transport library (`stream-client-core`, C ABI in `rust/include/stream_client_core.h`) |
| `swift/Sources/StreamClientKit/` | VideoToolbox decoder, Metal renderer, CoreAudio/AVAudioEngine, Keychain, input & network controllers |
| `swift/Sources/StreamClientApp/` | SwiftUI application windows, host manager, and settings UI |
| `swift/Sources/StreamClientVerify/` | Automated Swift/VideoToolbox test runner and live host verification CLI |
| `scripts/bundle-app.sh` | Release `.app` packager and ad-hoc code signer |

## License

MIT. See [`LICENSE`](LICENSE).
