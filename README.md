<p align="center"><img src="docs/logo.svg" width="96" alt="LocalReceive logo"></p>

# LocalReceive

A tiny, headless **[LocalSend](https://localsend.org) receiver** for old Android devices
(Android 5.0+). Built to turn an old tablet into a digital picture frame: share photos from
your phone with LocalSend, and they land in a folder that a slideshow app displays.

> Not affiliated with the LocalSend project. LocalReceive is an independent implementation
> of the open [LocalSend protocol](https://github.com/localsend/protocol).

## Why

The official LocalSend app is built with Flutter. On old 32-bit x86 tablets (e.g. Intel Atom
devices with Android 6) the release build cannot run at all, and a debug build is far too heavy
for the hardware. LocalReceive is a ~40 KB pure-Java app with no UI needed at runtime.

## Features

- Shows up as a normal device in LocalSend (multicast discovery) and can be added as a favorite.
- **Auto-accepts** incoming images (optionally videos) and stores them in a folder
  (default `Pictures/Frame`), then runs a media scan.
- Runs as a foreground service, **starts on boot** and after app updates.
- Optional **"Keep Wi-Fi awake"** (on by default): holds a high-performance Wi-Fi lock and a
  partial CPU wake lock, so the device stays reachable and transfers work while the screen is off.
  Many old devices need this; turn it off on battery-powered devices. A multicast lock for
  discovery is always held.
- HTTPS with a per-device self-signed certificate (like LocalSend), plain HTTP is accepted too.
- Optional **PIN**, SHA-256 verification of received files.

## Setup

1. Download the APK from [Releases](../../releases) and install it
   (e.g. `adb install LocalReceive-v1.0.0.apk`).
2. Open LocalReceive once: grant storage access, set the device name, target folder,
   PIN (optional), whether videos are accepted and whether Wi-Fi is kept awake.
3. Point your slideshow app at the same folder.
4. On your phone: share photos → LocalSend → pick the device.

Opening the app once is required: Android only delivers the boot broadcast to apps that have
been started at least once.

## Protocol support

Implements the receiving side of LocalSend protocol v2 on port 53317:

| Part | Status |
|---|---|
| Multicast announce / reply (`224.0.0.167:53317`) | ✅ |
| `POST /api/localsend/v2/register`, `GET /info` | ✅ |
| `prepare-upload` (auto-accept, PIN, partial accept) | ✅ |
| `upload` (Content-Length and chunked, SHA-256 check) | ✅ |
| `cancel` | ✅ |
| Sending files, reverse transfer (download API), text messages | ❌ not planned |

HTTPS and HTTP are served on the same port; the first byte of a connection decides
(`0x16` = TLS handshake). The certificate is valid from 2020 to 2049 on purpose, so it keeps
working on devices whose clock is wrong.

## Security notes

- Anyone on your local network can send images unless you set a PIN.
- Over plain HTTP the PIN is sent unencrypted. LocalSend uses HTTPS by default.
- Only image files (and videos, if enabled) are accepted. File names are reduced to their base
  name, so senders cannot write outside the target folder.
- Peer certificates are not validated (they are self-signed by design); LocalSend clients pin
  the certificate fingerprint on their side.

## Tested with

- TrekStor SurfTab theatre 13.3 (Intel Atom x3, Android 6.0.1) receiving from
  LocalSend on Android (Pixel).

## Building

```sh
gradle assembleRelease   # Gradle 8.7, JDK 17, Android SDK 34
```

CI builds every push and pull request. Tags `v*` publish a signed release.

## License

[Apache License 2.0](LICENSE)
