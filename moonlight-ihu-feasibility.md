# Moonlight-style game streaming on the Volvo Sensus IHU — feasibility study

**Date:** 2026-12-27 · **Scope:** IHU 3.2 as design target · **Status:** research complete, no code yet · **Update same day:** eMMC dump mined — see §8

> **Verdict in one line (updated 2026-12-27, after PoC-0):** Moonlight *itself* is **ruled out** on the IHU 3.2 — the on-car measurement (PoC-0, §6) shows **UDP never leaves the unit**: `sendto()` succeeds, the datagrams die below Winsock (the radio sits behind the SHCORE co-processor's IPI bridge, which carries TCP and not UDP). Everything else about the plan proved out — H.264 hardware decode, GLES render, audio focus, and a first-ever measured TCP round-trip from an app at **6–8 ms** across routed subnets. **The streaming goal survives over a custom TCP transport** (the AA+ precedent: low-latency media over TCP on this exact unit); the moonlight-common-c client road needs an ENet-over-TCP tunnel or a different host protocol to continue. Original bet, kept for the record: the decisive unknown was UDP; the eMMC dump (§8) had raised its odds — the measurement settled it.

All workspace paths below are relative to `D:\DEV\VS Projects\sensus\`.

---

## 1. Executive verdict

| Question | Answer |
|---|---|
| Port **moonlight-qt** itself? | **No.** It requires Qt 6.11+; the unit ships Qt 5.1.x (WEC7). Its value here is only as a reference for protocol behavior. |
| Build an equivalent client? | **Yes, on IHU 3.2.** Moonlight's streaming core is `moonlight-common-c` — pure C99, no Qt, no FFmpeg — the same core used by the PS Vita, Switch, and Raspberry Pi ports. It needs a client-supplied H.264 decoder, audio path, and UI, and the IHU 3.2 has **all three mechanisms already demonstrated in user-mode homebrew**. |
| IHU 3.0? | Opportunistic later. Decode runs on a second processor behind `VDP1:`/`CPM1:` drivers; AA+ has a rewritten driver (`SensusAndroidAutoPlus/src/vdp.c`), but it is single-client, crash-prone at open (AA+ carries a safety marker for it), and **never tested on a real 3.0**. |
| IHU 3.1? | Unknown hardware ("What a 3.1 has inside is not known" — `SensusAndroidAutoPlus/docs/DETAILS.md:11`). Excluded. |
| Host side | **Sunshine** on the user's PC. NVIDIA GameStream is dead (EOL announced 2022, GeForce Experience retired Nov 2024; the NVIDIA app has no GameStream host). Sunshine speaks the same protocol `moonlight-common-c` implements. |
| Hard requirement that decides everything | **UDP must work from an app on a live car.** — **ANSWERED 2026-12-27: it does not.** PoC-0 measured `sendto()` succeeding with zero datagrams arriving; see §6. |

**Cost picture:** no new platform RE is needed. The effort is (a) a library port (common-c + ENet + mbedTLS + expat + libopus onto the proven Zig-clang no-CRT toolchain), (b) gluing common-c's decoder callback to AA+'s OMX module, and (c) the UDP/firewall validation. Everything else is UI.

---

## 2. What Moonlight actually is (and why "port" is the wrong verb)

Moonlight-Qt is three layers; only the bottom one is portable:

```mermaid
flowchart TB
    subgraph qt ["moonlight-qt (NOT portable)"]
        UI["Qt 6.11 QML UI, gamepad DB, mDNS discovery"]
    end
    subgraph core ["moonlight-common-c (THE porting target)"]
        P["Pairing (mTLS + PIN) · RTSP session setup · RTP depacketizer<br/>ENet control stream · input packets · STUN<br/>pure C99 — decode/render/audio are CLIENT callbacks"]
    end
    subgraph platform["client-supplied (we write these)"]
        V["video decode + present"] --- A["audio decode + output"] --- I["input sources"] --- U["UI shell"]
    end
    qt --> core --> platform
```

Evidence & sources (upstream):

- Core contains no decoder: the client implements the `Limelight.h` callback set (`setupVideo`, `submitDecodingUnit`, `audioRenderFrame`, …). <https://github.com/moonlight-stream/moonlight-common-c>
- Dependencies of the core (from its `CMakeLists.txt`): OpenSSL **or mbedTLS** (`USE_MBEDTLS` flag), expat, bundled pinned ENet. No FFmpeg, no opus inside the core.
- moonlight-qt's Qt 6.11 requirement and FFmpeg/SDL-based render stack: <https://github.com/moonlight-stream/moonlight-qt>
- GameStream end-of-service: <https://github.com/moonlight-stream/moonlight-docs/wiki/NVIDIA-GameStream-End-Of-Service-Announcement-FAQ> · Sunshine host: <https://github.com/LizardByte/Sunshine>

### Protocol summary (what the IHU app must speak)

| Channel | Transport | Port | Notes |
|---|---|---|---|
| App API + pairing | HTTPS TCP, **mutual TLS**, PIN + RSA challenge | 47984 | XML payloads (hence expat). Client connects **out**; PIN is shown on the client, typed into Sunshine's web UI. |
| Session setup | RTSP over TCP | 47989 | SDP negotiates the stream ports below (defaults in `RtspConnection.c`). |
| Video | RTP over **UDP** | 47998 | H.264 (code point 1; HEVC/AV1 also negotiated — we advertise H.264 only). TCP video on 48010 exists as a fallback. |
| Control | **ENet reliable UDP** | 47999 | Input events, feedback/acks, keepalive. **ENet-only — verified no TCP variant exists in `ControlStream.c`.** A UDP path is therefore mandatory, not optional. |
| Audio | RTP over **UDP** | 48000 | **Opus**, 48 kHz; we use stereo. |

Discovery is normally mDNS — the IHU has no mDNS responder path proven for apps (`aoihu/docs/ARCHITECTURE.md` §7: zero mDNS observed), so the app takes a **manual host IP** like AA+ takes `phone_address` (`SensusAndroidAutoPlus/docs/DETAILS.md`).

**Porting precedents that de-risk this exact shape:**

| Precedent | What it proves |
|---|---|
| vita-moonlight (<https://github.com/xyzz/vita-moonlight> and forks) | common-c + **platform hardware H.264 decoder** + mbedTLS path on a Cortex-A9-class part with no OS to speak of → smooth 720p. This is the closest template for the IHU 3.2. |
| Moonlight-Switch (<https://github.com/XITRIX/Moonlight-Switch>) | common-c + vcpkg-style deps (mbedtls, expat, opus) builds for a bare ARM target; even CPU-soft-decode works there — a fallback we won't need. |
| moonlight-embedded / moonlight-qt Pi docs | On ARM SBCs the docs call a missing hardware decoder a "show-stopper" — which is exactly why the IHU's OMX decoder is the linchpin of this whole study. |

---

## 3. The IHU 3.2 as a streaming endpoint

### 3.1 Platform facts that matter

| Item | Value | Evidence |
|---|---|---|
| OS | Windows Embedded Compact 7 (build 2824), ARM PE32 | `SensusProbe/docs/platform_notes.md` §1 |
| SoC | **Renesas R-Car H2, 4× Cortex-A15** | `OpenIHU/sdk/docs/toolchain.md:3`, `SensusProbe/docs/platform_notes.md` §1 |
| RAM | 2,076 MiB total; HMI stack resident (~545 MB mapped across ~40 processes). Per-app free headroom never measured. | `SensusProbe/docs/platform_notes.md` §1 |
| Display | draw at **768×1024** portrait; fullscreen via shell handshake | `OpenIHU/sdk/docs/system-notes.md`, `SensusDoom/src/shell.cpp` |
| GPU | PowerVR SGX, GLES 2.0 via `libEGL/libGLESv2` | `OpenIHU/sdk/docs/system-notes.md` |
| UI framework | Qt 5.1.0/5.1.1 (qreal=float, QtQuick 2.0, hand-written meta-objects — no moc) | `OpenIHU/sdk/docs/qt-apps.md` |
| Toolchain | Zig/clang no-CRT: `thumb-windows-msvc -mcpu=cortex_a9 -nostdlib -mno-movt -fshort-wchar`, C++ `-fno-exceptions -fno-rtti`, hand import-thunks from `.spec` files | `SensusDoom/ihu/toolchain.py:78-86`, `OpenIHU/sdk/docs/toolchain.md` |
| Packaging | Qt tile inside an APP VBF (`sw_part_type=APP`, `ecu_address=0x1201`) → QtArbiter unpacks to `\HDD3\Qt\0x<PackageID>`; SPAppstore installs these on-car | `OpenIHU/sdk/docs/deployment.md`, `SensusDoom/tools/deploy-vbf.py`, `vbf-usb-pack/README.md` |
| App memory budget | `MemoryKB` in `app.conf` → `UseApplicationMemory` manifest key: Doom/SensNES **20480**, AA+ **32768**; enforcement undocumented | `SensusDoom/app.conf:9`, `SensusAndroidAutoPlus/app.conf:10`, `SensusDoom/ihu/manifest.py` |
| Failure mode | any user-mode access violation **resets the whole IHU** (WatchDog) | `SensusProbe/docs/platform_notes.md` §1, §7 |

### 3.2 Capability matrix vs Moonlight's requirements

| Moonlight needs | IHU 3.2 status | Proof (on-car unless noted) |
|---|---|---|
| H.264 decode ≥720p30 | ✅ **Hardware**, from user mode: `libomxr_core.dll`, component `OMX.RENESAS.VIDEO.DECODER.H264`, NV12 out; "the decoder accepts up to 1920×1080"; AA+ user settings offer 480/720/1080 @ 30/60 | `SensusAndroidAutoPlus/src/video.c:143,158`; `OpenIHU/docs/carplay-fullscreen/README.md:84` |
| Present YUV frames ≤ ~60 Hz | ✅ NV12 → 2 GLES2 textures (`LUMINANCE` + `LUMINANCE_ALPHA`) + BT.601 shader inside Qt `afterRendering` | `SensusAndroidAutoPlus/src/screen.c` |
| Audio output ~48 kHz, low latency | ✅ `waveOut*` runtime-resolved, AA+ runs 48 kHz stereo music + 16 kHz guidance with 6×10 ms buffers; SensNES adds the mandatory **audio-focus** dance with `QtVictoriaIF.dll` (`RequestAudioOutputEntertainment`, name-mangled) | `SensusAndroidAutoPlus/src/sound.c`; `SensNES/src/wave.c:25,50,61` |
| Mic (optional, for in-game chat later) | ✅ `waveIn*` 16 kHz proven | `SensusAndroidAutoPlus/src/mic.c` |
| Wi-Fi client on home LAN | ✅ unit joins a hosted AP and re-joins automatically; measured leases `10.42.0.161` (phone hotspot), `192.168.55.x/28` | `aoihu/docs/ARCHITECTURE.md` §7; `aoihu/docs/updates/ihu-inplace-access.md` |
| Outbound TCP + firewall self-permit | ✅ `ws2.dll` runtime-load; **user-mode** WFP permit via `fwpuclnt.dll` (`FwpmEngineOpen0`/`FwpmFilterAdd0`); rule needs the **hard-permit flag 8** (`FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT`) or the unit's own block wins with WSAEACCES 10013 | `SensusAndroidAutoPlus/src/net.c:27-40`, `src/firewall.c:3,58` |
| **UDP (send + receive)** | ⚠️ **Unproven on-car.** Same `socket()` API and firewall rule types cover UDP (`sensus-ihu/ce-firewall-manager/README.md` shows in/out UDP rules), but every shipping app is TCP. | gap — see §7 Risk 1 |
| Inbound-initiated connections | ❌ **Dropped unit-wide**: full TCP sweep 1–65535 silent (2026-12-16); generic UDP probes on key ports also silent, filter inferred protocol-agnostic. **Does not block Moonlight** — the client (IHU) always dials out; but the *return UDP* path of IHU-initiated flows is the open question. | `aoihu/docs/updates/ihu-inplace-access.md` rows 21, Q1 pass 6; `aoihu/docs/ARCHITECTURE.md` §7 |
| Controller (gamepad) | ❌ **No Bluetooth HID**: Mitsubishi MELCO stack registers only HFP/AVRCP/A2DP/DUN/PAN, `MasterOnly`, `hid.dll` absent. Input must be touch or a phone relay. | `SensNES/docs/controller-support.md:8-11` |
| CPU for protocol + Opus | ✅ quad A15 vs. a handful of Mbps of RTP + Opus decode — trivial next to what AA+ already does | by comparison to AA+ pipeline |

**The headline:** SensusAndroidAutoPlus is, architecturally, *already a Moonlight client* — phone-rendered H.264 over Wi-Fi TCP → IHU OMX decode → GLES textures → mixed PCM to waveOut. Every IHU-side subsystem Moonlight needs exists there, in a shipping Homebrew-store tile, except UDP and Opus.

---

## 4. Proposed architecture

Design rule: **reuse AA+'s proven module set; replace the protocol core and add two libraries.** New repo (working name `SensusMoonlight`), same shape as SensusDoom/SensNES: `ihu/` toolchain + `src/` + `qml/`, PackageID picked from the known-good range (0x50–0xFF), `MemoryKB = 32768` (720p triple-buffered NV12 ≈ 4 MB, plus decode/jitter buffers — 32 MB is AA+'s proven declaration), `AudioPriority = 0` (media).

```mermaid
flowchart LR
    subgraph PC ["Home LAN PC — Sunshine host"]
        G["game capture + NVENC/AMF/QSV<br/>H.264 encode, Opus audio"]
    end
    subgraph IHU ["IHU 3.2 — tile app (all proven modules except UDP+Opus)"]
        N["net threads<br/>ws2.dll + firewall self-permit<br/>(AA+ net.c/firewall.c pattern)"]
        C["moonlight-common-c<br/>pairing/RTSP/RTP/ENet"]
        V["OMX H.264 decoder thread<br/>(AA+ video.c)"]
        S["GLES present in Qt afterRendering<br/>(AA+ screen.c)"]
        O["Opus decode -> ring -> waveOut<br/>QVICIF audio focus<br/>(AA+ sound.c + SensNES wave.c)"]
        I["input: QML touch overlay<br/>+ phone pad relay (TCP)<br/>(SensNES padnet design)"]
        N <--> C
        C -->|"Annex-B NAL units"| V --> S
        C -->|"Opus frames"| O
        I -->|"controller state"| C
    end
    G <-->|"Wi-Fi: TCP 47984/47989<br/>UDP 47998/47999/48000<br/>IHU always dials OUT"| N
```

Session sequence:

```mermaid
sequenceDiagram
    participant App as IHU tile app
    participant SS as Sunshine (PC)
    App->>SS: HTTPS :47984 pairing (mTLS, PIN shown on IHU, typed in Sunshine UI)
    App->>SS: HTTPS launch app/game
    App->>SS: RTSP :47989 (announce H.264 1280x720, Opus stereo)
    SS-->>App: SDP: UDP video 47998 / control 47999 / audio 48000
    App->>SS: ENet connect :47999 + RTP flows begin
    loop stream
        SS-->>App: RTP H.264 -> common-c -> OMX -> GLES
        SS-->>App: RTP Opus -> libopus -> waveOut
        App->>SS: input packets (ENet reliable)
    end
```

Key design decisions:

1. **H.264 only** — advertise code point 1; no HEVC/AV1. Now *statically proven* by the OS image: the Renesas OMX media-component set is h264d(+h264e) / m2vd / m4vd / vc1d / divx — **no HEVC** (§8).
2. **720p30 @ ~10 Mbps baseline** (Vita port's operating point), 60 fps as an option to try on-car; decoder is rated to 1080p but the 16:9 letterbox into the 768-wide canvas tops out around 748×421 anyway — beyond 720p buys little on this panel.
3. **Manual host IP** in app settings (no mDNS), `TCP_NODELAY`, sizable `SO_RCVBUF` — AA+ patterns verbatim.
4. **IHU always dials out** — pairs, RTSPs, and sends UDP *from* its own socket; return traffic rides the established flow. No inbound listener is needed at any point.
5. **Input MVP = on-screen touch** (Doom's QML multi-touch pattern synthesizing controller state into common-c's input API); **good path = phone-as-controller over Wi-Fi TCP**, exactly the SensNES `padnet` design (`SensNES/docs/controller-support.md`): the IHU is the TCP client to the phone, so it stays inside the no-inbound rule, and phone→IHU latency is "a handful of ms" per that doc.
6. **Audio focus**: acquire the entertainment output at stream start via `QVICIFResourceStat::RequestAudioOutputEntertainment`, release on stop — SensNES/AA+ pattern. Radio ducks and returns.
7. **Rumble** comes *from* the control stream (feedback events); route to a phone-relay haptics message or drop it in MVP.

### Dependency triage (target: `SensusDoom/ihu/toolchain.py` no-CRT Zig-clang)

| Library | License | Port risk | Notes |
|---|---|---|---|
| moonlight-common-c | **GPL-3.0** | Medium | ~35 C files; needs BSD sockets (✅), pthreads (thin shim over `coredll` `CreateThread`/`CreateMutex`), and a crypto backend. Expect the standard no-CRT fixes (no `__rt_*` helpers, filealign/reloc post-pass). |
| ENet | MIT | **Low** | Pure C, single UDP socket — and it is PoC-0's test subject anyway. |
| mbedTLS | Apache-2.0 | Medium | common-c's supported backend (`USE_MBEDTLS`) — the Vita/Switch path. Pure C. (AA+ proved BearSSL on-unit, but common-c's crypto shims target mbedTLS/OpenSSL, so mbedTLS is the cheaper port than a BearSSL re-shim.) |
| expat | MIT | Low | Pure C, small. A hand-rolled tiny XML reader is the fallback — payloads are simple. |
| libopus | BSD-3 | Low | Pure C with ARM asm to disable initially; A15 has headroom to spare. |
| ~~FFmpeg~~ | — | — | **Not needed.** common-c hands raw NAL units to the client; no demuxing, and decode is hardware. |

**Licensing:** common-c is GPL-3.0, so the whole client must ship with full corresponding source under GPLv3 (Sunshine is GPL-3.0 too but is a separate host program, unaffected). Consistent with the existing open homebrew (SensusDoom, SensNES, AA+ are all public).

---

## 5. What could kill it (ranked risk register)

| # | Risk | Severity | Why it's #n | Mitigation |
|---|---|---|---|---|
| 1 | **UDP on live hardware.** No app has run UDP on-car; worse, the inbound filter dropped even generic UDP probes. Moonlight's control stream is ENet-only (no TCP variant — verified in `ControlStream.c`), so no UDP = no Moonlight, period. | **Decisive** | **CLOSED 2026-12-27 — the risk materialized.** PoC-0 on a live car: `sendto()` accepted all datagrams, the PC on the same routed network (simultaneous TCP 4/4, 6–8 ms) received none; an installed app-side permit (`fwpm returns 0x0`) changed nothing. Death is below Winsock, not in WFP — consistent with the IPI-bridge architecture (§8 item 11). Moonlight-as-is: no. The streaming goal over TCP (AA+ precedent, measured ms) and an ENet-over-TCP tunnel are the surviving roads; optionally a 0.1.2 loopback test + `FwpmFilterEnum0` sweep localizes the corpse but cannot resurrect it. |
| 2 | mbedTLS under no-CRT toolchain | Medium | mbedTLS is portable C but wants `time()`, entropy, malloc — all shimmable; AA+'s BearSSL and SensNES/Doom libc shims (`src/libc.c`) prove the pattern. | If mbedTLS stalls, fall back to writing the small `PlatformCrypto` shim against the already-proven BearSSL. |
| 3 | App memory ceiling / fragmentation | Medium | `MemoryKB` enforcement undocumented; 32 MB is proven *declared*, not proven *needed-and-honored*. Streams are small (NV12 720p ≈ 1.3 MB/frame) so this should be a non-issue — but nobody has measured free RAM. | Start at declared 32 MB; watch with the AA+ stats pattern; SensNES/AA+ never hit the cap at full video pipelines. |
| 4 | End-to-end latency feel (Wi-Fi + compositor) | Medium-High | No measured latency baseline exists anywhere in the workspace — AA+ instruments `[stats]`/ping every 5 s but no logs were ever captured. Stock CarPlay runs 30 fps acceptably on this exact stack, so the ceiling is good; the floor is unknown. | PoC-3 measures it on-car with AA+-style instrumentation (frame pacing + ping RTT). Garage Wi-Fi quality is part of this: 2.4 GHz in a metal box is the classic Moonlight killer; suggest testing 5 GHz AP. |
| 5 | Decoder contention / crash reset | Low-Medium | On 3.2 the OMX decoder has been held by AA+ on cars without incident; on 3.0 an app once saw the unit restart while holding the decoder (AA+ keeps a `decoder.try` safety marker — pattern to copy). Camera/video sources sharing the decoder is unknown. | Copy AA+'s safety-marker discipline; on 3.2 assume exclusivity, show a friendly error if `OMX_GetHandle` fails. |
| 6 | No controller hardware story | Low (UX, not feasibility) | No BT HID, no BLE. Touch-only is playable for some games, miserable for others. | Phone-relay design already specced for SensNES (`padnet`); Moonlight's ENet input packets carry standard controller state, so a phone touch-screen app or even a web page relaying to the IHU is the path. |

---

## 6. PoC roadmap (each stage ships a small artifact; stop-loss after each)

**PoC-0 — UDP truth on a live car (the gate). — MEASURED 2026-12-27: UDP IS DEAD.**
MoonProbe 0.1.1 on IHU 3.2, PC on a routed second subnet of the joined Wi-Fi: **TCP 4/4, rtt 6/8 ms** across the router (control, twice, deterministic) — while every UDP line read `answers 0 of 12 sent`: `sendto()` accepted all twelve datagrams at the socket layer, and the PC server (receiving that car's TCP simultaneously) **never saw a single datagram**. An app-added inbound permit installed cleanly (`fwpm returns 0x00000000`, RECV_ACCEPT + DATAGRAM_DATA, protocol 17) and changed nothing; unprompted inbound never fired because even the request datagrams died. Conclusion: UDP is dropped **below Winsock, inside the unit's IP path** — the same picture as the dump's item 11 (radio on the SHCORE co-processor behind the IPI bridge: it carries TCP, not UDP). No firewall route (app rules or the HMI `REQ_requestAppendFirewall` broker) can open a transport that does not cross the bridge. Moonlight's control stream is ENet/UDP-only ⇒ **unmodified Moonlight cannot run on this unit**. Survivors: (a) a 0.1.2 loopback self-test (UDP to the unit's own address) to localize stack-vs-bridge and a `FwpmFilterEnum0` sweep to read the live filter set — diagnostics only, they cannot resurrect the path; (b) the streaming goal itself over **TCP**, which demonstrably carries low-latency media on this unit (AA+ does it; rtt here was single-digit ms) — a custom H.264-over-TCP transport (Sunshine has no TCP game stream) is the realistic road. Original build notes below.
**Moon Probe** (this repo, PackageID `0x000000D5`, `MoonProbe.exe` 48 kB + `tools/server.py`): reuses the `SensusDoom/ihu` toolchain and AA+'s proven filter shapes with this platform's own CE 7 `fwpmu.h` GUIDs (permit = `0x1002`). Per network found (gateway + optional `data\server.txt` override) it runs six tests per target — TCP echo control, UDP echo from an ephemeral port, UDP echo from the fixed port, the same **after an app-added inbound permit** (RECV_ACCEPT + DATAGRAM_DATA, protocol 17, port-scoped), a 256 kB numbered-datagram flood measuring downlink kbit/s and loss, and an unprompted "stranger" datagram as the sanity check. Results on screen, in the shared app log and copied to a USB stick. PC half is protocol-tested against the real traffic (`tools/protocol-test.py`, all four legs green); PE checked loader-clean against SensNES's known-good headers.
*Accept (on-car):* round-trip UDP with ≤ tens of ms RTT (with or without the leave), or a definitive "UDP is dead" result. *Done once:* one car trip; the interpretation tree is in the README.

**PoC-1 — protocol core cross-compiles and pairs (bench).**
Build moonlight-common-c + ENet + mbedTLS + expat with `SensusDoom/ihu/toolchain.py`; exercise logic first in a Linux build, then under Unicorn with socket stubs reusing the `SensusAndroidAutoPlus/tests/emulate.py` stub pattern (it already stubs `libomxr_core`, Qt, wave APIs).
*Accept:* pairing + RTSP handshake against a real Sunshine on the LAN succeeds from the emulated exe; GPL source-offer skeleton in place. *Effort:* 1–2 weeks, no car.

**PoC-2 — pairing + RTSP on-car, logs only.**
Tile shows PIN, pairs to Sunshine over the home AP, launches a dummy, runs RTSP, tears down. Proves mTLS direction, firewall rules for the TCP channels, and certificate/identity persistence on the unit.
*Accept:* repeated successful pair/launch/teardown without a watchdog reset. *Effort:* days on-car.

**PoC-3 — the picture.**
common-c `submitDecodingUnit` → OMX (Annex-B feed, SPS/PPS handling copied from AA+ `video.c`) → GLES letterbox (AA+ `screen.c`). 720p30 H.264, no audio yet. Wire the AA+ `[stats]` frame/ping instrumentation and record the **first real latency numbers for this platform**.
*Accept:* playable picture at 720p30 with measured end-to-end latency and frame-drop rate; go/no-go on 60 fps. *Effort:* 1–2 weeks + car time.

**PoC-4 — sound and hands.**
Opus → ring → waveOut at 48 kHz with QVICIF focus (SensNES pattern); QML touch overlay → control-stream input; then the phone-relay pad (port SensNES `padnet`).
*Accept:* sound plays with radio ducking and returns cleanly on exit; a game is playable with the phone pad. *Effort:* ~1 week + iterations.

After PoC-4 it's a product: SPAppstore listing, settings UI (host IP, resolution/fps/bitrate presets), crash-safety pass, release as e.g. **SensusMoonlight**.

**Bench tooling available without the car:** QEMU kit boots the unit firmware (no QtArbiter/WatchDog, software GPU — perf must be measured on-car); Unicorn CI runs the real EXEs (SensusDoom/SensNES/AA+ all do this today); a PC-side Sunshine or a scripted Sunshine emulator serves as host.

---

## 7. Explicit unknowns (appendix — don't re-derive these)

| Unknown | Where it shows up | Settled by |
|---|---|---|
| UDP TX/RX from a tile on a live car; statefulness of the filter for UDP return flows; persistence of app-added inbound rules | §3.2, Risk 1 | **ANSWERED 2026-12-27 by PoC-0: UDP never leaves the unit** (sendto ok, zero arrival; WFP permit installs cleanly and is irrelevant). First measured app network figures on this platform: TCP rtt 6–8 ms across a routed subnet. Open residue: exactly where below Winsock the drop sits (0.1.2 loopback test would say; outcome cannot change the conclusion) |
| Free RAM per app; `UseApplicationMemory` enforcement semantics | Risk 3 | instrument in PoC-2 |
| Measured AA+ decode+display latency/fps (instrumentation exists, no committed logs) | Risk 4 | PoC-3 (and retro-capture from AA+) |
| Whether the IHU can host a Wi-Fi AP | alternative topology | §8: `WLAN.exe` (Mitsubishi stack, FAT p3) carries `ApModeFin` / `WlanModeUpdated` / `ConnectWorkshopWlan` strings — an AP-mode code path exists (workshop/diagnostic flavor); third-party enablement still unknown. Not needed for this design. |
| VCM link physical medium & whether it routes general internet for homebrew | irrelevant for LAN streaming | out of scope |
| 3.0 coprocessor decoder throughput; 3.1 hardware at all | §1 | only if 3.0 support is ever attempted |

## 8. eMMC dump findings (same day, 2026-12-27)

The owner's full IHU 3.2 eMMC user-area dump (SensusProbe run `QZ`, 26×256 MiB parts, reassembled to `ihu-dump-analysis/DSK0.img`) was mined with `ihu-emmc-dump/tools/extract-regions.py` (Windows port). Layout: 4 FAT32 partitions (p2 hosts the CarPlay/DiPO stack, p3 the Mitsubishi app partition incl. `WLAN.exe`, p4 a 3 GiB volume holding `\Windows\Registry` / registry4 hives; p1 reads empty) + an unpartitioned OS tail with frame-table CE ROMs: recovery kernels SWDL/SWDL2 and the main WEC7 image **RAMIMAGE/RAMIMAGE2 (OTA banks A/B) — extracted: 407 modules + 150 files** (`ihu-dump-analysis/out/RAMIMAGE/`, local only — Volvo code, never commit/publish). IDA (idalib) was used on the extracted binaries. What this settles for Moonlight:

| # | Finding | Evidence |
|---|---|---|
| 1 | **Decoder component set — H.264 yes, HEVC never.** `libomxr_core.dll` ships in the ROM's files section with media components `libomxr_mc_h264d.dll`, **`h264e` (encoder too!)**, `m2vd`, `m4vd`, `vc1d`, `mc_divxd` + per-component `omxr_config_*.txt`. No HEVC/AV1 anything. H.264-only design decision is now proven from the image. | `out/RAMIMAGE/files/` listing; `omxr_config_h264d.txt` (`NAME = OMX.RENESAS.VIDEO.DECODER.H264`) |
| 2 | **1080-class provisioning confirmed:** decoder port defaults = 2× stream bufs @1,572,864 B and 3× picture bufs @**3,133,440 B = exactly 1920×1088 NV12**. AA+'s triple-buffered draw pattern matches the OEM config. | `omxr_config_vdcmn.txt` macros `V_DEC_*` |
| 3 | **Firewall = full WFP.** `bfe.dll` (Base Filtering Engine) is in the ROM, implementing `ALE_AUTH_RECV_ACCEPT_V4/V6` **and `DATAGRAM_DATA_V4/V6`** (UDP *is* in the filter model), with `FWPM_FILTER_FLAG_PERSISTENT` + `BOOTTIME` flags and `BfePersistentPolicyHandler` / `BfeBootTimePolicyPersistAll`. `fwpuclnt.dll` + `fwpkclnt.dll` + `ikeext.dll` (IPsec) present. | `strings` of `out/RAMIMAGE/modules/bfe.dll` |
| 4 | **The blanket inbound drop is not from a static policy in these binaries.** The only OEM importer of `FwpmFilterAdd0` in the ROM is `NEventWatcher.exe`, and decompilation shows it is a **runtime per-flow pinhole manager** (params: local/remote IP + ports; opens engine, transaction, provider-context per action, adds a handful of filters, commits) — i.e. the platform is *designed* for services to open inbound pinsholes at runtime. Where the default-deny is installed (boot-time BFE store vs HMI service vs driver default) remains open — PoC-0's on-car rule test still settles it. | IDA: `NEventWatcher.exe` `sub_286DE8` (FwpmEngineOpen0/TransactionBegin0/FilterAdd0×10/Commit) |
| 5 | **Vendor inbound-permit API precedent.** The HMI exposes an IPC firewall broker: `REQ_requestAppendFirewall / REQ_requestDropFirewall (from=pkgid, portNo)` with `RSP_responseAppendFirewall` — and **CarPlay uses it** (`dipo_firewall_control`, `DIPO_FIREWALL_STATUS_*`). Inbound ports for apps are a supported, shipped feature; if `fwpuclnt` self-permit fails for UDP, this broker (or a request flow via QtArbiter) is a second door to evaluate. | UTF-16 strings on FAT partitions: `ihu-dump-analysis/u16_p3.txt` (QtIPCHdr/ExtIF/IVIProxy strings), `u16_p2.txt` (DiPO strings) |
| 6 | **No BT HID — confirmed in the image:** BT module set is `btapi4/bt_a2dp/bt_dun/BTCENDIS/BTSourceFilter` + MELCO codec libs; no HID/BLE modules. | `out/RAMIMAGE/modules/` |
| 7 | **NEW input option: `usbehid.dll` is in the ROM.** A USB HID gamepad enumerates at OS level; a user-mode app can likely read it via HIDP. Worth adding as an input path beside touch + phone relay (§4). | module list |
| 8 | **No Opus anywhere** (ROM codec inventory: AAC/MP3/WMA/FLAC/AC3/SBC + DirectShow filters incl. `DecoderFilterH264/Vc1/Mp4v`) — the libopus port stands. `ipnat.dll` (ICS/NAT) exists; odd but noted. | module list |
| 9 | **AP mode is a first-class platform feature.** A full carve of `WLAN.exe` (512 KB, p3) shows a rich AP event surface: AP status settings (SSID / Password / `UsedFrequencyBand` / `APCurrentStatus`), connected-device list, channel/freq events, and a `Wlan Access Right Pin Code` gate (plus `ConnectWorkshopWlan`). The "PC joins the car's AP" topology is therefore a supported product feature — the open question narrows to a third-party enablement path (HMI UI entry / Telema IPC). An `mdns.exe` also exists on p3 (workshop flavor; not seen on Wi-Fi in captures). | `ihu-dump-analysis/out_wlan_candidate.exe` strings (`Telema->WLAN Ap …` events) |
| 10 | **The WinCE hives are MIKE-encrypted — hive route is dead.** `boot.hv`/`default.hv`/`user.hv` extracted from the ROM all carry the `MIKE` header magic; `HKLM\Drivers\BuiltIn` (and any WFP boot-time filter store inside the registry) cannot be read without the OEM MIKE private key. The 4 KiB NOR `UI_COM_SECURE_*` regions are empty. Default-deny provenance stays unproven statically — on-car PoC-0 is the only ground truth (conclusion unchanged). | `out/RAMIMAGE/files/boot.hv` bytes 8–11 (`MIKE`); grep for `BuiltIn` = 0 |
| 11 | **Wi-Fi is not driven from the M-CPU at all.** No 802.11 driver DLL exists among the 407 ROM modules, and every known chipset signature (MT66xx/MT59xx, BCM43xx, wl12xx, RTL8xxx, 88W8xxx, AR600x, cw125x, VID_0E8D…) is absent from the whole 6.4 GiB image. `WLAN.exe` itself contains **no device paths** — it is a pure IPI event client (`IPI_WLANExtIF`), and `IPILib.dll` is a C++ shared-memory event bus (`NProcSharedMemory`). The radio stack lives on the co-processor side (the `SHCORE/SHCORE2` NAND regions, Mitsubishi/MELCO family — same vendor as the BT stack), controlled through Telema/VCM events; the M-CPU's TCP/UDP rides a bound/virtual adapter on top. Practical consequence: chipset-level UDP offload questions are moot; end-to-end behavior is whatever the HMI-path stack does — measure it in PoC-0. | `find_regex` on `out_wlan_candidate.exe` (no `\\dev` paths; only IPI), `IPILib.dll` RTTI strings, whole-image chipset grep (empty) |

| 12 | **A second adapter is visible from app side: `198.18.34.1` via gateway `198.18.32.1`** (adapter index 6 in `GetAdaptersInfo`) — the OEM's telematics net, in RFC 2544 benchmark space, silent to a TCP connect (SYN unanswered in 2.5 s). Confirms the M-CPU's multi-plane networking from a running app; not a path to the Wi-Fi. The Wi-Fi adapter itself reported own/gateway strings the CE7 `IP_ADAPTER_INFO` offsets did not yield at (AA+'s offsets worked for its shape) — the app relied on the stick-named server instead and measured fine. | MoonProbe 0.1.1 on-car log 2026-12-27 (`network 6 has the address …`) |

**Net effect on the plan:** architecture unchanged; confidence on Risk 1 (UDP/firewall) meaningfully up — three independent signals (DATAGRAM layers, runtime pinhole manager, CarPlay inbound permits) now point at "app-added inbound UDP permit works", while none of them *proves* it. PoC-0 becomes: (a) plain outbound UDP round-trip, (b) inbound UDP with `fwpuclnt` hard-permit flag 8 at the RECV_ACCEPT/DATAGRAM layers, (c) if (b) fails, probe the HMI broker route. Second pass (evening): the hive route is **closed** — all CE hives are MIKE-encrypted, so no more static answers on the filter store; the Wi-Fi radio is confirmed to live on the co-processor side (item 11), so PoC-0's measurement is authoritative by design. Remaining dump follow-ups: `usbehid` bindings check, and an AP-mode enablement probe — worth bundling into the same car session as the SPAppstore RB smoke test. **Final pass (night of 2026-12-27): PoC-0 ran and answered (§6) — UDP never leaves the unit, WFP is not the culprit; the remaining fork is TCP-based streaming (measured: TCP works, 6–8 ms) versus deeper localization of the drop, which cannot change the Moonlight-as-is verdict.**

---

## 9. Source index

**Workspace (proof-of-work behind §3):**

| Claim | File |
|---|---|
| OMX H.264 decode from user mode | `SensusAndroidAutoPlus/src/video.c` (1–30, 143–158), `src/screen.c`, `src/vdp.c` |
| Decoder rated ≤1920×1080; fullscreen geometry; 748-wide quirks | `OpenIHU/docs/carplay-fullscreen/README.md` (§Lessons, line 84), `PATCHES.md` DEC-1/2 |
| Outbound Winsock + hard-permit firewall rule | `SensusAndroidAutoPlus/src/net.c` (27–40, 118), `src/firewall.c` (3, 58) |
| Inbound drop evidence (TCP sweep 1–65535; UDP probes) | `aoihu/docs/updates/ihu-inplace-access.md` (row 21, Q1 pass 6), `aoihu/docs/ARCHITECTURE.md` §7 |
| Wi-Fi client join proven | `aoihu/docs/ARCHITECTURE.md` §7 + cited captures |
| Audio focus (QVICIF) | `SensNES/src/wave.c` (23–30, 50–61), `SensusAndroidAutoPlus/src/sound.c` |
| No BT HID / pad relay design | `SensNES/docs/controller-support.md` |
| Toolchain + app shape + VBF deploy | `SensusDoom/ihu/toolchain.py`, `tools/deploy-vbf.py`, `OpenIHU/sdk/docs/{toolchain,qt-apps,system-notes,deployment,native-apps,emulator}.md` |
| Platform RAM/OS/watchdog | `SensusProbe/docs/platform_notes.md` §1, §7 |
| Memory budget declarations | `SensusDoom/app.conf:9`, `SensNES/app.conf:9`, `SensusAndroidAutoPlus/app.conf:10` |
| Bench emulation harness to reuse | `SensusAndroidAutoPlus/tests/emulate.py`, `tests/phone.py` |
| §8 dump artifacts (local-only — Volvo code, do not commit) | `ihu-dump-analysis/DSK0.img`, `ihu-dump-analysis/out/RAMIMAGE/` (via `ihu-emmc-dump/tools/extract-regions.py`), `ihu-dump-analysis/u16_p[1-4].txt` |

**Upstream:**

- moonlight-common-c (core, callbacks, `USE_MBEDTLS`, GPL-3.0): <https://github.com/moonlight-stream/moonlight-common-c>
- moonlight-qt (UI layer, Qt 6.11, FFmpeg renderers): <https://github.com/moonlight-stream/moonlight-qt>
- ControlStream ENet-only (no TCP control): `src/ControlStream.c` in the above repo
- Sunshine host: <https://github.com/LizardByte/Sunshine> · GameStream EOL FAQ: <https://github.com/moonlight-stream/moonlight-docs/wiki/NVIDIA-GameStream-End-Of-Service-Announcement-FAQ>
- Vita precedent (HW decoder + mbedTLS template): <https://github.com/xyzz/vita-moonlight> · Switch precedent (bare-ARM deps): <https://github.com/XITRIX/Moonlight-Switch>
