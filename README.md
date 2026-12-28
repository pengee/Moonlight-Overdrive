# Moonlight Overdrive

The project: a Moonlight-class PC game stream on the Volvo Sensus IHU 3.2 (Windows CE 7, ARM, Qt 5.1).
Feasibility, evidence and every source: [moonlight-ihu-feasibility.md](moonlight-ihu-feasibility.md).

**Measured 2026-12-27 (PoC-0, on a real car):** the unit's IP path hands TCP through at 6–8 ms across
routed subnets but **swallows every UDP datagram below Winsock** - `sendto()` succeeds, nothing arrives,
and a clean WFP permit (`fwpm 0x00000000`) changes nothing: the radio's co-processor bridge carries TCP
and not UDP. Moonlight's streams are UDP-only, so Moonlight *as-is* is ruled out - and this project went
one layer down instead: **[the TCP carrier](tools/tunnel-design.md)** frames Moonlight's datagrams over
one TCP connection (the relay beside Sunshine needs no changes to Sunshine; the client needs no changes
to `moonlight-common-c` or ENet - on the unit the swap lives in our own socket-provider thunks).

Two shipped pieces live here:

* **Moon Probe** - the network test tile that produced the verdict, kept as this hardware's reusable
  network pre-flight gauge (suite below; `MoonProb_v0.1.x.vbf`).
* **The carrier** - design + PC relay + self-test today ([status](tools/tunnel-design.md)); the unit-side
  socket shim and a bench client against real Sunshine are the next milestones.

> [!CAUTION]
> **Only use while parked.** Unofficial software can damage the head unit; you use this at your own risk.

---

## Moon Probe - the gate, measured

## Why these six tests

Moonlight streams video, audio and control over **UDP**, with the unit replying on the same ports. The unit
is known to drop traffic that a stranger starts (the 2026-12 sweep; every vendor app opens its own pinholes).
Nobody has ever measured what the unit does with traffic it *asked for*, or traffic its own app *opened a rule
for*. That is what the suite measures, per network:

| the line you see | what it decides |
|---|---|
| `tcp echo: 4/4` | the control - Android Auto+ already proved this path; if this fails, the PC is not the one you think |
| `udp, port by the stack, no leave: answers n of 12` | does the firewall remember an answered question? |
| `udp, port 54123, no leave` | does the port number matter by itself? |
| `the leave for udp port 54123: fwpm returns 0x00000000` + `with the leave: answers n of 12` | **the Moonlight question**: can the app open its own inbound door, and does it work? |
| `flood down: ... kbit/s, loss n%` | can the door carry the video bitrate, and is it lossy? |
| `unasked traffic: n datagrams ...` | the sanity check: while the leave is for one port, a stranger on another port must not get through |

## Run it in the car

**Already have [Homebrew](https://github.com/aaayd/SPAppstore)?** Moon Probe is not in the store - use the stick.

You need a USB stick formatted as **FAT32** and a PC with Python 3 in the Wi-Fi the car joins.

1. Download the `.vbf` from the [latest release](../../releases/latest), copy it to the **root** of the stick,
   remove any other `.vbf` files.
2. Plug it in; the car offers a **Gracenote** update. Install it.
3. Leave the stick in, lock the car, wait **4-5 minutes**, unlock and start. **Moon Probe** is among your apps.
4. Join the car to the Wi-Fi (Settings) that the PC is in - the phone hotspot the PC shares counts.
5. On the PC: `python tools/server.py` (it prints what it hears; leave the window open).
6. Open **Moon Probe**, press **Run the suite**. Results appear under the button.

The PC's own firewall must let the car through: Windows asks once - allow it, on private networks.

The suite always tries the network's gateway - perfect when the PC *is* the gateway (a hotspot the PC shares).
When it is not (a routed second subnet, say), name the PC: put a one-line `MoonProbe-server.txt` in the **root of
the USB stick** (`192.168.1.23` or `server=192.168.1.23`) - the suite reads every stick it finds, so a network
change is an edit on the stick, never a rebuild. The gateway is still tested too; its lines you can ignore.

## Read the answers

- **echo answers with and without a leave** → the unit tracks UDP replies: Moonlight's streams will work, no firewall work needed at all.
- **answers only `with the leave`** → fine too, and expected: the app opens its own port-scoped rules (exactly the Android Auto+ mechanism, now proven for inbound UDP). Go on to the real client.
- **`fwpm` returns a non-zero code, or nothing ever answers** → the inbound drop is enforced where an app cannot reach: the route becomes the vendor's own firewall broker (`REQ_requestAppendFirewall`, seen in the HMI IPC), not an app problem. Either way: **the answers, not the hopes** - this is why this tile exists.
- **`unasked traffic: 0` while a leave is up** → the scoped rule is scoped, as designed. **`5`** → the unit does not drop inbound datagrams at all, which is its own (louder) news.
- **`flood down`** with loss ≈ 0 and a few Mbit/s over the hot spot is a yes for 720p; over 20 % loss, the Wi-Fi (not the firewall) needs attention first.

Whatever the answers: put a USB stick in the media port before/after - the log is copied to it as
`MoonProbe-view.log`, and it also stays in `\HDD3\logs\` where the other homebrew logs live.
(The log holds IP addresses: share it only where you would share your network's names.)

## Build

Python 3.9 or later and `pip install ziglang`.

```sh
python build.py package       # build/pkg: what goes into a VBF
python build.py repo          # packages/ and spappstore.json, for Homebrew
python build.py car <XX>      # the VBF for a USB stick, in build/car/
python build.py car MA        # first build: MA is fine; raise the letters for re-installs
```

The PC half can be tested before the car, on the PC alone:

```sh
python tools/server.py --bind 127.0.0.1     # one window
python tools/protocol-test.py               # another: drives the server exactly as the unit does
python tools/pe-check.py build/pkg/MoonProbe.exe   # loader sanity: thumb entry, HIGHLOW relocs, coredll/Qt5 imports only
```

`tools/deploy-vbf.py`, `tools/lzss.c`, the `ihu/` toolchain and the HMI shell are from
[SensusDoom](../SensusDoom), which runs on a car; the firewall rules follow
[SensusAndroidAutoPlus](../SensusAndroidAutoPlus)'s proven pattern - CE 7 values only
(`FWP_ACTION_PERMIT` here is `0x1002`, and the layer GUIDs are this platform's `fwpmu.h`).

## This project

PackageID `0x000000D5`. GPLv3, like the rest of the family - see `LICENSE`. The feasibility study
(the *why*, with every claim's source) travels with the package and lives at
[moonlight-ihu-feasibility.md](moonlight-ihu-feasibility.md).
