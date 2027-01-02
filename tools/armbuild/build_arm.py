#!/usr/bin/env python3
"""build_arm.py - Moonlight Overdrive for the head unit (PoC-2').

  python tools/armbuild/build_arm.py m1    compile+link the CARRIER (mltunnel+winshim+libc+entry)
                                           through the house gate - build/arm/Moonshine.exe

The two worlds (see armbuild/wsce.h): ce-world files take the OpenIHU SDK include path and reach
coredll through the generated imports (ce.h -> imports_coredll.h); the carrier is mingw-world code
(winshim/mltunnel) that the -DML_ARM switch points at wsce.h plus the armbuild/shiminc header stubs.
Nothing references plain import names - that makes lld synthesize a movw/movt IAT thunk (reloc 7)
the unit's loader cannot apply; the generated thunks (ihu_x_*, loaded from __imp_ slots) are the
only door to the DLLs, and ws2_rebind.h gives the mingw-world the same macro ce.h uses.
Every name is verified against the captured RAMIMAGE export tables before anything compiles.
"""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "ihu"))
import toolchain                                                # noqa: E402

SDK = os.path.join(ROOT, "ihu", "openihu")
OUT = os.path.join(ROOT, "build", "arm")
ARMBUILD = HERE

# ws2.dll on the unit: everything wsce.h declares that is actual winsock
WS2_NAMES = ["WSAStartup", "WSACleanup", "WSAGetLastError", "WSASetLastError",
             "socket", "closesocket", "bind", "connect", "send", "recv", "sendto", "recvfrom",
             "select", "ioctlsocket", "setsockopt", "getsockopt", "getsockname", "shutdown",
             "WSAIoctl", "htons", "htonl", "ntohs", "ntohl", "inet_addr"]
# coredll names the mingw-world TUs call; they must already be in the house spec set so their
# __imp_ slots exist there (ce-world references the same slots through its own ihu_x_ thunks).
CORE_NAMES = ["Sleep", "GetTickCount", "CloseHandle", "WaitForSingleObject",
              "InterlockedExchange", "InterlockedCompareExchange", "InterlockedIncrement",
              "SetLastError", "GetLastError", "TlsGetValue", "TlsSetValue",
              "InitializeCriticalSection", "EnterCriticalSection", "LeaveCriticalSection",
              "DeleteCriticalSection", "CreateThread"]

CAPTURE = r"D:\DEV\VS Projects\sensus\ihu-dump-analysis\out\RAMIMAGE\modules"


def verify_exports():
    """fail early, name-first: every thunked name must be exported by the captured unit DLLs"""
    if not os.path.isdir(CAPTURE):
        print("[arm] RAMIMAGE capture not present - export verification SKIPPED")
        return
    sys.path.insert(0, HERE)
    from check_exports import exports
    ws2 = set(exports(os.path.join(CAPTURE, "ws2.dll")))
    core = set(exports(os.path.join(CAPTURE, "coredll.dll")))
    miss = [n for n in WS2_NAMES if n not in ws2]
    if miss:
        sys.exit("[arm] ws2.dll lacks: %s" % ", ".join(miss))
    miss = [n for n in CORE_NAMES if n not in core]
    if miss:
        sys.exit("[arm] coredll.dll lacks: %s" % ", ".join(miss))
    spec_names = {f[2] for f in toolchain.parse_spec(
        [os.path.join(SDK, "spec", "coredll.spec"), os.path.join(ROOT, "ihu", "coredll.spec")])}
    miss = [n for n in CORE_NAMES if n not in spec_names]
    if miss:
        sys.exit("[arm] house coredll spec must add (unit exports them): %s" % ", ".join(miss))
    print("[arm] export ground truth: ws2 x%d, coredll x%d - all thunks verified"
          % (len(WS2_NAMES), len(CORE_NAMES)))




def m1():
    tc = toolchain.Ihu(SDK, OUT)
    tc.imports("coredll", [os.path.join(SDK, "spec", "coredll.spec"),
                           os.path.join(ROOT, "ihu", "coredll.spec")])

    # ws2 through the house mechanism (generated header + ihu_x_ thunks + import lib). Nobody in
    # a unit build may reference the plain names: lld then synthesizes the IAT thunk itself as a
    # movw/movt pair (reloc type 7 HIGHADRB) which the head unit's loader cannot apply - and lld
    # additionally defines the plain name, so hand-rolled wrappers would collide with it. The
    # mingw-world TUs rebind plain -> ihu_x_ at the C level instead (armbuild/ws2_rebind.h via
    # wsce.h, re-armed inside winshim.c after its #undef block; ce-world gets it from imports_*.h).
    tc.imports("ws2", [os.path.join(ROOT, "ihu", "winsock.spec")])

    ce = tc.cflags + ["-I", os.path.join(ROOT, "ihu", "libc"), "-w"]   # ihu/libc: the nostdlib
    # header set - firewall.c (from PoC-0, whose builds had it) needs snprintf
    mingw = ce + ["-DML_ARM", "-I", ARMBUILD, "-I", os.path.join(ARMBUILD, "shiminc"),
                  "-I", os.path.join(ROOT, "ihu", "libc"),
                  "-I", os.path.join(ROOT, "tools", "shim"),
                  "-I", os.path.join(ROOT, "tools", "mltunnel")]

    objs = []
    jobs = [(f, ce if world == "ce" else mingw) for world, f in (
        ("ce", os.path.join(ROOT, "src", "libc.c")),
        ("ce", os.path.join(ROOT, "src", "plat.c")),
        ("ce", os.path.join(ROOT, "src", "pthread_win32.c")),
        ("ce", os.path.join(ROOT, "src", "firewall.c")),   # the WFP leave (PoC-0 lineage, as AA+ ships)
        ("ce", os.path.join(ARMBUILD, "arm_main.c")),
        ("ce", os.path.join(ARMBUILD, "armglue.c")),
        ("mingw", os.path.join(ROOT, "tools", "mltunnel", "mltunnel.c")),
        ("mingw", os.path.join(ROOT, "tools", "shim", "winshim.c")),
    )]
    for path, flags in jobs:
        obj = os.path.join(OUT, "obj", os.path.relpath(path, ROOT).replace(os.sep, "_")[:-2] + ".o")
        os.makedirs(os.path.dirname(obj), exist_ok=True)
        print("[arm] CC %s" % os.path.relpath(path, ROOT))
        subprocess.check_call(tc.cc + flags + ["-c", path, "-o", obj])
        objs.append(obj)

    exe = tc.link("Moonshine.exe", objs, ["coredll", "ws2"])
    print("[arm] M1 EXE: %s (gate passed)" % exe)


def package(rebuild=True):
    """the app folder as it sits on the unit (the PSXensus recipe): exe + icons + ManifestFile.ini.
    rebuild must stay True: the first BB pack silently shipped yesterday's exe when this was
    existence-only - the stick must never carry an image older than the sources."""
    import glob
    import shutil
    import manifest
    conf = manifest.read_conf(os.path.join(ROOT, "app.conf"))
    exe = os.path.join(OUT, "Moonshine.exe")
    if rebuild or not os.path.isfile(exe):
        verify_exports()
        m1()
    pkg = os.path.join(OUT, "pkg")
    shutil.rmtree(pkg, ignore_errors=True)
    os.makedirs(pkg)
    for f in glob.glob(os.path.join(ROOT, "assets", "*.png")) + [exe]:
        shutil.copy(f, pkg)
    manifest.write_manifest(conf, os.path.join(pkg, "ManifestFile.ini"))
    print("[arm] package folder %s (%d kB)" % (pkg, sum(os.path.getsize(os.path.join(r, f))
                                                        for r, _, fs in os.walk(pkg) for f in fs) // 1024))
    return pkg, conf


def car(letters):
    """the stick file: a deployment VBF carrying the package (new letters for every build)"""
    import shutil
    pkg, conf = package()
    lzss = os.path.join(OUT, "lzss.exe" if os.name == "nt" else "lzss")
    subprocess.check_call(toolchain.zig("cc") + ["-O2", "-w", "-o", lzss, os.path.join(ROOT, "tools", "lzss.c")])
    out = os.path.join(OUT, "car")
    shutil.rmtree(out, ignore_errors=True)
    subprocess.check_call([sys.executable, os.path.join(ROOT, "tools", "deploy-vbf.py"), "pack", pkg, out,
                           "--lzss", lzss, "--sw-version", letters, "--app-version", conf["VersionName"]])
    for f in os.listdir(out):
        print("[arm] VBF: %s" % os.path.join(out, f))


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "m1"
    os.makedirs(OUT, exist_ok=True)
    if mode == "m1":
        verify_exports()
        m1()
    elif mode == "package":
        package()
    elif mode == "car" and len(sys.argv) == 3 and re.fullmatch(r"[A-Z]{2}", sys.argv[2]):
        car(sys.argv[2])
    else:
        sys.exit("usage: build_arm.py [m1 | package | car AA]")
