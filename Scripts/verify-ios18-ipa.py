#!/usr/bin/env python3
"""Verify the unsigned device archive and wrap it for generic, private CI storage."""
import argparse
import hashlib
import json
import plistlib
import struct
import zipfile
from pathlib import Path

ROOT = "Payload/CellUseDemo.app/"
EXPECTED = {ROOT, ROOT + "PlugIns/GlideTunnel.appex/", ROOT + "PlugIns/SkydiveActivity.appex/"}
ARM64 = 0x0100000C
IOS = 2
TARGET = (18, 0, 0)


def version(n):
    return (n >> 16, (n >> 8) & 255, n & 255)


def plist_version(value):
    parts = str(value).split(".")
    if not 1 <= len(parts) <= 3 or not all(part.isdigit() for part in parts):
        raise ValueError(f"Invalid MinimumOSVersion: {value!r}")
    return tuple(int(x) for x in (parts + ["0", "0"])[:3])


def mach_o(data):
    # Device builds must contain exactly an arm64 iOS slice. Reject simulator
    # or non-arm64 slices; don't infer deployment version from Info.plist.
    if data[:4] in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        wide = data[:4] == b"\xca\xfe\xba\xbf"
        if len(data) < 8 or struct.unpack_from(">I", data, 4)[0] != 1:
            raise ValueError("Expected a single device slice")
        fmt = ">IIQQII" if wide else ">IIIII"
        cpu, _, offset, size, *_ = struct.unpack_from(fmt, data, 8)
        if cpu != ARM64 or offset + size > len(data):
            raise ValueError("Invalid ARM64 fat slice")
        return mach_o(data[offset:offset + size])
    if len(data) < 32 or data[:4] != b"\xcf\xfa\xed\xfe":
        raise ValueError("Expected 64-bit little-endian Mach-O")
    _, cpu, _, _, count, total, _, _ = struct.unpack_from("<8I", data)
    if cpu != ARM64 or total > len(data) - 32:
        raise ValueError("Invalid ARM64 Mach-O header")
    cursor, limit, builds, signed = 32, 32 + total, [], False
    for _ in range(count):
        if cursor + 8 > limit:
            raise ValueError("Truncated load command")
        cmd, size = struct.unpack_from("<2I", data, cursor)
        if size < 8 or cursor + size > limit:
            raise ValueError("Invalid load command size")
        if cmd == 0x32:  # LC_BUILD_VERSION
            if size < 24:
                raise ValueError("Invalid LC_BUILD_VERSION")
            platform, minimum, sdk = struct.unpack_from("<3I", data, cursor + 8)
            builds.append((platform, version(minimum), version(sdk)))
        elif cmd == 0x25:  # LC_VERSION_MIN_IPHONEOS (legacy device ARM64)
            if size < 16:
                raise ValueError("Invalid LC_VERSION_MIN_IPHONEOS")
            minimum, sdk = struct.unpack_from("<2I", data, cursor + 8)
            builds.append((IOS, version(minimum), version(sdk)))
        elif cmd == 0x1D:  # LC_CODE_SIGNATURE (presence, not validity)
            signed = True
        cursor += size
    if cursor != limit or len(builds) != 1:
        raise ValueError("Missing or ambiguous Mach-O deployment version")
    platform, minimum, sdk = builds[0]
    if platform != IOS or minimum > TARGET:
        raise ValueError(f"Incompatible Mach-O platform/minimum: {platform}, {minimum}")
    return {"architecture": "arm64", "platform": "iOS",
            "minos": ".".join(map(str, minimum)), "sdk": ".".join(map(str, sdk)),
            "has_code_signature_command": signed}


def audit(ipa):
    report = {"ipa_sha256": hashlib.sha256(ipa.read_bytes()).hexdigest(),
              "target": "18.0", "bundles": {}, "binaries": {},
              "installable": False}
    with zipfile.ZipFile(ipa) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)) or archive.testzip() is not None:
            raise ValueError("Invalid or duplicate archive members")
        names = set(names)
        if any(n.endswith("/embedded.mobileprovision") for n in names):
            raise ValueError("Unexpected embedded provisioning profile")
        bundles = EXPECTED | {n[:-10] for n in names if n.startswith(ROOT) and n.endswith(".framework/Info.plist")}
        executables = set()
        for path in sorted(bundles):
            info = plistlib.loads(archive.read(path + "Info.plist"))
            minimum = plist_version(info.get("MinimumOSVersion"))
            if minimum > TARGET or (path in EXPECTED and minimum != TARGET):
                raise ValueError(f"Incompatible bundle {path}: {minimum}")
            exe = path + info["CFBundleExecutable"]
            executables.add(exe)
            report["bundles"][path] = {"plist_minimum": ".".join(map(str, minimum)), "executable": exe}
        # Debug builds may place actual code in a dylib. Include all dylibs,
        # not just bundle executables.
        executables |= {n for n in names if n.startswith(ROOT) and n.endswith(".dylib")}
        for name in sorted(executables):
            try:
                report["binaries"][name] = mach_o(archive.read(name))
            except ValueError as error:
                raise ValueError(f"{name}: {error}") from error
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ipa", type=Path)
    parser.add_argument("wrapper", type=Path)
    args = parser.parse_args()
    report = audit(args.ipa)
    args.wrapper.parent.mkdir(parents=True, exist_ok=True)
    # A generic ZIP, not an installable artifact. Signing is deliberately
    # untouched. Keep the original IPA byte-for-byte in the outer archive.
    with zipfile.ZipFile(args.wrapper, "w", compression=zipfile.ZIP_STORED) as wrapper:
        wrapper.write(args.ipa, "SkyPhone-iOS18-unsigned.ipa")
        wrapper.writestr("verification.json", json.dumps(report, indent=2) + "\n")
    with zipfile.ZipFile(args.wrapper) as wrapper:
        if wrapper.testzip() is not None:
            raise ValueError("Invalid outer archive")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
