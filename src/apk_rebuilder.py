from __future__ import annotations

import struct
import subprocess
import tempfile
import zipfile
from pathlib import Path
from typing import Iterable


class RebuildError(RuntimeError):
    pass


def _read_cstyle_strings(raw: bytes, offset: int, count: int, utf8: bool) -> list[str]:
    strings = []
    pos = offset
    for _ in range(count):
        if utf8:
            length_byte = raw[pos]
            pos += 1
            if length_byte & 0x80:
                pos += 1
            length = raw[pos]
            pos += 1
            strings.append(raw[pos:pos + length].decode("utf-8", "replace"))
            pos += length
        else:
            length = struct.unpack_from("<H", raw, pos)[0]
            pos += 2
            strings.append(raw[pos:pos + length * 2].decode("utf-16le", "replace"))
            pos += length * 2
    return strings


def _string_pool_strings(raw: bytes) -> list[str]:
    if len(raw) < 28:
        return []
    chunk_size, string_count = struct.unpack_from("<II", raw, 8)
    del chunk_size
    flags = struct.unpack_from("<I", raw, 16)[0]
    strings_start = struct.unpack_from("<I", raw, 20)[0]
    utf8 = not bool(flags & 0x100)
    offsets_pos = 28
    offsets = [
        struct.unpack_from("<I", raw, offsets_pos + i * 4)[0]
        for i in range(string_count)
    ]
    base = 28 + string_count * 4
    strings_offset = 28 + struct.unpack_from("<I", raw, 12)[0] - 28
    del strings_offset
    del base
    pool_data = raw[strings_start:]
    strings = []
    for i, rel in enumerate(offsets):
        pos = rel
        try:
            if utf8:
                pos += 1 if pool_data[pos] & 0x80 else 0
                length = pool_data[pos]
                pos += 1
                strings.append(pool_data[pos:pos + length].decode("utf-8", "replace"))
            else:
                length = struct.unpack_from("<H", pool_data, pos)[0]
                pos += 2
                strings.append(pool_data[pos:pos + length * 2].decode("utf-16le", "replace"))
        except Exception:
            strings.append("")
    return strings


def patch_binary_axml(axml: bytes, extract_native_libs: bool | None = None,
                      clear_split_flags: bool = False) -> bytes:
    if len(axml) < 8:
        raise RebuildError("AndroidManifest.xml is too short")
    chunk_type, = struct.unpack_from("<H", axml, 2)
    del chunk_type
    if axml[:4] != b"\x03\x00\x08\x00":
        raise RebuildError("AndroidManifest.xml is not a binary AXML resource tree")

    pos = 8
    strings = []
    changed = False
    patched = bytearray(axml)

    while pos + 8 <= len(patched):
        type_id = struct.unpack_from("<H", patched, pos)[0]
        header_size = struct.unpack_from("<H", patched, pos + 2)[0]
        chunk_size = struct.unpack_from("<I", patched, pos + 4)[0]
        if chunk_size == 0 or pos + chunk_size > len(patched):
            break

        if type_id == 0x0001:
            strings = _string_pool_strings(bytes(patched[pos:pos + chunk_size]))
        elif type_id == 0x0102:
            if header_size < 16 or chunk_size < 36:
                pos += chunk_size
                continue
            attr_count = struct.unpack_from("<H", patched, pos + 28)[0]
            attrs_offset = pos + 36
            for i in range(attr_count):
                offset = attrs_offset + i * 20
                if offset + 20 > len(patched):
                    break
                name_index = struct.unpack_from("<I", patched, offset + 4)[0]
                name = strings[name_index] if name_index < len(strings) else ""
                should_patch = (
                    extract_native_libs is not None and name == "extractNativeLibs"
                ) or (
                    clear_split_flags and name in {
                        "isSplit", "split", "configForSplit", "isolatedSplits"
                    }
                )
                if should_patch:
                    value = extract_native_libs if name == "extractNativeLibs" else False
                    struct.pack_into("<H", patched, offset + 12, 8)
                    patched[offset + 14] = 0
                    patched[offset + 15] = 0x12
                    struct.pack_into("<I", patched, offset + 16, 1 if value else 0)
                    changed = True

        pos += chunk_size

    if not changed:
        raise RebuildError(
            "No matching binary XML attributes were found to patch; "
            "no textual replacement was attempted"
        )
    return bytes(patched)


def patch_apk_manifest(
    apk_path: Path,
    output_path: Path,
    extract_native_libs: bool | None = None,
    clear_split_flags: bool = False,
) -> Path:
    with zipfile.ZipFile(apk_path, "r") as source:
        manifest = source.read("AndroidManifest.xml")
        patched = patch_binary_axml(
            manifest,
            extract_native_libs=extract_native_libs,
            clear_split_flags=clear_split_flags,
        )
        temp = output_path.with_suffix(".manifest.tmp.apk")
        with zipfile.ZipFile(temp, "w") as destination:
            for item in source.infolist():
                data = patched if item.filename == "AndroidManifest.xml" else source.read(item.filename)
                destination.writestr(item, data)
    return temp


def repack_apk(
    input_apk: Path,
    output_apk: Path,
    arm64_libraries: Iterable[tuple[str, Path]],
) -> Path:
    output_apk.parent.mkdir(parents=True, exist_ok=True)
    signature_prefixes = ("META-INF/MANIFEST.MF", "META-INF/*.SF", "META-INF/*.RSA", "META-INF/*.DSA")
    with zipfile.ZipFile(input_apk, "r") as source, zipfile.ZipFile(output_apk, "w") as destination:
        existing_names = set(source.namelist())
        for item in source.infolist():
            upper = item.filename.upper()
            if upper.startswith("META-INF/") and (
                upper.endswith(".SF")
                or upper.endswith(".RSA")
                or upper.endswith(".DSA")
                or upper.endswith("/MANIFEST.MF")
                or upper == "META-INF/MANIFEST.MF"
            ):
                continue
            destination.writestr(item, source.read(item.filename))

        for so_name, so_path in arm64_libraries:
            base_name = Path(so_name).name
            zip_name = f"lib/arm64-v8a/{base_name}"
            if zip_name in existing_names:
                raise RebuildError(f"APK already contains {zip_name}")
            destination.writestr(
                zipfile.ZipInfo(zip_name),
                so_path.read_bytes(),
                compress_type=zipfile.ZIP_STORED,
            )
    return output_apk


def align_apk(input_apk: Path, output_apk: Path, zipalign: Path) -> list[str]:
    command = [str(zipalign), "-P", "16", "-f", "-v", "4", str(input_apk), str(output_apk)]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode == 0:
        return []
    fallback = [str(zipalign), "-f", "-v", "4", str(input_apk), str(output_apk)]
    fallback_result = subprocess.run(fallback, capture_output=True, text=True)
    if fallback_result.returncode != 0:
        raise RebuildError(
            f"zipalign failed: {fallback_result.stderr.strip() or fallback_result.stdout.strip()}"
        )
    return [
        "This zipalign build does not support '-P 16'; "
        "used legacy 16-byte alignment fallback."
    ]


def ensure_keystore(path: Path, keytool: Path, alias: str = "apkcompat") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file():
        return path
    command = [
        str(keytool),
        "-genkeypair",
        "-noprompt",
        "-keystore", str(path),
        "-alias", alias,
        "-keyalg", "RSA",
        "-keysize", "2048",
        "-validity", "10000",
        "-dname", "CN=APK Compatibility Tool, OU=Local, O=Local, C=US",
        "-storepass", "android",
        "-keypass", "android",
    ]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        raise RebuildError(
            f"keytool failed: {result.stderr.strip() or result.stdout.strip()}"
        )
    return path


def sign_apk(
    aligned_apk: Path,
    signed_apk: Path,
    apksigner: Path,
    keystore: Path,
    alias: str = "apkcompat",
) -> str:
    signed_apk.parent.mkdir(parents=True, exist_ok=True)
    command = [
        str(apksigner),
        "sign",
        "--ks", str(keystore),
        "--ks-key-alias", alias,
        "--ks-pass", "pass:android",
        "--key-pass", "pass:android",
        "--v1-signing-enabled", "true",
        "--v2-signing-enabled", "true",
        "--v3-signing-enabled", "true",
        "--out", str(signed_apk),
        str(aligned_apk),
    ]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        raise RebuildError(
            f"apksigner sign failed: {result.stderr.strip() or result.stdout.strip()}"
        )

    verify = subprocess.run(
        [str(apksigner), "verify", "--verbose", str(signed_apk)],
        capture_output=True,
        text=True,
    )
    if verify.returncode != 0:
        raise RebuildError(
            f"apksigner verification failed: {verify.stderr.strip() or verify.stdout.strip()}"
        )
    return verify.stdout.strip() or "APK signature verification passed."
