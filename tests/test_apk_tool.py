import hashlib
import struct
import zipfile
from pathlib import Path

import pytest

from src.apk_inspector import ElfInfo, classify_libraries, parse_elf
from src.apk_rebuilder import RebuildError, repack_apk
from src.library_resolver import ResolutionError, sha256_file, verify_arm64


def synthetic_elf(class_byte: int, machine: int) -> bytes:
    ident = b"\x7fELF" + bytes([class_byte, 1, 1, 0, 0]) + b"\0" * 7
    header = struct.pack(
        "<HHIQQQIHHHHHH",
        2,
        machine,
        1,
        0,
        0,
        0,
        0,
        64 if class_byte == 2 else 52,
        0,
        0,
        0,
        0,
        0,
    )
    return ident + header


def test_parse_synthetic_arm32_and_arm64_headers():
    arm32 = parse_elf(synthetic_elf(1, 40), "lib/armeabi-v7a/libnative.so")
    arm64 = parse_elf(synthetic_elf(2, 183), "lib/arm64-v8a/libnative.so")

    assert arm32.elf_class == "ELFCLASS32"
    assert arm32.machine == "EM_ARM"
    assert arm64.elf_class == "ELFCLASS64"
    assert arm64.machine == "EM_AARCH64"


def test_classification_prefers_index_then_optional_then_proprietary():
    arm32 = ElfInfo(
        name="lib/armeabi-v7a/libnative.so",
        elf_class="ELFCLASS32",
        machine="EM_ARM",
        soname="libnative.so",
        needed=[],
        version_strings=[],
        exported_symbols=["JNI_OnLoad"],
    )
    optional = ElfInfo(
        name="lib/armeabi-v7a/libstub.so",
        elf_class="ELFCLASS32",
        machine="EM_ARM",
        soname=None,
        needed=[],
        version_strings=[],
        exported_symbols=[],
    )
    proprietary = ElfInfo(
        name="lib/armeabi-v7a/libcustom.so",
        elf_class="ELFCLASS32",
        machine="EM_ARM",
        soname=None,
        needed=[],
        version_strings=[],
        exported_symbols=[],
    )

    result = classify_libraries(
        [arm32, optional, proprietary],
        [{"soname": "libnative.so"}],
        ["libstub.so"],
    )
    classes = {item.elf.name.rsplit("/", 1)[-1]: item.classification for item in result}

    assert classes["libnative.so"] == "known_resolvable"
    assert classes["libstub.so"] == "optional_or_stub"
    assert classes["libcustom.so"] == "proprietary_unresolvable"


def test_sha256_verification(tmp_path: Path):
    payload = tmp_path / "payload.bin"
    payload.write_bytes(b"verified payload")

    assert sha256_file(payload) == hashlib.sha256(b"verified payload").hexdigest()


def test_arm64_verifier_rejects_wrong_class():
    arm32 = synthetic_elf(1, 40)
    with pytest.raises(ResolutionError, match="not ELF64 EM_AARCH64"):
        verify_arm64(arm32, "libnative.so", [])


def test_arm64_verifier_rejects_missing_symbol():
    arm64 = synthetic_elf(2, 183)
    with pytest.raises(ResolutionError, match="missing required exported symbols"):
        verify_arm64(arm64, "libnative.so", ["JNI_OnLoad"])


def test_repack_adds_stored_arm64_library_and_removes_signatures(tmp_path: Path):
    source = tmp_path / "source.apk"
    output = tmp_path / "rebuilt.apk"
    so = tmp_path / "libnative.so"
    so.write_bytes(b"synthetic native bytes")

    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("classes.dex", b"dex")
        archive.writestr("META-INF/MANIFEST.MF", b"manifest")
        archive.writestr("META-INF/TEST.RSA", b"signature")
        archive.writestr("assets/data.txt", b"asset")

    repack_apk(source, output, [("libnative.so", so)])

    with zipfile.ZipFile(output) as archive:
        names = archive.namelist()
        assert "classes.dex" in names
        assert "assets/data.txt" in names
        assert "META-INF/MANIFEST.MF" not in names
        assert "META-INF/TEST.RSA" not in names
        assert "lib/arm64-v8a/libnative.so" in names
        info = archive.getinfo("lib/arm64-v8a/libnative.so")
        assert info.compress_type == zipfile.ZIP_STORED
