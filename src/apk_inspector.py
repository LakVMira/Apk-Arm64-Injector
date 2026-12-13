from __future__ import annotations

import io
import struct
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Optional

from elftools.elf.elffile import ELFFile


@dataclass
class ElfInfo:
    name: str
    elf_class: str
    machine: str
    soname: Optional[str]
    needed: list[str]
    version_strings: list[str]
    exported_symbols: list[str]


@dataclass
class ApkMetadata:
    package: Optional[str]
    version_name: Optional[str]
    version_code: Optional[str]
    min_sdk: Optional[str]
    target_sdk: Optional[str]
    extract_native_libs: Optional[bool]
    split_attributes: dict[str, str]


@dataclass
class NativeLibrary:
    elf: ElfInfo
    classification: str
    resolution_status: str
    resolved_path: Optional[str] = None

    def to_row(self) -> dict:
        return {
            "name": self.elf.name,
            "elf_class": self.elf.elf_class,
            "machine": self.elf.machine,
            "soname": self.elf.soname or "",
            "export_count": len(set(self.elf.exported_symbols)),
            "classification": self.classification,
            "resolution_status": self.resolution_status,
        }


def parse_elf(data: bytes, name: str) -> ElfInfo:
    if len(data) < 16 or data[:4] != b"\x7fELF":
        return ElfInfo(name, "invalid", "unknown", None, [], [], [])

    elf_class = "ELFCLASS32" if data[4] == 1 else "ELFCLASS64" if data[4] == 2 else "unknown"
    machine_number = struct.unpack_from("<H", data, 18)[0] if len(data) >= 20 else 0
    machine = "EM_ARM" if machine_number == 40 else "EM_AARCH64" if machine_number == 183 else f"machine-{machine_number}"

    soname = None
    needed = []
    exported = []
    version_strings = []

    try:
        elf = ELFFile(io.BytesIO(data))
        dynamic = elf.get_section_by_name(".dynamic")
        if dynamic:
            for tag in dynamic.iter_tags():
                tag_name = tag.entry.d_tag
                if tag_name == "DT_SONAME":
                    soname = tag.soname
                elif tag_name == "DT_NEEDED":
                    needed.append(tag.needed)

        symtab = elf.get_section_by_name(".dynsym")
        if symtab:
            for symbol in symtab.iter_symbols():
                name_value = symbol.name or ""
                if name_value and symbol["st_info"]["bind"] != "STB_LOCAL":
                    exported.append(name_value)

        printable = []
        for _, _, raw in elf.iter_segments():
            del raw
            pass
        data_strings = data
        for candidate in data_strings.split(b"\x00"):
            if len(candidate) < 4:
                continue
            try:
                value = candidate.decode("utf-8")
            except UnicodeDecodeError:
                continue
            if value.isprintable() and any(char.isdigit() for char in value):
                version_strings.append(value)
    except Exception:
        pass

    return ElfInfo(
        name=name,
        elf_class=elf_class,
        machine=machine,
        soname=soname,
        needed=needed,
        version_strings=sorted(set(version_strings))[:100],
        exported_symbols=sorted(set(exported)),
    )


def read_manifest_metadata(apk_path: Path) -> ApkMetadata:
    try:
        try:
            from androguard.core.axml import AXMLPrinter
        except ImportError:
            from androguard.core.bytecodes.axml import AXMLPrinter

        with zipfile.ZipFile(apk_path) as archive:
            raw = archive.read("AndroidManifest.xml")
        printer = AXMLPrinter(raw)
        xml = printer.get_xml()
        text = xml if isinstance(xml, str) else xml.decode("utf-8", "replace")
    except Exception:
        text = ""
        package = None

    def find_attr(pattern: str) -> Optional[str]:
        import re
        match = re.search(pattern, text)
        return match.group(1) if match else None

    extract_native_libs = find_attr(r'extractNativeLibs=["\']([^"\']+)')
    split_attributes = {}
    for key in ("isSplit", "split", "configForSplit", "isolatedSplits"):
        value = find_attr(rf'{key}=["\']([^"\']+)')
        if value is not None:
            split_attributes[key] = value

    def bool_value(value: Optional[str]) -> Optional[bool]:
        if value is None:
            return None
        return value.strip().lower() in ("true", "1", "yes")

    return ApkMetadata(
        package=package,
        version_name=find_attr(r'versionName=["\']([^"\']+)'),
        version_code=find_attr(r'versionCode=["\']([^"\']+)'),
        min_sdk=find_attr(r'minSdkVersion=["\']([^"\']+)'),
        target_sdk=find_attr(r'targetSdkVersion=["\']([^"\']+)'),
        extract_native_libs=bool_value(extract_native_libs),
        split_attributes=split_attributes,
    )


def inspect_apk(apk_path: Path) -> tuple[ApkMetadata, list[ElfInfo], list[str]]:
    if not apk_path.is_file():
        raise FileNotFoundError(apk_path)

    with zipfile.ZipFile(apk_path) as archive:
        so_names = [name for name in archive.namelist() if name.startswith("lib/") and name.endswith(".so")]
        libs = [parse_elf(archive.read(name), name) for name in so_names]
        abi_dirs = sorted({
            name.split("/", 2)[1]
            for name in so_names
            if len(name.split("/", 2)) >= 2
        })

    return read_manifest_metadata(apk_path), libs, abi_dirs


def classify_libraries(libs: Iterable[ElfInfo], index_entries: Iterable[dict], optional_names: Iterable[str] = ()) -> list[NativeLibrary]:
    optional = set(optional_names)
    entries = list(index_entries)
    classified = []
    for elf in libs:
        if "/armeabi-v7a/" not in elf.name:
            continue
        if elf.name.rsplit("/", 1)[-1] in optional:
            classification = "optional_or_stub"
            status = "marked removable"
        elif any(
            entry.get("soname") in (elf.soname, elf.name.rsplit("/", 1)[-1])
            for entry in entries
        ):
            classification = "known_resolvable"
            status = "not resolved"
        else:
            classification = "proprietary_unresolvable"
            status = "manual arm64 donor required"
        classified.append(NativeLibrary(elf, classification, status))
    return classified
