from __future__ import annotations

from pathlib import Path
from typing import Optional

from PySide6.QtCore import QObject, QThread, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .apk_inspector import inspect_apk, classify_libraries
from .library_resolver import (
    ResolutionError,
    import_donor,
    load_index,
    resolve_entry,
    sha256_file,
)
from .tooling import find_build_tool, find_keytool


class Worker(QObject):
    log = Signal(str)
    scan_done = Signal(list)
    rebuild_done = Signal(str)
    failed = Signal(str)

    def __init__(self) -> None:
        super().__init__()
        self.mode = ""
        self.apk: Optional[Path] = None
        self.index: str = ""
        self.cache: Optional[Path] = None
        self.donor: Optional[Path] = None
        self.output: Optional[Path] = None
        self.patch_extract_native_libs: Optional[bool] = None
        self.clear_split_flags = False

    def scan(self) -> None:
        try:
            self.log.emit(f"Scanning {self.apk}")
            metadata, libs, abi_dirs = inspect_apk(self.apk)
            entries = load_index(self.index)
            classified = classify_libraries(libs, entries)
            self.log.emit(
                f"Package: {metadata.package or 'unknown'}; "
                f"ABIs: {', '.join(abi_dirs) or 'none'}"
            )
            if any(item.classification == "proprietary_unresolvable" for item in classified):
                self.log.emit(
                    "WARNING: Proprietary/unresolvable ARM32 libraries exist. "
                    "A generic download cannot replace app-specific code."
                )
            self.scan_done.emit([item.to_row() for item in classified])
        except Exception as exc:
            self.failed.emit(str(exc))

    def rebuild(self) -> None:
        try:
            metadata, libs, abi_dirs = inspect_apk(self.apk)
            entries = load_index(self.index)
            classified = classify_libraries(libs, entries)
            resolved_libraries = []

            for item in classified:
                if item.classification != "known_resolvable":
                    continue
                entry = next(
                    entry for entry in entries
                    if entry.get("soname") in (
                        item.elf.soname,
                        item.elf.name.rsplit("/", 1)[-1],
                    )
                )
                output = resolve_entry(
                    entry,
                    self.cache,
                    item.elf.exported_symbols,
                )
                resolved_libraries.append((entry["soname"], output))

            if self.donor:
                required_exports = sorted({
                    symbol
                    for item in classified
                    for symbol in item.elf.exported_symbols
                    if symbol.startswith(("Java_", "JNI_OnLoad"))
                })
                imported = import_donor(
                    self.donor,
                    required_exports,
                    self.cache / "donors",
                )
                resolved_libraries.extend(
                    (Path(name).name, path) for name, path in imported
                )

            from .apk_rebuilder import (
                align_apk,
                ensure_keystore,
                patch_apk_manifest,
                repack_apk,
                sign_apk,
            )

            source_apk = self.apk
            if self.patch_extract_native_libs is not None or self.clear_split_flags:
                self.log.emit("Patching requested binary AndroidManifest.xml attributes...")
                source_apk = patch_apk_manifest(
                    self.apk,
                    self.output.with_suffix(".patched.apk"),
                    extract_native_libs=self.patch_extract_native_libs,
                    clear_split_flags=self.clear_split_flags,
                )

            self.log.emit("Rebuilding APK ZIP...")
            repacked = repack_apk(
                source_apk,
                self.output.with_suffix(".repacked.apk"),
                resolved_libraries,
            )
            zipalign = find_build_tool("zipalign.exe")
            apksigner = find_build_tool("apksigner.bat")
            keytool = find_keytool()
            if not zipalign:
                raise ResolutionError("zipalign.exe was not found")
            if not apksigner:
                raise ResolutionError("apksigner.bat was not found")
            if not keytool:
                raise ResolutionError("keytool was not found")

            aligned = self.output.with_suffix(".aligned.apk")
            warnings = align_apk(repacked, aligned, zipalign)
            for warning in warnings:
                self.log.emit("WARNING: " + warning)

            keystore = self.cache / "apkcompat.keystore"
            ensure_keystore(keystore, keytool)
            signed = sign_apk(
                aligned,
                self.output,
                apksigner,
                keystore,
            )
            self.log.emit(signed)
            self.log.emit("Build complete.")
            self.rebuild_done.emit(str(self.output))
        except Exception as exc:
            self.failed.emit(str(exc))


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("APK ARM64 Compatibility Builder")
        self.resize(1100, 720)
        self.apk_path = QLineEdit()
        self.donor_path = QLineEdit()
        self.index_path = QLineEdit("config/library_index.json")
        self.output_path = QLineEdit("output/compatibility.apk")
        self.cache_path = QLineEdit("cache")

        root = QWidget()
        layout = QVBoxLayout(root)
        layout.addLayout(self._file_row("Input APK", self.apk_path, "APK (*.apk)", True))
        layout.addLayout(self._file_row("Optional donor", self.donor_path, "APK or ELF (*.apk *.apks *.xapk *.so)", True))
        layout.addLayout(self._file_row("JSON index", self.index_path, "JSON (*.json)", False))
        layout.addLayout(self._file_row("Output APK", self.output_path, "APK (*.apk)", False))
        layout.addLayout(self._file_row("Cache", self.cache_path, "All files (*)", False))

        actions = QHBoxLayout()
        self.scan_button = QPushButton("Scan")
        self.build_button = QPushButton("Build")
        actions.addWidget(self.scan_button)
        actions.addWidget(self.build_button)
        actions.addStretch()
        layout.addLayout(actions)

        manifest_actions = QHBoxLayout()
        self.extract_checkbox = QCheckBox("Set extractNativeLibs=true")
        self.clear_splits_checkbox = QCheckBox("Clear split-only flags")
        manifest_actions.addWidget(self.extract_checkbox)
        manifest_actions.addWidget(self.clear_splits_checkbox)
        manifest_actions.addStretch()
        layout.addLayout(manifest_actions)

        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels([
            "Library", "ELF Class", "Machine", "SONAME",
            "JNI Exports", "Classification", "Resolution",
        ])
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        layout.addWidget(self.table)

        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        layout.addWidget(QLabel("Live log"))
        layout.addWidget(self.log)
        self.setCentralWidget(root)

        self.thread: Optional[QThread] = None
        self.worker: Optional[Worker] = None
        self.scan_button.clicked.connect(self.start_scan)
        self.build_button.clicked.connect(self.start_build)

    def _file_row(self, label: str, field: QLineEdit, pattern: str, existing: bool) -> QHBoxLayout:
        row = QHBoxLayout()
        row.addWidget(QLabel(label))
        row.addWidget(field)
        button = QPushButton("Browse")
        button.clicked.connect(
            lambda: self._browse(field, pattern, existing)
        )
        row.addWidget(button)
        return row

    def _browse(self, field: QLineEdit, pattern: str, existing: bool) -> None:
        path, _ = (
            QFileDialog.getOpenFileName(self, "Select file", "", pattern)
            if existing
            else QFileDialog.getSaveFileName(self, "Select output", "", pattern)
        )
        if path:
            field.setText(path)

    def _start_worker(self, mode: str) -> Optional[Worker]:
        if not self.apk_path.text():
            QMessageBox.warning(self, "Missing input", "Select an input APK.")
            return None
        thread = QThread(self)
        worker = Worker()
        worker.mode = mode
        worker.apk = Path(self.apk_path.text())
        worker.index = self.index_path.text()
        worker.cache = Path(self.cache_path.text())
        worker.donor = Path(self.donor_path.text()) if self.donor_path.text() else None
        worker.output = Path(self.output_path.text())
        worker.patch_extract_native_libs = (
            True if self.extract_checkbox.isChecked() else None
        )
        worker.clear_split_flags = self.clear_splits_checkbox.isChecked()
        worker.moveToThread(thread)
        thread.started.connect(worker.scan if mode == "scan" else worker.rebuild)
        worker.scan_done.connect(self.populate_table)
        worker.log.connect(self.append_log)
        worker.rebuild_done.connect(self.build_done)
        worker.failed.connect(self.failed)
        worker.finished = getattr(worker, "finished", None)
        thread.start()
        self.thread = thread
        self.worker = worker
        return worker

    def start_scan(self) -> None:
        self._start_worker("scan")

    def start_build(self) -> None:
        result = QMessageBox.question(
            self,
            "Re-signing warning",
            "Re-signing changes the app certificate. In-place updates over the original "
            "APK will fail, and signature-bound APIs may break. Continue?",
        )
        if result == QMessageBox.StandardButton.Yes:
            self._start_worker("build")

    def populate_table(self, rows: list[dict]) -> None:
        self.table.setRowCount(0)
        for row_number, row in enumerate(rows):
            self.table.insertRow(row_number)
            values = [
                row["name"], row["elf_class"], row["machine"], row["soname"],
                str(row["export_count"]), row["classification"],
                row["resolution_status"],
            ]
            for column, value in enumerate(values):
                self.table.setItem(row_number, column, QTableWidgetItem(value))
        self.table.resizeColumnsToContents()

    def append_log(self, message: str) -> None:
        self.log.appendPlainText(message)

    def build_done(self, path: str) -> None:
        self.append_log(f"Repacked APK: {path}")

    def failed(self, message: str) -> None:
        QMessageBox.critical(self, "Error", message)
        self.append_log(f"ERROR: {message}")
