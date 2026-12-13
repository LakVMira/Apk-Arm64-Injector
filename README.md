# APK ARM64 Compatibility Builder

Build a Windows desktop application that inspects armeabi-v7a-only APKs and inserts verified, matching arm64-v8a native libraries. The application uses only a configured JSON index or explicit user-supplied donors; it never scrapes arbitrary websites.

## Requirements

- Windows
- Python 3.11+
- JDK 17+
- Android SDK Build-Tools with `zipalign.exe` and `apksigner.bat`

## Setup

Run in PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\setup_windows.ps1
```

Launch:

```powershell
.\.venv\Scripts\python.exe -m src.app
```

For the Windows desktop, double-click `APK_ARM64_Builder.bat` in the project folder.

The setup script checks PATH, `ANDROID_HOME`, and `LOCALAPPDATA\Android\Sdk\build-tools`.

## Library index

The JSON index is loaded from `config/library_index.json` or an HTTPS URL. Each entry requires:

- `soname`
- `version_hint`
- `required_exports`
- HTTPS-only `download_url`
- mandatory 64-character hexadecimal `sha256`
- optional `archive_member`

The download is cached, its SHA-256 is checked, and extracted `.so` data must be ELF64/EM_AARCH64 and export every required symbol.

Example:

```json
{
  "schema_version": 1,
  "libraries": [
    {
      "soname": "example-native.so",
      "version_hint": "1.2.x",
      "required_exports": ["JNI_OnLoad", "Java_com_example_nativeEntry"],
      "download_url": "https://vendor.example/releases/example-native.aar",
      "sha256": "replace-with-the-real-sha256",
      "archive_member": "jni/arm64-v8a/libexample-native.so"
    }
  ]
}
```

## Safety and signing

- APK contents are opened as ZIP data and native files are parsed without execution.
- Binary `AndroidManifest.xml` is patched only through binary AXML attribute editing.
- Existing APK signature files are removed before rebuilding.
- Native `.so` entries are inserted under `lib/arm64-v8a/` as `ZIP_STORED`.
- The output is aligned with `zipalign -P 16 -f -v 4`; older tools receive a clearly logged legacy fallback warning.
- Re-signing changes the certificate. In-place updates over the original app fail, and signature-bound APIs may stop working.

## Tests

```powershell
.\.venv\Scripts\pytest.exe -q
```
