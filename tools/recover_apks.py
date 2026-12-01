#!/usr/bin/env python3

import argparse
import json
import subprocess
import sys
import zipfile

from pathlib import Path


def run_command(command, log_file):
    log_file.parent.mkdir(parents=True, exist_ok=True)

    with open(
        log_file,
        "w",
        encoding="utf-8",
        errors="replace"
    ) as log:

        log.write("$ " + " ".join(command) + "\n\n")
        log.flush()

        process = subprocess.run(
            command,
            stdout=log,
            stderr=subprocess.STDOUT,
            text=True
        )

    return process.returncode


def safe_name(name):
    return "".join(
        c if c.isalnum() or c in "._-" else "_"
        for c in name
    )[:100]


def extract_apk(apk_path, destination):
    report = {
        "apk": apk_path.name,
        "size_bytes": apk_path.stat().st_size,
        "dex_files": [],
        "managed_dlls": [],
        "unity_markers": [],
        "native_libraries": [],
        "il2cpp_files": [],
        "entry_count": 0
    }

    destination.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(apk_path) as archive:

        entries = archive.infolist()
        report["entry_count"] = len(entries)

        for entry in entries:

            name = entry.filename
            lower = name.lower()

            if lower.endswith(".dex"):
                report["dex_files"].append(name)

            if lower.endswith(".dll"):
                if (
                    "managed/" in lower
                    or "assets/bin/data/" in lower
                ):
                    report["managed_dlls"].append(name)

            if (
                "unity" in lower
                or "globalgamemanagers" in lower
                or "global-metadata.dat" in lower
            ):
                report["unity_markers"].append(name)

            if lower.endswith(".so"):
                report["native_libraries"].append(name)

            if (
                lower.endswith("global-metadata.dat")
                or lower.endswith("libil2cpp.so")
            ):
                report["il2cpp_files"].append(name)

        # Reject paths that could escape the extraction directory.
        root = destination.resolve()

        for entry in entries:
            target = (destination / entry.filename).resolve()

            if target != root and root not in target.parents:
                raise ValueError(
                    f"Unsafe APK entry path: {entry.filename}"
                )

        archive.extractall(destination)

    return report


def main():

    parser = argparse.ArgumentParser(
        description="APK source and asset recovery engine"
    )

    parser.add_argument("--input-dir", required=True)
    parser.add_argument("--output-dir", required=True)

    parser.add_argument(
        "--jadx",
        default="jadx"
    )

    parser.add_argument(
        "--apktool",
        default="apktool"
    )

    parser.add_argument(
        "--ilspy",
        default="ilspycmd"
    )

    args = parser.parse_args()

    input_dir = Path(args.input_dir)
    output_dir = Path(args.output_dir)

    apk_files = sorted(
        p for p in input_dir.iterdir()
        if p.is_file() and p.suffix.lower() == ".apk"
    )

    if not apk_files:
        print("No APK files found.", file=sys.stderr)
        return 1

    output_dir.mkdir(parents=True, exist_ok=True)

    all_reports = []

    for apk in apk_files:

        print(f"\nProcessing: {apk.name}")

        app_name = safe_name(apk.stem)

        app_dir = output_dir / app_name

        raw_dir = app_dir / "apk-contents"
        jadx_dir = app_dir / "jadx-decompiled"
        apktool_dir = app_dir / "apktool-project"
        unity_dir = app_dir / "unity-managed-csharp"
        logs_dir = app_dir / "logs"

        app_dir.mkdir(parents=True, exist_ok=True)

        # Extract original APK contents.
        report = extract_apk(apk, raw_dir)

        # JADX: decompile DEX bytecode.
        print("[1/4] Running JADX...")

        report["jadx_exit_code"] = run_command(
            [
                args.jadx,
                "-d",
                str(jadx_dir),
                str(apk)
            ],
            logs_dir / "jadx.log"
        )

        # APKTool: resources, manifest and smali.
        print("[2/4] Running APKTool...")

        report["apktool_exit_code"] = run_command(
            [
                args.apktool,
                "d",
                "-f",
                str(apk),
                "-o",
                str(apktool_dir)
            ],
            logs_dir / "apktool.log"
        )

        # Unity Mono: decompile managed assemblies.
        print("[3/4] Checking Unity managed assemblies...")

        ilspy_results = []

        for dll in report["managed_dlls"]:

            source_dll = raw_dir / dll

            if not source_dll.is_file():
                continue

            dll_name = safe_name(Path(dll).stem)

            destination = unity_dir / dll_name

            destination.mkdir(
                parents=True,
                exist_ok=True
            )

            exit_code = run_command(
                [
                    args.ilspy,
                    str(source_dll),
                    "-o",
                    str(destination)
                ],
                logs_dir / f"ilspy-{dll_name}.log"
            )

            ilspy_results.append({
                "assembly": dll,
                "exit_code": exit_code,
                "output": str(destination)
            })

        report["ilspy_results"] = ilspy_results

        # Unity and IL2CPP detection.
        print("[4/4] Generating recovery report...")

        report["unity_detected"] = bool(
            report["unity_markers"]
            or report["managed_dlls"]
        )

        report["il2cpp_detected"] = any(
            name.lower().endswith(
                ("global-metadata.dat", "libil2cpp.so")
            )
            for name in report["il2cpp_files"]
        )

        report["recovery_notes"] = [
            "JADX produces Java-like decompiled output, not exact original Kotlin source.",
            "APKTool decodes resources, manifest and smali where possible.",
            "ILSpy decompiles managed Unity assemblies when present.",
            "IL2CPP native method bodies are not reconstructed by this workflow."
        ]

        report_file = app_dir / "recovery-report.json"

        report_file.write_text(
            json.dumps(report, indent=2),
            encoding="utf-8"
        )

        all_reports.append(report)

    # Overall index.
    index_file = output_dir / "INDEX.json"

    index_file.write_text(
        json.dumps(all_reports, indent=2),
        encoding="utf-8"
    )

    # Recovery documentation.
    readme = """
# APK Recovery Results

## Output folders

- apk-contents: Extracted original APK files.
- jadx-decompiled: Decompiled DEX code.
- apktool-project: Decoded resources, manifest and smali.
- unity-managed-csharp: Decompiled managed Unity DLLs.
- logs: Tool execution logs.
- recovery-report.json: Per-APK recovery information.

## Important limitations

This is best-effort static recovery.

JADX does not restore the exact original Kotlin source files.
Comments, original formatting and removed obfuscated names
cannot generally be recovered.

Unity Mono assemblies may be decompiled into C#.

Unity IL2CPP builds require additional specialist tools
and matching metadata/native binaries for deeper analysis.
This workflow preserves those files but does not guarantee
reconstruction of original C# method bodies.

Native .so files are compiled binaries, not original C/C++ source.

Unity scenes, prefabs, editor settings and project configuration
may not be included in the APK.
"""

    (output_dir / "README-RECOVERY.md").write_text(
        readme,
        encoding="utf-8"
    )

    print("\nRecovery completed.")
    print(f"Results directory: {output_dir}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
