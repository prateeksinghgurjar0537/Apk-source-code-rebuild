#!/usr/bin/env python3
"""Best-effort Kotlin/Android + Unity 6 APK source recovery and project reconstruction.

This preserves the APK payload, uses JADX/APKTool for Android, indexes Kotlin
metadata retained in Smali, handles Unity Mono managed assemblies with ILSpy,
and uses Cpp2IL + optional Il2CppDumper for Unity IL2CPP builds.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

MAX_ENTRIES = 200_000
MAX_TOTAL_UNCOMPRESSED = 18 * 1024**3
MAX_SINGLE_FILE = 5 * 1024**3


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run_logged(command: list[str], log_path: Path, timeout: int = 5400,
               cwd: Path | None = None) -> int:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with log_path.open("w", encoding="utf-8", errors="replace") as log:
            log.write("COMMAND: " + subprocess.list2cmdline(command) + "\n\n")
            log.flush()
            result = subprocess.run(command, cwd=str(cwd) if cwd else None,
                                    stdout=log, stderr=subprocess.STDOUT,
                                    timeout=timeout, check=False)
        return result.returncode
    except subprocess.TimeoutExpired:
        with log_path.open("a", encoding="utf-8") as log:
            log.write(f"\nTIMEOUT after {timeout} seconds\n")
        return 124
    except Exception as exc:
        with log_path.open("a", encoding="utf-8") as log:
            log.write(f"\nEXECUTION ERROR: {exc!r}\n")
        return 125


def safe_extract_apk(apk: Path, destination: Path, report: Path) -> dict[str, int]:
    """Extract ZIP entries while rejecting traversal, links and oversized entries."""
    destination.mkdir(parents=True, exist_ok=True)
    extracted = skipped = total = 0
    with zipfile.ZipFile(apk) as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ENTRIES:
            raise RuntimeError(f"APK contains too many ZIP entries: {len(infos)}")
        root = destination.resolve()
        for info in infos:
            name = info.filename
            rel = PurePosixPath(name)
            mode = (info.external_attr >> 16) & 0o170000
            if (not name or "\\" in name or rel.is_absolute() or ".." in rel.parts
                    or mode == 0o120000 or (info.flag_bits & 1)
                    or info.file_size > MAX_SINGLE_FILE):
                skipped += 1
                continue
            total += info.file_size
            if total > MAX_TOTAL_UNCOMPRESSED:
                raise RuntimeError("APK expanded size exceeds configured safety limit")
            target = (destination / Path(*rel.parts)).resolve()
            if not target.is_relative_to(root):
                skipped += 1
                continue
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as source, target.open("wb") as out:
                shutil.copyfileobj(source, out)
            extracted += 1
    result = {"archive_entries": len(infos), "extracted_files": extracted,
              "skipped_entries": skipped, "uncompressed_bytes": total}
    report.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


def extract_apk_metadata(apk: Path, report_dir: Path) -> dict[str, Any]:
    info: dict[str, Any] = {"apk": apk.name, "sha256": sha256(apk),
                            "size_bytes": apk.stat().st_size}
    try:
        from androguard.core.apk import APK  # type: ignore
        parsed = APK(str(apk))
        info.update({
            "package": parsed.get_package(),
            "version_name": parsed.get_androidversion_name(),
            "version_code": parsed.get_androidversion_code(),
            "min_sdk": parsed.get_min_sdk_version(),
            "target_sdk": parsed.get_target_sdk_version(),
            "permissions": sorted(parsed.get_permissions() or []),
            "activities": sorted(parsed.get_activities() or []),
            "services": sorted(parsed.get_services() or []),
            "receivers": sorted(parsed.get_receivers() or []),
            "providers": sorted(parsed.get_providers() or []),
        })
    except Exception as exc:
        info["parser_note"] = f"Androguard metadata parsing unavailable: {exc!r}"
    (report_dir / "apk-metadata.json").write_text(
        json.dumps(info, indent=2), encoding="utf-8")
    return info


def detect_framework(raw: Path) -> dict[str, Any]:
    files = [p for p in raw.rglob("*") if p.is_file()]
    lower = [p.as_posix().replace("\\", "/").lower() for p in files]
    unity = any("libunity.so" in p or "unityplayer" in p or
                "assets/bin/data/" in p or "globalgamemanagers" in p for p in lower)
    il2cpp = any(p.endswith("libil2cpp.so") for p in lower) or any(
        p.endswith("global-metadata.dat") for p in lower)
    managed = [p for p in files if p.suffix.lower() == ".dll" and
               ("/managed/" in p.as_posix().lower() or "\\managed\\" in str(p).lower())]
    flutter = any("flutter_assets/" in p or p.endswith("libflutter.so") for p in lower)
    react_native = any("index.android.bundle" in p or "libreactnativejni.so" in p or
                       "libhermes.so" in p for p in lower)
    unity_backend = "IL2CPP" if il2cpp else ("Mono" if managed else "unknown")
    kotlin_markers = any("kotlin/metadata" in p or "kotlinx_metadata" in p for p in lower)
    result = {
        "native_android_dex": any(p.endswith(".dex") for p in lower),
        "kotlin_runtime_markers": kotlin_markers,
        "unity": unity,
        "unity_backend": unity_backend if unity else None,
        "unity_managed_assemblies": len(managed),
        "flutter": flutter,
        "react_native": react_native,
        "other_framework_indicators": [],
    }
    if unity and il2cpp:
        result["primary_framework"] = "Unity 6 / IL2CPP candidate"
    elif unity and managed:
        result["primary_framework"] = "Unity / Mono candidate"
    elif unity:
        result["primary_framework"] = "Unity (backend needs further inspection)"
    elif flutter:
        result["primary_framework"] = "Flutter"
    elif react_native:
        result["primary_framework"] = "React Native"
    else:
        result["primary_framework"] = "Native Android / other"
    return result


def parse_smali_string_array(block: str, key: str) -> list[str]:
    match = re.search(rf"(?m)^\s*{re.escape(key)}\s*=\s*\{{(.*?)\}}", block, re.S)
    if not match:
        return []
    # Keep the encoded content losslessly; JSON escapes are not interpreted here.
    return re.findall(r'"((?:\\.|[^"\\])*)"', match.group(1))


def recover_kotlin_metadata(apktool_dir: Path, output_dir: Path) -> dict[str, Any]:
    """Index kotlin.Metadata annotation blocks retained in decoded Smali."""
    records: list[dict[str, Any]] = []
    if not apktool_dir.exists():
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "README.txt").write_text("APKTool output was unavailable.\n", encoding="utf-8")
        return {"kotlin_metadata_classes": 0}

    for smali in apktool_dir.rglob("*.smali"):
        try:
            text = smali.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for match in re.finditer(
            r"(?ms)^\s*\.annotation\s+(?:runtime|build|system)\s+Lkotlin/Metadata;\s*$"
            r"(.*?)^\s*\.end annotation\s*$", text
        ):
            block = match.group(1)
            cls = re.search(r"(?m)^\.class\s+.*?\s+(L[^;]+;)", text)
            src = re.search(r'(?m)^\.source\s+"((?:\\.|[^"\\])*)"', text)
            k = re.search(r"(?m)^\s*k\s*=\s*(\d+)", block)
            xi = re.search(r"(?m)^\s*xi\s*=\s*(-?\d+)", block)
            mv = re.search(r"(?m)^\s*mv\s*=\s*\{([^}]*)\}", block)
            record = {
                "smali_file": str(smali.relative_to(apktool_dir)).replace("\\", "/"),
                "class_descriptor": cls.group(1) if cls else None,
                "source_file": src.group(1) if src else None,
                "kind": int(k.group(1)) if k else None,
                "metadata_version": [int(x.strip(), 0) for x in mv.group(1).split(",")
                                     if x.strip()] if mv else [],
                "extra_int": int(xi.group(1)) if xi else None,
                "d1_encoded_strings": parse_smali_string_array(block, "d1"),
                "d2_strings": parse_smali_string_array(block, "d2"),
                "raw_annotation_block": block.strip(),
            }
            records.append(record)

    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "kotlin-metadata-index.json").write_text(
        json.dumps(records, indent=2), encoding="utf-8")
    with (output_dir / "kotlin-source-map.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["source_file", "class_descriptor", "smali_file", "kind", "metadata_version"])
        writer.writeheader()
        for row in records:
            writer.writerow({k: row.get(k) for k in writer.fieldnames})
    note = (
        "Kotlin metadata recovered from compiled class annotations. This preserves "
        "Kotlin declaration names/signatures and some source mapping information where "
        "the APK retained it. It is not a Kotlin source decompiler: method bodies are "
        "still represented by JADX Java-like output and APKTool Smali. Exact original "
        ".kt syntax, comments and some source-level constructs cannot be recreated "
        "from DEX alone.\n"
    )
    (output_dir / "README.txt").write_text(note, encoding="utf-8")
    return {"kotlin_metadata_classes": len(records)}


def find_unity_version(apk: Path, raw: Path | None = None) -> str | None:
    # Prefer extracted Unity player metadata files, which are more likely to contain
    # a readable editor/build version than compressed APK payload bytes.
    patterns = [rb"6000\.\d+\.\d+[abfp]\d+", rb"202[0-9]\.\d+\.\d+[abfp]\d+"]
    if raw and raw.exists():
        candidates = [p for p in raw.rglob("*") if p.is_file() and
                      p.name.lower() in {"globalgamemanagers", "boot.config", "unityplayer"}]
        for candidate in candidates:
            try:
                with candidate.open("rb") as stream:
                    data = stream.read(64 * 1024 * 1024)
                for pattern in patterns:
                    m = re.search(pattern, data)
                    if m:
                        return m.group(0).decode("ascii", "ignore")
            except OSError:
                continue
    try:
        with apk.open("rb") as stream:
            data = stream.read(128 * 1024 * 1024)
        for pattern in patterns:
            m = re.search(pattern, data)
            if m:
                return m.group(0).decode("ascii", "ignore")
    except OSError:
        pass
    return None


def run_ilspy(ilspycmd: str | None, assembly: Path, destination: Path,
              log: Path) -> int:
    if not ilspycmd:
        log.write_text("ILSpyCmd path was not provided.\n", encoding="utf-8")
        return 127
    destination.mkdir(parents=True, exist_ok=True)
    return run_logged([ilspycmd, "-p", "-o", str(destination), str(assembly)], log)


def copy_cs_files(source_root: Path, destination_root: Path) -> int:
    copied = 0
    if not source_root.exists():
        return copied
    for source in source_root.rglob("*.cs"):
        try:
            rel = source.relative_to(source_root)
            target = destination_root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
            copied += 1
        except OSError:
            continue
    return copied


def recover_unity(apk: Path, raw: Path, out: Path, framework: dict[str, Any],
                  ilspycmd: str | None, cpp2il: str | None,
                  il2cppdumper: str | None) -> dict[str, Any]:
    unity_root = out / "unity-recovery"
    reports = unity_root / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    result: dict[str, Any] = {
        "detected": bool(framework.get("unity")),
        "backend": framework.get("unity_backend"),
        "unity_version_candidate": find_unity_version(apk, raw),
        "mono_assemblies": 0,
        "il2cpp_binary_count": 0,
        "cpp2il_exit_code": None,
        "il2cppdumper_runs": [],
        "ilspy_assembly_decompilations": 0,
    }
    if not result["detected"]:
        (reports / "README.txt").write_text("No Unity markers detected.\n", encoding="utf-8")
        return result

    # Unity Mono: managed CIL assemblies are still shipped in many builds.
    managed = [p for p in raw.rglob("*.dll")
               if "/managed/" in p.as_posix().lower() or "\\managed\\" in str(p).lower()]
    mono_out = unity_root / "mono-managed-csharp"
    for assembly in managed:
        safe_stem = re.sub(r"[^A-Za-z0-9._-]", "_", assembly.stem)
        destination = mono_out / safe_stem
        log = reports / f"ilspy-mono-{safe_stem}.log"
        rc = run_ilspy(ilspycmd, assembly, destination, log)
        if rc == 0:
            result["ilspy_assembly_decompilations"] += 1
    result["mono_assemblies"] = len(managed)

    # Unity IL2CPP: Cpp2IL is the experimental method-body recovery route.
    metadata_files = list(raw.rglob("global-metadata.dat"))
    il2cpp_bins = list(raw.rglob("libil2cpp.so"))
    result["il2cpp_binary_count"] = len(il2cpp_bins)
    if il2cpp_bins and metadata_files:
        if cpp2il:
            cpp_out = unity_root / "cpp2il-cil-recovery"
            cpp_out.mkdir(parents=True, exist_ok=True)
            rc = run_logged(
                [cpp2il, f"--game-path={str(apk)}", "--output-as", "dll_il_recovery",
                 f"--output-to={str(cpp_out)}", "--verbose"],
                reports / "cpp2il.log", timeout=7200)
            result["cpp2il_exit_code"] = rc
            # Cpp2IL managed output may contain partially reconstructed CIL bodies.
            recovered_dlls = list(cpp_out.rglob("*.dll"))
            cpp_cs = unity_root / "cpp2il-csharp"
            for assembly in recovered_dlls:
                safe_stem = re.sub(r"[^A-Za-z0-9._-]", "_", assembly.stem)
                ilspy_rc = run_ilspy(ilspycmd, assembly, cpp_cs / safe_stem,
                                     reports / f"ilspy-cpp2il-{safe_stem}.log")
                if ilspy_rc == 0:
                    result["ilspy_assembly_decompilations"] += 1
            result["cpp2il_recovered_assemblies"] = len(recovered_dlls)
        else:
            (reports / "cpp2il-note.txt").write_text(
                "Cpp2IL executable unavailable; raw IL2CPP binary and metadata are preserved.\n",
                encoding="utf-8")

        # Il2CppDumper is an independent Unity metadata/dummy-assembly pass.
        # Its CLI can accept the APK directly and select all embedded ABIs.
        if il2cppdumper:
            dump_out = unity_root / "il2cppdumper"
            dump_out.mkdir(parents=True, exist_ok=True)
            log = reports / "il2cppdumper.log"
            rc = run_logged([il2cppdumper, str(apk), str(dump_out),
                             "--arch", "all", "--scripts", "all", "--extract", "all"],
                            log, timeout=7200)
            result["il2cppdumper_runs"].append({"input": apk.name, "exit_code": rc})
            dummy = dump_out / "DummyDll"
            if dummy.exists():
                for index, assembly in enumerate(dummy.rglob("*.dll"), start=1):
                    safe_stem = re.sub(r"[^A-Za-z0-9._-]", "_", assembly.stem)
                    run_ilspy(ilspycmd, assembly,
                              unity_root / "il2cppdumper-metadata-csharp" / safe_stem,
                              reports / f"ilspy-dummy-{index}-{safe_stem}.log")
        else:
            (reports / "il2cppdumper-note.txt").write_text(
                "Il2CppDumper CLI unavailable; Cpp2IL + raw files are retained.\n",
                encoding="utf-8")
    elif il2cpp_bins or metadata_files:
        (reports / "il2cpp-pairing-warning.txt").write_text(
            "An IL2CPP binary or global-metadata.dat is missing. IL2CPP recovery requires "
            "a matching binary and metadata from the same build and ABI.\n",
            encoding="utf-8")

    # Build a Unity 6 importable project scaffold containing recovered C# where available.
    project = unity_root / "Unity6-Reconstructed-Project"
    recovered_scripts = project / "Assets" / "Scripts" / "Recovered"
    mono_count = copy_cs_files(mono_out, recovered_scripts / "Mono")
    cpp_count = copy_cs_files(unity_root / "cpp2il-csharp", recovered_scripts / "IL2CPP-Cpp2IL")
    project.mkdir(parents=True, exist_ok=True)
    (project / "Packages").mkdir(exist_ok=True)
    (project / "ProjectSettings").mkdir(exist_ok=True)
    (project / "Packages" / "manifest.json").write_text(
        json.dumps({"dependencies": {}}, indent=2), encoding="utf-8")
    editor_version = result.get("unity_version_candidate") or "6000.0.0f1"
    version_note = "detected from APK bytes" if result.get("unity_version_candidate") else "placeholder; confirm exact original editor version"
    (project / "ProjectSettings" / "ProjectVersion.txt").write_text(
        f"m_EditorVersion: {editor_version}\n", encoding="utf-8")
    (project / "RECOVERY-README.md").write_text(
        "# Unity 6 reconstructed project scaffold\n\n"
        "This project contains C# files reconstructed from managed assemblies where available. "
        "It is not the original Unity project and is not guaranteed to build or behave identically.\n\n"
        f"Unity editor version: `{editor_version}` ({version_note}).\n\n"
        f"Mono C# files copied: {mono_count}.\n"
        f"Cpp2IL C# files copied: {cpp_count}.\n\n"
        "IL2CPP output is reverse-engineered CIL and can be incomplete or inaccurate. "
        "Il2CppDumper dummy DLLs preserve class/member metadata but are not original method bodies; "
        "their analysis output is kept outside Assets to avoid confusing stubs with functioning code.\n\n"
        "The original APK payload and Unity serialized player data are preserved in the sibling "
        "raw-apk-contents directory. Rebuilding scenes, prefabs, textures, audio, bundles, "
        "packages, native plugins, Player Settings, scripting defines and signing configuration "
        "requires further project-specific reconstruction.\n",
        encoding="utf-8")
    result["unity_project_scaffold"] = str(project.relative_to(out)).replace("\\", "/")
    result["unity_project_cs_files"] = {"mono": mono_count, "cpp2il": cpp_count}
    (reports / "unity-recovery-summary.json").write_text(
        json.dumps(result, indent=2), encoding="utf-8")
    return result


def create_android_notes(out: Path, kotlin_result: dict[str, Any]) -> None:
    note = (
        "# Android / Kotlin recovery notes\n\n"
        "`jadx-gradle-project` is the best-effort Gradle project export produced by JADX. "
        "Its source is Java-like output from DEX, not a restoration of the original `.kt` files.\n\n"
        f"Kotlin classes with retained `kotlin.Metadata` annotations indexed: "
        f"{kotlin_result.get('kotlin_metadata_classes', 0)}.\n\n"
        "The `kotlin-metadata` folder preserves encoded metadata and class/source maps; "
        "`apktool-decoded` preserves Smali and resources. This combination maximizes recoverable "
        "logic and Kotlin declaration information, but original source syntax/comments are not "
        "recoverable from a normal compiled APK.\n"
    )
    (out / "ANDROID-KOTLIN-RECOVERY.md").write_text(note, encoding="utf-8")


def process_one(apk: Path, destination: Path, jadx: str, apktool: str,
                ilspycmd: str | None, cpp2il: str | None,
                il2cppdumper: str | None) -> dict[str, Any]:
    digest = sha256(apk)
    safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", apk.stem)[:72] or "application"
    out = destination / f"{safe_name}_{digest[:12]}"
    out.mkdir(parents=True, exist_ok=True)
    reports = out / "reports"
    reports.mkdir(exist_ok=True)
    shutil.copy2(apk, out / "original.apk")
    (reports / "sha256.txt").write_text(digest + "\n", encoding="utf-8")

    raw = out / "raw-apk-contents"
    safe_extract_apk(apk, raw, reports / "raw-extraction.json")
    metadata = extract_apk_metadata(apk, reports)
    framework = detect_framework(raw)
    (reports / "framework-detection.json").write_text(
        json.dumps(framework, indent=2), encoding="utf-8")

    # JADX: export a Gradle-style Android project and maximize Kotlin-friendly names.
    jadx_out = out / "jadx-gradle-project"
    jadx_rc = run_logged([
        jadx, "--show-bad-code", "--deobf", "--add-debug-lines",
        "--use-kotlin-methods-for-var-names", "apply-and-hide",
        "--export-gradle", "--export-gradle-type", "android-app",
        "-d", str(jadx_out), str(apk)
    ], reports / "jadx.log", timeout=7200)
    (reports / "jadx-exit-code.txt").write_text(str(jadx_rc), encoding="utf-8")

    # Keep a second low-level JADX pass as a recovery fallback for classes whose
    # normal structured Java output is incomplete or inconsistent.
    jadx_fallback = out / "jadx-fallback-output"
    fallback_rc = run_logged([
        jadx, "--show-bad-code", "--deobf", "--decompilation-mode", "fallback",
        "-d", str(jadx_fallback), str(apk)
    ], reports / "jadx-fallback.log", timeout=7200)
    (reports / "jadx-fallback-exit-code.txt").write_text(str(fallback_rc), encoding="utf-8")

    # APKTool preserves lower-level Smali and decoded resources for cases JADX cannot rebuild.
    apktool_out = out / "apktool-decoded"
    apktool_rc = run_logged(["java", "-jar", apktool, "d", "-f", "-o",
                             str(apktool_out), str(apk)],
                            reports / "apktool.log", timeout=7200)
    (reports / "apktool-exit-code.txt").write_text(str(apktool_rc), encoding="utf-8")

    kotlin_result = recover_kotlin_metadata(apktool_out, out / "kotlin-metadata")
    create_android_notes(out, kotlin_result)

    # Unity-specific recovery routes (Mono and IL2CPP are materially different).
    unity_result = recover_unity(apk, raw, out, framework,
                                 ilspycmd, cpp2il, il2cppdumper)

    result = {
        "apk": apk.name,
        "sha256": digest,
        "package": metadata.get("package"),
        "framework_detection": framework,
        "jadx_exit_code": jadx_rc,
        "jadx_fallback_exit_code": fallback_rc,
        "apktool_exit_code": apktool_rc,
        "kotlin_metadata": kotlin_result,
        "unity_recovery": unity_result,
        "warning": "Successful tool exit does not prove an identical source reconstruction or reproducible build.",
    }
    (reports / "complete-recovery-summary.json").write_text(
        json.dumps(result, indent=2), encoding="utf-8")
    with (reports / "file-inventory.tsv").open("w", encoding="utf-8") as f:
        for item in sorted(out.rglob("*")):
            if item.is_file():
                f.write(f"{item.relative_to(out)}\t{item.stat().st_size}\n")
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=".")
    parser.add_argument("--apk-path", default="")
    parser.add_argument("--output", default="recovered")
    parser.add_argument("--jadx", required=True)
    parser.add_argument("--apktool", required=True)
    parser.add_argument("--ilspycmd", default="")
    parser.add_argument("--cpp2il", default="")
    parser.add_argument("--il2cppdumper", default="")
    args = parser.parse_args()

    root = Path(args.root).resolve()
    output = Path(args.output).resolve()
    if args.apk_path.strip():
        candidate = (root / args.apk_path).resolve()
        if not candidate.is_file() or candidate.suffix.lower() != ".apk":
            print(f"Requested APK path is missing or not an APK: {candidate}", file=sys.stderr)
            return 2
        apks = [candidate]
    else:
        apks = sorted(p for p in root.rglob("*") if p.is_file() and
                      p.suffix.lower() == ".apk" and
                      not any(part in {".git", "recovered", "node_modules"} for part in p.parts))
    if not apks:
        print("No APK files found in the main-branch checkout.", file=sys.stderr)
        return 2

    output.mkdir(parents=True, exist_ok=True)
    results: list[dict[str, Any]] = []
    failures: list[dict[str, str]] = []
    for apk in apks:
        print(f"\n=== Recovering {apk} ===", flush=True)
        try:
            results.append(process_one(apk, output, args.jadx, args.apktool,
                                       args.ilspycmd or None, args.cpp2il or None,
                                       args.il2cppdumper or None))
        except Exception as exc:
            failures.append({"apk": str(apk), "error": repr(exc)})
            print(f"RECOVERY ERROR: {apk}: {exc!r}", file=sys.stderr, flush=True)
    summary = {"apk_count": len(apks), "completed": len(results), "failures": failures,
               "results": results}
    (output / "batch-summary.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps({"completed": len(results), "failures": len(failures)}, indent=2))
    # Return success when at least one APK was processed so artifacts can still upload.
    return 0 if results else 1


if __name__ == "__main__":
    raise SystemExit(main())
