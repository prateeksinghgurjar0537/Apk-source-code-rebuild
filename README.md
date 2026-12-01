# Apk-source-code-rebuild
Kotlin + Unity 6 APK Source Recovery Engine
This GitHub Actions package detects APKs added or changed on main and builds a best-effort source-recovery bundle. It focuses on Kotlin Android apps and Unity 6 (Android) games, with separate handling for Unity Mono and IL2CPP players.
Install
Copy these paths into the root of your GitHub repository and commit them to main:
.github/workflows/apk-source-recovery.yml
tools/recover_apks.py
Upload one or more APKs anywhere in the repository. An APK add/update on main starts the workflow. To run manually, open Actions → Kotlin and Unity 6 Source Recovery → Run workflow. You can provide a path such as build/my-app.apk, or leave it blank to process every APK in the checkout.
The runner is Windows because the pipeline also uses the current Windows CLI release of Il2CppDumper. Java, Python, .NET 9 and .NET 10 are installed by the workflow. Tool downloads are performed during each run.
Android / Kotlin path
JADX 1.5.7 exports a Gradle-style Android project and Java-like decompiled source. It uses Kotlin-aware variable-name recovery and debug-line output.
APKTool decodes the manifest/resources and preserves Smali for low-level method reconstruction.
The pipeline indexes retained kotlin.Metadata annotation blocks from Smali into kotlin-metadata/kotlin-metadata-index.json and a Kotlin source filename/class map.
The output includes the original APK, resource files, DEX entries and per-file recovery logs.
Kotlin limitation: compiled Kotlin bytecode is not a reversible copy of the original .kt files. JADX produces Java-like source, not original Kotlin syntax. Kotlin metadata preserves declaration information such as class/function/property names and signatures when the APK retains it, but does not restore original comments, formatting, control-flow syntax, all types, or lost identifiers. The Gradle export is a reconstruction, not the original project.
Unity 6 path
The engine detects the player backend and runs the applicable routes:
Unity Mono
Preserves managed assemblies from assets/bin/Data/Managed/.
Uses ILSpyCmd to export C# source and per-assembly project output.
Copies recovered C# files into unity-recovery/Unity6-Reconstructed-Project/Assets/Scripts/Recovered/Mono/.
For Mono builds, managed CIL often contains much more recoverable code than an IL2CPP build, although names/symbols can still be stripped and source structure is not guaranteed to match the original.
Unity IL2CPP
Preserves every APK file including libil2cpp.so by ABI and global-metadata.dat.
Runs Cpp2IL's development build in dll_il_recovery mode as an experimental attempt to reconstruct managed CIL method bodies.
Runs the Unity-6-aware Il2CppDumper CLI as a second, independent pass, with all embedded ABIs, all helper scripts and all extractable package contents.
Uses ILSpyCmd to produce readable C# from recovered CIL assemblies and metadata-only dummy DLLs. Dummy DLL C# output stays in the analysis folder and is deliberately not passed off as functioning source code.
Copies Cpp2IL-recovered C# into the Unity project scaffold when available.
Cpp2IL output can be messy or incomplete. Il2CppDumper's dummy DLLs recover class/member metadata, not the original IL2CPP method bodies. Actual IL2CPP code has been translated to native machine code, so there is no exact inverse back to original C# in a normal APK.
Reconstructed output
For each APK, the result contains:
original.apk — original input and SHA-256
raw-apk-contents/ — safely extracted APK archive entries
jadx-gradle-project/ — JADX's Android Gradle reconstruction
apktool-decoded/ — decoded Android resources, manifest and Smali
kotlin-metadata/ — retained Kotlin metadata index and source map
unity-recovery/mono-managed-csharp/ — ILSpy exports from original managed DLLs
unity-recovery/cpp2il-cil-recovery/ — recovered CIL assemblies and raw Cpp2IL output
unity-recovery/cpp2il-csharp/ — ILSpy C# output from Cpp2IL assemblies
unity-recovery/il2cppdumper/ — Unity IL2CPP metadata, dummy DLLs and scripts
unity-recovery/Unity6-Reconstructed-Project/ — importable Unity project scaffold
reports/ — metadata, framework detection, logs, hashes, inventory and recovery status
The Unity project scaffold sets the Editor version from a detectable build string when possible; otherwise it uses 6000.0.0f1 as a clearly marked placeholder. It does not reconstruct proprietary Unity Editor packages, scenes, prefabs, source assets, Player Settings, signing keys or the original build pipeline. Those require original project files or additional asset-recovery and manual reconstruction work. A generated project is not considered build-tested or behavior-identical merely because a decompiler succeeded.
Practical limits
The best possible outcome depends heavily on how the APK was built:
Kotlin Android: best when Kotlin metadata, debug information and un-obfuscated class names survive.
Unity Mono: best when the full Managed assemblies are packaged.
Unity IL2CPP: metadata, class structures, method names and some method-body logic may be recovered, but exact C# source is generally impossible.
Unity scenes/assets may be in nested Unity data archives, OBBs or Play Asset Delivery split APKs. This workflow preserves packaged entries but does not guarantee full original Unity asset/project restoration from a lone base APK.
Only process APKs you own or are authorized to inspect. Keep proprietary APKs and generated source in a private repository. The workflow does not publish the recovered project back to the repository; it uploads a GitHub Actions artifact with 30-day retention.
Tool references
JADX: https://github.com/skylot/jadx
APKTool: https://github.com/iBotPeaches/Apktool
Kotlin metadata library documentation: https://kotlinlang.org/docs/metadata-jvm.html
Cpp2IL: https://github.com/SamboyCoding/Cpp2IL
Il2CppDumper: https://github.com/AndnixSH/Il2CppDumper
ILSpy: https://github.com/icsharpcode/ILSpy
