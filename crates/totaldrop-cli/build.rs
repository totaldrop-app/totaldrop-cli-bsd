// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

//! Embeds a Windows 11 application manifest containing SegmentHeap, UTF-8,
//! longPathAware, PerMonitorV2, asInvoker execution level, and the shared
//! Windows 10/11 compatibility GUID.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

fn parse_u16_component(raw: Option<&str>, label: &str, full_version: &str) -> Result<u16, String> {
    let token = raw.ok_or_else(|| format!("missing {label} component in {full_version:?}"))?;
    token
        .parse::<u16>()
        .map_err(|err| format!("invalid {label} component {token:?} in {full_version:?}: {err}"))
}

/// Converts a Cargo SemVer string (e.g. `0.2.0-beta.5`, `0.2.0`, `1.2.3-rc.1+meta`)
/// into a 4-part Win32 `assemblyIdentity` version (`MAJOR.MINOR.PATCH.REV`, each `u16`).
///
/// If a prerelease suffix contains dot-separated numeric identifiers, the last
/// numeric identifier is used as the 4th component (clamped to `u16::MAX`);
/// non-numeric prereleases and stable releases map to `0`.
fn cargo_version_to_win32_four_part(pkg_version: &str) -> Result<String, String> {
    let without_build = pkg_version.split('+').next().unwrap_or("");
    let (core, prerelease) = match without_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (without_build, None),
    };

    let mut core_parts = core.split('.');
    let major = parse_u16_component(core_parts.next(), "major", pkg_version)?;
    let minor = parse_u16_component(core_parts.next(), "minor", pkg_version)?;
    let patch = parse_u16_component(core_parts.next(), "patch", pkg_version)?;
    if core_parts.next().is_some() {
        return Err(format!(
            "unexpected extra numeric component in CARGO_PKG_VERSION {pkg_version:?}"
        ));
    }

    let revision: u16 = prerelease
        .and_then(|pre| {
            pre.split('.')
                .rev()
                .find_map(|tok| tok.parse::<u64>().ok())
                .map(|val| u16::try_from(val).unwrap_or(u16::MAX))
        })
        .unwrap_or(0);

    Ok(format!("{major}.{minor}.{patch}.{revision}"))
}

fn render_manifest(win32_version: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<assembly manifestVersion="1.0" xmlns="urn:schemas-microsoft-com:asm.v1">
  <assemblyIdentity version="{win32_version}" name="TotalDrop.CLI" type="win32" />
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <!-- Windows 11 (Microsoft uses the same supportedOS GUID for Windows 10 and Windows 11) -->
      <supportedOS Id="{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}" />
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <activeCodePage xmlns="http://schemas.microsoft.com/SMI/2019/WindowsSettings">UTF-8</activeCodePage>
      <heapType xmlns="http://schemas.microsoft.com/SMI/2020/WindowsSettings">SegmentHeap</heapType>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </windowsSettings>
  </application>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v2">
    <security>
      <requestedPrivileges xmlns="urn:schemas-microsoft-com:asm.v3">
        <requestedExecutionLevel level="asInvoker" uiAccess="false" />
      </requestedPrivileges>
    </security>
  </trustInfo>
</assembly>
"#
    )
}

fn main() -> ExitCode {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed=CARGO_PKG_VERSION");
    println!("cargo::rerun-if-env-changed=WindowsSdkDir");
    println!("cargo::rerun-if-env-changed=WindowsSDKVersion");
    println!("cargo::rerun-if-env-changed=NUGET_PACKAGES");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return ExitCode::SUCCESS;
    }

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env != "msvc" {
        println!(
            "cargo::warning=Skipping MSVC Windows manifest embedding for non-MSVC target environment '{target_env}'; MSVC link.exe flags (/MANIFEST:EMBED) are only emitted for *-pc-windows-msvc targets."
        );
        return ExitCode::SUCCESS;
    }

    let Ok(pkg_version) = env::var("CARGO_PKG_VERSION") else {
        println!("cargo::error=CARGO_PKG_VERSION is not set");
        return ExitCode::FAILURE;
    };
    let win32_version = match cargo_version_to_win32_four_part(&pkg_version) {
        Ok(ver) => ver,
        Err(err) => {
            println!("cargo::error=Failed to derive Win32 manifest version: {err}");
            return ExitCode::FAILURE;
        }
    };

    let Ok(out_dir) = env::var("OUT_DIR").map(PathBuf::from) else {
        println!("cargo::error=OUT_DIR is not set");
        return ExitCode::FAILURE;
    };

    let manifest_path = out_dir.join("totaldrop.exe.manifest");
    let manifest_content = render_manifest(&win32_version);
    if let Err(err) = fs::write(&manifest_path, manifest_content) {
        println!("cargo::error=Failed to write manifest: {err}");
        return ExitCode::FAILURE;
    }

    if let Some(rc_exe) = locate_rc_exe() {
        let rc_path = out_dir.join("totaldrop_manifest.rc");
        let rc_content = format!(
            "1 24 \"{}\"\n",
            manifest_path.display().to_string().replace('\\', "/")
        );
        if let Err(err) = fs::write(&rc_path, rc_content) {
            println!("cargo::error=Failed to write rc file: {err}");
            return ExitCode::FAILURE;
        }

        let res_path = out_dir.join("totaldrop_manifest.res");
        let status = Command::new(&rc_exe)
            .arg("/nologo")
            .arg("/fo")
            .arg(&res_path)
            .arg(&rc_path)
            .status();

        match status {
            Ok(exit) if exit.success() && res_path.is_file() => {
                println!("cargo::rustc-link-arg-bin=totaldrop={}", res_path.display());
                return ExitCode::SUCCESS;
            }
            Ok(exit) => {
                println!(
                    "cargo::warning=Windows resource compiler ({}) exited with {exit} or did not produce {}; falling back to MSVC /MANIFEST:EMBED",
                    rc_exe.display(),
                    res_path.display()
                );
            }
            Err(err) => {
                println!(
                    "cargo::warning=Failed to execute Windows resource compiler ({}): {err}; falling back to MSVC /MANIFEST:EMBED",
                    rc_exe.display()
                );
            }
        }
    } else {
        println!(
            "cargo::warning=Windows resource compiler (rc.exe) was not found; falling back to MSVC /MANIFEST:EMBED"
        );
    }

    // Linker flags fallback strictly for MSVC link.exe (CARGO_CFG_TARGET_ENV == "msvc").
    println!("cargo::rustc-link-arg-bin=totaldrop=/MANIFEST:EMBED");
    println!(
        "cargo::rustc-link-arg-bin=totaldrop=/MANIFESTINPUT:{}",
        manifest_path.display()
    );

    ExitCode::SUCCESS
}

fn host_arch_candidates() -> [&'static str; 2] {
    if cfg!(target_arch = "aarch64") {
        ["arm64", "x64"]
    } else {
        ["x64", "arm64"]
    }
}

fn parse_four_part_version(name: &str) -> Option<[u32; 4]> {
    let mut iter = name.split('.');
    let a = iter.next()?.parse::<u32>().ok()?;
    let b = iter.next()?.parse::<u32>().ok()?;
    let c = iter.next()?.parse::<u32>().ok()?;
    let d = iter.next()?.parse::<u32>().ok()?;
    if iter.next().is_some() {
        return None;
    }
    Some([a, b, c, d])
}

fn find_rc_under_versioned_bin(bin_root: &Path, arches: &[&str]) -> Option<PathBuf> {
    let entries = fs::read_dir(bin_root).ok()?;
    let mut versions: Vec<([u32; 4], PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && let Some(parsed) = parse_four_part_version(name)
        {
            versions.push((parsed, path));
        }
    }
    versions.sort_by_key(|entry| std::cmp::Reverse(entry.0));
    for (_, ver_dir) in versions {
        for arch in arches {
            let candidate = ver_dir.join(arch).join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn locate_rc_exe() -> Option<PathBuf> {
    let arches = host_arch_candidates();

    // 1. Explicit WindowsSdkDir + WindowsSDKVersion environment variables.
    if let Ok(sdk_dir) = env::var("WindowsSdkDir") {
        let sdk_path = PathBuf::from(&sdk_dir);
        if let Ok(sdk_ver) = env::var("WindowsSDKVersion") {
            let trimmed = sdk_ver.trim().trim_end_matches(['\\', '/']);
            if !trimmed.is_empty() {
                for arch in arches {
                    let candidate = sdk_path.join("bin").join(trimmed).join(arch).join("rc.exe");
                    if candidate.is_file() {
                        return Some(candidate);
                    }
                }
            }
        }
        if let Some(found) = find_rc_under_versioned_bin(&sdk_path.join("bin"), &arches) {
            return Some(found);
        }
    }

    // 2. Installed Windows Kits 10 under ProgramFiles(x86) / ProgramFiles.
    for env_key in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Ok(pf) = env::var(env_key) {
            let kits_bin = PathBuf::from(pf)
                .join("Windows Kits")
                .join("10")
                .join("bin");
            if let Some(found) = find_rc_under_versioned_bin(&kits_bin, &arches) {
                return Some(found);
            }
        }
    }

    // 3. Restored NuGet Microsoft.Windows.SDK.BuildTools package cache.
    let nuget_root = env::var("NUGET_PACKAGES")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            env::var("USERPROFILE")
                .ok()
                .map(|p| PathBuf::from(p).join(".nuget").join("packages"))
        });
    if let Some(root) = nuget_root {
        let bt_dir = root.join("microsoft.windows.sdk.buildtools");
        if let Ok(entries) = fs::read_dir(bt_dir) {
            let mut pkg_dirs: Vec<(Option<[u32; 4]>, PathBuf)> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .map(|p| {
                    let ver = p
                        .file_name()
                        .and_then(|n| n.to_str())
                        .and_then(parse_four_part_version);
                    (ver, p)
                })
                .collect();
            pkg_dirs.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
            for (_, pkg) in pkg_dirs {
                if let Some(found) = find_rc_under_versioned_bin(&pkg.join("bin"), &arches) {
                    return Some(found);
                }
            }
        }
    }

    // 4. Ambient PATH fallback.
    if let Ok(path_env) = env::var("PATH") {
        for dir in env::split_paths(&path_env) {
            let candidate = dir.join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    None
}
