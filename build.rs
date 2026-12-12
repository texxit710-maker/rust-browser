// Встраивает иконку приложения в exe (ресурс Windows) через rc.exe из Windows SDK.
// Если rc.exe не найден — сборка продолжается без иконки (только предупреждение).
use std::path::PathBuf;
use std::process::Command;

fn find_rc() -> Option<PathBuf> {
    let mut candidates = Vec::new();

    if let Ok(sdk) = std::env::var("WindowsSdkDir") {
        let sdk = PathBuf::from(sdk);
        // WindowsSdkDir обычно указывает на ...\Windows Kits\10\
        if let Ok(entries) = std::fs::read_dir(sdk.join("bin")) {
            for entry in entries.flatten() {
                let p = entry.path().join("x64").join("rc.exe");
                if p.exists() {
                    candidates.push(p);
                }
            }
        }
    }

    let default_root = PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if let Ok(entries) = std::fs::read_dir(&default_root) {
        for entry in entries.flatten() {
            let p = entry.path().join("x64").join("rc.exe");
            if p.exists() {
                candidates.push(p);
            }
        }
    }

    candidates.sort();
    candidates.pop()
}

fn main() {
    println!("cargo:rerun-if-changed=assets/app.ico");
    println!("cargo:rerun-if-changed=assets/app.rc");
    println!("cargo:rerun-if-changed=build.rs");

    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
        return;
    }

    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let assets = manifest.join("assets");
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let res_path = out_dir.join("app.res");

    let Some(rc) = find_rc() else {
        println!("cargo:warning=rc.exe не найден — exe будет без иконки");
        return;
    };

    let status = Command::new(&rc)
        .current_dir(&assets)
        .arg("/nologo")
        .arg("/fo")
        .arg(&res_path)
        .arg("app.rc")
        .status();

    match status {
        Ok(st) if st.success() && res_path.exists() => {
            println!("cargo:rustc-link-arg={}", res_path.display());
        }
        other => println!("cargo:warning=rc.exe не сработал: {other:?} — exe без иконки"),
    }
}
