fn main() {
    println!("cargo::rustc-check-cfg=cfg(has_embedded_payload)");
    println!("cargo::rerun-if-env-changed=CYBERSHIELD_PAYLOAD_ZIP");

    if let Ok(zip_path) = std::env::var("CYBERSHIELD_PAYLOAD_ZIP") {
        let src = std::path::Path::new(&zip_path);
        if src.is_file() {
            println!("cargo::rerun-if-changed={}", src.display());
            let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR set by cargo");
            let dst = std::path::Path::new(&out_dir).join("embedded_payload.zip");
            std::fs::copy(src, &dst).expect("copy CYBERSHIELD_PAYLOAD_ZIP into OUT_DIR");
            println!("cargo::rustc-cfg=has_embedded_payload");
        } else {
            panic!("CYBERSHIELD_PAYLOAD_ZIP points to missing file: {}", zip_path);
        }
    }

    #[cfg(windows)]
    {
        let mut res = winres::WindowsResource::new();
        let ico_path = std::path::Path::new("../../assets/app.ico");
        if ico_path.exists() {
            res.set_icon("../../assets/app.ico");
        }
        res.set("ProductName", "Tanox CyberShield Setup");
        res.set("FileDescription", "Installateur et désinstallateur natif Tanox CyberShield");
        res.set("CompanyName", "Tanox CyberShield Contributors");
        res.set("LegalCopyright", "MIT License - Tanox CyberShield");
        // Keep asInvoker in manifest so --mock-root and --dry-run work without UAC;
        // real installation elevates programmatically via ShellExecuteExW("runas").
        res.set_manifest(
            r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false" />
      </requestedPrivileges>
    </security>
  </trustInfo>
</assembly>"#,
        );
        if let Err(e) = res.compile() {
            println!("cargo:warning=winres compile failed: {}", e);
        }
    }
}
