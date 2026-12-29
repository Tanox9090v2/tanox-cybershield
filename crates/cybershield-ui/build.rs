fn main() {
    println!("cargo:rerun-if-changed=../../assets/app.ico");
    println!("cargo:rerun-if-changed=../../assets/logo.png");
    println!("cargo:rerun-if-changed=build.rs");

    #[cfg(target_os = "windows")]
    {
        let mut res = winres::WindowsResource::new();
        let icon_path = std::path::Path::new("../../assets/app.ico");
        if icon_path.exists() {
            res.set_icon("../../assets/app.ico");
        }
        res.set("ProductName", "Tanox CyberShield");
        res.set(
            "FileDescription",
            "Tanox CyberShield — Interface de protection Windows",
        );
        res.set("CompanyName", "Tanox CyberShield Contributors");
        res.set("LegalCopyright", "MIT License - Tanox CyberShield");
        res.set("InternalName", "TanoxCyberShield");
        res.set("OriginalFilename", "TanoxCyberShield.exe");

        // Manifest: explicitly asInvoker (NEVER requireAdministrator at launch) + PerMonitorV2 High-DPI.
        // UAC elevation is requested only on demand when disabling/pausing protection or changing protected settings.
        res.set_manifest(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity
    version="3.0.0.0"
    processorArchitecture="*"
    name="TanoxCyberShield.UI"
    type="win32"
  />
  <description>Tanox CyberShield Protection Interface</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false" />
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}" />
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor</dpiAwareness>
    </windowsSettings>
  </application>
</assembly>"#,
        );

        if let Err(e) = res.compile() {
            println!("cargo:warning=winres resource compilation skipped: {}", e);
        }
    }
}
