rule Script_PowerShell_Encoded_Hidden_Download
{
    meta:
        description = "Script PowerShell combinant fenêtre cachée, commande encodée ou téléchargement exécuté en mémoire"
        threat_name = "Trojan.Script.PowerShell.Dropper"
        severity = "high"
        author = "Tanox CyberShield"
        license = "MIT"
    strings:
        $ps1 = "powershell" ascii wide nocase
        $ps2 = "pwsh" ascii wide nocase
        $hidden1 = "-windowstyle hidden" ascii wide nocase
        $hidden2 = "-w hidden" ascii wide nocase
        $hidden3 = "-win hidden" ascii wide nocase
        $enc1 = "-encodedcommand" ascii wide nocase
        $enc2 = "-enc " ascii wide nocase
        $enc3 = "FromBase64String" ascii wide nocase
        $dl1 = "DownloadString(" ascii wide nocase
        $dl2 = "DownloadFile(" ascii wide nocase
        $dl3 = "Invoke-WebRequest" ascii wide nocase
        $dl4 = "Net.WebClient" ascii wide nocase
        $exec1 = "Invoke-Expression" ascii wide nocase
        $exec2 = "IEX(" ascii wide nocase
        $exec3 = "IEX (" ascii wide nocase
        $exec4 = "Start-Process" ascii wide nocase
        $bypass = "-ExecutionPolicy Bypass" ascii wide nocase
    condition:
        not (uint16(0) == 0x5A4D) and
        not (uint32(0) == 0x464C457F) and
        not (uint32(0) == 0xFEEDFACE or uint32(0) == 0xCEFAEDFE or uint32(0) == 0xFEEDFACF or uint32(0) == 0xCFFAEDFE) and
        filesize < 2MB and
        any of ($ps*) and
        (
            (any of ($hidden*) and any of ($enc*) and (any of ($dl*) or $bypass))
            or
            (any of ($hidden*) and any of ($dl*) and any of ($exec*))
            or
            (any of ($enc*) and any of ($dl*) and any of ($exec*))
        )
}

rule Script_Certutil_Download_And_Execute
{
    meta:
        description = "Abus de certutil pour télécharger ou décoder un payload puis l'exécuter"
        threat_name = "Trojan.Script.Certutil.Dropper"
        severity = "high"
        author = "Tanox CyberShield"
        license = "MIT"
    strings:
        $cert = "certutil" ascii wide nocase
        $url1 = "-urlcache" ascii wide nocase
        $url2 = "-split" ascii wide nocase
        $dec1 = "-decode" ascii wide nocase
        $http1 = "http://" ascii wide nocase
        $http2 = "https://" ascii wide nocase
        $run1 = "start " ascii wide nocase
        $run2 = "cmd /c" ascii wide nocase
        $run3 = "powershell" ascii wide nocase
        $run4 = ".exe" ascii wide nocase
    condition:
        not (uint16(0) == 0x5A4D) and
        not (uint32(0) == 0x464C457F) and
        not (uint32(0) == 0xFEEDFACE or uint32(0) == 0xCEFAEDFE or uint32(0) == 0xFEEDFACF or uint32(0) == 0xCFFAEDFE) and
        filesize < 1MB and
        $cert and
        (
            ($url1 and $url2 and any of ($http*) and any of ($run*))
            or
            ($url1 and $dec1 and any of ($run*))
        )
}

rule Script_Mshta_Suspicious_Dropper
{
    meta:
        description = "Utilisation suspecte de mshta avec script distant ou exécution shell"
        threat_name = "Trojan.Script.Mshta.Loader"
        severity = "high"
        author = "Tanox CyberShield"
        license = "MIT"
    strings:
        $mshta = "mshta" ascii wide nocase
        $proto1 = "vbscript:" ascii wide nocase
        $proto2 = "javascript:" ascii wide nocase
        $proto3 = "http://" ascii wide nocase
        $proto4 = "https://" ascii wide nocase
        $shell1 = "WScript.Shell" ascii wide nocase
        $shell2 = "CreateObject" ascii wide nocase
        $shell3 = "ActiveXObject" ascii wide nocase
        $shell4 = "Execute(" ascii wide nocase
        $shell5 = "eval(" ascii wide nocase
    condition:
        not (uint16(0) == 0x5A4D) and
        not (uint32(0) == 0x464C457F) and
        not (uint32(0) == 0xFEEDFACE or uint32(0) == 0xCEFAEDFE or uint32(0) == 0xFEEDFACF or uint32(0) == 0xCFFAEDFE) and
        filesize < 1MB and
        $mshta and
        any of ($proto*) and
        any of ($shell*)
}

rule Script_Bitsadmin_Transfer_And_Run
{
    meta:
        description = "Téléchargement furtif via bitsadmin combiné à une exécution"
        threat_name = "Trojan.Script.Bitsadmin.Dropper"
        severity = "medium"
        author = "Tanox CyberShield"
        license = "MIT"
    strings:
        $bits = "bitsadmin" ascii wide nocase
        $tr = "/transfer" ascii wide nocase
        $http1 = "http://" ascii wide nocase
        $http2 = "https://" ascii wide nocase
        $exec1 = "cmd.exe" ascii wide nocase
        $exec2 = "powershell" ascii wide nocase
        $exec3 = "start " ascii wide nocase
        $exec4 = "rundll32" ascii wide nocase
    condition:
        not (uint16(0) == 0x5A4D) and
        not (uint32(0) == 0x464C457F) and
        not (uint32(0) == 0xFEEDFACE or uint32(0) == 0xCEFAEDFE or uint32(0) == 0xFEEDFACF or uint32(0) == 0xCFFAEDFE) and
        filesize < 1MB and
        $bits and $tr and any of ($http*) and any of ($exec*)
}
