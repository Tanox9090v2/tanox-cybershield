rule Office_Macro_AutoExec_Shell_Dropper
{
    meta:
        description = "Document Office avec macro auto-exécutée lançant un shell ou téléchargeant un payload"
        threat_name = "Trojan.Macro.Office.Dropper"
        severity = "high"
        author = "Tanox CyberShield"
        license = "MIT"
    strings:
        $ole = { D0 CF 11 E0 A1 B1 1A E1 }
        $vba = "vbaProject.bin" ascii nocase
        $vba_hdr = "Attribute VB_Name" ascii nocase
        $auto1 = "AutoOpen" ascii wide nocase
        $auto2 = "Document_Open" ascii wide nocase
        $auto3 = "Workbook_Open" ascii wide nocase
        $auto4 = "Auto_Open" ascii wide nocase
        $auto5 = "AutoExec" ascii wide nocase
        $act1 = "WScript.Shell" ascii wide nocase
        $act2 = "Shell(" ascii wide nocase
        $act3 = "powershell" ascii wide nocase
        $act4 = "URLDownloadToFile" ascii wide nocase
        $act5 = "MSXML2.XMLHTTP" ascii wide nocase
        $act6 = "cmd.exe" ascii wide nocase
        $act7 = "CreateObject" ascii wide nocase
    condition:
        filesize < 25MB and
        ($ole at 0 or $vba or $vba_hdr) and
        any of ($auto*) and
        2 of ($act*)
}
