rule PE_Process_Hollowing_And_Injection_Combo
{
    meta:
        description = "Combinaison critique d'APIs d'injection de processus (Process Hollowing)"
        threat_name = "Heuristic.PE.ProcessHollowing"
        severity = "high"
        author = "Tanox CyberShield"
        license = "MIT"
    strings:
        $api1 = "NtUnmapViewOfSection" ascii
        $api2 = "ZwUnmapViewOfSection" ascii
        $api3 = "VirtualAllocEx" ascii
        $api4 = "WriteProcessMemory" ascii
        $api5 = "SetThreadContext" ascii
        $api6 = "ResumeThread" ascii
        $api7 = "CreateProcessA" ascii
        $api8 = "CreateProcessW" ascii
    condition:
        uint16(0) == 0x5A4D and
        filesize < 15MB and
        ($api1 or $api2) and
        $api3 and $api4 and $api5 and $api6 and
        ($api7 or $api8)
}

rule PE_Credential_Dumper_Indicators
{
    meta:
        description = "Indicateurs forts d'outil d'extraction d'identifiants LSASS"
        threat_name = "HackTool.PE.CredentialDumper"
        severity = "critical"
        author = "Tanox CyberShield"
        license = "MIT"
    strings:
        $s1 = "sekurlsa::" ascii wide nocase
        $s2 = "logonpasswords" ascii wide nocase
        $s3 = "lsadump::" ascii wide nocase
        $s4 = "privilege::debug" ascii wide nocase
        $s5 = "wdigest" ascii wide nocase
        $s6 = "MiniDumpWriteDump" ascii
        $s7 = "lsass.exe" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        (
            2 of ($s1, $s2, $s3, $s4)
            or
            ($s6 and $s7 and $s5 and $s4)
        )
}

rule PE_Suspicious_Reverse_Shell_Payload
{
    meta:
        description = "Indicateurs combinés de shell inversé avec contournement AMSI/ETW"
        threat_name = "Trojan.PE.ReverseShell"
        severity = "high"
        author = "Tanox CyberShield"
        license = "MIT"
    strings:
        $amsi1 = "AmsiScanBuffer" ascii wide
        $etw1 = "EtwEventWrite" ascii wide
        $cmd1 = "cmd.exe" ascii wide nocase
        $sock1 = "WSASocketA" ascii
        $sock2 = "WSASocketW" ascii
        $sock3 = "WSAConnect" ascii
        $vp = "VirtualProtect" ascii
    condition:
        uint16(0) == 0x5A4D and
        filesize < 10MB and
        $amsi1 and $etw1 and $vp and $cmd1 and any of ($sock*)
}
