rule Ransomware_ShadowCopy_Wipe_Commands
{
    meta:
        description = "Commandes combinées de suppression des sauvegardes Windows (clichés instantanés / récupération)"
        threat_name = "Ransomware.Behavior.ShadowWipe"
        severity = "critical"
        author = "Tanox CyberShield"
        license = "MIT"
    strings:
        $vss1 = "vssadmin delete shadows" ascii wide nocase
        $vss2 = "vssadmin.exe delete shadows" ascii wide nocase
        $wmic = "wmic shadowcopy delete" ascii wide nocase
        $wb = "wbadmin delete catalog" ascii wide nocase
        $bcd1 = "bcdedit /set {default} recoveryenabled no" ascii wide nocase
        $bcd2 = "bcdedit /set {default} bootstatuspolicy ignoreallfailures" ascii wide nocase
    condition:
        not (uint16(0) == 0x5A4D) and
        not (uint32(0) == 0x464C457F) and
        not (uint32(0) == 0xFEEDFACE or uint32(0) == 0xCEFAEDFE or uint32(0) == 0xFEEDFACF or uint32(0) == 0xCFFAEDFE) and
        filesize < 10MB and
        2 of ($vss1, $vss2, $wmic, $wb, $bcd1, $bcd2)
}

rule Ransomware_Note_Characteristics
{
    meta:
        description = "Texte caractéristique d'une note de rançon (chiffrement, paiement crypto, déchiffreur)"
        threat_name = "Ransomware.Note.Generic"
        severity = "high"
        author = "Tanox CyberShield"
        license = "MIT"
    strings:
        $enc1 = "all your files have been encrypted" ascii wide nocase
        $enc2 = "your files are encrypted" ascii wide nocase
        $enc3 = "tous vos fichiers ont été chiffrés" ascii wide nocase
        $pay1 = "bitcoin" ascii wide nocase
        $pay2 = "monero" ascii wide nocase
        $pay3 = "tor browser" ascii wide nocase
        $pay4 = ".onion" ascii wide nocase
        $dec1 = "decrypt" ascii wide nocase
        $dec2 = "private key" ascii wide nocase
        $dec3 = "ransom" ascii wide nocase
        $dec4 = "clé de déchiffrement" ascii wide nocase
    condition:
        filesize < 256KB and
        any of ($enc*) and
        any of ($pay*) and
        any of ($dec*)
}
