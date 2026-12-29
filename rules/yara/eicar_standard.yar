import "hash"

rule EICAR_Standard_Test_File
{
    meta:
        description = "Fichier de test antivirus standard EICAR (identification par empreinte SHA-256 uniquement)"
        threat_name = "Test.EICAR.Standard"
        severity = "high"
        author = "Tanox CyberShield"
        license = "MIT"
    condition:
        (filesize == 68 and hash.sha256(0, 68) == "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")
        or
        (filesize > 68 and filesize <= 128 and hash.sha256(0, 68) == "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")
}
