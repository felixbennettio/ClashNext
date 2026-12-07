param([Parameter(Mandatory)][string]$Directory)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security.Cryptography.Pkcs
# Use an in-memory RSA key. Only the public certificate and detached CMS leave this process.
$rsa = [Security.Cryptography.RSA]::Create(3072)
try {
    $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=ClashNext Windows CI', $rsa,
        [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $now = [DateTimeOffset]::UtcNow
    $certificate = $request.CreateSelfSigned($now.AddMinutes(-5), $now.AddDays(30))
    $content = [Security.Cryptography.Pkcs.ContentInfo]::new([IO.File]::ReadAllBytes("$Directory/SHA256.json"))
    $cms = [Security.Cryptography.Pkcs.SignedCms]::new($content, $true)
    $signer = [Security.Cryptography.Pkcs.CmsSigner]::new($certificate)
    $signer.DigestAlgorithm = [Security.Cryptography.Oid]::new('2.16.840.1.101.3.4.2.1')
    $signer.IncludeOption = [Security.Cryptography.X509Certificates.X509IncludeOption]::EndCertOnly
    $cms.ComputeSignature($signer)
    [IO.File]::WriteAllBytes("$Directory/SHA256.p7s", $cms.Encode())
    [IO.File]::WriteAllBytes("$Directory/signer.cer", $certificate.RawData)
    $verify = [Security.Cryptography.Pkcs.SignedCms]::new($content, $true)
    $verify.Decode([IO.File]::ReadAllBytes("$Directory/SHA256.p7s"))
    $verify.CheckSignature($true)
    if ($verify.SignerInfos[0].Certificate.Thumbprint -ne $certificate.Thumbprint) { throw 'Signer mismatch' }
    $catalog = Get-Content "$Directory/SHA256.json" -Raw | ConvertFrom-Json
    if ((Get-FileHash "$Directory/$($catalog.package)" -Algorithm SHA256).Hash -ne $catalog.sha256) { throw 'Archive mismatch' }
} finally {
    if ($certificate) { $certificate.Dispose() }; $rsa.Dispose()
}
