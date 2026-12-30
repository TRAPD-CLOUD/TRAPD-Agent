# Optional release selector for the MSI. Windows Installer owns the service,
# file replacement, upgrade rollback, repair and uninstall lifecycle.
#
# Preferred enrollment is device pairing (no token at all). When a one-time
# token is used it is NEVER placed on the msiexec command line (visible to all
# local users and to process telemetry): the script writes it to a temporary
# file readable only by the current administrator and SYSTEM and passes only
# the file PATH (ENROLLTOKENFILE). A deferred SYSTEM custom action of the MSI
# reads it into the protected HKLM\SOFTWARE\TRAPD\Agent key (an elevated
# administrator cannot write that key on a hardened host), the script deletes
# the file, and the agent deletes the registry value after enrolling.
#
# The MSI must carry a valid Authenticode signature of the expected signer.
[CmdletBinding()]
param(
    [ValidateSet('stable', 'beta')][string]$Channel = 'stable',
    [string]$BackendUrl = $env:TRAPD_BACKEND_URL,
    [string]$EnrollTokenFile,
    # Independently provisioned signer certificate pin.
    [string]$ExpectedThumbprint = $env:TRAPD_SIGNER_THUMBPRINT,
    [string]$ExpectedPublisher = $env:TRAPD_SIGNER_SUBJECT
)
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this installer from an elevated PowerShell prompt.'
}
if ([Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() -ne 'X64') { throw 'Only x64 Windows is supported.' }
if ($env:TRAPD_ENROLL_TOKEN) { throw 'Supply -EnrollTokenFile or use device pairing.' }
$EnrollToken = $null
if ($EnrollTokenFile) {
    $EnrollToken = ([string](Get-Content -LiteralPath $EnrollTokenFile -TotalCount 1)).Trim()
}
$ExpectedThumbprint = ($ExpectedThumbprint -replace '\s', '').ToUpperInvariant()
if ($ExpectedThumbprint -notmatch '^[0-9A-F]{40}$') {
    throw 'A pinned Authenticode signer thumbprint is required.'
}
if ($BackendUrl -match '["\r\n]' -or $EnrollToken -match '["\r\n\s]') { throw 'Invalid MSI configuration value.' }

# Releases come only from the release CDN; there is no fallback. The channel
# pointer is unsigned and only selects the version: the Authenticode check
# below decides whether the MSI is trusted.
$cdn = 'https://updates.trapd.de/agent'
# ValidateSet ignores case; the pointer object names are lower case.
$Channel = $Channel.ToLowerInvariant()
$pointer = Invoke-WebRequest -UseBasicParsing -MaximumRedirection 0 -Uri "$cdn/channels/$Channel.json"
if ($pointer.RawContentLength -gt 4096) { throw 'Release channel pointer is too large.' }
$release = $pointer.Content | ConvertFrom-Json
$fields = @($release.PSObject.Properties.Name | Sort-Object)
if (($fields -join ',') -cne 'channel,tag,version' -or $release.channel -cne $Channel -or
    $release.version -isnot [string] -or $release.version -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+\z' -or
    $release.tag -cne "v$($release.version)") {
    throw 'Malformed release channel pointer.'
}
$tag = $release.tag
$name = 'trapd-agent-windows-x86_64.msi'
# Not the user's TEMP: processes without elevation could swap a file there
# between its check and its use, and a download started from a folder that users
# can write to looks like malware to the detection rules.
$temp = Join-Path $env:ProgramFiles ('trapd-' + [guid]::NewGuid().ToString())
New-Item -ItemType Directory $temp | Out-Null
try {
    & "$env:SystemRoot\System32\icacls.exe" $temp /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not restrict permissions on $temp." }
    $msi = Join-Path $temp $name
    $checksum = Join-Path $temp "$name.sha256"
    Invoke-WebRequest -UseBasicParsing -MaximumRedirection 0 -Uri "$cdn/releases/$tag/$name" -OutFile $msi
    Invoke-WebRequest -UseBasicParsing -MaximumRedirection 0 -Uri "$cdn/releases/$tag/$name.sha256" -OutFile $checksum
    $expected = ((Get-Content -Raw $checksum).Trim() -split '\s+')[0]
    if ($expected -notmatch '^[0-9a-fA-F]{64}$' -or (Get-FileHash -Algorithm SHA256 $msi).Hash -ne $expected) { throw 'MSI checksum mismatch.' }
    # The checksum comes from the same release, so it proves integrity only.
    # Authenticity requires a valid signature by the expected signer (fail closed).
    $sig = Get-AuthenticodeSignature -LiteralPath $msi
    if ($sig.Status -ne 'Valid' -or -not $sig.SignerCertificate) { throw "MSI Authenticode signature is not valid ($($sig.Status))." }
    $cert = $sig.SignerCertificate
    if ($cert.Thumbprint -ne $ExpectedThumbprint) { throw 'MSI signer thumbprint does not match -ExpectedThumbprint.' }
    if ($ExpectedPublisher -and $cert.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) -ne $ExpectedPublisher) { throw 'MSI publisher does not match -ExpectedPublisher.' }
    $arguments = @('/i', "`"$msi`"", '/qn', '/norestart')
    if ($BackendUrl) { $arguments += "BACKENDURL=`"$BackendUrl`"" }
    # The release's signature of the agent executable. The MSI checks it before it
    # stores it, so the file needs no check here, and the install works without it.
    $statements = Join-Path $temp 'release-statements.ndjson'
    try {
        Invoke-WebRequest -UseBasicParsing -MaximumRedirection 0 -Uri "$cdn/releases/$tag/release-statements.ndjson" -OutFile $statements
        $arguments += "RELEASESTATEMENTSFILE=`"$statements`""
    } catch {
        Write-Warning "The release signature could not be downloaded; the agent starts without it. $($_.Exception.Message)"
    }
    if ($EnrollToken) {
        # Private directory first (inheritance off; SYSTEM + current user), then the file.
        $tokenDir = Join-Path $temp 'enroll'
        New-Item -ItemType Directory $tokenDir | Out-Null
        $dirAcl = New-Object Security.AccessControl.DirectorySecurity
        $dirAcl.SetAccessRuleProtection($true, $false)
        $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $system = New-Object Security.Principal.SecurityIdentifier 'S-1-5-18'
        foreach ($sid in $me, $system) {
            $dirAcl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
        }
        Set-Acl -LiteralPath $tokenDir -AclObject $dirAcl
        $tokenPath = Join-Path $tokenDir 'enroll.token'
        [IO.File]::WriteAllText($tokenPath, $EnrollToken, (New-Object Text.UTF8Encoding $false))
        $arguments += "ENROLLTOKENFILE=`"$tokenPath`""
    }
    $process = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList $arguments -Wait -PassThru
    if ($process.ExitCode -notin @(0, 3010)) { throw "MSI installation failed ($($process.ExitCode))." }
    Write-Host "Installed TRAPD Agent $tag ($Channel)."
} finally {
    # The temp directory holds the staged token file; it is removed on every path.
    Remove-Item -Recurse -Force $temp -ErrorAction SilentlyContinue
}
