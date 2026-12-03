#Requires -Version 5.1
<#
.SYNOPSIS
Tests a Windows portable artifact without reading or changing production configuration.
.EXAMPLE
  .\scripts\test-managed-host-artifact.ps1 -ArtifactZip C:\Downloads\Sunshine.Portable-x64.zip
.NOTES
Run elevated in Windows PowerShell (powershell.exe). Uses a new, disposable ACL-protected fixture at the system drive root
(not Windows, Program Files, or an existing installation).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ArtifactZip
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop' -or -not [Environment]::Is64BitProcess) {
    throw 'Use 64-bit Windows PowerShell (powershell.exe).'
}
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'An elevated Administrator PowerShell is required to create the protected fixture.'
}
$zip = (Resolve-Path -LiteralPath $ArtifactZip).ProviderPath
$fixture = Join-Path "$env:SystemDrive\" ('sunshine-managed-test-' + [guid]::NewGuid().ToString('N'))
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)')

function Invoke-Host([string]$Exe, [string[]]$Arguments) {
    $start = [Diagnostics.ProcessStartInfo]::new($Exe, ($Arguments -join ' '))
    $start.WorkingDirectory = Split-Path -Parent $Exe
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.RedirectStandardInput = $true
    $process = [Diagnostics.Process]::Start($start)
    try {
        $out = $process.StandardOutput.ReadToEndAsync()
        $err = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(15000)) {
            $process.Kill()
            $process.WaitForExit()
            throw 'Host command timed out.'
        }
        [pscustomobject]@{ Code = $process.ExitCode; Out = $out.GetAwaiter().GetResult(); Err = $err.GetAwaiter().GetResult() }
    } finally { $process.Dispose() }
}

function Assert-Config([string[]]$Arguments, [int]$Expected, [string]$ErrorCode) {
    $result = Invoke-Host $exe (@('--rustdesk-managed') + $Arguments)
    $json = ConvertFrom-Json -InputObject $result.Out
    if ($ErrorCode) {
        if ($result.Code -eq 0 -or $json.ok -ne $false -or $json.error -cne $ErrorCode) {
            throw "Expected $ErrorCode from $($Arguments -join ' '); got exit $($result.Code), $($result.Out)"
        }
    } elseif ($result.Code -ne 0 -or $json.ok -ne $true -or $json.key -cne 'max_bitrate' -or
              $json.value -ne $Expected -or $json.applies -cne 'next_stream') {
        throw "Unexpected success response: exit $($result.Code), $($result.Out)"
    }
    Write-Host "PASS $($Arguments -join ' ')"
}

function Assert-Hash([string]$Path, [string]$Expected) {
    if ((Get-FileHash -LiteralPath $Path).Hash -ne $Expected) { throw "Unexpected modification: $Path" }
}

function Assert-Denied([string[]]$Arguments, [string]$Diagnostic) {
    $result = Invoke-Host $exe $Arguments
    if ($result.Code -ne 2 -or $result.Out -or $result.Err.Trim() -cne $Diagnostic) {
        throw "Expected early denial for '$($Arguments -join ' ')'; got exit $($result.Code), stdout: $($result.Out), stderr: $($result.Err)"
    }
    Write-Host "PASS early denial: '$($Arguments -join ' ')'"
}

if (Test-Path -LiteralPath $fixture) { throw 'Fixture collision.' }
[void][IO.Directory]::CreateDirectory($fixture, $acl)
try {
    $extract = Join-Path $fixture 'artifact'
    Expand-Archive -LiteralPath $zip -DestinationPath $extract
    $binaries = @(Get-ChildItem -LiteralPath $extract -Filter 'sunshine.exe' -File -Recurse)
    if ($binaries.Count -ne 1) { throw 'Expected exactly one sunshine.exe in the portable ZIP.' }
    $exe = $binaries[0].FullName
    foreach ($relative in @('assets\web', 'assets\gui', 'tools\sunshinesvc.exe', 'install_portable.bat', 'uninstall_portable.bat')) {
        if (Test-Path -LiteralPath (Join-Path (Split-Path -Parent $exe) $relative)) {
            throw "Standalone payload in managed archive: $relative"
        }
    }
    $configDir = Join-Path (Split-Path -Parent $exe) 'config'
    [void][IO.Directory]::CreateDirectory($configDir)
    $config = Join-Path $configDir 'sunshine.conf'
    $state = Join-Path $configDir 'sunshine_state.json'
    $original = "# fixture only`nport = 58123`nfile_state = sunshine_state.json`nmax_bitrate = 2000`n"
    [IO.File]::WriteAllText($config, $original)
    [IO.File]::WriteAllText($state, '{"fixture_only":"synthetic pairing/credential sentinel"}')
    # Only the chain down to the binary/config needs explicit ownership. The
    # portable package also contains a large resource tree that this test never writes.
    $adminSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $chain = @($exe, $config, $configDir)
    for ($dir = (Split-Path -Parent $exe); $dir -ne $fixture; $dir = (Split-Path -Parent $dir)) {
        if (-not $dir.StartsWith($fixture + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Unexpected artifact layout.' }
        $chain += $dir
    }
    foreach ($path in ($chain | Select-Object -Unique)) {
        $item = Get-Item -LiteralPath $path
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point in artifact fixture.' }
        $itemAcl = Get-Acl -LiteralPath $item.FullName
        $itemAcl.SetOwner($adminSid)
        Set-Acl -LiteralPath $item.FullName -AclObject $itemAcl
    }
    $stateHash = (Get-FileHash -LiteralPath $state).Hash
    $originalHash = (Get-FileHash -LiteralPath $config).Hash
    $plain = Invoke-Host $exe @('--version')
    $version = Invoke-Host $exe @('--version','--json')
    $identity = ConvertFrom-Json -InputObject $version.Out
    if ($plain.Code -ne 0 -or $plain.Out -notmatch ' version: \S' -or $plain.Err -or
        $version.Code -ne 0 -or $version.Err -or -not $identity.version) {
        throw 'Offline version compatibility failed.'
    }
    # A legacy standalone artifact also exits safely for this probe, but prints its
    # version instead of rejecting. Never try no-argument startup before the probe.
    $native = 'Sunshine: native startup is disabled in this RustDesk-managed build'
    Assert-Denied @('--version','unexpected') $native
    Assert-Denied @() $native
    Assert-Denied @('config\sunshine.conf','upnp=enabled') $native
    Assert-Denied @('--creds','fixture-user','fixture-password') $native
    Assert-Denied @('--shortcut') $native
    Assert-Denied @('--pin','1234') $native
    Assert-Denied @('--launch') $native
    Assert-Denied @('--resume') $native
    Assert-Denied @('--rustdesk-managed','stream','1280','720','30','2000') 'Sunshine managed stream: rejected launcher or pipe handles'
    Assert-Denied @('--rustdesk-managed','check-launcher') ''
    Assert-Config @('launch') 0 'invalid_arguments'
    $misplaced = Invoke-Host $exe @('--version','--rustdesk-managed','stream')
    if ($misplaced.Code -ne 2 -or $misplaced.Out -or $misplaced.Err) { throw 'Misplaced managed invocation was not rejected.' }
    $caps = Invoke-Host $exe @('--rustdesk-managed','capabilities')
    $capabilities = ConvertFrom-Json -InputObject $caps.Out
    if ($caps.Code -ne 0 -or $caps.Err -or $capabilities.ok -ne $true -or $capabilities.protocol -ne 2 -or
        $capabilities.fields[0].key -cne 'max_bitrate' -or $capabilities.profiles.Count -ne 2) {
        throw 'Managed capabilities compatibility failed.'
    }
    Assert-Hash $config $originalHash
    Assert-Hash $state $stateHash
    if (@(Get-ChildItem -LiteralPath $configDir -Force).Count -ne 2) { throw 'Unexpected native configuration or pairing files.' }
    Assert-Config @('get-config','max_bitrate') 2000 ''
    Assert-Config @('set-config','max_bitrate','3500') 3500 ''
    Assert-Config @('get-config','max_bitrate') 3500 ''
    $expected = "# RustDesk-managed max_bitrate override`nmax_bitrate = 3500`n" + $original
    if ([IO.File]::ReadAllText($config) -cne $expected) { throw 'Non-bitrate config bytes changed.' }
    $configHash = (Get-FileHash -LiteralPath $config).Hash
    Assert-Config @('set-config','max_bitrate','499') 0 'invalid_value'
    Assert-Config @('set-config','port','58124') 0 'invalid_arguments'
    Assert-Hash $config $configHash
    # Allow the command to read the file, but deny the delete-share needed by ReplaceFileW.
    $lock = [IO.File]::Open($config, 'Open', 'Read', 'ReadWrite')
    try { Assert-Config @('set-config','max_bitrate','3600') 0 'config_write_failed' }
    finally { $lock.Dispose() }
    Assert-Hash $config $configHash
    Assert-Hash $state $stateHash
    # A protected config must not authorize a binary that regular users can write.
    $protectedExeAcl = Get-Acl -LiteralPath $exe
    $unsafeExeAcl = Get-Acl -LiteralPath $exe
    $usersSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
    $unsafeExeAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($usersSid, [Security.AccessControl.FileSystemRights]::WriteData, [Security.AccessControl.AccessControlType]::Allow))
    Set-Acl -LiteralPath $exe -AclObject $unsafeExeAcl
    try { Assert-Config @('get-config','max_bitrate') 0 'config_unavailable' }
    finally { Set-Acl -LiteralPath $exe -AclObject $protectedExeAcl }
    Assert-Config @('get-config','max_bitrate') 3500 ''
    Assert-Hash $config $configHash
    Assert-Hash $state $stateHash
    if (@(Get-ChildItem -LiteralPath $configDir -Filter '*.rustdesk-*.tmp').Count) { throw 'Staged config file was not cleaned up.' }
    Write-Host 'PASS port setting and synthetic credential/pairing state unchanged'
    Write-Host 'SKIP non-admin token runtime test (this harness is elevated and does not create accounts or request credentials).'

} finally {
    if ($fixture -notmatch '^[A-Za-z]:\\sunshine-managed-test-[a-f0-9]{32}$') { throw 'Refusing to delete unexpected fixture path.' }
    Remove-Item -LiteralPath $fixture -Recurse -Force
}
