# Windows PowerShell 5.1 helper for the attended WSL controller.
# Open is binary. Pipe directly to the intended consumer, never a terminal or log.
param(
    [Parameter(Mandatory=$true)][ValidateSet('Create','Open')][string]$Mode,
    [Parameter(Mandatory=$true)][string]$Path
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$stream = $rng = $sha = $plain = $recovered = $null
$code = 1
try {
    if ($Mode -eq 'Open' -and -not [Console]::IsOutputRedirected) { throw 'Pipe required' }
    Add-Type -AssemblyName System.Security
    $root = [Environment]::GetFolderPath('LocalApplicationData') + '\'
    $full = [IO.Path]::GetFullPath($Path)
    if ($Path -cne $full -or $full -notmatch '^[A-Za-z]:\\' -or
        -not $full.StartsWith($root, [StringComparison]::OrdinalIgnoreCase) -or
        $full.Substring(2).Contains(':') -or $full -match '[. ](\\|$)') { throw 'Invalid location' }
    for ($dir = [IO.DirectoryInfo]::new([IO.Path]::GetDirectoryName($full)); $null -ne $dir; $dir = $dir.Parent) {
        if (-not $dir.Exists -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe directory' }
    }

    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $sha = [Security.Cryptography.SHA256]::Create()
    $scope = [Security.Cryptography.DataProtectionScope]::CurrentUser
    $context = [Text.Encoding]::UTF8.GetBytes('Insight BIG-IP Studio RC88 device backup key v1')
    if ($Mode -eq 'Create') {
        $plain = [byte[]]::new(32)
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
        $rng.GetBytes($plain)
        $wrapped = [Security.Cryptography.ProtectedData]::Protect($plain, $context, $scope)

        # Create atomically with a private ACL. Never truncate an existing backup key.
        $security = [Security.AccessControl.FileSecurity]::new()
        $security.SetOwner($sid)
        $security.SetAccessRuleProtection($true, $false)
        $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'Allow'))
        $stream = [IO.FileStream]::new($full, [IO.FileMode]::CreateNew,
            [Security.AccessControl.FileSystemRights]::FullControl, [IO.FileShare]::None,
            4096, [IO.FileOptions]::None, $security)
        $stream.Write($wrapped, 0, $wrapped.Length)
        # DPAPI may ignore trailing bytes. Check the full file for damage.
        # Authentication of the key itself remains with CurrentUser DPAPI.
        $stream.Write($sha.ComputeHash($wrapped), 0, 32)
        $stream.Flush($true)
        $stream.Position = 0
    } else {
        if ([IO.File]::GetAttributes($full) -band [IO.FileAttributes]::ReparsePoint) { throw 'Unsafe file' }
        $stream = [IO.File]::Open($full, 'Open', 'Read', 'None')
    }
    $acl = $stream.GetAccessControl()
    $sidType = [Security.Principal.SecurityIdentifier]
    $rules = $acl.GetAccessRules($true, $true, $sidType)
    if (-not $acl.AreAccessRulesProtected -or $acl.GetOwner($sidType).Value -ne $sid.Value -or
        $rules.Count -ne 1 -or $rules[0].IdentityReference.Value -ne $sid.Value -or
        $rules[0].AccessControlType -ne 'Allow' -or $rules[0].FileSystemRights -ne 'FullControl') { throw 'Unsafe ACL' }
    if ($stream.Length -lt 64 -or $stream.Length -gt 4096) { throw 'Invalid length' }
    $stored = [byte[]]::new($stream.Length - 32)
    if ($stream.Read($stored, 0, $stored.Length) -ne $stored.Length) { throw 'Short read' }
    $checksum = [byte[]]::new(32)
    if ($stream.Read($checksum, 0, 32) -ne 32 -or $stream.ReadByte() -ne -1 -or
        -not [Linq.Enumerable]::SequenceEqual($checksum, $sha.ComputeHash($stored))) { throw 'Invalid wrapped data' }
    $recovered = [Security.Cryptography.ProtectedData]::Unprotect($stored, $context, $scope)
    if ($recovered.Length -ne 32) { throw 'Invalid key' }
    if ($Mode -eq 'Create') {
        for ($i=0; $i -lt 32; $i++) {
            if ($plain[$i] -ne $recovered[$i]) { throw 'Readback mismatch' }
        }
        [Console]::WriteLine('CREATED')
    } else {
        $output = [Console]::OpenStandardOutput()
        $output.Write($recovered, 0, 32)
        $output.Flush()
    }
    $code = 0
} catch {
    [Console]::Error.WriteLine('Backup key unavailable. Check the private path, Windows account and output pipe.')
} finally {
    if ($null -ne $plain) { [Array]::Clear($plain, 0, $plain.Length) }
    if ($null -ne $recovered) { [Array]::Clear($recovered, 0, $recovered.Length) }
    if ($null -ne $sha) { $sha.Dispose() }
    if ($null -ne $rng) { $rng.Dispose() }
    if ($null -ne $stream) { $stream.Dispose() }
}
exit $code
