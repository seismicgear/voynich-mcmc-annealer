$ErrorActionPreference = 'Stop'

function Assert-KIMachinePath([string] $Path, [bool] $ProtectedLeaf = $true) {
    $full = [System.IO.Path]::GetFullPath($Path)
    $administrators = 'S-1-5-32-544'
    $system = 'S-1-5-18'
    $trustedInstaller = $null
    try {
        $account = [System.Security.Principal.NTAccount]::new('NT SERVICE', 'TrustedInstaller')
        $trustedInstaller = $account.Translate([System.Security.Principal.SecurityIdentifier]).Value
    } catch { }
    $current = Get-Item -LiteralPath $full -Force
    $leaf = $true
    while ($null -ne $current) {
        if (($current.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'The installed custody path contains a reparse point.'
        }
        $security = Get-Acl -LiteralPath $current.FullName
        $descriptor = [System.Security.AccessControl.RawSecurityDescriptor]::new($security.GetSecurityDescriptorBinaryForm(), 0)
        $allowed = @($administrators, $system)
        if (-not ($leaf -and $ProtectedLeaf) -and $trustedInstaller) { $allowed += $trustedInstaller }
        if ($descriptor.Owner.Value -notin $allowed -or $null -eq $descriptor.DiscretionaryAcl) {
            throw 'The installed custody path lacks machine-controlled ownership and access rules.'
        }
        # Ancestors may permit creating a different child. They may never let an
        # ordinary caller replace this existing protected subtree or its ACL.
        $mutationMask = 0x500D0040
        if ($leaf -and $ProtectedLeaf) { $mutationMask = $mutationMask -bor 0x116 }
        foreach ($ace in $descriptor.DiscretionaryAcl) {
            if (($ace.AceFlags -band [System.Security.AccessControl.AceFlags]::InheritOnly) -ne 0) { continue }
            if ($ace.AceType -eq [System.Security.AccessControl.AceType]::AccessDenied) { continue }
            if ($ace.AceType -ne [System.Security.AccessControl.AceType]::AccessAllowed -or
                $ace -isnot [System.Security.AccessControl.CommonAce]) {
                throw 'The installed custody path has an unsupported effective access rule.'
            }
            if ($ace.SecurityIdentifier.Value -notin $allowed -and ($ace.AccessMask -band $mutationMask) -ne 0) {
                throw 'An ordinary caller can modify the installed custody path.'
            }
        }
        $parent = [System.IO.Directory]::GetParent($current.FullName)
        $current = if ($null -eq $parent) { $null } else { Get-Item -LiteralPath $parent.FullName -Force }
        $leaf = $false
    }
}

function Get-KICustodianPath {
    $common = [System.Environment]::GetFolderPath([System.Environment+SpecialFolder]::CommonApplicationData)
    if ([string]::IsNullOrWhiteSpace($common)) { throw 'Machine custody installation is unavailable.' }
    $bin = Join-Path $common 'KI\Voynich\bin'
    $tool = Join-Path $bin 'voynich-custodian.exe'
    Assert-KIMachinePath $bin $true
    Assert-KIMachinePath $tool $true
    if ((Get-Item -LiteralPath $tool -Force).PSIsContainer) { throw 'The installed custodian is not an executable file.' }
    return $tool
}

$tool = Get-KICustodianPath
[ordered]@{ executable = $tool } | ConvertTo-Json -Compress
