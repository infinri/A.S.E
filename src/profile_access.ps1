$ErrorActionPreference = 'Stop'
$section = [System.Security.AccessControl.AccessControlSections]::Access

function Get-Dacl($security) {
    $raw = [System.Security.AccessControl.RawSecurityDescriptor]::new($security.GetSecurityDescriptorBinaryForm(), 0)
    $present = $raw.ControlFlags -band [System.Security.AccessControl.ControlFlags]::DiscretionaryAclPresent
    $encoded = 'null'
    if ($null -ne $raw.DiscretionaryAcl) {
        $bytes = [byte[]]::new($raw.DiscretionaryAcl.BinaryLength)
        $raw.DiscretionaryAcl.GetBinaryForm($bytes, 0)
        $encoded = [Convert]::ToBase64String($bytes)
    }
    return ('{0}:{1}:{2}' -f $present, $security.AreAccessRulesProtected, $encoded)
}

try {
    $source = [IO.File]::GetAccessControl($env:ASE_PROFILE_SOURCE, $section)
    $stage = [IO.File]::GetAccessControl($env:ASE_PROFILE_STAGE, $section)
    $expected = Get-Dacl $source
    if ((Get-Dacl $stage) -ceq $expected) { exit 0 }

    $stage.SetSecurityDescriptorBinaryForm($source.GetSecurityDescriptorBinaryForm(), $section)
    [IO.File]::SetAccessControl($env:ASE_PROFILE_STAGE, $stage)
    $stage = [IO.File]::GetAccessControl($env:ASE_PROFILE_STAGE, $section)
    if ((Get-Dacl $stage) -cne $expected) {
        [Console]::Error.WriteLine('ordered access rules or inheritance protection differ after copying')
        exit 1
    }
} catch {
    [Console]::Error.WriteLine('access descriptor operation failed with HRESULT ' + $_.Exception.GetBaseException().HResult)
    exit 1
}
