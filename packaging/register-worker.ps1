[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Profile,
    [string]$TaskName = 'A.S.E. local monitor',
    [switch]$DefinitionOnly
)
$ErrorActionPreference = 'Stop'
$exePath = (Get-Item -LiteralPath $Executable -ErrorAction Stop).FullName
$profilePath = (Get-Item -LiteralPath $Profile -ErrorAction Stop).FullName
$account = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$action = New-ScheduledTaskAction -Execute $exePath -Argument ('--config "{0}" start' -f $profilePath)
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $account
$principal = New-ScheduledTaskPrincipal -UserId $account -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
$task = New-ScheduledTask -Action $action -Trigger $trigger -Principal $principal -Settings $settings
if ($DefinitionOnly) {
    $task
} elseif ($PSCmdlet.ShouldProcess($TaskName, 'Register logon task for current user')) {
    Register-ScheduledTask -TaskName $TaskName -InputObject $task
}
