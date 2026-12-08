param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Profile
)
$ErrorActionPreference = 'Stop'
$name = "A.S.E. qualification $([guid]::NewGuid())"
$register = Join-Path (Split-Path -Parent $Executable) 'register-worker.ps1'

function Wait-TaskState([string]$Expected) {
    $deadline = (Get-Date).AddSeconds(45)
    do {
        if ((Get-ScheduledTask -TaskName $name).State -eq $Expected) { return }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
    throw "$name did not enter $Expected"
}

& $register -Executable $Executable -Profile $Profile -TaskName $name
try {
    Start-ScheduledTask -TaskName $name
    Wait-TaskState 'Running'
    Stop-ScheduledTask -TaskName $name
    Wait-TaskState 'Ready'
    Start-ScheduledTask -TaskName $name
    Wait-TaskState 'Running'
    Stop-ScheduledTask -TaskName $name
    Wait-TaskState 'Ready'
} finally {
    Unregister-ScheduledTask -TaskName $name -Confirm:$false
}
