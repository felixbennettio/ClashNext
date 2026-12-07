param([Parameter(Mandatory)][string]$Tools)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'This integration test requires a disposable GitHub-hosted Windows VM.'
}
$id = [guid]::NewGuid().ToString('N')
$account = "CnCi_$($id.Substring(0,10))"
$stage = Join-Path $env:ProgramData "ClashNext-CI-$id"
$password = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'Aa!9') -AsPlainText -Force
$user = New-LocalUser -Name $account -Password $password -AccountNeverExpires
try {
    New-Item -Type Directory $stage | Out-Null
    Copy-Item "$Tools/*" $stage -Recurse
    & icacls.exe $stage /grant "*$($user.SID):(OI)(CI)RX" | Out-Null
    if ($LASTEXITCODE) { throw 'Could not grant the test account read access.' }
    $credential = [pscredential]::new("$env:COMPUTERNAME\$account", $password)
    $proc = Start-Process "$stage/Verify.exe" -ArgumentList '--disposable-user',$account -WorkingDirectory $stage -Credential $credential -LoadUserProfile -PassThru
    if (!$proc.WaitForExit(60000)) { $proc.Kill(); throw 'Isolated WinINet test timed out.' }
    if ($proc.ExitCode -ne 0) { throw 'Isolated WinINet test failed.' }
} finally {
    Remove-LocalUser -SID $user.SID
    if (Test-Path $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
}
