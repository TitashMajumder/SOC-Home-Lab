$threshold = 5
$windowSeconds = 60

$startTime = Get-Date -Year 2026 -Month 12 -Day 11 `
    -Hour 1 -Minute 11 -Second 32

$events = Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4625
    StartTime = $startTime
} | ForEach-Object {

    $xml = [xml]$_.ToXml()
    $data = @{}

    foreach ($field in $xml.Event.EventData.Data) {
        $data[$field.Name] = $field.'#text'
    }

    [PSCustomObject]@{
        Time = $_.TimeCreated
        Account = $data['TargetUserName']
        SourceIP = $data['IpAddress']
        HostName = $_.MachineName
    }
} | Where-Object {
    $_.Account -eq 'SOC_Test'
}

$groups = $events | Group-Object Account, SourceIP, HostName

foreach ($group in $groups) {

    $sorted = @($group.Group | Sort-Object Time)

    foreach ($event in $sorted) {

        $windowEnd = $event.Time.AddSeconds($windowSeconds)

        $matches = @($sorted | Where-Object {
            $_.Time -ge $event.Time -and
            $_.Time -le $windowEnd
        })

        if ($matches.Count -ge $threshold) {

            Write-Host "`n[SECURITY ALERT]" -ForegroundColor Red
            Write-Host "Rule: SOC-AUTH-001"
            Write-Host "Type: Multiple Failed Logins"
            Write-Host "Account: $($event.Account)"
            Write-Host "Source IP: $($event.SourceIP)"
            Write-Host "Host: $($event.HostName)"
            Write-Host "Failed Attempts: $($matches.Count)"
            Write-Host "First Attempt: $($matches[0].Time)"
            Write-Host "Last Attempt: $($matches[-1].Time)"
            Write-Host "Detection Window: $windowSeconds seconds"
            Write-Host "Severity: Medium"
            Write-Host "MITRE ATT&CK: T1110"

            break
        }
    }
}
