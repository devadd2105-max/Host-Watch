# Save the events between two moments as JSON lines, in the shape Host-Watch reads.
param([datetime]$From, [datetime]$To, [string]$Out)
$want = @(
  @{ LogName = 'Microsoft-Windows-Sysmon/Operational' },
  @{ LogName = 'Security'; Id = 1102, 4697, 4698, 4719, 4720, 4732 },
  @{ LogName = 'System'; Id = 104, 7045 },
  @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104 }
)
$lines = foreach ($filter in $want) {
  $filter.StartTime = $From
  $filter.EndTime = $To
  Get-WinEvent -FilterHashtable $filter -ErrorAction SilentlyContinue | ForEach-Object {
    $xml = [xml]$_.ToXml()
    $row = [ordered]@{ EventID = $_.Id; Channel = $_.LogName; Hostname = $_.MachineName
                       '@timestamp' = $_.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ') }
    foreach ($d in $xml.Event.EventData.Data) { if ($d.Name) { $row[$d.Name] = $d.'#text' } }
    if ($_.Id -in 104, 1102, 4719, 4720, 4732) { $row['Message'] = $_.Message }
    $row | ConvertTo-Json -Compress
  }
}
$lines | Set-Content -Encoding utf8 $Out
Write-Host "$(@($lines).Count) events saved"
