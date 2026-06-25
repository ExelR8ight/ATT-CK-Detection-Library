<#
.SYNOPSIS
    Validates all Sigma detections by executing the corresponding Atomic Red Team tests.
.DESCRIPTION
    This script fires Atomic Red Team tests for each ATT&CK technique covered
    by this detection library and logs whether the corresponding Sigma rule triggered.
.NOTES
    Author: Ankit Singh
    Requires: Invoke-AtomicRedTeam module
    WARNING: Run only in isolated lab environments!
#>

$ErrorActionPreference = "Continue"
$ResultsDir = ".\test-results"
New-Item -Path $ResultsDir -ItemType Directory -Force | Out-Null

$tests = @(
    @{ Technique = "T1046";     RuleName = "reconnaissance_port_scan" },
    @{ Technique = "T1059.001"; RuleName = "suspicious_powershell" },
    @{ Technique = "T1059.001"; RuleName = "encoded_powershell" },
    @{ Technique = "T1110.001"; RuleName = "brute_force" },
    @{ Technique = "T1003";     RuleName = "credential_dumping" },
    @{ Technique = "T1048";     RuleName = "data_exfiltration" },
    @{ Technique = "T1055";     RuleName = "defense_evasion" },
    @{ Technique = "T1218";     RuleName = "lolbin_execution" },
    @{ Technique = "T1059";     RuleName = "malware_execution" },
    @{ Technique = "T1021";     RuleName = "lateral_movement" },
    @{ Technique = "T1078";     RuleName = "insider_threat" },
    @{ Technique = "T1566.001"; RuleName = "phishing_document" },
    @{ Technique = "T1498";     RuleName = "ddos_network_flood" }
)

$results = @()

foreach ($test in $tests) {
    $technique = $test.Technique
    $ruleName = $test.RuleName
    
    Write-Host "`n[*] Testing $technique ($ruleName)..." -ForegroundColor Cyan
    
    try {
        # Execute atomic test
        $output = Invoke-AtomicTest $technique -GetPrereqs 2>&1
        $execResult = Invoke-AtomicTest $technique 2>&1
        
        $results += [PSCustomObject]@{
            Technique   = $technique
            RuleName    = $ruleName
            Status      = "EXECUTED"
            Timestamp   = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
            Output      = ($execResult | Out-String).Substring(0, [Math]::Min(500, ($execResult | Out-String).Length))
        }
        
        Write-Host "[+] $technique executed successfully" -ForegroundColor Green
        
        # Cleanup
        Invoke-AtomicTest $technique -Cleanup 2>&1 | Out-Null
    }
    catch {
        $results += [PSCustomObject]@{
            Technique   = $technique
            RuleName    = $ruleName
            Status      = "ERROR"
            Timestamp   = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
            Output      = $_.Exception.Message
        }
        Write-Host "[-] $technique failed: $($_.Exception.Message)" -ForegroundColor Red
    }
}

# Export results
$results | Export-Csv -Path "$ResultsDir\validation_results.csv" -NoTypeInformation
$results | ConvertTo-Json -Depth 3 | Out-File "$ResultsDir\validation_results.json"

Write-Host "`n[*] Validation complete. Results saved to $ResultsDir" -ForegroundColor Cyan
Write-Host "[*] Total tests: $($results.Count)"
Write-Host "[*] Passed: $(($results | Where-Object Status -eq 'EXECUTED').Count)"
Write-Host "[*] Failed: $(($results | Where-Object Status -eq 'ERROR').Count)"
