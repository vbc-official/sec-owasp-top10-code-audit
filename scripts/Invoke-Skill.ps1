<#
.SYNOPSIS
PowerShell runner for standalone skill repository sec-owasp-top10-code-audit.
#>
[CmdletBinding()]
param(
    [ValidateSet('Info', 'Checklist', 'Template', 'Validate', 'InstallLocal')]
    [string]$Mode = 'Info',
    [string]$Path = '',
    [string]$TargetDir = '.agents/skills/sec-owasp-top10-code-audit'
)

$ErrorActionPreference = 'Stop'
$SkillId = '152'
$SkillSlug = 'sec-owasp-top10-code-audit'
$RepoUrl = 'https://github.com/vbc-official/sec-owasp-top10-code-audit.git'

$RequiredInputs = @(
    @{ Field = 'Repository Access & Stack'; Detail = 'Language, framework, package manifests, and entry-point routing files.' },
    @{ Field = 'Audit Scope'; Detail = 'Target modules, API endpoints, or recent commit range to inspect.' },
    @{ Field = 'Auth & Role Matrix'; Detail = 'Expected permissions per user role and tenant isolation model.' },
    @{ Field = 'SAST / Scanner Output'; Detail = 'Optional Semgrep, CodeQL, or Bandit findings to triage alongside manual review.' }
)
$Checklist = @(
    'Prioritized Vulnerability Report mapped to OWASP Top 10 (2021) categories with file/line references.',
    'Remediation code diffs for all Critical and High findings.',
    'Regression test cases covering each fixed vulnerability class.',
    'Clean re-scan output from SAST tooling confirming zero remaining Critical/High issues.'
)

switch ($Mode) {
    'Info' {
        [PSCustomObject]@{
            Id = $SkillId
            Slug = $SkillSlug
            Title = 'Practical OWASP Top 10 Application Security Code Audit'
            Category = 'Cybersecurity & AppSec'
            RequiredInputs = $RequiredInputs.Count
            ChecklistItems = $Checklist.Count
            CloneCommand = "git clone $RepoUrl $TargetDir"
        } | Format-List
    }
    'Checklist' {
        for ($i = 0; $i -lt $Checklist.Count; $i++) {
            Write-Output ("{0}. [ ] {1}" -f ($i + 1), $Checklist[$i])
        }
    }
    'Template' {
        $outPath = if ($Path) { $Path } else { "$SkillSlug-input.json" }
        $tpl = [ordered]@{}
        foreach ($item in $RequiredInputs) { $tpl[$item.Field] = '' }
        $tpl | ConvertTo-Json -Depth 4 | Set-Content -Path $outPath -Encoding UTF8
        Write-Output "Created template at $outPath"
    }
    'Validate' {
        if (-not $Path -or -not (Test-Path $Path)) { throw "Provide an existing JSON file via -Path." }
        $payload = Get-Content -Path $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $missing = @()
        $present = @()
        foreach ($item in $RequiredInputs) {
            $f = $item.Field
            $val = $payload.$f
            if ($null -eq $val -or [string]::IsNullOrWhiteSpace([string]$val)) { $missing += $f } else { $present += $f }
        }
        [PSCustomObject]@{ Skill = $SkillSlug; Ready = ($missing.Count -eq 0); Present = $present; Missing = $missing } | ConvertTo-Json -Depth 4
        if ($missing.Count -gt 0) { exit 2 }
    }
    'InstallLocal' {
        git clone $RepoUrl $TargetDir
    }
}
