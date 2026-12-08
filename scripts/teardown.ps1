param(
    [Parameter(Mandatory = $true)]
    [string]$StackName,
    [string]$Region = "ap-south-1",
    [string]$Profile = ""
)

$ErrorActionPreference = "Stop"

if (-not (Get-Command aws -ErrorAction SilentlyContinue)) {
    throw "AWS CLI ('aws') is required for teardown."
}

$profileArgs = @()
if ($Profile) {
    $profileArgs = @("--profile", $Profile)
}

Write-Output "WARNING: Stop any active blastgraph-cloud uploads before proceeding."
$confirm = Read-Host "Type TEARDOWN-$StackName to empty stack bucket versions and delete stack"
if ($confirm -ne "TEARDOWN-$StackName") {
    Write-Output "Teardown cancelled."
    exit 1
}

$bucketName = aws cloudformation describe-stacks `
    --stack-name $StackName `
    --region $Region `
    @profileArgs `
    --query "Stacks[0].Outputs[?OutputKey=='BucketName'].OutputValue" `
    --output text
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if ($bucketName -and $bucketName -ne "None") {
    Write-Output "Emptying all object versions and delete markers from exact stack bucket: $bucketName"
    $versionsJson = aws s3api list-object-versions --bucket $bucketName --region $Region @profileArgs --output json
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $parsed = $versionsJson | ConvertFrom-Json
    $toDelete = @()
    foreach ($v in ($parsed.Versions | Where-Object { $_ })) {
        $toDelete += @{ Key = $v.Key; VersionId = $v.VersionId }
    }
    foreach ($m in ($parsed.DeleteMarkers | Where-Object { $_ })) {
        $toDelete += @{ Key = $m.Key; VersionId = $m.VersionId }
    }
    if ($toDelete.Count -gt 0) {
        for ($i = 0; $i -lt $toDelete.Count; $i += 500) {
            $batch = $toDelete[$i..([Math]::Min($i + 499, $toDelete.Count - 1))]
            $payload = @{ Objects = $batch; Quiet = $true } | ConvertTo-Json -Depth 4 -Compress
            $tmpFile = New-TemporaryFile
            Set-Content -Path $tmpFile -Value $payload -Encoding UTF8
            try {
                aws s3api delete-objects --bucket $bucketName --region $Region @profileArgs --delete "file://$tmpFile" | Out-Null
                if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            } finally {
                Remove-Item -Force $tmpFile -ErrorAction SilentlyContinue
            }
        }
    }
}

Write-Output "Deleting CloudFormation stack '$StackName' in $Region..."
aws cloudformation delete-stack --stack-name $StackName --region $Region @profileArgs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

aws cloudformation wait stack-delete-complete --stack-name $StackName --region $Region @profileArgs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Output "Teardown complete. Check AWS Billing & Cost Management console to confirm zero lingering resources or charges."
