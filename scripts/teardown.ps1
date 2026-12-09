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

Write-Output "=== Verifying AWS Caller Identity ==="
$identityJson = aws sts get-caller-identity --region $Region @profileArgs --output json
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$identity = $identityJson | ConvertFrom-Json
Write-Output ("Target Account: {0} | ARN: {1} | Region: {2}" -f $identity.Account, $identity.Arn, $Region)

Write-Output "WARNING: Stop any active blastgraph-cloud uploads before proceeding."
$confirm = Read-Host "Type TEARDOWN-$StackName to empty stack bucket versions, abort multipart uploads, and delete stack"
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
    Write-Output "Aborting any incomplete multipart uploads in bucket: $bucketName"
    $keyMarker = $null
    $uploadMarker = $null
    do {
        $mpArgs = @("s3api", "list-multipart-uploads", "--bucket", $bucketName, "--region", $Region) + $profileArgs
        if ($keyMarker) { $mpArgs += @("--key-marker", $keyMarker) }
        if ($uploadMarker) { $mpArgs += @("--upload-id-marker", $uploadMarker) }
        $mpArgs += @("--output", "json")
        $mpRaw = & aws @mpArgs
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        $mpParsed = $mpRaw | ConvertFrom-Json
        foreach ($u in ($mpParsed.Uploads | Where-Object { $_ })) {
            Write-Output ("  Aborting multipart upload: {0} ({1})" -f $u.Key, $u.UploadId)
            aws s3api abort-multipart-upload --bucket $bucketName --region $Region @profileArgs --key $u.Key --upload-id $u.UploadId | Out-Null
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
        $keyMarker = $mpParsed.NextKeyMarker
        $uploadMarker = $mpParsed.NextUploadIdMarker
    } while ($mpParsed.IsTruncated -eq $true)

    Write-Output "Emptying all object versions and delete markers (paginated) from stack bucket: $bucketName"
    $verKeyMarker = $null
    $verIdMarker = $null
    do {
        $vArgs = @("s3api", "list-object-versions", "--bucket", $bucketName, "--region", $Region) + $profileArgs
        if ($verKeyMarker) { $vArgs += @("--key-marker", $verKeyMarker) }
        if ($verIdMarker) { $vArgs += @("--version-id-marker", $verIdMarker) }
        $vArgs += @("--output", "json")
        $versionsJson = & aws @vArgs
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
                $payload = @{ Objects = $batch; Quiet = $false } | ConvertTo-Json -Depth 4 -Compress
                $tmpFile = New-TemporaryFile
                Set-Content -Path $tmpFile -Value $payload -Encoding UTF8
                try {
                    $delOut = aws s3api delete-objects --bucket $bucketName --region $Region @profileArgs --delete "file://$tmpFile" --output json
                    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
                    $delParsed = $delOut | ConvertFrom-Json
                    if ($delParsed.Errors -and $delParsed.Errors.Count -gt 0) {
                        $errSummary = ($delParsed.Errors | ForEach-Object { "$($_.Key) ($($_.Code): $($_.Message))" }) -join "; "
                        throw "S3 delete-objects reported errors: $errSummary"
                    }
                } finally {
                    Remove-Item -Force $tmpFile -ErrorAction SilentlyContinue
                }
            }
        }
        $verKeyMarker = $parsed.NextKeyMarker
        $verIdMarker = $parsed.NextVersionIdMarker
    } while ($parsed.IsTruncated -eq $true)

    Write-Output "Verifying bucket '$bucketName' contains 0 remaining versions, delete markers, and multipart uploads..."
    $remainVer = (aws s3api list-object-versions --bucket $bucketName --region $Region @profileArgs --max-items 1 --output json) | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $remainMp = (aws s3api list-multipart-uploads --bucket $bucketName --region $Region @profileArgs --max-items 1 --output json) | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    if (($remainVer.Versions.Count -gt 0) -or ($remainVer.DeleteMarkers.Count -gt 0) -or ($remainMp.Uploads.Count -gt 0)) {
        throw "Bucket '$bucketName' is NOT empty after teardown cleanup; aborting delete-stack."
    }
}

Write-Output "Deleting CloudFormation stack '$StackName' in $Region..."
aws cloudformation delete-stack --stack-name $StackName --region $Region @profileArgs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

aws cloudformation wait stack-delete-complete --stack-name $StackName --region $Region @profileArgs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Output ""
Write-Output "Stack '$StackName' deleted cleanly."
Write-Output "NOTE: Check AWS SAM managed artifact bucket ('aws-sam-cli-managed-default-samclisourcebucket-*') separately if you no longer use AWS SAM in this account/region, as SAM creates that shared bucket outside the application stack."
Write-Output "Check AWS Billing & Cost Management console to confirm zero lingering resources or charges."
