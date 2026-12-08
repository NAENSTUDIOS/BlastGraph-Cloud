param(
    [Parameter(Mandatory = $true)]
    [string]$StackName,
    [string]$Region = "ap-south-1",
    [string]$Environment = "dev",
    [string]$NotificationEmail = "",
    [ValidateSet("PAY_PER_REQUEST", "PROVISIONED")]
    [string]$DynamoDBBillingMode = "PAY_PER_REQUEST",
    [int]$MonthlyQuotaLimit = 100,
    [string]$Profile = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$TemplateFile = Join-Path $RepoRoot "infrastructure\template.yaml"

if (-not (Get-Command sam -ErrorAction SilentlyContinue)) {
    throw "AWS SAM CLI ('sam') is required for deployment."
}

Write-Output "=============================================================="
Write-Output "BlastGraph Cloud Controlled Deployment Gate"
Write-Output "Region:                 $Region"
Write-Output "Stack Name:             $StackName"
Write-Output "Environment:            $Environment"
Write-Output "DynamoDB Billing Mode:  $DynamoDBBillingMode"
Write-Output "Monthly Quota Limit:    $MonthlyQuotaLimit"
Write-Output "Resources Created:      Private S3 Bucket, DynamoDB Table (7d TTL),"
Write-Output "                        UploadAuthorizerFunction (arm64, 5-min S3 POST),"
Write-Output "                        AnalyzerFunction (arm64, concurrency=2, pinned core),"
Write-Output "                        SNS Topic, 2 CloudWatch LogGroups (7d) & 2 Alarms,"
Write-Output "                        AWS Budgets ($5/month alert at 50/80/100%)."
Write-Output ""
Write-Output "COST CAVEAT:"
Write-Output "  - Verify your AWS account plan/credits & 18% GST in AWS Billing first."
Write-Output "  - Existing accounts do NOT qualify for new-account $200 credits."
Write-Output "  - Monthly quota, concurrency=2, and the $5 budget alert are NOT hard spend caps."
Write-Output "=============================================================="

$confirm = Read-Host "Type DEPLOY to confirm billing scope and deploy stack '$StackName'"
if ($confirm -ne "DEPLOY") {
    Write-Output "Deployment cancelled by operator."
    exit 1
}

Push-Location $RepoRoot
try {
    sam build --template-file $TemplateFile
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $overrides = "Environment=$Environment DynamoDBBillingMode=$DynamoDBBillingMode RetentionDays=7 MonthlyQuotaLimit=$MonthlyQuotaLimit PresignedPostTTLSeconds=300 LambdaReservedConcurrency=2 NotificationEmail=$NotificationEmail"
    $deployArgs = @(
        "deploy",
        "--stack-name", $StackName,
        "--region", $Region,
        "--capabilities", "CAPABILITY_NAMED_IAM",
        "--resolve-s3",
        "--no-confirm-changeset",
        "--parameter-overrides", $overrides
    )
    if ($Profile) {
        $deployArgs += @("--profile", $Profile)
    }
    sam @deployArgs
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
