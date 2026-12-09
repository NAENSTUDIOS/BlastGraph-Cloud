
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[a-zA-Z][a-zA-Z0-9-]{0,127}$')]
    [string]$StackName,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^\d{12}$')]
    [string]$ExpectedAccountId,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$Profile,

    [ValidatePattern('^[a-z0-9-]+$')]
    [string]$Region = "ap-south-1",

    [ValidateSet("dev", "prod")]
    [string]$Environment = "dev",

    [string]$NotificationEmail = "",

    [ValidateSet("PAY_PER_REQUEST", "PROVISIONED")]
    [string]$DynamoDBBillingMode = "PAY_PER_REQUEST",

    [ValidateRange(1, 10000)]
    [int]$MonthlyQuotaLimit = 100
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$TemplateFile = Join-Path $RepoRoot "infrastructure\template.yaml"

foreach ($command in @("aws", "sam")) {
    if (-not (Get-Command $command -ErrorAction SilentlyContinue)) {
        throw "Required command '$command' was not found."
    }
}

Write-Output "=================================================="
Write-Output "BlastGraph Cloud - Controlled Change Set Creation"
Write-Output "Stack:             $StackName"
Write-Output "Region:            $Region"
Write-Output "Environment:       $Environment"
Write-Output "Expected Account:  $ExpectedAccountId"
Write-Output "AWS Profile:       $Profile"
Write-Output "Billing Mode:      $DynamoDBBillingMode"
Write-Output "Monthly Quota:     $MonthlyQuotaLimit"
Write-Output "=================================================="

Write-Warning "This script does not execute a CloudFormation change set."
Write-Warning "Creating a change set can upload deployment artifacts and use AWS resources."
Write-Warning "AWS Budgets and concurrency limits are not hard spending caps."

$identityJson = & aws sts get-caller-identity `
    --profile $Profile `
    --region $Region `
    --output json

if ($LASTEXITCODE -ne 0) {
    throw "Unable to verify AWS identity. Deployment preparation stopped."
}

try {
    $identity = $identityJson | ConvertFrom-Json
}
catch {
    throw "AWS identity response was invalid. Deployment preparation stopped."
}

if ($identity.Account -ne $ExpectedAccountId) {
    throw "AWS account mismatch. Expected $ExpectedAccountId but received $($identity.Account)."
}

if (-not $identity.Arn) {
    throw "AWS identity ARN is missing. Deployment preparation stopped."
}

Write-Output "Verified AWS identity: $($identity.Arn)"
Write-Output "Verified AWS account:  $($identity.Account)"

$confirm = Read-Host "Type CREATE-CHANGESET to build and create a review-only change set"
if ($confirm -cne "CREATE-CHANGESET") {
    Write-Output "Change set creation cancelled."
    return
}

Push-Location $RepoRoot

try {
    Write-Output "`nBuilding SAM application locally..."

    & sam build --template-file $TemplateFile

    if ($LASTEXITCODE -ne 0) {
        throw "SAM build failed. No change set was requested."
    }

    $parameterOverrides = @(
        "Environment=$Environment"
        "DynamoDBBillingMode=$DynamoDBBillingMode"
        "MonthlyQuotaLimit=$MonthlyQuotaLimit"
        "NotificationEmail=$NotificationEmail"
    )

    $samArgs = @(
        "deploy"
        "--stack-name", $StackName
        "--region", $Region
        "--profile", $Profile
        "--capabilities", "CAPABILITY_NAMED_IAM"
        "--resolve-s3"
        "--no-execute-changeset"
        "--parameter-overrides"
    ) + $parameterOverrides

    Write-Output "`nRequesting a review-only CloudFormation change set..."

    & sam @samArgs

    $samExitCode = $LASTEXITCODE

    if ($samExitCode -ne 0) {
        throw "SAM change set creation failed with exit code $samExitCode."
    }

    Write-Output ""
    Write-Output "Change set creation command completed."
    Write-Output "The change set has NOT been executed by this script."
    Write-Output "Review the CloudFormation change set before any separate execution."
}
finally {
    Pop-Location
}
