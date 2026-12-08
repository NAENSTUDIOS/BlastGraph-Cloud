# Deployment Guide (`ap-south-1`)

## Prerequisites

1. Verify AWS account plan (Paid existing account assumed — no Free Tier/credits assumed), billing alerts, and India 18% GST settings in AWS Billing & Cost Management.
2. Configure short-lived AWS credentials via AWS IAM Identity Center (`aws sso login --profile <name>`). Never use long-lived root/IAM access keys.
3. Install AWS SAM CLI (`sam --version`) and run `.\scripts\validate.ps1` locally first.

## Controlled Deployment Steps

```powershell
# 1. Validate everything locally first (mocked tests + template security)
.\scripts\validate.ps1

# 2. Deploy interactively ONLY after explicit review of resources, IAM diff, Region & costs
.\scripts\deploy.ps1 -StackName blastgraph-cloud-dev -Region ap-south-1 -Environment dev -DynamoDBBillingMode PAY_PER_REQUEST -MonthlyQuotaLimit 100 -NotificationEmail "you@example.com" -Profile "<sso-profile>"
```

After deployment, confirm the SNS subscription email and AWS Budget notification email. Tear down promptly after testing using `.\scripts\teardown.ps1`.
