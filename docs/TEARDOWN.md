# Teardown Guide

Retire all AWS resources promptly after testing so no lingering storage or provisioned capacity remains:

```powershell
.\scripts\teardown.ps1 -StackName blastgraph-cloud-dev -Region ap-south-1 -Profile "<sso-profile>"
```

`teardown.ps1` requires typing `TEARDOWN-<StackName>`, removes **all object versions and delete markers** from ONLY the exact stack bucket, deletes the CloudFormation stack, waits for `stack-delete-complete`, and reminds you to inspect AWS Billing & Cost Management to confirm zero lingering charges.
