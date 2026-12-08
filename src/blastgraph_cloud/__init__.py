"""NAENSTUDIOS BlastGraph Cloud — Serverless Terraform plan analysis service.

Strictly delegates all static security evaluation to pinned blastgraph-core.
AWS SDK usage is restricted solely to S3 (uploads/reports), DynamoDB, SNS, and CloudWatch.
"""

__version__ = "1.0.0"
