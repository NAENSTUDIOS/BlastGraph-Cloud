"""AWS Lambda handlers for BlastGraph Cloud."""

from blastgraph_cloud.handlers.analyze_upload import lambda_handler, process_s3_record
from blastgraph_cloud.handlers.authorize_upload import (
    authorize_upload_request,
)
from blastgraph_cloud.handlers.authorize_upload import (
    lambda_handler as authorize_lambda_handler,
)

__all__ = [
    "authorize_lambda_handler",
    "authorize_upload_request",
    "lambda_handler",
    "process_s3_record",
]
