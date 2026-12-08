"""S3 report writer storing deterministic outputs strictly under reports/<upload_id>/."""

from __future__ import annotations

from typing import Any

from blastgraph.evidence.reporter import canonical_json_bytes


class S3ReportStore:
    """Persist report.json, manifest.json, and report-summary.json under reports/."""

    def __init__(self, s3_client: Any) -> None:
        self._s3 = s3_client

    def write_bundle(
        self,
        bucket: str,
        upload_id: str,
        bundle: dict[str, Any],
    ) -> str:
        """Write deterministic report artifacts under reports/<upload_id>/ and return prefix."""
        prefix = f"reports/{upload_id}"
        artifacts = {
            f"{prefix}/report.json": canonical_json_bytes(bundle["report"]),
            f"{prefix}/manifest.json": canonical_json_bytes(bundle["manifest"]),
            f"{prefix}/report-summary.json": canonical_json_bytes(bundle["summary"]),
        }
        for key, body_bytes in artifacts.items():
            self._s3.put_object(
                Bucket=bucket,
                Key=key,
                Body=body_bytes,
                ContentType="application/json",
                ServerSideEncryption="AES256",
            )
        return prefix
