"""SNS alert notifier publishing strictly redacted HIGH/CRITICAL summaries."""

from __future__ import annotations

import json
from typing import Any

from blastgraph_cloud.security.redaction import build_sns_alert_payload


class SnsAlertNotifier:
    """Publish strictly redacted finding alert payloads to the configured SNS topic."""

    def __init__(self, sns_client: Any, topic_arn: str) -> None:
        self._sns = sns_client
        self._topic_arn = topic_arn

    def publish_if_confirmed_high(
        self,
        upload_id: str,
        timestamp_iso: str,
        report: dict[str, Any],
        summary: dict[str, Any],
    ) -> bool:
        """Publish alert ONLY when confirmed HIGH/CRITICAL findings exist."""
        confirmed_count = int(summary.get("confirmed_high_critical_count", 0))
        if confirmed_count <= 0:
            return False

        payload = build_sns_alert_payload(
            upload_id=upload_id,
            timestamp_iso=timestamp_iso,
            report=report,
            summary=summary,
        )
        self._sns.publish(
            TopicArn=self._topic_arn,
            Subject=f"BlastGraph Alert: {confirmed_count} Confirmed HIGH/CRITICAL Finding(s)",
            Message=json.dumps(payload, sort_keys=True, indent=2),
        )
        return True
