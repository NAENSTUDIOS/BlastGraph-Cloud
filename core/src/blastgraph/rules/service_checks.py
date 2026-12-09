"""Service-specific deterministic configuration security checks (Phase 2)."""

from __future__ import annotations

from blastgraph.compiler.compiler import CompiledPlan
from blastgraph.models import (
    Classification,
    Confidence,
    Finding,
    Provenance,
    Severity,
    is_unknown_value,
)


def _policy_denies_insecure_transport(doc: dict) -> bool:
    stmts_raw = doc.get("Statement", [])
    stmts = [stmts_raw] if isinstance(stmts_raw, dict) else stmts_raw
    if not isinstance(stmts, list):
        return False
    for stmt in stmts:
        if not isinstance(stmt, dict) or stmt.get("Effect") != "Deny":
            continue
        cond = stmt.get("Condition")
        if not isinstance(cond, dict):
            continue
        bool_cond = cond.get("Bool")
        if isinstance(bool_cond, dict):
            st_val = bool_cond.get("aws:SecureTransport")
            if st_val is False or str(st_val).lower() == "false":
                return True
    return False


def evaluate_service_checks(compiled: CompiledPlan) -> list[Finding]:
    """Evaluate deep service-specific configuration rules across RDS, KMS, EC2, and S3."""
    findings: list[Finding] = []
    idx = 0

    for asset in compiled.assets:
        attrs = asset.attributes
        ptr = asset.provenance.json_pointer

        # 1. RDS Encryption at Rest (BG-RDS-UNENC-001)
        if asset.resource_type in {"aws_db_instance", "aws_rds_cluster"}:
            enc = attrs.get("storage_encrypted")
            if enc is False:
                idx += 1
                findings.append(
                    Finding(
                        finding_id=f"FND-SVC-{idx:03d}",
                        engine="compiler",
                        rule_id="BG-RDS-UNENC-001",
                        title=f"RDS storage encryption disabled on '{asset.address}'",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        classification=Classification.CONFIRMED_IN_MODEL,
                        explanation=f"'{asset.address}' explicitly sets storage_encrypted = false.",
                        recommendation="Enable storage_encrypted = true on the RDS instance/cluster with an encrypted KMS key.",
                        evidence={
                            "resource_type": asset.resource_type,
                            "storage_encrypted": False,
                            "json_pointers": [ptr],
                        },
                        provenance=Provenance(asset.address, ptr),
                        affected_addresses=(asset.address,),
                    )
                )
            elif is_unknown_value(enc):
                idx += 1
                unk_ptr = asset.unknown_field_pointers.get("storage_encrypted", ptr)
                findings.append(
                    Finding(
                        finding_id=f"FND-SVC-{idx:03d}",
                        engine="compiler",
                        rule_id="BG-RDS-UNENC-001",
                        title=f"RDS storage_encrypted is after_unknown on '{asset.address}'",
                        severity=Severity.LOW,
                        confidence=Confidence.LOW,
                        classification=Classification.INDETERMINATE,
                        explanation=f"'{asset.address}' storage_encrypted is unresolved until apply.",
                        recommendation="Set storage_encrypted = true explicitly rather than relying on unknown defaults.",
                        evidence={"json_pointers": [unk_ptr]},
                        provenance=Provenance(asset.address, unk_ptr),
                        affected_addresses=(asset.address,),
                        unknown=True,
                    )
                )

        # 2. KMS Automatic Key Rotation (BG-KMS-ROT-001)
        elif asset.resource_type == "aws_kms_key":
            rot = attrs.get("enable_key_rotation")
            if rot is False:
                idx += 1
                findings.append(
                    Finding(
                        finding_id=f"FND-SVC-{idx:03d}",
                        engine="compiler",
                        rule_id="BG-KMS-ROT-001",
                        title=f"KMS key rotation explicitly disabled on '{asset.address}'",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        classification=Classification.CONFIRMED_IN_MODEL,
                        explanation=f"KMS key '{asset.address}' sets enable_key_rotation = false.",
                        recommendation="Set enable_key_rotation = true on symmetric CMKs unless asymmetric/external key material is used.",
                        evidence={"enable_key_rotation": False, "json_pointers": [ptr]},
                        provenance=Provenance(asset.address, ptr),
                        affected_addresses=(asset.address,),
                    )
                )

        # 3. EC2 / Launch Template IMDSv2 Token Enforcement (BG-EC2-IMDS-001)
        elif asset.resource_type in {"aws_instance", "aws_launch_template"}:
            meta_opts = attrs.get("metadata_options")
            if isinstance(meta_opts, dict):
                # In Terraform AWS plans metadata_options may be list[dict] or dict
                opts = meta_opts
            elif isinstance(meta_opts, list) and meta_opts and isinstance(meta_opts[0], dict):
                opts = meta_opts[0]
            else:
                opts = None

            if opts is not None:
                http_ep = str(opts.get("http_endpoint", "enabled")).lower()
                http_tok = opts.get("http_tokens")
                if (
                    http_ep != "disabled"
                    and isinstance(http_tok, str)
                    and http_tok.lower() == "optional"
                ):
                    idx += 1
                    findings.append(
                        Finding(
                            finding_id=f"FND-SVC-{idx:03d}",
                            engine="compiler",
                            rule_id="BG-EC2-IMDS-001",
                            title=f"IMDSv1 permitted (http_tokens = optional) on '{asset.address}'",
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            classification=Classification.CONFIRMED_IN_MODEL,
                            explanation=(
                                f"Compute resource '{asset.address}' configures metadata_options.http_tokens = 'optional', "
                                "allowing unauthenticated IMDSv1 credential requests from local processes or SSRF."
                            ),
                            recommendation="Set metadata_options.http_tokens = 'required' to enforce IMDSv2 session tokens.",
                            evidence={
                                "http_endpoint": http_ep,
                                "http_tokens": http_tok,
                                "json_pointers": [ptr],
                            },
                            provenance=Provenance(asset.address, ptr),
                            affected_addresses=(asset.address,),
                        )
                    )

    # 4. S3 Bucket Policy HTTPS Transport Enforcement (BG-S3-HTTP-001)
    for perm in compiled.permissions:
        if (
            perm.policy_kind == "resource"
            and perm.address.startswith("aws_s3_bucket_policy.")
            and perm.document is not None
            and not perm.unknown
            and not perm.sensitive
        ):
            if not _policy_denies_insecure_transport(perm.document):
                idx += 1
                findings.append(
                    Finding(
                        finding_id=f"FND-SVC-{idx:03d}",
                        engine="iam",
                        rule_id="BG-S3-HTTP-001",
                        title=f"S3 bucket policy '{perm.address}' lacks explicit HTTPS-only Deny",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        classification=Classification.CONFIRMED_IN_MODEL,
                        explanation=(
                            f"Bucket policy '{perm.address}' does not include an Effect='Deny' statement "
                            "rejecting requests where aws:SecureTransport is false."
                        ),
                        recommendation="Add a Deny statement with Condition Bool {'aws:SecureTransport': 'false'} on all S3 actions.",
                        evidence={
                            "policy_address": perm.address,
                            "target_bucket": perm.target_ref,
                            "json_pointers": [perm.provenance.json_pointer],
                        },
                        provenance=Provenance(perm.address, perm.provenance.json_pointer),
                        affected_addresses=(perm.address,),
                    )
                )

    return findings
