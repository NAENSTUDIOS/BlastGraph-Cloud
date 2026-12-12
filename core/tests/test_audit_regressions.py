"""Regression tests for audit findings CORE-01..04 (silent false-clean results)."""

from __future__ import annotations

import json
from typing import Any

from blastgraph.api import analyze_plan_bytes


def _rc(
    addr: str, rtype: str, after: dict[str, Any], unknown: dict[str, Any] | None = None
) -> dict:
    return {
        "address": addr,
        "mode": "managed",
        "type": rtype,
        "name": addr.split(".")[-1],
        "provider_name": "registry.terraform.io/hashicorp/aws",
        "change": {
            "actions": ["create"],
            "before": None,
            "after": after,
            "after_unknown": unknown or {},
            "before_sensitive": False,
            "after_sensitive": {},
        },
    }


def _analyze(doc: dict[str, Any]) -> dict[str, Any]:
    plan = {"format_version": "1.2", "terraform_version": "1.9.0", **doc}
    return analyze_plan_bytes(json.dumps(plan).encode())["report"]


def _rule_ids(report: dict[str, Any]) -> set[str]:
    return {f["rule_id"] for f in report["findings"]}


def _policy(*statements: dict[str, Any]) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


def test_unsupported_resource_type_is_reported_not_silently_clean() -> None:
    rep = _analyze(
        {"resource_changes": [_rc("aws_wafv2_web_acl.w", "aws_wafv2_web_acl", {"name": "w"})]}
    )
    assert "BG-COV-UNSUPPORTED-001" in _rule_ids(rep)
    finding = next(f for f in rep["findings"] if f["rule_id"] == "BG-COV-UNSUPPORTED-001")
    assert finding["classification"] == "INDETERMINATE"
    assert "aws_wafv2_web_acl" in finding["evidence"]["unsupported_types"]


def test_supported_only_plan_has_no_unsupported_finding() -> None:
    rep = _analyze(
        {"resource_changes": [_rc("aws_vpc.v", "aws_vpc", {"cidr_block": "10.0.0.0/16"})]}
    )
    assert "BG-COV-UNSUPPORTED-001" not in _rule_ids(rep)


def test_allow_notaction_on_star_is_flagged() -> None:
    pol = _policy({"Effect": "Allow", "NotAction": "iam:DeleteUser", "Resource": "*"})
    rep = _analyze(
        {
            "resource_changes": [
                _rc("aws_iam_policy.n", "aws_iam_policy", {"name": "n", "policy": pol})
            ]
        }
    )
    assert "BG-IAM-NOTACTION-001" in _rule_ids(rep)


def test_allow_notaction_scoped_resource_is_not_flagged() -> None:
    pol = _policy({"Effect": "Allow", "NotAction": "iam:*", "Resource": "arn:aws:s3:::b/*"})
    rep = _analyze(
        {
            "resource_changes": [
                _rc("aws_iam_policy.n", "aws_iam_policy", {"name": "n", "policy": pol})
            ]
        }
    )
    assert "BG-IAM-NOTACTION-001" not in _rule_ids(rep)


def test_same_document_unconditional_deny_suppresses_wildcard_allow() -> None:
    pol = _policy(
        {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
        {"Effect": "Deny", "Action": "s3:*", "Resource": "*"},
    )
    rep = _analyze(
        {
            "resource_changes": [
                _rc("aws_iam_policy.d", "aws_iam_policy", {"name": "d", "policy": pol})
            ]
        }
    )
    assert "BG-IAM-WILD-002" not in _rule_ids(rep)


def test_partial_or_conditional_deny_does_not_suppress_wildcard_allow() -> None:
    narrow = _policy(
        {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
        {"Effect": "Deny", "Action": "s3:Delete*", "Resource": "*"},
    )
    cond = _policy(
        {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
        {
            "Effect": "Deny",
            "Action": "s3:*",
            "Resource": "*",
            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
        },
    )
    for name, pol in (("narrow", narrow), ("cond", cond)):
        rep = _analyze(
            {
                "resource_changes": [
                    _rc(f"aws_iam_policy.{name}", "aws_iam_policy", {"name": name, "policy": pol})
                ]
            }
        )
        assert "BG-IAM-WILD-002" in _rule_ids(rep), name


def _exposed_instance_plan(with_config: bool) -> dict[str, Any]:
    ingress = [
        {
            "from_port": 22,
            "to_port": 22,
            "protocol": "tcp",
            "cidr_blocks": ["0.0.0.0/0"],
            "ipv6_cidr_blocks": [],
            "security_groups": [],
            "self": False,
            "description": "",
            "prefix_list_ids": [],
        }
    ]

    def ref(*r: str) -> dict[str, Any]:
        return {"references": list(r)}

    changes = [
        _rc("aws_vpc.v", "aws_vpc", {"cidr_block": "10.0.0.0/16"}, {"id": True}),
        _rc(
            "aws_subnet.pub",
            "aws_subnet",
            {"cidr_block": "10.0.1.0/24", "map_public_ip_on_launch": True},
            {"id": True, "vpc_id": True},
        ),
        _rc("aws_internet_gateway.i", "aws_internet_gateway", {}, {"id": True, "vpc_id": True}),
        _rc(
            "aws_route_table.r",
            "aws_route_table",
            {"route": [{"cidr_block": "0.0.0.0/0"}]},
            {"id": True, "vpc_id": True, "route": [{"gateway_id": True}]},
        ),
        _rc(
            "aws_route_table_association.a",
            "aws_route_table_association",
            {},
            {"id": True, "subnet_id": True, "route_table_id": True},
        ),
        _rc(
            "aws_security_group.web",
            "aws_security_group",
            {"name": "web", "ingress": ingress, "egress": []},
            {"id": True, "vpc_id": True},
        ),
        _rc(
            "aws_instance.web",
            "aws_instance",
            {
                "ami": "ami-1",
                "instance_type": "t3.micro",
                "associate_public_ip_address": True,
                "metadata_options": [{"http_tokens": "required", "http_endpoint": "enabled"}],
            },
            {"id": True, "subnet_id": True, "vpc_security_group_ids": True},
        ),
    ]
    doc: dict[str, Any] = {"resource_changes": changes}
    if with_config:

        def cfg(a: str, t: str, e: dict[str, Any]) -> dict[str, Any]:
            return {
                "address": a,
                "mode": "managed",
                "type": t,
                "name": a.split(".")[-1],
                "expressions": e,
            }

        doc["configuration"] = {
            "root_module": {
                "resources": [
                    cfg(
                        "aws_subnet.pub", "aws_subnet", {"vpc_id": ref("aws_vpc.v.id", "aws_vpc.v")}
                    ),
                    cfg(
                        "aws_internet_gateway.i",
                        "aws_internet_gateway",
                        {"vpc_id": ref("aws_vpc.v.id", "aws_vpc.v")},
                    ),
                    cfg(
                        "aws_route_table.r",
                        "aws_route_table",
                        {
                            "vpc_id": ref("aws_vpc.v.id", "aws_vpc.v"),
                            "route": [
                                {
                                    "gateway_id": ref(
                                        "aws_internet_gateway.i.id", "aws_internet_gateway.i"
                                    )
                                }
                            ],
                        },
                    ),
                    cfg(
                        "aws_route_table_association.a",
                        "aws_route_table_association",
                        {
                            "subnet_id": ref("aws_subnet.pub.id", "aws_subnet.pub"),
                            "route_table_id": ref("aws_route_table.r.id", "aws_route_table.r"),
                        },
                    ),
                    cfg(
                        "aws_security_group.web",
                        "aws_security_group",
                        {"vpc_id": ref("aws_vpc.v.id", "aws_vpc.v")},
                    ),
                    cfg(
                        "aws_instance.web",
                        "aws_instance",
                        {
                            "subnet_id": ref("aws_subnet.pub.id", "aws_subnet.pub"),
                            "vpc_security_group_ids": ref(
                                "aws_security_group.web.id", "aws_security_group.web"
                            ),
                        },
                    ),
                ]
            }
        }
    return doc


def test_internet_exposed_instance_emits_exposure_finding_with_config_refs() -> None:
    rep = _analyze(_exposed_instance_plan(with_config=True))
    expo = [f for f in rep["findings"] if f["rule_id"] == "BG-NET-EXPOSE-001"]
    assert len(expo) == 1
    assert expo[0]["classification"] == "CONFIRMED_IN_MODEL"
    assert expo[0]["severity"] == "HIGH"
    assert expo[0]["affected_addresses"] == ["aws_instance.web"]


def test_exposure_without_configuration_block_is_indeterminate_not_clean() -> None:
    rep = _analyze(_exposed_instance_plan(with_config=False))
    expo = [f for f in rep["findings"] if f["rule_id"] == "BG-NET-EXPOSE-001"]
    assert len(expo) == 1
    assert expo[0]["classification"] == "INDETERMINATE"
