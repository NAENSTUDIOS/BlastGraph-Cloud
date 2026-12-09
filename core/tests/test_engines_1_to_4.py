"""Unit and security tests for BlastGraph Engines 1 through 4."""

from __future__ import annotations

import json

import pytest

from blastgraph.compiler import compile_plan_bytes, parse_and_validate_plan_bytes
from blastgraph.graph import build_attack_graph
from blastgraph.iam import analyze_iam_governance, evaluate_iam_access
from blastgraph.models import (
    REDACTED_SENTINEL,
    AnalysisConfig,
    BlastGraphValidationError,
    Classification,
    ErrorCode,
    IamDecision,
    VpcDecision,
    is_unknown_value,
)
from blastgraph.vpc import (
    build_vpc_topology,
    evaluate_internet_to_asset,
    evaluate_workload_to_asset,
)


def _make_plan(resource_changes: list[dict], format_version: str = "1.2") -> bytes:
    payload = {
        "format_version": format_version,
        "terraform_version": "1.9.5",
        "resource_changes": resource_changes,
    }
    return json.dumps(payload).encode("utf-8")


def test_rejects_duplicate_json_keys_at_any_depth() -> None:
    raw = b'{"format_version":"1.2","resource_changes":[{"address":"a","type":"b","change":{"actions":["create"],"after":{"x":1,"x":2}}}]}'
    with pytest.raises(BlastGraphValidationError) as exc:
        parse_and_validate_plan_bytes(raw)
    assert exc.value.error_code == ErrorCode.DUPLICATE_JSON_KEY


def test_rejects_invalid_utf8_oversized_depth_and_format_version() -> None:
    with pytest.raises(BlastGraphValidationError) as e_utf8:
        parse_and_validate_plan_bytes(b"\xff\xfe\xfd")
    assert e_utf8.value.error_code == ErrorCode.INVALID_UTF8

    with pytest.raises(BlastGraphValidationError) as e_size:
        parse_and_validate_plan_bytes(b"{}", AnalysisConfig(max_input_bytes=1))
    assert e_size.value.error_code == ErrorCode.PAYLOAD_TOO_LARGE

    deep = (
        b'{"format_version":"1.2","resource_changes":[],"nested":'
        + (b'{"a":' * 70)
        + b"1"
        + (b"}" * 70)
        + b"}"
    )
    with pytest.raises(BlastGraphValidationError) as e_depth:
        parse_and_validate_plan_bytes(deep)
    assert e_depth.value.error_code == ErrorCode.DEPTH_LIMIT_EXCEEDED

    with pytest.raises(BlastGraphValidationError) as e_ver:
        parse_and_validate_plan_bytes(_make_plan([], format_version="0.9"))
    assert e_ver.value.error_code == ErrorCode.UNSUPPORTED_FORMAT_VERSION


def test_redacts_sensitive_fields_and_preserves_after_unknown_with_pointers() -> None:
    raw = _make_plan(
        [
            {
                "address": "aws_db_instance.primary",
                "type": "aws_db_instance",
                "change": {
                    "actions": ["create"],
                    "after": {
                        "engine": "postgres",
                        "username": "dbadmin",
                        "password": "SuperSecretPassword123!",
                        "tags": {"slash/key~tilde": "ok"},
                    },
                    "after_sensitive": {"password": True},
                    "after_unknown": {"endpoint": True, "publicly_accessible": True},
                },
            }
        ]
    )
    compiled = compile_plan_bytes(raw)
    asset = compiled.assets[0]
    assert asset.attributes["password"] == REDACTED_SENTINEL
    assert "SuperSecretPassword123!" not in json.dumps(asset.to_dict())
    assert "/resource_changes/0/change/after/password" in asset.sensitive_paths
    assert is_unknown_value(asset.attributes["endpoint"])
    assert is_unknown_value(asset.attributes["publicly_accessible"])
    assert asset.attributes["publicly_accessible"] is not False
    assert "/resource_changes/0/change/after_unknown/publicly_accessible" in asset.unknown_paths


def test_iam_explicit_deny_precedence_boundary_scp_and_unknown_conditions() -> None:
    raw = _make_plan(
        [
            {
                "address": "aws_iam_role.worker",
                "type": "aws_iam_role",
                "change": {
                    "actions": ["create"],
                    "after": {
                        "name": "worker-role",
                        "permissions_boundary": "aws_iam_policy.boundary",
                        "assume_role_policy": json.dumps(
                            {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "Principal": {"Service": "lambda.amazonaws.com"},
                                        "Action": "sts:AssumeRole",
                                    }
                                ],
                            }
                        ),
                    },
                },
            },
            {
                "address": "aws_iam_policy.boundary",
                "type": "aws_iam_policy",
                "change": {
                    "actions": ["create"],
                    "after": {
                        "name": "worker-boundary",
                        "policy": json.dumps(
                            {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}
                                ],
                            }
                        ),
                    },
                },
            },
            {
                "address": "aws_iam_role_policy.inline_allow",
                "type": "aws_iam_role_policy",
                "change": {
                    "actions": ["create"],
                    "after": {
                        "role": "aws_iam_role.worker",
                        "policy": json.dumps(
                            {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "Action": ["s3:GetObject", "s3:PutObject"],
                                        "Resource": "*",
                                    },
                                    {
                                        "Effect": "Deny",
                                        "Action": "s3:DeleteObject",
                                        "Resource": "*",
                                    },
                                ],
                            }
                        ),
                    },
                },
            },
            {
                "address": "aws_s3_bucket.data",
                "type": "aws_s3_bucket",
                "change": {"actions": ["create"], "after": {"bucket": "corp-data"}},
            },
            {
                "address": "aws_s3_bucket_policy.deny_put",
                "type": "aws_s3_bucket_policy",
                "change": {
                    "actions": ["create"],
                    "after": {
                        "bucket": "aws_s3_bucket.data",
                        "policy": json.dumps(
                            {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Effect": "Deny",
                                        "Principal": "*",
                                        "Action": "s3:PutObject",
                                        "Resource": "*",
                                    }
                                ],
                            }
                        ),
                    },
                },
            },
        ]
    )
    compiled = compile_plan_bytes(raw)
    role = compiled.identities[0]

    # Permitted by identity AND boundary, no deny
    ev_get = evaluate_iam_access(role, "s3:GetObject", "aws_s3_bucket.data", compiled)
    assert ev_get.decision == IamDecision.ALLOW

    # Allowed by identity, blocked by boundary (implicit deny)
    ev_dynamo = evaluate_iam_access(role, "dynamodb:Scan", "aws_s3_bucket.data", compiled)
    assert ev_dynamo.decision == IamDecision.IMPLICIT_DENY

    # Allowed by identity, explicitly denied by resource policy
    ev_put = evaluate_iam_access(role, "s3:PutObject", "aws_s3_bucket.data", compiled)
    assert ev_put.decision == IamDecision.EXPLICIT_DENY

    # Unsupported condition yields INDETERMINATE
    cond_raw = _make_plan(
        [
            {
                "address": "aws_iam_role.cond",
                "type": "aws_iam_role",
                "change": {"actions": ["create"], "after": {"name": "cond-role"}},
            },
            {
                "address": "aws_iam_role_policy.cond_pol",
                "type": "aws_iam_role_policy",
                "change": {
                    "actions": ["create"],
                    "after": {
                        "role": "aws_iam_role.cond",
                        "policy": json.dumps(
                            {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "Action": "s3:GetObject",
                                        "Resource": "*",
                                        "Condition": {
                                            "StringEquals": {"aws:PrincipalTag/Team": "sec"}
                                        },
                                    }
                                ],
                            }
                        ),
                    },
                },
            },
        ]
    )
    cond_compiled = compile_plan_bytes(cond_raw)
    ev_cond = evaluate_iam_access(cond_compiled.identities[0], "s3:GetObject", "*", cond_compiled)
    assert ev_cond.decision == IamDecision.INDETERMINATE

    gov = analyze_iam_governance(compiled)
    assert "aws_iam_role.worker" in gov.non_human_identities


def test_vpc_membership_alone_not_reachable_and_nacl_blocks_correctly() -> None:
    raw = _make_plan(
        [
            {
                "address": "aws_vpc.main",
                "type": "aws_vpc",
                "change": {"actions": ["create"], "after": {"cidr_block": "10.0.0.0/16"}},
            },
            {
                "address": "aws_subnet.pub",
                "type": "aws_subnet",
                "change": {
                    "actions": ["create"],
                    "after": {"vpc_id": "aws_vpc.main", "cidr_block": "10.0.1.0/24"},
                },
            },
            {
                "address": "aws_subnet.priv",
                "type": "aws_subnet",
                "change": {
                    "actions": ["create"],
                    "after": {"vpc_id": "aws_vpc.main", "cidr_block": "10.0.2.0/24"},
                },
            },
            {
                "address": "aws_network_acl.priv_nacl",
                "type": "aws_network_acl",
                "change": {
                    "actions": ["create"],
                    "after": {
                        "vpc_id": "aws_vpc.main",
                        "subnet_ids": ["aws_subnet.priv"],
                        "ingress": [
                            {
                                "rule_no": 50,
                                "action": "deny",
                                "protocol": "tcp",
                                "from_port": 5432,
                                "to_port": 5432,
                                "cidr_block": "10.0.1.0/24",
                            },
                            {
                                "rule_no": 100,
                                "action": "allow",
                                "protocol": "-1",
                                "from_port": 0,
                                "to_port": 0,
                                "cidr_block": "0.0.0.0/0",
                            },
                        ],
                        "egress": [
                            {
                                "rule_no": 100,
                                "action": "allow",
                                "protocol": "-1",
                                "from_port": 0,
                                "to_port": 0,
                                "cidr_block": "0.0.0.0/0",
                            }
                        ],
                    },
                },
            },
            {
                "address": "aws_security_group.bastion_sg",
                "type": "aws_security_group",
                "change": {
                    "actions": ["create"],
                    "after": {
                        "vpc_id": "aws_vpc.main",
                        "egress": [
                            {
                                "protocol": "-1",
                                "from_port": 0,
                                "to_port": 0,
                                "cidr_blocks": ["0.0.0.0/0"],
                            }
                        ],
                    },
                },
            },
            {
                "address": "aws_security_group.db_sg",
                "type": "aws_security_group",
                "change": {
                    "actions": ["create"],
                    "after": {
                        "vpc_id": "aws_vpc.main",
                        "ingress": [
                            {
                                "protocol": "tcp",
                                "from_port": 5432,
                                "to_port": 5432,
                                "cidr_blocks": ["10.0.1.0/24"],
                            }
                        ],
                    },
                },
            },
            {
                "address": "aws_instance.bastion",
                "type": "aws_instance",
                "change": {
                    "actions": ["create"],
                    "after": {
                        "subnet_id": "aws_subnet.pub",
                        "associate_public_ip_address": True,
                        "vpc_security_group_ids": ["aws_security_group.bastion_sg"],
                    },
                },
            },
            {
                "address": "aws_db_subnet_group.db_sub",
                "type": "aws_db_subnet_group",
                "change": {
                    "actions": ["create"],
                    "after": {"name": "db-subs", "subnet_ids": ["aws_subnet.priv"]},
                },
            },
            {
                "address": "aws_db_instance.rds",
                "type": "aws_db_instance",
                "change": {
                    "actions": ["create"],
                    "after": {
                        "engine": "postgres",
                        "publicly_accessible": False,
                        "db_subnet_group_name": "aws_db_subnet_group.db_sub",
                        "vpc_security_group_ids": ["aws_security_group.db_sg"],
                    },
                },
            },
        ]
    )
    compiled = compile_plan_bytes(raw)
    topo = build_vpc_topology(compiled)
    bastion = next(a for a in compiled.assets if a.address == "aws_instance.bastion")
    rds = next(a for a in compiled.assets if a.address == "aws_db_instance.rds")

    # No IGW -> Internet to bastion is BLOCKED
    ev_inet = evaluate_internet_to_asset(bastion, topo, "tcp", 22)
    assert ev_inet.decision == VpcDecision.BLOCKED

    # Same VPC, SG allows 5432, but NACL rule 50 explicitly denies 5432 -> BLOCKED
    ev_lat = evaluate_workload_to_asset(bastion, rds, topo, "tcp", 5432)
    assert ev_lat.decision == VpcDecision.BLOCKED


def test_attack_graph_handles_cycles_depth_limits_and_separates_indeterminate() -> None:
    raw = _make_plan(
        [
            {
                "address": "aws_vpc.v",
                "type": "aws_vpc",
                "change": {"actions": ["create"], "after": {"cidr_block": "10.0.0.0/16"}},
            },
            {
                "address": "aws_internet_gateway.igw",
                "type": "aws_internet_gateway",
                "change": {"actions": ["create"], "after": {"vpc_id": "aws_vpc.v"}},
            },
            {
                "address": "aws_subnet.pub",
                "type": "aws_subnet",
                "change": {
                    "actions": ["create"],
                    "after": {"vpc_id": "aws_vpc.v", "cidr_block": "10.0.1.0/24"},
                },
            },
            {
                "address": "aws_route_table.pub_rt",
                "type": "aws_route_table",
                "change": {
                    "actions": ["create"],
                    "after": {
                        "vpc_id": "aws_vpc.v",
                        "route": [
                            {"cidr_block": "0.0.0.0/0", "gateway_id": "aws_internet_gateway.igw"}
                        ],
                    },
                },
            },
            {
                "address": "aws_route_table_association.pub_assoc",
                "type": "aws_route_table_association",
                "change": {
                    "actions": ["create"],
                    "after": {
                        "subnet_id": "aws_subnet.pub",
                        "route_table_id": "aws_route_table.pub_rt",
                    },
                },
            },
            {
                "address": "aws_security_group.open_sg",
                "type": "aws_security_group",
                "change": {
                    "actions": ["create"],
                    "after": {
                        "vpc_id": "aws_vpc.v",
                        "ingress": [
                            {
                                "protocol": "tcp",
                                "from_port": 22,
                                "to_port": 22,
                                "cidr_blocks": ["0.0.0.0/0", "10.0.1.0/24"],
                            }
                        ],
                        "egress": [
                            {
                                "protocol": "-1",
                                "from_port": 0,
                                "to_port": 0,
                                "cidr_blocks": ["0.0.0.0/0"],
                            }
                        ],
                    },
                },
            },
            {
                "address": "aws_instance.node_a",
                "type": "aws_instance",
                "change": {
                    "actions": ["create"],
                    "after": {
                        "subnet_id": "aws_subnet.pub",
                        "associate_public_ip_address": True,
                        "vpc_security_group_ids": ["aws_security_group.open_sg"],
                    },
                },
            },
            {
                "address": "aws_instance.node_b",
                "type": "aws_instance",
                "change": {
                    "actions": ["create"],
                    "after": {
                        "subnet_id": "aws_subnet.pub",
                        "associate_public_ip_address": True,
                        "vpc_security_group_ids": ["aws_security_group.open_sg"],
                    },
                },
            },
            {
                "address": "aws_instance.unknown_node",
                "type": "aws_instance",
                "change": {
                    "actions": ["create"],
                    "after": {
                        "subnet_id": "aws_subnet.pub",
                        "vpc_security_group_ids": ["aws_security_group.open_sg"],
                    },
                    "after_unknown": {"associate_public_ip_address": True},
                },
            },
            {
                "address": "aws_db_subnet_group.db_sub",
                "type": "aws_db_subnet_group",
                "change": {
                    "actions": ["create"],
                    "after": {"name": "dbs", "subnet_ids": ["aws_subnet.pub"]},
                },
            },
            {
                "address": "aws_security_group.db_sg",
                "type": "aws_security_group",
                "change": {
                    "actions": ["create"],
                    "after": {
                        "vpc_id": "aws_vpc.v",
                        "ingress": [
                            {
                                "protocol": "tcp",
                                "from_port": 5432,
                                "to_port": 5432,
                                "cidr_blocks": ["10.0.1.0/24"],
                            }
                        ],
                    },
                },
            },
            {
                "address": "aws_db_instance.target",
                "type": "aws_db_instance",
                "change": {
                    "actions": ["create"],
                    "after": {
                        "engine": "postgres",
                        "publicly_accessible": False,
                        "db_subnet_group_name": "aws_db_subnet_group.db_sub",
                        "vpc_security_group_ids": ["aws_security_group.db_sg"],
                    },
                },
            },
        ]
    )
    compiled = compile_plan_bytes(raw)
    graph = build_attack_graph(compiled, AnalysisConfig(max_hops=4, max_paths=50))

    # Cycle between node_a <-> node_b terminates cleanly; confirmed + indeterminate paths stay separated
    assert len(graph.paths) >= 2
    indet_paths = [
        p for p in graph.paths if "edge:internet->aws_instance.unknown_node:indet" in p.edge_ids
    ]
    assert indet_paths
    assert all(p.classification == Classification.INDETERMINATE for p in indet_paths)

    confirmed_paths = [
        p for p in graph.paths if p.classification == Classification.CONFIRMED_IN_MODEL
    ]
    assert confirmed_paths
    # Check bounded max_hops=1 caps multi-hop paths
    capped = build_attack_graph(compiled, AnalysisConfig(max_hops=1, max_paths=10))
    assert all(len(p.edge_ids) <= 1 for p in capped.paths)
