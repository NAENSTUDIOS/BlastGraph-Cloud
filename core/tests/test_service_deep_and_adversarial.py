"""Independent golden and adversarial validation tests across AWS service families."""

from __future__ import annotations

import json
from typing import Any

from blastgraph.api import analyze_plan_bytes
from blastgraph.models import SolverStatus
from blastgraph.rules import RULE_REGISTRY, RULE_REGISTRY_VERSION, SERVICE_COVERAGE_CATALOG


def _plan(*resources: dict[str, Any]) -> bytes:
    return json.dumps(
        {
            "format_version": "1.2",
            "terraform_version": "1.9.5",
            "resource_changes": list(resources),
        }
    ).encode("utf-8")


def test_rule_registry_and_coverage_catalog_are_complete() -> None:
    assert RULE_REGISTRY_VERSION == "1.0.0"
    assert len(RULE_REGISTRY) >= 14
    assert len(SERVICE_COVERAGE_CATALOG) >= 10
    for rule_id, rule in RULE_REGISTRY.items():
        assert rule.rule_id == rule_id
        assert rule.aws_service
        assert rule.context_aware_recommendation
        assert rule.documented_limitations


def test_rds_encryption_ec2_imdsv2_and_kms_rotation_positive_and_negative() -> None:
    insecure = _plan(
        {
            "address": "aws_db_instance.unencrypted",
            "type": "aws_db_instance",
            "change": {
                "actions": ["create"],
                "after": {
                    "engine": "postgres",
                    "port": 5432,
                    "publicly_accessible": False,
                    "storage_encrypted": False,
                },
            },
        },
        {
            "address": "aws_instance.imdsv1_box",
            "type": "aws_instance",
            "change": {
                "actions": ["create"],
                "after": {
                    "associate_public_ip_address": False,
                    "metadata_options": {"http_endpoint": "enabled", "http_tokens": "optional"},
                },
            },
        },
        {
            "address": "aws_kms_key.no_rot",
            "type": "aws_kms_key",
            "change": {
                "actions": ["create"],
                "after": {"enable_key_rotation": False},
            },
        },
    )
    rep_bad = analyze_plan_bytes(insecure)["report"]
    assert rep_bad["metadata"]["rule_registry_version"] == RULE_REGISTRY_VERSION
    rule_ids = {f["rule_id"] for f in rep_bad["findings"]}
    assert "BG-RDS-UNENC-001" in rule_ids
    assert "BG-EC2-IMDS-001" in rule_ids
    assert "BG-KMS-ROT-001" in rule_ids
    for f in rep_bad["findings"]:
        assert f["rule_id"] in RULE_REGISTRY
        assert f["provenance"]["resource_address"] in f["affected_addresses"]

    # Hardened counterparts produce ZERO findings for all 3 checks
    secure = _plan(
        {
            "address": "aws_db_instance.encrypted",
            "type": "aws_db_instance",
            "change": {
                "actions": ["create"],
                "after": {
                    "engine": "postgres",
                    "port": 5432,
                    "publicly_accessible": False,
                    "storage_encrypted": True,
                },
            },
        },
        {
            "address": "aws_instance.imdsv2_box",
            "type": "aws_instance",
            "change": {
                "actions": ["create"],
                "after": {
                    "associate_public_ip_address": False,
                    "metadata_options": {"http_endpoint": "enabled", "http_tokens": "required"},
                },
            },
        },
        {
            "address": "aws_kms_key.rotating",
            "type": "aws_kms_key",
            "change": {
                "actions": ["create"],
                "after": {"enable_key_rotation": True},
            },
        },
    )
    rep_good = analyze_plan_bytes(secure)["report"]
    assert rep_good["findings"] == []


def test_s3_standalone_acl_dict_principal_condition_scoping_and_tls_policy() -> None:
    # 1. Standalone aws_s3_bucket_acl public-read + policy with {"AWS":"*"} & no SecureTransport deny
    exposed = _plan(
        {
            "address": "aws_s3_bucket.bucket_a",
            "type": "aws_s3_bucket",
            "change": {"actions": ["create"], "after": {"bucket": "bucket-a"}},
        },
        {
            "address": "aws_s3_bucket_acl.acl_a",
            "type": "aws_s3_bucket_acl",
            "change": {
                "actions": ["create"],
                "after": {"bucket": "aws_s3_bucket.bucket_a", "acl": "public-read"},
            },
        },
        {
            "address": "aws_s3_bucket.bucket_b",
            "type": "aws_s3_bucket",
            "change": {"actions": ["create"], "after": {"bucket": "bucket-b"}},
        },
        {
            "address": "aws_s3_bucket_policy.policy_b",
            "type": "aws_s3_bucket_policy",
            "change": {
                "actions": ["create"],
                "after": {
                    "bucket": "aws_s3_bucket.bucket_b",
                    "policy": json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Principal": {"AWS": "*"},
                                    "Action": "s3:GetObject",
                                    "Resource": "arn:aws:s3:::bucket-b/*",
                                    "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-123"}},
                                }
                            ],
                        }
                    ),
                },
            },
        },
    )
    rep = analyze_plan_bytes(exposed)["report"]
    # bucket_a is CONFIRMED_IN_MODEL (public ACL), bucket_b is POTENTIAL (condition-scoped policy)
    assert rep["graph"]["confirmed_path_count"] == 1
    assert rep["graph"]["potential_path_count"] == 1
    assert any(f["rule_id"] == "BG-S3-HTTP-001" for f in rep["findings"])

    # 2. Policy with explicit SecureTransport Deny and NO wildcard Allow -> 0 paths & 0 HTTP findings
    tls_hardened = _plan(
        {
            "address": "aws_s3_bucket.bucket_ok",
            "type": "aws_s3_bucket",
            "change": {"actions": ["create"], "after": {"bucket": "bucket-ok"}},
        },
        {
            "address": "aws_s3_bucket_policy.policy_ok",
            "type": "aws_s3_bucket_policy",
            "change": {
                "actions": ["create"],
                "after": {
                    "bucket": "aws_s3_bucket.bucket_ok",
                    "policy": json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:*",
                                    "Resource": "arn:aws:s3:::bucket-ok/*",
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        }
                    ),
                },
            },
        },
    )
    rep_ok = analyze_plan_bytes(tls_hardened)["report"]
    assert rep_ok["graph"]["confirmed_path_count"] == 0
    assert not any(f["rule_id"] == "BG-S3-HTTP-001" for f in rep_ok["findings"])


def test_multi_vpc_isolation_and_standalone_ipv6_sg_and_nacl_ephemeral_return() -> None:
    # Standalone IPv6 SG rule opens EC2 on IPv6 ::/0; separately, two VPCs with no peering/route stay isolated
    plan = _plan(
        {
            "address": "aws_vpc.vpc_a",
            "type": "aws_vpc",
            "change": {"actions": ["create"], "after": {"cidr_block": "10.10.0.0/16"}},
        },
        {
            "address": "aws_vpc.vpc_b",
            "type": "aws_vpc",
            "change": {"actions": ["create"], "after": {"cidr_block": "10.20.0.0/16"}},
        },
        {
            "address": "aws_subnet.sub_a",
            "type": "aws_subnet",
            "change": {
                "actions": ["create"],
                "after": {"vpc_id": "aws_vpc.vpc_a", "cidr_block": "10.10.1.0/24"},
            },
        },
        {
            "address": "aws_subnet.sub_b",
            "type": "aws_subnet",
            "change": {
                "actions": ["create"],
                "after": {"vpc_id": "aws_vpc.vpc_b", "cidr_block": "10.20.1.0/24"},
            },
        },
        {
            "address": "aws_internet_gateway.igw_a",
            "type": "aws_internet_gateway",
            "change": {"actions": ["create"], "after": {"vpc_id": "aws_vpc.vpc_a"}},
        },
        {
            "address": "aws_route_table.rt_a",
            "type": "aws_route_table",
            "change": {
                "actions": ["create"],
                "after": {
                    "vpc_id": "aws_vpc.vpc_a",
                    "route": [
                        {"cidr_block": "0.0.0.0/0", "gateway_id": "aws_internet_gateway.igw_a"}
                    ],
                },
            },
        },
        {
            "address": "aws_route_table_association.rta_a",
            "type": "aws_route_table_association",
            "change": {
                "actions": ["create"],
                "after": {
                    "subnet_id": "aws_subnet.sub_a",
                    "route_table_id": "aws_route_table.rt_a",
                },
            },
        },
        {
            "address": "aws_security_group.web_sg",
            "type": "aws_security_group",
            "change": {
                "actions": ["create"],
                "after": {
                    "vpc_id": "aws_vpc.vpc_a",
                    "ingress": [],
                    "egress": [
                        {
                            "from_port": 0,
                            "to_port": 0,
                            "protocol": "-1",
                            "cidr_blocks": ["0.0.0.0/0"],
                        }
                    ],
                },
            },
        },
        {
            "address": "aws_vpc_security_group_ingress_rule.ipv6_ssh",
            "type": "aws_vpc_security_group_ingress_rule",
            "change": {
                "actions": ["create"],
                "after": {
                    "security_group_id": "aws_security_group.web_sg",
                    "from_port": 22,
                    "to_port": 22,
                    "ip_protocol": "tcp",
                    "cidr_ipv6": "::/0",
                },
            },
        },
        {
            "address": "aws_security_group.db_b_sg",
            "type": "aws_security_group",
            "change": {
                "actions": ["create"],
                "after": {
                    "vpc_id": "aws_vpc.vpc_b",
                    "ingress": [
                        {
                            "from_port": 5432,
                            "to_port": 5432,
                            "protocol": "tcp",
                            "cidr_blocks": ["10.10.0.0/16"],
                        }
                    ],
                },
            },
        },
        {
            "address": "aws_instance.web_a",
            "type": "aws_instance",
            "change": {
                "actions": ["create"],
                "after": {
                    "subnet_id": "aws_subnet.sub_a",
                    "vpc_security_group_ids": ["aws_security_group.web_sg"],
                    "associate_public_ip_address": True,
                },
            },
        },
        {
            "address": "aws_db_subnet_group.db_b_subs",
            "type": "aws_db_subnet_group",
            "change": {"actions": ["create"], "after": {"subnet_ids": ["aws_subnet.sub_b"]}},
        },
        {
            "address": "aws_db_instance.db_b",
            "type": "aws_db_instance",
            "change": {
                "actions": ["create"],
                "after": {
                    "engine": "postgres",
                    "port": 5432,
                    "publicly_accessible": False,
                    "storage_encrypted": True,
                    "db_subnet_group_name": "aws_db_subnet_group.db_b_subs",
                    "vpc_security_group_ids": ["aws_security_group.db_b_sg"],
                },
            },
        },
    )
    rep = analyze_plan_bytes(plan)["report"]
    # web_a IS reachable from internet over IPv6 ::/0 tcp/22,
    # BUT cross-VPC web_a (vpc_a) -> db_b (vpc_b) has no route so 0 paths reach db_b!
    edge_ids = {e["id"] for e in rep["graph"]["edges"]}
    assert "edge:internet->aws_instance.web_a:tcp:22" in edge_ids
    assert rep["graph"]["confirmed_path_count"] == 0
    assert any(
        b["id"] == "edge:aws_instance.web_a->aws_db_instance.db_b:blocked"
        and "no_route_between_subnets" in b["rule_trace"]
        for b in rep["graph"]["blocked_edges"]
    )
    assert rep["remediation"]["status"] == SolverStatus.OPTIMAL.value


def test_stateless_nacl_ephemeral_return_block_prevents_false_confirmed_reachability() -> None:
    """Allowing forward tcp/5432 ingress while denying ephemeral 1024-65535 return MUST block."""
    plan = _plan(
        {
            "address": "aws_vpc.v",
            "type": "aws_vpc",
            "change": {"actions": ["create"], "after": {"cidr_block": "10.50.0.0/16"}},
        },
        {
            "address": "aws_subnet.app",
            "type": "aws_subnet",
            "change": {
                "actions": ["create"],
                "after": {"vpc_id": "aws_vpc.v", "cidr_block": "10.50.1.0/24"},
            },
        },
        {
            "address": "aws_subnet.db",
            "type": "aws_subnet",
            "change": {
                "actions": ["create"],
                "after": {"vpc_id": "aws_vpc.v", "cidr_block": "10.50.2.0/24"},
            },
        },
        {
            "address": "aws_network_acl.db_nacl",
            "type": "aws_network_acl",
            "change": {
                "actions": ["create"],
                "after": {
                    "vpc_id": "aws_vpc.v",
                    "subnet_ids": ["aws_subnet.db"],
                    "ingress": [
                        {
                            "rule_no": 100,
                            "action": "allow",
                            "protocol": "tcp",
                            "from_port": 5432,
                            "to_port": 5432,
                            "cidr_block": "10.50.1.0/24",
                        }
                    ],
                    "egress": [
                        {
                            "rule_no": 100,
                            "action": "deny",
                            "protocol": "tcp",
                            "from_port": 1024,
                            "to_port": 65535,
                            "cidr_block": "10.50.1.0/24",
                        }
                    ],
                },
            },
        },
        {
            "address": "aws_security_group.sg_all",
            "type": "aws_security_group",
            "change": {
                "actions": ["create"],
                "after": {
                    "vpc_id": "aws_vpc.v",
                    "ingress": [
                        {
                            "from_port": 5432,
                            "to_port": 5432,
                            "protocol": "tcp",
                            "cidr_blocks": ["10.50.1.0/24"],
                        }
                    ],
                    "egress": [
                        {
                            "from_port": 0,
                            "to_port": 0,
                            "protocol": "-1",
                            "cidr_blocks": ["0.0.0.0/0"],
                        }
                    ],
                },
            },
        },
        {
            "address": "aws_instance.app_vm",
            "type": "aws_instance",
            "change": {
                "actions": ["create"],
                "after": {
                    "subnet_id": "aws_subnet.app",
                    "vpc_security_group_ids": ["aws_security_group.sg_all"],
                    "associate_public_ip_address": False,
                },
            },
        },
        {
            "address": "aws_db_subnet_group.db_subs",
            "type": "aws_db_subnet_group",
            "change": {"actions": ["create"], "after": {"subnet_ids": ["aws_subnet.db"]}},
        },
        {
            "address": "aws_db_instance.pg",
            "type": "aws_db_instance",
            "change": {
                "actions": ["create"],
                "after": {
                    "engine": "postgres",
                    "port": 5432,
                    "publicly_accessible": False,
                    "storage_encrypted": True,
                    "db_subnet_group_name": "aws_db_subnet_group.db_subs",
                    "vpc_security_group_ids": ["aws_security_group.sg_all"],
                },
            },
        },
    )
    rep = analyze_plan_bytes(plan)["report"]
    assert "edge:aws_instance.app_vm->aws_db_instance.pg:tcp:5432" not in {
        e["id"] for e in rep["graph"]["edges"]
    }
    assert any(
        b["id"] == "edge:aws_instance.app_vm->aws_db_instance.pg:blocked"
        and any("dst_nacl_return" in r for r in b["rule_trace"])
        for b in rep["graph"]["blocked_edges"]
    )


def test_unfamiliar_multi_feature_update_plan_and_telemetry_precision() -> None:
    plan = _plan(
        {
            "address": "aws_vpc.main",
            "type": "aws_vpc",
            "change": {"actions": ["update"], "after": {"cidr_block": "10.99.0.0/16"}},
        },
        {
            "address": "aws_subnet.pub_sub",
            "type": "aws_subnet",
            "change": {
                "actions": ["create"],
                "after": {
                    "vpc_id": "aws_vpc.main",
                    "cidr_block": "10.99.1.0/24",
                    "map_public_ip_on_launch": True,
                },
            },
        },
        {
            "address": "aws_internet_gateway.igw",
            "type": "aws_internet_gateway",
            "change": {"actions": ["create"], "after": {"vpc_id": "aws_vpc.main"}},
        },
        {
            "address": "aws_route_table.pub_rt",
            "type": "aws_route_table",
            "change": {
                "actions": ["update"],
                "after": {
                    "vpc_id": "aws_vpc.main",
                    "route": [
                        {
                            "cidr_block": "0.0.0.0/0",
                            "gateway_id": "aws_internet_gateway.igw",
                        }
                    ],
                },
            },
        },
        {
            "address": "aws_main_route_table_association.main_rta",
            "type": "aws_main_route_table_association",
            "change": {
                "actions": ["update"],
                "after": {
                    "vpc_id": "aws_vpc.main",
                    "route_table_id": "aws_route_table.pub_rt",
                },
            },
        },
        {
            "address": "aws_network_acl.strict_nacl",
            "type": "aws_network_acl",
            "change": {
                "actions": ["update"],
                "after": {
                    "vpc_id": "aws_vpc.main",
                    "ingress": [
                        {
                            "rule_no": 100,
                            "action": "allow",
                            "protocol": "tcp",
                            "from_port": 443,
                            "to_port": 443,
                            "cidr_block": "0.0.0.0/0",
                        }
                    ],
                    "egress": [
                        {
                            "rule_no": 100,
                            "action": "allow",
                            "protocol": "tcp",
                            "from_port": 1024,
                            "to_port": 65535,
                            "cidr_block": "0.0.0.0/0",
                        }
                    ],
                },
            },
        },
        {
            "address": "aws_network_acl_association.pub_nacl_assoc",
            "type": "aws_network_acl_association",
            "change": {
                "actions": ["create"],
                "after": {
                    "subnet_id": "aws_subnet.pub_sub",
                    "network_acl_id": "aws_network_acl.strict_nacl",
                },
            },
        },
        {
            "address": "aws_security_group.web_sg",
            "type": "aws_security_group",
            "change": {
                "actions": ["create"],
                "after": {
                    "vpc_id": "aws_vpc.main",
                    "ingress": [
                        {
                            "from_port": 443,
                            "to_port": 443,
                            "protocol": "tcp",
                            "cidr_blocks": ["0.0.0.0/0"],
                        }
                    ],
                    "egress": [
                        {
                            "from_port": 0,
                            "to_port": 0,
                            "protocol": "-1",
                            "cidr_blocks": ["0.0.0.0/0"],
                        }
                    ],
                },
            },
        },
        {
            "address": "aws_iam_role.role_a",
            "type": "aws_iam_role",
            "change": {
                "actions": ["update"],
                "after": {
                    "name": "role_a",
                    "arn": "arn:aws:iam::123456789012:role/role_a",
                    "assume_role_policy": json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Principal": {"Service": "ec2.amazonaws.com"},
                                    "Action": "sts:AssumeRole",
                                }
                            ],
                        }
                    ),
                    "inline_policy": [
                        {
                            "name": "assume_b",
                            "policy": json.dumps(
                                {
                                    "Version": "2012-10-17",
                                    "Statement": [
                                        {
                                            "Effect": "Allow",
                                            "Action": "sts:AssumeRole",
                                            "Resource": "arn:aws:iam::123456789012:role/role_b",
                                        }
                                    ],
                                }
                            ),
                        }
                    ],
                },
            },
        },
        {
            "address": "aws_iam_instance_profile.web_profile",
            "type": "aws_iam_instance_profile",
            "change": {
                "actions": ["create"],
                "after": {
                    "name": "web-profile",
                    "role": "aws_iam_role.role_a",
                },
            },
        },
        {
            "address": "aws_instance.web_box",
            "type": "aws_instance",
            "change": {
                "actions": ["update"],
                "after": {
                    "subnet_id": "aws_subnet.pub_sub",
                    "associate_public_ip_address": True,
                    "vpc_security_group_ids": ["aws_security_group.web_sg"],
                    "iam_instance_profile": "aws_iam_instance_profile.web_profile",
                },
            },
        },
        {
            "address": "aws_iam_role.role_b",
            "type": "aws_iam_role",
            "change": {
                "actions": ["update"],
                "after": {
                    "name": "role_b",
                    "arn": "arn:aws:iam::123456789012:role/role_b",
                    "assume_role_policy": json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Principal": {"AWS": "arn:aws:iam::123456789012:role/role_a"},
                                    "Action": "sts:AssumeRole",
                                }
                            ],
                        }
                    ),
                    "inline_policy": [
                        {
                            "name": "read_secret",
                            "policy": json.dumps(
                                {
                                    "Version": "2012-10-17",
                                    "Statement": [
                                        {
                                            "Effect": "Allow",
                                            "Action": "secretsmanager:GetSecretValue",
                                            "Resource": "*",
                                        }
                                    ],
                                }
                            ),
                        }
                    ],
                },
            },
        },
        {
            "address": "aws_secretsmanager_secret.app_secret",
            "type": "aws_secretsmanager_secret",
            "change": {
                "actions": ["create"],
                "after": {"name": "prod/app-secret"},
            },
        },
    )

    weak_telemetry = {
        "cloudtrail_trails": [
            {
                "name": "write-only-trail",
                "management_events": True,
                "read_write_type": "WriteOnly",
                "data_events_s3": False,
            }
        ],
        "vpc_flow_logs": [{"name": "reject-only-fl", "enabled": True, "traffic_type": "REJECT"}],
        "required_fields_logged": ["userIdentity", "sourceIPAddress", "eventTime"],
        "detection_rules": [
            {"rule_id": "DET-IAM", "matches_actions": ["sts:AssumeRole"], "status": "ACTIVE"}
        ],
    }

    rep_weak = analyze_plan_bytes(plan, {"telemetry_fixture": weak_telemetry})["report"]
    paths = rep_weak["graph"]["paths"]
    assert any(
        p["classification"] == "CONFIRMED_IN_MODEL"
        and "aws_instance.web_box" in p["summary"]
        and "aws_iam_role.role_a" in p["summary"]
        and "aws_iam_role.role_b" in p["summary"]
        and "aws_secretsmanager_secret.app_secret" in p["summary"]
        for p in paths
    )
    assert all(
        row["overall_status"] != "COVERED"
        for row in rep_weak["detection_matrix"]["rows"]
        if row["relation_type"] == "NETWORK_REACHABLE"
    )
    assert any(
        row["relation_type"] == "NETWORK_REACHABLE" and "REJECT" in row["notes"]
        for row in rep_weak["detection_matrix"]["rows"]
    )
    assert any(
        row["relation_type"] == "CAN_ACCESS" and row["overall_status"] != "COVERED"
        for row in rep_weak["detection_matrix"]["rows"]
    )

    strong_telemetry = {
        "cloudtrail_trails": [
            {
                "name": "full-trail",
                "management_events": True,
                "read_write_type": "All",
                "data_events_s3": True,
                "data_events_secrets": True,
            }
        ],
        "vpc_flow_logs": [{"name": "all-fl", "enabled": True, "traffic_type": "ALL"}],
        "required_fields_logged": [
            "userIdentity",
            "sourceIPAddress",
            "eventTime",
            "srcaddr",
            "dstport",
        ],
        "detection_rules": [
            {"rule_id": "DET-ALL", "matches_actions": ["*", "network:*"], "status": "ACTIVE"}
        ],
    }
    rep_strong = analyze_plan_bytes(plan, {"telemetry_fixture": strong_telemetry})["report"]
    net_rows = [
        r
        for r in rep_strong["detection_matrix"]["rows"]
        if r["relation_type"] == "NETWORK_REACHABLE"
    ]
    assert net_rows and all(r["overall_status"] == "COVERED" for r in net_rows)
