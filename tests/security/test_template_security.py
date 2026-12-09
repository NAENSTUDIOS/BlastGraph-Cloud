"""Security assertions validating BlastGraph Cloud SAM/CloudFormation infrastructure."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


class _CfnLoader(yaml.SafeLoader):
    """YAML loader preserving AWS CloudFormation intrinsic tags cleanly."""


def _cfn_tag_constructor(loader: yaml.SafeLoader, tag_suffix: str, node: yaml.Node) -> Any:
    if isinstance(node, yaml.ScalarNode):
        return {f"!{tag_suffix}": loader.construct_scalar(node)}
    if isinstance(node, yaml.SequenceNode):
        return {f"!{tag_suffix}": loader.construct_sequence(node)}
    return {f"!{tag_suffix}": loader.construct_mapping(node)}


_CfnLoader.add_multi_constructor("!", _cfn_tag_constructor)

FORBIDDEN_RESOURCE_TYPES: frozenset[str] = frozenset(
    {
        "AWS::ApiGateway::RestApi",
        "AWS::ApiGatewayV2::Api",
        "AWS::Lambda::Url",
        "AWS::EC2::Instance",
        "AWS::EC2::NatGateway",
        "AWS::EC2::VPC",
        "AWS::ElasticLoadBalancingV2::LoadBalancer",
        "AWS::RDS::DBInstance",
        "AWS::RDS::DBCluster",
    }
)

FORBIDDEN_IAM_PREFIXES: tuple[str, ...] = ("ec2:", "iam:", "vpc:", "cloudtrail:", "bedrock:")


def _load_template() -> dict[str, Any]:
    tpl_path = Path(__file__).resolve().parents[2] / "infrastructure" / "template.yaml"
    return yaml.load(tpl_path.read_text(encoding="utf-8"), Loader=_CfnLoader)


def test_template_enforces_s3_lockdown_and_non_recursive_uploads_trigger() -> None:
    tpl = _load_template()
    resources = tpl["Resources"]

    bucket_props = resources["PlanBucket"]["Properties"]
    pab = bucket_props["PublicAccessBlockConfiguration"]
    assert pab == {
        "BlockPublicAcls": True,
        "BlockPublicPolicy": True,
        "IgnorePublicAcls": True,
        "RestrictPublicBuckets": True,
    }
    assert bucket_props["OwnershipControls"]["Rules"][0]["ObjectOwnership"] == "BucketOwnerEnforced"
    assert bucket_props["VersioningConfiguration"]["Status"] == "Enabled"
    assert (
        bucket_props["BucketEncryption"]["ServerSideEncryptionConfiguration"][0][
            "ServerSideEncryptionByDefault"
        ]["SSEAlgorithm"]
        == "AES256"
    )
    lc_rule = bucket_props["LifecycleConfiguration"]["Rules"][0]
    assert lc_rule["Status"] == "Enabled"
    assert lc_rule["AbortIncompleteMultipartUpload"]["DaysAfterInitiation"] == 1

    # Bucket policy denies aws:SecureTransport == false
    stmts = resources["PlanBucketPolicy"]["Properties"]["PolicyDocument"]["Statement"]
    assert any(
        s["Effect"] == "Deny"
        and s.get("Condition", {}).get("Bool", {}).get("aws:SecureTransport") == "false"
        for s in stmts
    )

    # S3 event filter strictly uploads/ + .json (never reports/)
    events = resources["AnalyzerFunction"]["Properties"]["Events"]
    upload_ev = events["PlanUploadEvent"]["Properties"]
    rules = {r["Name"]: r["Value"] for r in upload_ev["Filter"]["S3Key"]["Rules"]}
    assert rules["prefix"] == "uploads/"
    assert rules["suffix"] == ".json"
    assert "reports/" not in rules["prefix"]


def test_template_enforces_least_privilege_iam_and_no_public_or_banned_services() -> None:
    tpl = _load_template()
    resources = tpl["Resources"]

    for r_name, r_def in resources.items():
        rtype = r_def["Type"]
        assert rtype not in FORBIDDEN_RESOURCE_TYPES, (
            f"Forbidden resource type in {r_name}: {rtype}"
        )
        assert not rtype.startswith("AWS::Bedrock::"), f"Forbidden Bedrock resource: {r_name}"

    assert "FunctionUrlConfig" not in resources["AnalyzerFunction"]["Properties"]

    iam_stmts = resources["AnalyzerExecutionRole"]["Properties"]["Policies"][0]["PolicyDocument"][
        "Statement"
    ]
    all_actions: list[str] = []
    for st in iam_stmts:
        assert st["Effect"] == "Allow"
        acts = st["Action"] if isinstance(st["Action"], list) else [st["Action"]]
        all_actions.extend(acts)
        for act in acts:
            act_low = str(act).lower()
            assert "*" not in act_low, f"Wildcard action forbidden in Lambda IAM: {act}"
            assert not act_low.startswith(FORBIDDEN_IAM_PREFIXES), f"Forbidden discovery IAM: {act}"
            assert act_low not in {"s3:listbucket", "s3:deleteobject"}, (
                f"Forbidden S3 action in Lambda IAM: {act}"
            )

    assert "s3:GetObject" in all_actions
    assert "s3:PutObject" in all_actions
    assert "dynamodb:PutItem" in all_actions
    assert "sns:Publish" in all_actions

    # LogGroup retention + DynamoDB TTL + $5 Budget alerts
    assert "RetentionInDays" in resources["AnalyzerLogGroup"]["Properties"]
    assert tpl["Parameters"]["RetentionDays"]["Default"] == 7
    assert resources["StateTable"]["Properties"]["TimeToLiveSpecification"]["Enabled"] is True
    budget = resources["MonthlyCostBudget"]["Properties"]["Budget"]
    assert budget["BudgetLimit"] == {"Amount": 5, "Unit": "USD"}
    thresholds = [
        n["Notification"]["Threshold"]
        for n in resources["MonthlyCostBudget"]["Properties"]["NotificationsWithSubscribers"]
    ]
    assert thresholds == [50, 80, 100]

    # Paid account defaults & 5-minute UploadAuthorizer presigned POST security checks
    assert tpl["Parameters"]["DynamoDBBillingMode"]["Default"] == "PAY_PER_REQUEST"
    assert tpl["Parameters"]["MonthlyQuotaLimit"]["Default"] == 100
    assert tpl["Parameters"]["PresignedPostTTLSeconds"]["Default"] == 300

    assert "UploadAuthorizerFunction" in resources
    auth_fn_props = resources["UploadAuthorizerFunction"]["Properties"]
    assert "FunctionUrlConfig" not in auth_fn_props
    assert not auth_fn_props.get("Events")
    assert "RetentionInDays" in resources["UploadAuthorizerLogGroup"]["Properties"]
    assert "UploadAuthorizerErrorsAlarm" in resources

    auth_stmts = resources["UploadAuthorizerExecutionRole"]["Properties"]["Policies"][0][
        "PolicyDocument"
    ]["Statement"]
    auth_actions: list[str] = []
    for st in auth_stmts:
        assert st["Effect"] == "Allow"
        acts = st["Action"] if isinstance(st["Action"], list) else [st["Action"]]
        auth_actions.extend(acts)
        for act in acts:
            act_low = str(act).lower()
            assert "*" not in act_low, f"Wildcard action forbidden in Authorizer IAM: {act}"
            assert not act_low.startswith(FORBIDDEN_IAM_PREFIXES)
            assert act_low not in {
                "s3:getobject",
                "s3:listbucket",
                "s3:deleteobject",
                "sns:publish",
            }
    assert "s3:PutObject" in auth_actions
    assert "dynamodb:UpdateItem" in auth_actions
    assert "dynamodb:PutItem" in auth_actions

    import json

    uploader_policy_path = (
        Path(__file__).resolve().parents[2]
        / "infrastructure"
        / "policies"
        / "authorized-uploader.json"
    )
    uploader_policy = json.loads(uploader_policy_path.read_text(encoding="utf-8"))
    up_acts = [a for st in uploader_policy["Statement"] for a in st["Action"]]
    assert up_acts == ["lambda:InvokeFunction"]
    assert all("*" not in str(st["Resource"]) for st in uploader_policy["Statement"])


def _walk_intrinsics(obj: Any, refs: list[str], getatts: list[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "!Ref" and isinstance(v, str):
                refs.append(v)
            elif k == "!GetAtt":
                if isinstance(v, list) and v:
                    getatts.append(str(v[0]))
                elif isinstance(v, str) and "." in v:
                    getatts.append(v.split(".", 1)[0])
            else:
                _walk_intrinsics(v, refs, getatts)
    elif isinstance(obj, list):
        for item in obj:
            _walk_intrinsics(item, refs, getatts)


def test_template_cfn_intrinsics_handlers_and_samignore_packaging() -> None:
    import importlib
    import sys

    tpl = _load_template()
    resources = tpl["Resources"]
    params = tpl.get("Parameters", {})
    valid_ref_targets = (
        set(resources)
        | set(params)
        | {
            "AWS::AccountId",
            "AWS::Region",
            "AWS::Partition",
            "AWS::StackName",
            "AWS::NoValue",
            "AWS::URLSuffix",
        }
    )

    refs: list[str] = []
    getatts: list[str] = []
    _walk_intrinsics({"Resources": resources, "Outputs": tpl.get("Outputs", {})}, refs, getatts)
    for r in refs:
        assert r in valid_ref_targets, f"Unresolved !Ref target: {r}"
    for g in getatts:
        assert g in resources, f"Unresolved !GetAtt logical ID: {g}"

    repo_root = Path(__file__).resolve().parents[2]
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))

    for fn_name in ("AnalyzerFunction", "UploadAuthorizerFunction"):
        props = resources[fn_name]["Properties"]
        assert props["Runtime"] == "python3.12"
        assert props["Architectures"] == ["arm64"]
        assert props["CodeUri"] == "../"
        mod_name, attr_name = str(props["Handler"]).rsplit(".", 1)
        mod = importlib.import_module(mod_name)
        assert callable(getattr(mod, attr_name)), f"Unresolvable Lambda handler: {props['Handler']}"

    reqs = (repo_root / "requirements.txt").read_text(encoding="utf-8")
    assert "./vendor/blastgraph_core-1.0.0-py3-none-any.whl" in reqs
    samignore_lines = {
        line.strip()
        for line in (repo_root / ".samignore").read_text(encoding="utf-8").splitlines()
        if line.strip()
    }
    for critical in (
        "requirements.txt",
        "blastgraph_cloud_entrypoint.py",
        "src/",
        "src",
        "vendor/",
        "vendor",
    ):
        assert critical not in samignore_lines, f".samignore must not exclude {critical}"


def test_teardown_script_enforces_identity_pagination_error_check_and_sam_notice() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    script = (repo_root / "scripts" / "teardown.ps1").read_text(encoding="utf-8")

    assert "sts get-caller-identity" in script
    assert "list-multipart-uploads" in script
    assert "abort-multipart-upload" in script
    assert "NextKeyMarker" in script
    assert "NextVersionIdMarker" in script
    assert "Quiet = $false" in script
    assert "delParsed.Errors" in script
    assert "aws-sam-cli-managed-default-samclisourcebucket" in script
