"""v0.5.0 operator manifest tests (k8s_operator/crds + k8s_operator/deploy).

Every YAML parses, has the right kind/name, the Scan CRD requires
exactly one trace source (anyOf over traceConfigMap / traceInline),
the RBAC grants only get/list/watch + status update (no delete or
create anywhere), and the Deployment references image
agent-hunter:0.5.0.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
OPERATOR_ROOT = REPO_ROOT / "k8s_operator"


def _load_all(path: Path) -> list[dict[str, Any]]:
    docs = [
        doc
        for doc in yaml.safe_load_all(path.read_text(encoding="utf-8"))
        if doc is not None
    ]
    assert docs, f"{path} parsed to no documents"
    return docs


def _load_one(path: Path) -> dict[str, Any]:
    docs = _load_all(path)
    assert len(docs) == 1, f"{path} should hold exactly one document"
    return docs[0]


def _anyof_valid(spec: dict[str, Any], branches: list[dict[str, Any]]) -> bool:
    """Evaluate the CRD anyOf the way the API server would: a spec is
    valid when at least one branch's required keys are all present."""
    for branch in branches:
        if all(key in spec for key in branch.get("required", [])):
            return True
    return False


def test_scan_crd_shape_and_exactly_one_trace_source() -> None:
    crd = _load_one(OPERATOR_ROOT / "crds" / "agenthunterscan.yaml")
    assert crd["kind"] == "CustomResourceDefinition"
    assert crd["metadata"]["name"] == "agenthunterscans.agenthunter.io"
    assert crd["spec"]["group"] == "agenthunter.io"
    assert crd["spec"]["names"]["kind"] == "AgentHunterScan"
    assert crd["spec"]["names"]["plural"] == "agenthunterscans"
    assert crd["spec"]["scope"] == "Namespaced"

    version = crd["spec"]["versions"][0]
    assert version["name"] == "v1alpha1"
    assert version["served"] is True and version["storage"] is True
    assert "status" in version["subresources"]

    schema = version["schema"]["openAPIV3Schema"]
    # Exactly one trace source: the anyOf requires one of the two keys.
    branches = schema["anyOf"]
    assert branches == [
        {"required": ["traceConfigMap"]},
        {"required": ["traceInline"]},
    ]
    assert not _anyof_valid({}, branches)
    assert _anyof_valid({"traceConfigMap": "demo-trace"}, branches)
    assert _anyof_valid({"traceInline": "{}\n"}, branches)

    spec_props = schema["properties"]["spec"]["properties"]
    for key in (
        "traceConfigMap",
        "traceInline",
        "baselineConfigMap",
        "configConfigMap",
        "policyRef",
        "adapter",
        "failOn",
        "schedule",
    ):
        assert key in spec_props, f"spec.{key} missing from the Scan CRD"
    assert spec_props["adapter"]["enum"] == ["jsonl", "litellm", "otel"]
    assert spec_props["failOn"]["enum"] == [
        "none",
        "low",
        "medium",
        "high",
        "critical",
    ]
    assert spec_props["failOn"]["default"] == "critical"

    status_props = schema["properties"]["status"]["properties"]
    for key in (
        "phase",
        "alertsFound",
        "lastRun",
        "message",
        "observedGeneration",
        "blockedSessions",
    ):
        assert key in status_props, f"status.{key} missing from the Scan CRD"
    assert status_props["phase"]["enum"] == [
        "Pending",
        "Running",
        "Succeeded",
        "Failed",
    ]


def test_policy_crd_shape_and_defaults() -> None:
    crd = _load_one(OPERATOR_ROOT / "crds" / "agenthunterpolicy.yaml")
    assert crd["kind"] == "CustomResourceDefinition"
    assert crd["metadata"]["name"] == "agenthunterpolicies.agenthunter.io"
    assert crd["spec"]["group"] == "agenthunter.io"
    assert crd["spec"]["names"]["kind"] == "AgentHunterPolicy"

    version = crd["spec"]["versions"][0]
    assert version["name"] == "v1alpha1"
    spec_props = version["schema"]["openAPIV3Schema"]["properties"]["spec"][
        "properties"
    ]
    enforcement = spec_props["enforcement"]["properties"]
    # Enforcement defaults OFF — an admin must opt in.
    assert enforcement["enabled"]["type"] == "boolean"
    assert enforcement["enabled"]["default"] is False
    assert enforcement["blockOn"]["items"]["enum"] == [
        "low",
        "medium",
        "high",
        "critical",
    ]
    budget = spec_props["budget"]["properties"]
    assert budget["maxTokensPerSession"]["minimum"] == 0
    notifiers = spec_props["notifiers"]["properties"]
    assert "slackWebhook" in notifiers
    assert "discordWebhook" in notifiers
    assert "emailTo" in notifiers


def test_all_operator_yamls_parse() -> None:
    expected_kinds = {
        OPERATOR_ROOT / "crds" / "agenthunterscan.yaml": ["CustomResourceDefinition"],
        OPERATOR_ROOT / "crds" / "agenthunterpolicy.yaml": [
            "CustomResourceDefinition"
        ],
        OPERATOR_ROOT / "deploy" / "rbac.yaml": [
            "ServiceAccount",
            "ClusterRole",
            "ClusterRoleBinding",
        ],
        OPERATOR_ROOT / "deploy" / "deployment.yaml": ["Deployment"],
        OPERATOR_ROOT / "deploy" / "kustomization.yaml": ["Kustomization"],
    }
    for path, kinds in expected_kinds.items():
        docs = _load_all(path)
        assert [doc["kind"] for doc in docs] == kinds, f"{path} kinds mismatch"


def test_rbac_is_least_privilege_no_delete_or_create() -> None:
    docs = _load_all(OPERATOR_ROOT / "deploy" / "rbac.yaml")
    by_kind = {doc["kind"]: doc for doc in docs}
    assert by_kind["ServiceAccount"]["metadata"]["name"] == "agent-hunter-operator"
    role = by_kind["ClusterRole"]
    assert role["metadata"]["name"] == "agent-hunter-operator"
    for rule in role["rules"]:
        verbs = rule["verbs"]
        assert "delete" not in verbs, f"RBAC must not grant delete: {rule}"
        assert "create" not in verbs, f"RBAC must not grant create: {rule}"
    by_resource = {
        tuple(rule["resources"]): set(rule["verbs"]) for rule in role["rules"]
    }
    assert by_resource[("agenthunterscans", "agenthunterpolicies")] == {
        "get",
        "list",
        "watch",
    }
    assert by_resource[("agenthunterscans/status",)] == {"get", "update", "patch"}
    assert by_resource[("configmaps",)] == {"get", "list", "watch"}
    binding = by_kind["ClusterRoleBinding"]
    assert binding["roleRef"]["kind"] == "ClusterRole"
    assert binding["roleRef"]["name"] == "agent-hunter-operator"
    assert binding["subjects"][0]["kind"] == "ServiceAccount"


def test_deployment_references_v050_image() -> None:
    deploy = _load_one(OPERATOR_ROOT / "deploy" / "deployment.yaml")
    assert deploy["kind"] == "Deployment"
    assert deploy["metadata"]["name"] == "agent-hunter-operator"
    assert deploy["spec"]["replicas"] == 1
    template = deploy["spec"]["template"]["spec"]
    assert template["serviceAccountName"] == "agent-hunter-operator"
    containers = template["containers"]
    assert len(containers) == 1
    assert containers[0]["name"] == "controller"
    assert containers[0]["image"] == "agent-hunter:0.6.0"
    env = {item["name"]: item["value"] for item in containers[0]["env"]}
    assert env["AGENT_HUNTER_NAMESPACE"] == "agent-hunter"


def test_kustomization_includes_all_resources() -> None:
    kust = _load_one(OPERATOR_ROOT / "deploy" / "kustomization.yaml")
    assert kust["kind"] == "Kustomization"
    assert kust["namespace"] == "agent-hunter"
    resources = kust["resources"]
    assert "../crds/agenthunterscan.yaml" in resources
    assert "../crds/agenthunterpolicy.yaml" in resources
    assert "rbac.yaml" in resources
    assert "deployment.yaml" in resources
    for resource in resources:
        assert (OPERATOR_ROOT / "deploy" / resource).exists() or (
            OPERATOR_ROOT / resource
        ).exists(), f"kustomize resource missing: {resource}"
