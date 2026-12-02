"""Public contract tests for image admission."""

from __future__ import annotations

import copy

import pytest

from kimg import (
    advance_admission,
    apply_mutations,
    check_rules,
    match_rule,
    open_admission,
    parse_image,
    parse_policy,
    parse_rule,
    run_admission,
)

DIGEST = "sha256:" + "ab" * 32
STRICT = {
    "name": "deny-latest",
    "match": {
        "namespaces": ["prod"],
        "labels": {"tier": "backend"},
        "image": "registry.example.com/team/*",
    },
    "mutate": {"labels": {"managed": "true"}},
    "validate": {"deny_tags": ["latest"], "require_digest": True},
}
TEAM = {
    "name": "add-team",
    "match": {"namespaces": ["*"]},
    "mutate": {"labels": {"team": "core"}},
}


def test_image_references() -> None:
    parsed = parse_image("registry.example.com/team/app:1.2.3@" + DIGEST)
    assert parsed["registry"] == "registry.example.com"
    assert parsed["repository"] == "team/app"
    assert parsed["tag"] == "1.2.3"
    assert parsed["digest"] == "ab" * 32
    assert parsed["canonical"] == "registry.example.com/team/app:1.2.3@" + DIGEST
    assert parse_image("registry.example.com/team/app")["tag"] == "latest"
    with pytest.raises(ValueError):
        parse_image("registry.example.com/Team/app:1.0")
    with pytest.raises(ValueError):
        parse_image("registry.example.com/team/app:1.2.3-RC1")
    with pytest.raises(ValueError):
        parse_image("registry.example.com/team/app@sha256:abc")
    with pytest.raises(ValueError):
        parse_image("registry.example.com/team/app@sha256:" + "AB" * 32)
    with pytest.raises(ValueError):
        parse_image("myregistry/team/app:1.0")
    with pytest.raises(ValueError):
        parse_image("registry.example.com/team/app:")


def test_rule_and_policy_text() -> None:
    parsed = parse_rule(STRICT)
    assert parsed["name"] == "deny-latest"
    assert parsed["match"]["image"] == "registry.example.com/team/*"
    assert parsed["validate"]["require_digest"] is True
    assert parse_rule(TEAM)["mutate"]["labels"] == {"team": "core"}
    with pytest.raises(ValueError):
        parse_rule(dict(STRICT, name="ab"))
    with pytest.raises(ValueError):
        parse_rule(dict(STRICT, name="deny-"))
    with pytest.raises(ValueError):
        parse_rule(dict(STRICT, name="Deny-Late"))
    with pytest.raises(ValueError):
        parse_rule(dict(STRICT, match={"namespaces": []}))
    with pytest.raises(ValueError):
        parse_rule(dict(STRICT, match={"namespaces": ["prod"], "labels": {"tier": 1}}))
    with pytest.raises(ValueError):
        parse_rule(dict(STRICT, match={"namespaces": ["prod"], "image": "a*b"}))
    with pytest.raises(ValueError):
        parse_rule(dict(STRICT, validate={"require_digest": "yes"}))
    policy = parse_policy([STRICT, TEAM])
    assert policy["names"] == ["deny-latest", "add-team"]
    with pytest.raises(ValueError):
        parse_policy([STRICT, STRICT])
    with pytest.raises(ValueError):
        parse_policy([])


def test_matching_namespaces_labels_and_images() -> None:
    rule = parse_rule(
        {
            "name": "prod-backend",
            "match": {
                "namespaces": ["prod", "staging"],
                "labels": {"tier": "backend", "region": "eu"},
                "image": "registry.example.com/team/*",
            },
        }
    )
    image = parse_image("registry.example.com/team/app:1.0.0")
    context = {"namespace": "staging", "labels": {"tier": "backend", "region": "eu"}}
    assert match_rule(rule, image, context) is True
    assert match_rule(rule, image, {"namespace": "staging", "labels": {"tier": "backend"}}) is False
    assert match_rule(rule, image, {"namespace": "dev", "labels": {"tier": "backend", "region": "eu"}}) is False
    other = parse_image("registry.example.com/other/app:1.0.0")
    assert match_rule(rule, other, context) is False


def test_mutation_preserves_input_and_validation_collects() -> None:
    image = parse_image("registry.example.com/team/app:latest")
    image["labels"] = {"existing": "yes"}
    before = copy.deepcopy(image)
    rules = parse_policy([STRICT, TEAM])["rules"]
    mutated = apply_mutations(rules, image)
    assert mutated["labels"] == {"existing": "yes", "managed": "true", "team": "core"}
    assert image == before
    assert mutated is not image
    assert check_rules(rules, image) == ["tag:latest", "digest"]
    assert check_rules(rules, parse_image("registry.example.com/team/app:1.0.0@" + DIGEST)) == []


def test_admission_pipeline_is_staged() -> None:
    policy = [STRICT, TEAM]
    context = {"namespace": "prod", "labels": {"tier": "backend"}}
    result = run_admission(policy, "registry.example.com/team/app:1.0.0@" + DIGEST, context)
    assert result == {
        "admitted": True,
        "decision": "allow",
        "matched": ["deny-latest", "add-team"],
        "labels": {"managed": "true", "team": "core"},
        "violations": [],
    }
    session = open_admission(policy, "registry.example.com/team/app:1.0.0@" + DIGEST, context)
    with pytest.raises(ValueError):
        advance_admission(session, "mutated")
    matched = advance_admission(session, "matched")
    with pytest.raises(ValueError):
        advance_admission(matched, "matched")
    mutated = advance_admission(matched, "mutated")
    validated = advance_admission(mutated, "validated")
    reported = advance_admission(validated, "reported")
    assert reported["result"]["admitted"] is True
    assert session["stage"] == "received"
    assert session["rules"] is None
    denied = run_admission(policy, "registry.example.com/team/app:latest", context)
    assert denied["admitted"] is False
    assert denied["decision"] == "deny"
    assert denied["violations"] == ["tag:latest", "digest"]