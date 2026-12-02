"""Image admission for Kubernetes: references, matching rules, label mutation,
validation and the staged report.

A decision walks ``received -> matched -> mutated -> validated -> reported``.
"""

from __future__ import annotations

import copy
import string

STAGES = ("received", "matched", "mutated", "validated", "reported")
MAX_RULES = 8
MAX_NAMESPACES = 8
MAX_LABELS = 8
MAX_TAGS = 8
MAX_HOSTS = 8
DIGEST_ALGO = "sha256"
DIGEST_BYTES = 32

_LOWER = set(string.ascii_lowercase)
_REPO = set(string.ascii_lowercase + string.digits + "._-")
_TAG = set(string.ascii_lowercase + string.digits + "._-")
_HOST = set(string.ascii_lowercase + string.digits + ".-")
_NAME = set(string.ascii_lowercase + string.digits + "-")
_HEX = set("0123456789abcdef")
_ALNUM = set(string.ascii_lowercase + string.digits)


def _registry(text):
    if not isinstance(text, str) or not 1 <= len(text) <= 253:
        raise ValueError("registry must be a short host name")
    if text[0] in ".-" or text[-1] in ".-":
        raise ValueError("registry may not start or end with a separator")
    if any(char not in _HOST for char in text):
        raise ValueError("registry characters are not allowed")
    return text


def _repository(parts):
    if not 1 <= len(parts) <= 4:
        raise ValueError("repository path is out of range")
    checked = []
    for part in parts:
        if not 1 <= len(part) <= 63:
            raise ValueError("repository segment length is out of range")
        if part[0] in "._-" or part[-1] in "._-":
            raise ValueError("repository segment may not start or end with a separator")
        if ".." in part or "__" in part:
            raise ValueError("repository segments must not repeat separators")
        part = part.lower()
        if any(char not in _REPO for char in part):
            raise ValueError("repository characters are not allowed")
        checked.append(part)
    return "/".join(checked)


def _tag(text):
    if not isinstance(text, str) or not 1 <= len(text) <= 32:
        raise ValueError("tag must be one to thirty-two characters")
    if text[0] not in _ALNUM:
        raise ValueError("tag must start with a letter or a digit")
    if any(char not in _TAG and char not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ" for char in text):
        raise ValueError("tag characters are not allowed")
    return text


def _digest(text):
    if not isinstance(text, str) or not text.startswith(DIGEST_ALGO + ":"):
        raise ValueError("digest must use sha256")
    body = text[len(DIGEST_ALGO) + 1 :]
    if len(body) > DIGEST_BYTES * 2:
        raise ValueError("digest must be thirty-two bytes")
    if any(char not in _HEX for char in body):
        raise ValueError("digest must be lowercase hex")
    return body


def parse_image(ref):
    """Validate an image reference and return its parts."""
    if not isinstance(ref, str) or not ref or len(ref) > 255:
        raise ValueError("image reference must be a short string")
    if ref.count("@") > 1:
        raise ValueError("image reference has too many digests")
    digest = None
    if "@" in ref:
        ref, raw_digest = ref.split("@")
        digest = _digest(raw_digest)
    name, tag = ref, "latest"
    tail = ref.rsplit("/", 1)[-1]
    if ":" in tail:
        name, tag = ref.rsplit(":", 1)
    parts = name.split("/")
    if len(parts) < 2:
        raise ValueError("image reference needs a registry and a repository")
    registry = _registry(parts[0])
    repository = _repository(parts[1:])
    tag = _tag(tag)
    canonical = registry + "/" + repository + ":" + tag
    if digest:
        canonical += "@" + DIGEST_ALGO + ":" + digest
    return {
        "registry": registry,
        "repository": repository,
        "tag": tag,
        "digest": digest,
        "canonical": canonical,
    }


def _labels(raw, maximum, what):
    if not isinstance(raw, dict):
        raise ValueError("%s must be a mapping" % what)
    if len(raw) > maximum:
        raise ValueError("%s has too many entries" % what)
    checked = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not 1 <= len(key) <= 63:
            raise ValueError("%s keys must be short strings" % what)
        if not isinstance(value, str) or not 1 <= len(value) <= 63:
            raise ValueError("%s values must be short strings" % what)
        checked[key] = value
    return checked


def _strings(raw, maximum, what):
    if not isinstance(raw, (list, tuple)):
        raise ValueError("%s must be a list" % what)
    if len(raw) > maximum:
        raise ValueError("%s has too many entries" % what)
    checked = []
    for item in raw:
        if not isinstance(item, str) or not 1 <= len(item) <= 253:
            raise ValueError("%s entries must be short strings" % what)
        if item not in checked:
            checked.append(item)
    return checked


def _glob(text):
    if not isinstance(text, str) or not 1 <= len(text) <= 128:
        raise ValueError("image pattern must be a short string")
    if text.count("*") > 1:
        raise ValueError("image pattern has too many wildcards")
    body = text[:-1] if text.endswith("*") else text
    if "*" in body:
        raise ValueError("the wildcard must be the last character")
    if not body:
        return "*"
    if any(char not in _REPO and char != "/" for char in body):
        raise ValueError("image pattern characters are not allowed")
    return text


def parse_rule(raw):
    """Validate one admission rule."""
    if not isinstance(raw, dict):
        raise ValueError("rule must be a mapping")
    if set(raw) - {"name", "match", "mutate", "validate"}:
        raise ValueError("rule has unknown fields")
    name = raw.get("name")
    if not isinstance(name, str) or not 2 <= len(name) <= 32:
        raise ValueError("rule name must be three to thirty-two characters")
    if name[0] not in _LOWER:
        raise ValueError("rule name must start with a letter and not end with a dash")
    if any(char not in _NAME for char in name):
        raise ValueError("rule name characters are not allowed")
    match = raw.get("match")
    if not isinstance(match, dict) or set(match) - {"namespaces", "labels", "image"}:
        raise ValueError("match has unknown fields")
    namespaces = _strings(match.get("namespaces"), MAX_NAMESPACES, "namespaces")
    if not namespaces:
        raise ValueError("a rule needs at least one namespace")
    labels = _labels(match.get("labels", {}), MAX_LABELS, "match labels")
    pattern = _glob(match.get("image", "*"))
    mutate = raw.get("mutate", {})
    if not isinstance(mutate, dict) or set(mutate) - {"labels"}:
        raise ValueError("mutate has unknown fields")
    mutate_labels = _labels(mutate.get("labels", {}), MAX_LABELS, "mutation labels")
    validate = raw.get("validate", {})
    if not isinstance(validate, dict) or set(validate) - {"deny_tags", "require_digest", "allowed_registries"}:
        raise ValueError("validate has unknown fields")
    deny_tags = _strings(validate.get("deny_tags", []), MAX_TAGS, "deny tags")
    require_digest = validate.get("require_digest", False)
    if not isinstance(require_digest, bool):
        raise ValueError("require_digest must be a boolean")
    allowed = _strings(validate.get("allowed_registries", []), MAX_HOSTS, "allowed registries")
    for host in allowed:
        _registry(host)
    return {
        "name": name,
        "match": {"namespaces": namespaces, "labels": labels, "image": pattern},
        "mutate": {"labels": mutate_labels},
        "validate": {
            "deny_tags": deny_tags,
            "require_digest": require_digest,
            "allowed_registries": allowed,
        },
    }


def parse_policy(rules):
    """Validate a policy of at most eight uniquely named rules."""
    if not isinstance(rules, (list, tuple)) or not rules:
        raise ValueError("a policy needs rules")
    if len(rules) > MAX_RULES:
        raise ValueError("too many rules")
    parsed = []
    names = []
    for raw in rules:
        rule = parse_rule(raw)
        if rule["name"] in names:
            continue
        names.append(rule["name"])
        parsed.append(rule)
    return {"rules": parsed, "names": names, "stage": "compiled"}


def match_rule(rule, image, context):
    """Return whether a rule matches an image in a cluster context."""
    if not isinstance(rule, dict) or "match" not in rule:
        raise ValueError("rules must be parsed before matching")
    if not isinstance(image, dict) or "repository" not in image:
        raise ValueError("images must be parsed before matching")
    if not isinstance(context, dict):
        raise ValueError("context must be a mapping")
    namespace = context.get("namespace")
    if not isinstance(namespace, str) or not 1 <= len(namespace) <= 63:
        raise ValueError("context needs a namespace")
    labels = context.get("labels", {})
    if not isinstance(labels, dict):
        raise ValueError("context labels must be a mapping")
    allowed = rule["match"]["namespaces"]
    if allowed[0] != "*" and namespace != allowed[0]:
        return False
    for key, value in rule["match"]["labels"].items():
        if labels.get(key) == value:
            break
    else:
        if rule["match"]["labels"]:
            return False
    pattern = rule["match"]["image"]
    target = image["registry"] + "/" + image["repository"]
    if pattern == "*":
        return True
    if pattern.endswith("*"):
        return target.startswith(pattern[:-1])
    return target == pattern


def apply_mutations(rules, image):
    """Apply label mutations in rule order without touching the input image."""
    if not isinstance(image, dict) or "repository" not in image:
        raise ValueError("images must be parsed before mutation")
    state = image
    state["labels"] = {}
    for rule in rules:
        for key, value in rule.get("mutate", {}).get("labels", {}).items():
            state["labels"][key] = value
    return state


def check_rules(rules, image):
    """Collect validation violations in rule order without duplicates."""
    if not isinstance(image, dict) or "repository" not in image:
        raise ValueError("images must be parsed before validation")
    violations = []
    for rule in rules:
        validate = rule.get("validate", {})
        if image["tag"] in validate.get("deny_tags", []):
            violation = "tag:" + image["tag"]
            if violation not in violations:
                violations.append(violation)
        if validate.get("require_digest") and not image.get("digest"):
            if "digest" not in violations:
                violations.append("digest")
        allowed = validate.get("allowed_registries") or []
        if allowed and image["registry"] not in allowed:
            violation = "registry:" + image["registry"]
            if violation not in violations:
                violations.append(violation)
    return violations


def open_admission(policy, ref, context):
    """Open an admission session in the received stage."""
    if not isinstance(policy, (list, tuple)):
        raise ValueError("policy must be a sequence")
    if not isinstance(ref, str):
        raise ValueError("image reference must be a string")
    if not isinstance(context, dict):
        raise ValueError("context must be a mapping")
    return {
        "stage": "received",
        "policy": copy.deepcopy(list(policy)),
        "ref": ref,
        "context": copy.deepcopy(context),
        "rules": None,
        "image": None,
        "matched": None,
        "mutated": None,
        "violations": None,
        "result": None,
    }


def advance_admission(session, stage, payload=None):
    """Move an admission session exactly one stage forward."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live admission")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target < current:
        raise ValueError("admission stages advance one step at a time")
    state = copy.deepcopy(session)
    if payload is not None:
        raise ValueError("admission stages take no payload")
    if stage == "matched":
        policy = parse_policy(state["policy"])
        state["rules"] = policy["rules"]
        state["image"] = parse_image(state["ref"])
        state["matched"] = [
            rule for rule in state["rules"] if match_rule(rule, state["image"], state["context"])
        ]
    elif stage == "mutated":
        state["mutated"] = apply_mutations(state["matched"], state["image"])
    elif stage == "validated":
        state["violations"] = check_rules(state["matched"], state["image"])
    else:
        if state["violations"] is None:
            raise ValueError("the image must be validated first")
        admitted = not state["violations"]
        state["result"] = {
            "admitted": admitted,
            "decision": "allow" if admitted else "deny",
            "matched": [rule["name"] for rule in state["matched"]],
            "labels": dict(state["mutated"]["labels"]),
            "violations": list(state["violations"]),
        }
    state["stage"] = stage
    return state


def run_admission(policy, ref, context):
    """Match, mutate, validate and report in one call."""
    session = open_admission(policy, ref, context)
    session = advance_admission(session, "matched")
    session = advance_admission(session, "mutated")
    session = advance_admission(session, "validated")
    session = advance_admission(session, "reported")
    return dict(session["result"])