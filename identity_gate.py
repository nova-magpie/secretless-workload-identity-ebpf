#!/usr/bin/env python3
"""Secretless workload identity gate + Tetragon TracingPolicy generator.

Narrowed v1 prototype (stdlib only, no cluster, no eBPF loading):

1. Validate a JSON description of Kubernetes workloads that are supposed to
   use secretless cloud identity (EKS Pod Identity / IRSA, Azure Workload
   Identity, SPIFFE/SPIRE). Fail closed on the mistakes that quietly turn
   "secretless" back into "static keys in env":
     - SPIFFE ID must be exactly spiffe://<trust-domain>/ns/<ns>/sa/<sa>
     - no static cloud credentials in env (AWS_ACCESS_KEY_ID and friends)
     - cloud role trust subject must be system:serviceaccount:<ns>:<sa>
     - one cloud role per workload; a role shared across namespaces fails
     - token audience pinned (sts.amazonaws.com / api://AzureADTokenExchange)

2. Generate deterministic Tetragon TracingPolicy YAML (process_exec +
   tcp_connect hooks) from a small JSON spec, rejecting overly broad specs
   (allow-all binaries, 0.0.0.0/0 egress without an explicit flag).

Generated policies are a starting point for review. They are NOT applied to
or tested on a real cluster by this tool.
"""

import argparse
import ipaddress
import json
import sys

STATIC_CREDENTIAL_ENV = {
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AZURE_CLIENT_SECRET",
    "AZURE_CLIENT_CERTIFICATE_PASSWORD",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GCP_SERVICE_ACCOUNT_KEY",
}

EXPECTED_AUDIENCE = {
    "aws": "sts.amazonaws.com",
    "azure": "api://AzureADTokenExchange",
}

VALID_ACTIONS = {"Sigkill", "Post"}


def expected_spiffe_id(trust_domain, namespace, service_account):
    return f"spiffe://{trust_domain}/ns/{namespace}/sa/{service_account}"


def expected_subject(namespace, service_account):
    return f"system:serviceaccount:{namespace}:{service_account}"


def validate_workloads(doc):
    """Return a list of failure reasons (empty == PASS). Fail closed."""
    reasons = []
    if not isinstance(doc, dict):
        return ["workloads document is not a JSON object"]
    trust_domain = doc.get("trustDomain")
    if not trust_domain or not isinstance(trust_domain, str):
        reasons.append("missing trustDomain")
        trust_domain = ""
    workloads = doc.get("workloads")
    if not isinstance(workloads, list) or not workloads:
        reasons.append("no workloads declared (empty inventory fails closed)")
        return reasons

    role_namespaces = {}
    role_workloads = {}

    for i, w in enumerate(workloads):
        label = w.get("name") or f"workload[{i}]"
        ns = w.get("namespace")
        sa = w.get("serviceAccount")
        if not ns or not sa:
            reasons.append(f"{label}: missing namespace/serviceAccount")
            continue
        if not w.get("image"):
            reasons.append(f"{label}: missing image")

        want_spiffe = expected_spiffe_id(trust_domain, ns, sa)
        if w.get("spiffeId") != want_spiffe:
            reasons.append(
                f"{label}: spiffeId {w.get('spiffeId')!r} != expected {want_spiffe!r}"
            )

        env = w.get("env") or {}
        if not isinstance(env, dict):
            reasons.append(f"{label}: env is not an object")
            env = {}
        for key in sorted(env):
            if key.upper() in STATIC_CREDENTIAL_ENV:
                reasons.append(
                    f"{label}: static credential env var {key} present "
                    "(secretless identity must not ship keys)"
                )

        cloud = w.get("cloud") or {}
        provider = cloud.get("provider")
        if provider not in EXPECTED_AUDIENCE:
            reasons.append(
                f"{label}: cloud.provider {provider!r} not in {sorted(EXPECTED_AUDIENCE)}"
            )
            continue
        role = cloud.get("roleArn") or cloud.get("managedIdentityId") or cloud.get("identityId")
        if not role:
            reasons.append(f"{label}: no cloud role/identity declared")
        else:
            role_namespaces.setdefault(role, set()).add(ns)
            role_workloads.setdefault(role, []).append(label)

        want_sub = expected_subject(ns, sa)
        if cloud.get("trustSubject") != want_sub:
            reasons.append(
                f"{label}: trustSubject {cloud.get('trustSubject')!r} != expected {want_sub!r} "
                "(role can be assumed by the wrong service account)"
            )
        want_aud = EXPECTED_AUDIENCE[provider]
        if cloud.get("audience") != want_aud:
            reasons.append(
                f"{label}: audience {cloud.get('audience')!r} != pinned {want_aud!r}"
            )

    for role in sorted(role_workloads):
        users = role_workloads[role]
        if len(users) > 1:
            namespaces = sorted(role_namespaces[role])
            scope = (
                f"across namespaces {namespaces}"
                if len(namespaces) > 1
                else f"within namespace {namespaces}"
            )
            reasons.append(
                f"cloud role {role} shared by workloads {sorted(users)} {scope} "
                "(one role per workload)"
            )
    return reasons


def validate_spec(doc):
    """Return failure reasons for a policy spec (empty == PASS)."""
    reasons = []
    if not isinstance(doc, dict):
        return ["policy spec is not a JSON object"]
    workloads = doc.get("workloads")
    if not isinstance(workloads, list) or not workloads:
        return ["policy spec declares no workloads (fails closed)"]

    for i, w in enumerate(workloads):
        label = w.get("name") or f"spec[{i}]"
        if not w.get("namespace"):
            reasons.append(f"{label}: missing namespace")

        binaries = w.get("allowedBinaries")
        if not isinstance(binaries, list) or not binaries:
            reasons.append(f"{label}: allowedBinaries empty (declare what may exec)")
        else:
            for b in binaries:
                if b in ("*", "/*", "/") or not str(b).startswith("/"):
                    reasons.append(
                        f"{label}: allowedBinary {b!r} is overly broad or not an absolute path"
                    )

        action = w.get("action", "Sigkill")
        if action not in VALID_ACTIONS:
            reasons.append(f"{label}: action {action!r} not in {sorted(VALID_ACTIONS)}")

        egress = w.get("egress") or []
        if not isinstance(egress, list):
            reasons.append(f"{label}: egress is not a list")
            continue
        for rule in egress:
            cidr = rule.get("cidr", "")
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                reasons.append(f"{label}: invalid egress CIDR {cidr!r}")
                continue
            if net.prefixlen == 0 and not w.get("allowBroadEgress"):
                reasons.append(
                    f"{label}: egress {cidr} is the whole internet; "
                    "set allowBroadEgress: true explicitly if you really mean it"
                )
            ports = rule.get("ports") or []
            if not ports:
                reasons.append(f"{label}: egress {cidr} declares no ports")
            for p in ports:
                if not isinstance(p, int) or not (1 <= p <= 65535):
                    reasons.append(f"{label}: invalid egress port {p!r}")
    return reasons


def _yaml_str(value):
    return json.dumps(str(value))


def generate_tracing_policies(doc):
    """Deterministic TracingPolicy YAML text for a valid spec.

    Shape follows Tetragon's TracingPolicyNamespaced: process_exec hook
    allowing only the declared binaries (everything else gets the workload's
    action), tcp_connect hook for declared egress. Generated text for
    review -- not applied, not cluster-tested.
    """
    reasons = validate_spec(doc)
    if reasons:
        raise ValueError("invalid spec: " + "; ".join(reasons))

    docs = []
    for w in sorted(doc["workloads"], key=lambda x: (x["namespace"], x["name"])):
        name = w["name"]
        ns = w["namespace"]
        action = w.get("action", "Sigkill")
        binaries = sorted(set(w["allowedBinaries"]))
        egress = sorted(w.get("egress") or [], key=lambda r: (r["cidr"], sorted(r["ports"])))
        lines = [
            "apiVersion: cilium.io/v1alpha1",
            "kind: TracingPolicyNamespaced",
            "metadata:",
            f"  name: {name}-runtime-policy",
            f"  namespace: {ns}",
            "spec:",
            "  podSelector:",
            "    matchLabels:",
            f"      app: {name}",
            "  kprobes:",
            "    # Only declared binaries may exec; anything else is enforced.",
            "    - call: process_exec",
            "      syscall: false",
            "      selectors:",
            "        - matchBinaries:",
            "            - operator: In",
            "              values:",
        ]
        lines += [f"                - {_yaml_str(b)}" for b in binaries]
        lines += [
            "          matchActions:",
            "            - action: Post",
            "        - matchActions:",
            f"            - action: {action}",
        ]
        if egress:
            lines += [
                "    # Declared egress destinations/ports for this workload.",
                "    - call: tcp_connect",
                "      syscall: false",
                "      selectors:",
            ]
            for rule in egress:
                ports = ", ".join(str(p) for p in sorted(set(rule["ports"])))
                lines += [
                    f"        # egress {rule['cidr']} ports [{ports}]",
                    "        - matchArgs:",
                    "            - index: 0",
                    "              operator: DAddr",
                    "              values:",
                    f"                - {_yaml_str(rule['cidr'])}",
                    "          matchActions:",
                    "            - action: Post",
                ]
            lines += [
                "        - matchActions:",
                f"            - action: {action}",
            ]
        docs.append("\n".join(lines) + "\n")
    return "---\n".join(docs)


def _load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def cmd_validate(args):
    reasons = []
    try:
        reasons += validate_workloads(_load_json(args.workloads))
    except (OSError, json.JSONDecodeError) as exc:
        reasons.append(f"cannot read workloads: {exc}")
    if args.spec:
        try:
            reasons += validate_spec(_load_json(args.spec))
        except (OSError, json.JSONDecodeError) as exc:
            reasons.append(f"cannot read spec: {exc}")
    if reasons:
        print("FAIL: secretless workload identity gate")
        for r in reasons:
            print(f"  - {r}")
        return 1
    print("PASS: workloads use secretless, correctly bound identities.")
    return 0


def cmd_generate(args):
    try:
        doc = _load_json(args.spec)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"FAIL: cannot read spec: {exc}")
        return 1
    try:
        yaml_text = generate_tracing_policies(doc)
    except ValueError as exc:
        print(f"FAIL: {exc}")
        return 1
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(yaml_text)
        print(f"Wrote {args.out}")
    else:
        sys.stdout.write(yaml_text)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="validate workload identities (+ optional policy spec)")
    p_val.add_argument("--workloads", required=True)
    p_val.add_argument("--spec")
    p_val.set_defaults(func=cmd_validate)

    p_gen = sub.add_parser("generate-policy", help="generate Tetragon TracingPolicy YAML from a spec")
    p_gen.add_argument("--spec", required=True)
    p_gen.add_argument("--out")
    p_gen.set_defaults(func=cmd_generate)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
