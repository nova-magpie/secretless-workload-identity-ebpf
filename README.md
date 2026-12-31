# Secretless Workload Identity + eBPF Runtime Gate

Fail-closed checks that a Kubernetes workload's "secretless" cloud identity is
actually bound to that workload — plus deterministic generation of Tetragon
TracingPolicies that enforce what the workload may exec and where it may
connect.

## Why

Secretless identity (EKS Pod Identity / IRSA, Azure Workload Identity,
SPIFFE/SPIRE) removes static cloud keys, but the failure modes move to the
binding: a role whose trust policy names the wrong service account, one
shared role across namespaces, an unpinned token audience, a SPIFFE ID that
does not match the namespace/service account, or — the classic — someone
quietly putting `AWS_ACCESS_KEY_ID` back into env "temporarily". Each of
those silently re-opens the blast radius secretless identity was meant to
close. This gate checks the binding before deploy, and the generated
TracingPolicy is the runtime half: even with a correct identity, the process
may only exec declared binaries and connect to declared destinations.

## Architecture

```text
 workloads.json ──► identity_gate.py validate ──► PASS / FAIL + reasons
 (ns, SA, image,      │  SPIFFE ID == spiffe://<domain>/ns/<ns>/sa/<sa>
  SPIFFE ID, env,     │  no static credential env vars
  cloud role,         │  trust subject == system:serviceaccount:<ns>:<sa>
  trust subject,      │  one cloud role per workload (no sharing)
  audience)           └  audience pinned per provider

 spec.json ───────► identity_gate.py generate-policy ──► TracingPolicy YAML
 (allowed binaries,   rejects: allow-all binaries,
  egress CIDR/ports,          0.0.0.0/0 without explicit flag,
  action)                     invalid CIDR/ports/actions
                              deterministic, sorted output
```

## Usage

```bash
# Validate identities (and optionally the policy spec) — exit 1 on FAIL
python3 identity_gate.py validate \
  --workloads fixtures/healthy-workloads.json \
  --spec fixtures/healthy-spec.json

# Generate Tetragon TracingPolicy YAML
python3 identity_gate.py generate-policy \
  --spec fixtures/healthy-spec.json \
  --out examples/generated-tracingpolicy.yaml

# Tests + demo
python3 -m unittest discover -s tests -v
./demo.sh
```

## What is checked

| Check | Rule |
|---|---|
| SPIFFE ID | exactly `spiffe://<trustDomain>/ns/<namespace>/sa/<serviceAccount>` |
| Static credentials | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AZURE_CLIENT_SECRET`, etc. in env fail |
| Trust subject | exactly `system:serviceaccount:<namespace>:<serviceAccount>` |
| Role sharing | same cloud role used by more than one workload fails (cross-namespace called out) |
| Audience | AWS: `sts.amazonaws.com`, Azure: `api://AzureADTokenExchange` |
| Policy spec | no allow-all/relative binaries; `0.0.0.0/0` egress only with `allowBroadEgress: true`; valid CIDRs/ports; action `Sigkill` or `Post` |

## Honest limits

- **Prototype, not production.** Python 3 standard library only; inputs are
  JSON descriptions you supply — it does not read a live cluster, cloud IAM,
  or SPIRE server, so it can only check what the JSON claims.
- **Generated TracingPolicy YAML is not applied or tested on a cluster.**
  The shape follows Tetragon's `TracingPolicyNamespaced` (process_exec +
  tcp_connect hooks), but selector semantics (especially `tcp_connect`
  argument matching) must be reviewed and tested against your Tetragon
  version before enforcing with `Sigkill`; start with `Post`.
- No eBPF is compiled or loaded here; Tetragon does that on the node.
- SPIFFE/SPIRE registration is shown as an example
  (`examples/spire-registration-entry.txt`), not executed.
- Image digest pinning, admission control, and cloud-side trust-policy
  fetching are out of scope for v1.

## 60-second interview story

"Static cloud keys in pods are the credential-leak story that never dies, so
the fix is secretless identity — but I noticed the binding is where it breaks:
shared roles, wrong trust subjects, unpinned audiences, keys creeping back
into env. I built a fail-closed gate that validates the SPIFFE ID, trust
subject, audience and role-per-workload binding from a workload inventory,
and generates Tetragon TracingPolicies from a small spec — allowed binaries
and egress per workload, Sigkill or Post — rejecting overly broad specs like
allow-all binaries or 0.0.0.0/0 egress unless explicitly flagged. It's a
prototype: JSON in, deterministic YAML out, not cluster-tested, and I'd start
in Post mode before enforcing."
