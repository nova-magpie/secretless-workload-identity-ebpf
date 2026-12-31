import copy
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import identity_gate as gate

FIXTURES = pathlib.Path(__file__).resolve().parents[1] / "fixtures"


def load(name):
    return json.loads((FIXTURES / name).read_text())


class WorkloadValidationTests(unittest.TestCase):
    def setUp(self):
        self.healthy = load("healthy-workloads.json")

    def test_healthy_passes(self):
        self.assertEqual(gate.validate_workloads(self.healthy), [])

    def test_broken_fixture_fails_with_named_reasons(self):
        reasons = gate.validate_workloads(load("broken-workloads.json"))
        text = "\n".join(reasons)
        self.assertIn("spiffeId", text)
        self.assertIn("AWS_ACCESS_KEY_ID", text)
        self.assertIn("shared", text)
        self.assertIn("trustSubject", text)
        self.assertIn("audience", text)

    def test_mismatched_spiffe_id_fails(self):
        doc = copy.deepcopy(self.healthy)
        doc["workloads"][0]["spiffeId"] = "spiffe://prod.example.org/ns/payments/sa/other"
        self.assertTrue(any("spiffeId" in r for r in gate.validate_workloads(doc)))

    def test_wrong_trust_domain_fails(self):
        doc = copy.deepcopy(self.healthy)
        doc["trustDomain"] = "evil.example.org"
        self.assertTrue(gate.validate_workloads(doc))

    def test_static_azure_secret_fails(self):
        doc = copy.deepcopy(self.healthy)
        doc["workloads"][1]["env"] = {"AZURE_CLIENT_SECRET": "x"}
        self.assertTrue(any("AZURE_CLIENT_SECRET" in r for r in gate.validate_workloads(doc)))

    def test_shared_role_across_namespaces_fails(self):
        doc = copy.deepcopy(self.healthy)
        doc["workloads"][1]["cloud"] = {
            "provider": "aws",
            "roleArn": doc["workloads"][0]["cloud"]["roleArn"],
            "trustSubject": "system:serviceaccount:orders:orders-worker",
            "audience": "sts.amazonaws.com",
        }
        self.assertTrue(any("across namespaces" in r for r in gate.validate_workloads(doc)))

    def test_trust_subject_mismatch_fails(self):
        doc = copy.deepcopy(self.healthy)
        doc["workloads"][0]["cloud"]["trustSubject"] = "system:serviceaccount:kube-system:default"
        self.assertTrue(any("trustSubject" in r for r in gate.validate_workloads(doc)))

    def test_unpinned_audience_fails(self):
        doc = copy.deepcopy(self.healthy)
        doc["workloads"][0]["cloud"]["audience"] = "https://example.org"
        self.assertTrue(any("audience" in r for r in gate.validate_workloads(doc)))

    def test_empty_workloads_fail_closed(self):
        self.assertTrue(gate.validate_workloads({"trustDomain": "x", "workloads": []}))

    def test_unknown_provider_fails(self):
        doc = copy.deepcopy(self.healthy)
        doc["workloads"][0]["cloud"]["provider"] = "gcp"
        self.assertTrue(gate.validate_workloads(doc))


class SpecAndGenerationTests(unittest.TestCase):
    def setUp(self):
        self.spec = load("healthy-spec.json")

    def test_healthy_spec_passes(self):
        self.assertEqual(gate.validate_spec(self.spec), [])

    def test_broad_spec_rejected(self):
        reasons = gate.validate_spec(load("broken-spec.json"))
        text = "\n".join(reasons)
        self.assertIn("overly broad", text)
        self.assertIn("whole internet", text)

    def test_broad_egress_allowed_only_with_explicit_flag(self):
        doc = {"workloads": [{"name": "a", "namespace": "n",
                              "allowedBinaries": ["/bin/a"], "allowBroadEgress": True,
                              "egress": [{"cidr": "0.0.0.0/0", "ports": [443]}]}]}
        self.assertEqual(gate.validate_spec(doc), [])

    def test_invalid_cidr_and_port_rejected(self):
        doc = {"workloads": [{"name": "a", "namespace": "n",
                              "allowedBinaries": ["/bin/a"],
                              "egress": [{"cidr": "999.0.0.0/8", "ports": [70000]}]}]}
        self.assertTrue(gate.validate_spec(doc))

    def test_generation_is_deterministic_and_sorted(self):
        shuffled = copy.deepcopy(self.spec)
        shuffled["workloads"].reverse()
        shuffled["workloads"][1]["allowedBinaries"].reverse()
        self.assertEqual(
            gate.generate_tracing_policies(self.spec),
            gate.generate_tracing_policies(shuffled),
        )

    def test_generated_yaml_shape(self):
        yaml_text = gate.generate_tracing_policies(self.spec)
        self.assertIn("kind: TracingPolicyNamespaced", yaml_text)
        self.assertIn("call: process_exec", yaml_text)
        self.assertIn("call: tcp_connect", yaml_text)
        self.assertIn("action: Sigkill", yaml_text)
        self.assertIn('"/usr/local/bin/payments-api"', yaml_text)
        self.assertIn("namespace: payments", yaml_text)

    def test_generation_refuses_invalid_spec(self):
        with self.assertRaises(ValueError):
            gate.generate_tracing_policies(load("broken-spec.json"))


if __name__ == "__main__":
    unittest.main()
