#!/usr/bin/env bash
# Healthy PASS, broken FAIL, generated policy printed. Exit 0 if all as expected.
set -u
cd "$(dirname "$0")"

echo "== Healthy workloads + spec (expect PASS) =="
python3 identity_gate.py validate --workloads fixtures/healthy-workloads.json --spec fixtures/healthy-spec.json || exit 1

echo
echo "== Broken workloads + spec (expect FAIL) =="
if python3 identity_gate.py validate --workloads fixtures/broken-workloads.json --spec fixtures/broken-spec.json; then
  echo "ERROR: broken fixture unexpectedly passed"; exit 1
fi

echo
echo "== Generated TracingPolicy (healthy spec) =="
python3 identity_gate.py generate-policy --spec fixtures/healthy-spec.json || exit 1

echo
echo "Demo OK: healthy PASS, broken FAIL, policy generated."
