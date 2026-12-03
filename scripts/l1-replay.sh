#!/usr/bin/env bash
# Deterministic L1 replay for the failure classes recorded in #3287.
# It intentionally uses focused test names so a failure points at one contract.
set -euo pipefail

if [[ -z "${ARTEX_PG_DSN:-}" ]]; then
  echo "ARTEX_PG_DSN is required for DB-backed L1 cases" >&2
  exit 2
fi

echo "== egress envelope / policy denials"
go test ./internal/egress -run 'TestGuardPivot|TestGuardDirect' -count=1

echo "== net_probe all-denied false-negative"
go test ./agent -run 'TestNetProbeReportsAllPolicyDenials|TestNetProbeMixedResultsStaySuccessful' -count=1

echo "== proxy Host header / URL destination"
go test ./traffic -run 'TestEgressGateUsesURLHostNotHostHeader' -count=1

echo "== local-only ledger tools and path boundary"
go test ./agent -run 'TestReadOutputAcceptsAbsolutePathInsideRoot|TestReadOutputRejectsAbsolutePathOutsideRoot|TestReadOutputRejectsTraversalAndSymlinkEscape' -count=1

echo "== add_intent input envelopes"
go test ./agent -run 'TestInputNormIntentEnvelope|TestInputNormIntentDetailsArray|TestInputNormToolArrays' -count=1

echo "== strict proof gate / environment termination"
go test ./agent -run 'TestValidateProofAnchorRejectsLocalDiagnostics|TestProofEvidenceRejectsEnvironmentTermination' -count=1

echo "== same-address instance history"
go test ./db -run 'TestSamePivotNameKeepsSupersededInstance|TestUpsertTaskFootholdReactivatesSameName' -count=1

echo "== forwarded rule freshness and archive canary"
go test ./server -run 'TestForwardedEgressUsesCurrentTaskRules|TestArchiveRedactionCoversTablesAndLLMStream' -count=1

if [[ "${ARTEX_L2:-0}" == "1" ]]; then
  echo "== L2 four-container tool chain"
  go test -tags l2lab ./agent -run 'TestL2DockerLab' -count=1
else
  echo "== L2 skipped (set ARTEX_L2=1 to run the Docker lab)"
fi

echo "L1 replay passed"
