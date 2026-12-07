#!/usr/bin/env bash
# Deterministic L1 replay for the failure classes recorded in #3287.
# These cases exercise protections without running the multihost lab.
set -euo pipefail

if [[ -z "${ARTEX_PG_DSN:-}" ]]; then
  echo "ARTEX_PG_DSN is required for DB-backed L1 cases" >&2
  exit 2
fi
if ! command -v jq >/dev/null; then
  echo "jq is required to check L1 test results" >&2
  exit 2
fi

export ARTEX_OAST_DISABLED=1

run_tests() {
  local package=$1 pattern
  shift
  printf -v pattern '%s|' "$@"
  printf '== %s\n' "$package"
  go test -json -count=1 -parallel 1 "$package" -run "^(${pattern%|})$" |
    jq -sr --args '
      (.[] | select(.Output != null) | .Output | rtrimstr("\n")),
      ([.[] | select(.Action == "pass" and .Test != null) | .Test] as $passed
       | ($ARGS.positional - $passed) as $missing
       | [.[] | select(.Action == "skip" and .Test != null) | .Test] as $skipped
       | if ($skipped | length) != 0 then error("tests skipped: " + ($skipped | join(", ")))
         elif ($missing | length) != 0 then error("tests did not pass: " + ($missing | join(", ")))
         else empty end)
    ' "$@"
}

run_tests ./internal/egress TestGuardDirect TestGuardPivot TestGuardUsesCurrentTaskAuthorizedCIDRs
run_tests ./internal/netprobe TestProbeBatchReportsPortStates TestProbeBatchMixedStatesAndDeniedHost \
  TestProbeMarksPolicyDeniedPorts TestProbeTwoPhaseFingerprintsOnlyOpenPorts \
  TestProbeBatchFallsBackWhenAStateIsMissing
run_tests ./internal/pivot TestSOCKSPolicyDenialAudited \
  TestHTTPBridgeHalfTwoWayDeadlineAndClose TestHTTPBridgeHalfSurvivesBufferingProxy \
  TestHTTPBridgeProbeBatchObjectStates TestHTTPBridgeProbeBatchLegacyArray \
  TestHTTPBridgeProbeBatchRejectsMissingObjectState
run_tests ./traffic TestEgressGateUsesURLHostNotHostHeader
run_tests ./agent \
  TestCaptureApprovalLifecycle \
  TestCaptureRunRedactsRegisteredSecretFromFinalText TestCaptureRunRedactsRegisteredSecretFromProviderError \
  TestRedactAuditInputMasksEscapedSecret TestRedactAuditInputPreservesJSONNumber TestRedactAuditInputDiscardsMalformedJSON \
  TestNetProbeReportsAllPolicyDenials TestNetProbeMixedResultsStaySuccessful \
  TestReadOutputAcceptsAbsolutePathInsideRoot TestReadOutputRejectsAbsolutePathOutsideRoot \
  TestReadOutputRejectsTraversalAndSymlinkEscape \
  TestInputNormIntentEnvelope TestInputNormIntentDetailsArray TestInputNormToolArrays \
  TestCredentialVerifyHTTPDelegatesAndWritesMatrix TestCredentialVerifyStopsAtPerTargetAttemptLimit \
  TestSessionLoginChecksEgressBeforeSendingSecret TestSessionLoginStopsAtPerTargetAttemptLimit \
  TestCredentialVerifyHTTPRejectsMissingPivot TestRecordCredentialOutcomeWritesAuthOKFact \
  TestAutoCaptureCredentialFromRecentSteps TestRecordFactCredentialCandidatesAreEncryptedAndRedacted \
  TestCredentialVerifySSHInfersProtocolAndCaps TestCredentialVerifyRefusesWhenAttemptCountFails \
  TestVerifySSHCredentialRealHandshake \
  TestProveGoalRejectsUnsupportedProvenance TestProveGoalTxRejectsUnusableSourceEvidence \
  TestDBInspectRegistrationBindsCurrentFoothold TestFootholdZoneUsesLedgerInstanceID \
  TestFootholdGuardSkipsStaleInstanceEpoch TestFootholdGuardSkipsFingerprintMismatch \
  TestFootholdGuardKeepsMatchingIdentity TestClassifyLastBlocker \
  TestPlannerOverviewAndWorkerContextExposeLastBlocker \
  TestCredentialVerifyInfersTargetFromSiblingAssets TestCredentialVerifyRejectsAmbiguousInferredTarget \
  TestCredentialVerifyDBDispatchRecordsNetErr \
  TestProveOpenEndedGoalStaysOpenAndMarksPartial TestProveGoalToolReportsOpenEndedPartial \
  TestVerifiedDeliveriesCountsProvesEdges
run_tests ./db \
  TestUpsertIPRejectsUnknownFoothold TestAssetFootholdReferenceMigrationPreservesInventory TestFootholdCredentialArchiveRestore \
  TestSamePivotNameKeepsSupersededInstance TestUpsertTaskFootholdReactivatesSameName \
  TestRedactActivitySecretsScopesTask TestRedactLLMRecordSecretsScopesTaskAndColumns \
  TestSeedCredentialUntestedIsIdempotent TestCredentialBreakerUsesPolicy TestTaskListMetricsAll \
  TestTargetHealthAuthOKCountsAsTargetProgress \
  TestLLMUsageFirstEventPersistence TestLLMUsageMigratesLegacyTiming TestRestoreArchiveUsageTimingMapping
run_tests ./config TestRuntimePolicyDefaults
run_tests ./llmrec \
  TestStreamRecordsIdleCancellationCauseAndFinalGap TestStreamRecordsFirstContentAndMaxIdle \
  TestStreamWithoutContentRecordsOnlyFirstEvent TestStreamErrorWithoutEventsLeavesStreamTimingUnmeasured \
  TestCompleteLeavesStreamTimingUnmeasured
run_tests ./server \
  TestLLMRequestRedactsRegisteredSecretsWithoutRecording TestLLMRequestBlocksSignedThinkingContainingSecret \
  TestLLMRequestBlocksSignedToolArgumentsContainingSecret TestLLMRequestBlocksSecretInToolInputAndSchemaKeys \
  TestRecorderPersistsRawWireBodies \
  TestRedactKnownSecretsMasksLongerDescriptionTokenWhole TestRedactKnownSecretsReflectsCredentialChanges \
  TestLLMRecordResponseRedactsRegisteredSecret TestTaskDTOIncludesVerifiedDeliveries \
  TestRecorderRecordsGatewayQueueAndTTFTFromRealHTTP TestTaskGoalStatusUsesDeliveriesForOpenEndedGoals \
  TestEnvironmentTerminationFinishReason \
  TestEgressGateUsesDestinationPort TestForwardedEgressUsesCurrentTaskRules \
  TestTaskAuthorizedCIDRsHTTP TestTaskSuspendRevokesPivotLedger \
  TestArchiveRedactionCoversTablesAndLLMStream TestArchiveRedactionDecodesEscapedJSONLValues \
  TestArchiveRedactionRejectsMalformedJSONLWithoutReplacingFile TestArchiveManifestRedactionOnlyInspectsData \
  TestTaskArchivePackageFilesRoundTrip \
  TestTaskArchivePackageRejectsSensitiveMembers TestTaskArchivePackageRedactsWithoutTouchingStagedOriginals \
  TestTaskArchiveAPIQueueListAndLimits TestTaskArchiveRejectsUnreadableSecretAndKeepsOriginal \
  TestTaskLLMStreamIdleAbortsWithoutReplay

echo "L1 replay passed"
