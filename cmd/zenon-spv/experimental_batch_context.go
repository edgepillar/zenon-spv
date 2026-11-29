// SPDX-License-Identifier: MIT

package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/edgepillar/zenon-spv/internal/chain"
	"github.com/edgepillar/zenon-spv/internal/fetch"
	"github.com/edgepillar/zenon-spv/internal/proof"
	"github.com/edgepillar/zenon-spv/internal/verify"
)

const experimentalContextConfigCommand = "inspect-experimental-batch-context-config"
const experimentalContextQueryCommand = "query-experimental-batch-context"
const experimentalContextConfigUsage = "Usage: zenon-spv inspect-experimental-batch-context-config --config <path>\n"
const experimentalContextQueryUsage = "Usage: zenon-spv query-experimental-batch-context --config <path> --request <path> --expect-header-context <64-hex> --expect-query-context <64-hex> [--trusted-state <path> --expect-state-sha256 <64-hex>] [--compare-gateway] [--l2-storage-request <path> --l2-proof-result <path>] <bundle.json>\n"

type experimentalContextCheckpointReport struct {
	SHA256          string `json:"sha256"`
	Bytes           uint64 `json:"bytes"`
	ProviderHeaders uint32 `json:"provider_headers"`
	Trust           string `json:"trust"`
}

type experimentalContextCLIReport struct {
	SchemaVersion                 uint32                                          `json:"schema_version"`
	Command                       string                                          `json:"command"`
	Scope                         string                                          `json:"scope"`
	Status                        string                                          `json:"status"`
	ExitCode                      int                                             `json:"exit_code"`
	Error                         *reportError                                    `json:"error"`
	HeaderContext                 *verify.ExperimentalV3Context                   `json:"header_context"`
	QueryContext                  *verify.ExperimentalBatchContext                `json:"query_context"`
	Headers                       *experimentalCLIHeaderReport                    `json:"headers"`
	StateInput                    *experimentalContextCheckpointReport            `json:"state_input,omitempty"`
	StateOutput                   *experimentalContextStateOutput                 `json:"state_output,omitempty"`
	Result                        *verify.ExperimentalBatchContextResult          `json:"result"`
	Gateway                       *verify.ExperimentalBatchEntryGatewayComparison `json:"gateway_comparison"`
	L2Storage                     *verify.ExperimentalL2StorageResult             `json:"l2_storage,omitempty"`
	Persistence                   string                                          `json:"persistence"`
	RPCRequests                   uint32                                          `json:"rpc_requests"`
	ProductionStateValueGuarantee bool                                            `json:"production_state_value_guarantee"`
	GatewayComparisonRequested    bool                                            `json:"gateway_comparison_requested"`
	Caveats                       []string                                        `json:"caveats"`
}

// Diagnostics and queries share bounded configuration parsing, but inspection
// never loads a provider bundle, authenticates headers or returns a typed row.
func runExperimentalBatchContext(command string, args []string, stdout, stderr io.Writer) int {
	inspect := command == experimentalContextConfigCommand
	export := command == experimentalContextExportCommand
	report := experimentalContextCLIReport{SchemaVersion: 1, Command: command, Persistence: "read_only", Scope: "EXPERIMENTAL_CONFIGURED_HEADER_THREE_ROW_MEMBERSHIP", Caveats: []string{
		"Configured fingerprints do not authenticate network activation, file provenance or independently selected trust inputs.",
		"Configured-header membership does not establish canonicality, consensus finality, STF correctness, funds release or recipient receive.",
		"No witness availability, freshness or production state-value guarantee is established.",
		"Current-H domain/config does not establish submission-time context or STF execution.",
		"Gateway stored-field comparison is separate; a mismatch does not invalidate the historical membership result.",
	}}
	if inspect {
		report.Scope = "EXPERIMENTAL_CONFIGURATION_DIAGNOSTIC"
	}
	if export {
		report.Persistence = "checkpoint_not_exported"
		report.Caveats = append(report.Caveats, "Checkpoint bytes require successful command completion and trusted local provenance; their digest supplies no additional acceptance authority.")
	}
	finish := func(code int, stage, category string) int {
		if stage != "" {
			report.Error = &reportError{Stage: stage, Category: category}
		}
		if export {
			return finishExperimentalBatchContext(report, code, stderr, stderr)
		}
		return finishExperimentalBatchContext(report, code, stdout, stderr)
	}
	if !inspect && !export && command != experimentalContextQueryCommand {
		return finish(64, "arguments", "usage")
	}
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	configPath := fs.String("config", "", "independently selected experimental configuration")
	var requestPath *string
	var compare *bool
	headerPin, queryPin := new(contextPinFlag), new(contextPinFlag)
	checkpointPin := new(contextPinFlag)
	checkpointPath := new(string)
	if !inspect {
		requestPath = fs.String("request", "", "separate locally selected query identity")
		compare = fs.Bool("compare-gateway", false, "compare the frontier DTO separately from historical proof validity")
		fs.Var(headerPin, "expect-header-context", "required independently selected header context fingerprint")
		fs.Var(queryPin, "expect-query-context", "required independently selected typed-query context fingerprint")
		fs.StringVar(checkpointPath, "trusted-state", "", "explicit trusted local experimental state; never provider-selected")
		fs.Var(checkpointPin, "expect-state-sha256", "required independently selected SHA-256 of the trusted state bytes")
	}
	var l2RequestPath, l2WitnessPath string
	if command == experimentalContextQueryCommand {
		fs.StringVar(&l2RequestPath, "l2-storage-request", "", "separately selected L2 storage path or Phase 1 vault balance")
		fs.StringVar(&l2WitnessPath, "l2-proof-result", "", "recorded Phase 1 result with one storage proof")
	}
	selections := registerSelectionGuards(fs)
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		usage := experimentalContextQueryUsage
		if inspect {
			usage = experimentalContextConfigUsage
		} else if export {
			usage = experimentalContextExportUsage
		}
		return writeExperimentalBatch(stdout, stderr, []byte(usage), 0)
	} else if err != nil || selections() != nil || *configPath == "" || inspect && fs.NArg() != 0 || !inspect && (fs.NArg() != 1 || *requestPath == "") {
		return finish(64, "arguments", "usage")
	}
	var selectedHeader, selectedQuery, selectedCheckpoint *chain.Hash
	var l2Requested bool
	if !inspect {
		var err error
		if selectedHeader, err = parseContextPin(headerPin); err != nil || selectedHeader == nil || selectedHeader.IsZero() {
			return finish(64, "arguments", "usage")
		}
		if selectedQuery, err = parseContextPin(queryPin); err != nil || selectedQuery == nil || selectedQuery.IsZero() {
			return finish(64, "arguments", "usage")
		}
		pathSupplied := false
		fs.Visit(func(f *flag.Flag) {
			pathSupplied = pathSupplied || f.Name == "trusted-state"
			l2Requested = l2Requested || f.Name == "l2-storage-request" || f.Name == "l2-proof-result"
		})
		if l2Requested && (l2RequestPath == "" || l2WitnessPath == "") {
			return finish(64, "arguments", "usage")
		}
		if pathSupplied != checkpointPin.supplied || pathSupplied && *checkpointPath == "" {
			return finish(64, "arguments", "usage")
		}
		if checkpointPin.supplied {
			if selectedCheckpoint, err = parseContextPin(checkpointPin); err != nil || selectedCheckpoint == nil || selectedCheckpoint.IsZero() {
				return finish(64, "arguments", "usage")
			}
		}
		report.GatewayComparisonRequested = *compare
	}
	raw, err := readExperimentalCLIFile(*configPath, maxExperimentalConfigBytes, openExperimentalCLIFile)
	if err != nil {
		return finish(70, "configuration", "invalid_input")
	}
	config, err := decodeExperimentalContextCLIConfig(raw)
	if err != nil {
		return finish(70, "configuration", "invalid_configuration")
	}
	prepared, err := verify.PrepareExperimentalV3Configuration(config.HeaderProfile, config.HeaderPolicy, config.Schedule)
	if err != nil {
		return finish(70, "configuration", "unsupported_configuration")
	}
	headerContext := prepared.Context()
	// Inspection can construct only an empty handle to obtain the typed
	// diagnostic. It never extends headers or constructs a query handle.
	empty, err := prepared.NewState(headerContext.Fingerprint)
	if err != nil {
		return finish(70, "configuration", "invalid_configuration")
	}
	queryContext, err := verify.ExperimentalBatchContextFor(empty, config.QueryProfile)
	if err != nil {
		return finish(70, "configuration", "unsupported_configuration")
	}
	if inspect {
		report.HeaderContext, report.QueryContext = &headerContext, &queryContext
		return finish(0, "", "")
	}
	if *selectedHeader != headerContext.Fingerprint || *selectedQuery != queryContext.Fingerprint {
		return finish(70, "configuration_pin", "mismatch")
	}
	raw, err = readExperimentalCLIFile(*requestPath, maxExperimentalRequestBytes, openExperimentalCLIFile)
	if err != nil {
		return finish(70, "request", "invalid_input")
	}
	request, err := verify.DecodeExperimentalBatchContextRequest(raw)
	if err != nil || request.Context != *selectedQuery {
		return finish(70, "request", "invalid_identity")
	}
	var l2Request experimentalL2StorageRequest
	if l2Requested {
		raw, err := readExperimentalCLIFile(l2RequestPath, maxExperimentalRequestBytes, openExperimentalCLIFile)
		if err != nil {
			return finish(70, "l2_storage_request", "invalid_input")
		}
		l2Request, err = decodeExperimentalL2StorageRequest(raw)
		if err != nil {
			return finish(70, "l2_storage_request", "invalid_identity")
		}
	}
	state := empty
	if selectedCheckpoint != nil {
		checkpoint, _, err := openExperimentalCLIInput(*checkpointPath, verify.MaxExperimentalV3StateBytes, openExperimentalCLIFile)
		if err != nil {
			return finish(70, "state_input", "invalid_input")
		}
		resumed, size, err := empty.ReadPinnedTrustedCheckpoint(checkpoint, [32]byte(*selectedCheckpoint))
		closeErr := checkpoint.Close()
		if closeErr != nil || errors.Is(err, verify.ErrExperimentalV3CheckpointInput) {
			return finish(70, "state_input", "invalid_input")
		}
		if errors.Is(err, verify.ErrExperimentalV3CheckpointDigest) {
			return finish(1, "state_input", "digest_mismatch")
		}
		if err != nil || resumed.Empty() {
			return finish(70, "state_input", "invalid_checkpoint")
		}
		state = resumed
		report.StateInput = &experimentalContextCheckpointReport{SHA256: hex.EncodeToString(selectedCheckpoint[:]), Bytes: uint64(size), Trust: "trusted_local_provenance_required"}
		report.Caveats = append(report.Caveats, "The selected checkpoint digest identifies bytes; trusted local provenance remains required for evicted ancestry and file authenticity.")
	}
	raw, err = readExperimentalCLIFile(fs.Arg(0), maxExperimentalBundleBytes, openExperimentalCLIFile)
	if err != nil {
		return finish(70, "bundle", "invalid_input")
	}
	bundle, err := decodeExperimentalContextCLIBundle(raw, config.HeaderPolicy.MaxBatchHeaders, *compare)
	if errors.Is(err, fetch.ErrCandidateStateUnavailable) {
		return finish(2, "witness", "unavailable")
	}
	if errors.Is(err, errExperimentalCLIGatewayUnavailable) {
		return finish(2, "gateway", "unavailable")
	}
	if err != nil {
		return finish(70, "bundle", "invalid_encoding")
	}
	if report.StateInput != nil {
		report.StateInput.ProviderHeaders = uint32(len(bundle.Headers))
	}
	// A proof-only bundle can use the restored tip, but empty provider headers
	// never make an empty/default anchor state authoritative. No extension
	// outcome is fabricated when the checkpoint is used without successors.
	if len(bundle.Headers) > 0 || selectedCheckpoint == nil {
		headerResult, next := state.Extend(bundle.Headers)
		report.Headers = &experimentalCLIHeaderReport{headerResult.Outcome.String(), headerResult.Reason.String(), headerResult.FailedAt}
		if headerResult.Outcome != verify.OutcomeAccept {
			return finish(outcomeExitCode(headerResult.Outcome), "headers", "not_accepted")
		}
		state = next
	}
	query, err := verify.NewExperimentalBatchContextQuery(state, config.QueryProfile, *selectedQuery)
	if err != nil {
		return finish(70, "query", "invalid_configuration")
	}
	var result verify.ExperimentalBatchContextResult
	var l2Query verify.ExperimentalL2StorageQuery
	if l2Requested {
		result, l2Query, err = query.QueryWitnessesForL2Storage(request, bundle.Witnesses, l2Request.selection, l2Request.profile)
	} else {
		result, err = query.QueryWitnesses(request, bundle.Witnesses)
	}
	if errors.Is(err, verify.ErrExperimentalL2StorageProfile) {
		return finish(2, "l2_storage_witness", "unsupported_profile")
	}
	if err != nil {
		code, category := experimentalBatchContextQueryError(err)
		return finish(code, "query", category)
	}
	if l2Requested {
		raw, err := readExperimentalCLIFile(l2WitnessPath, fetch.MaxCandidateZenoStorageResultBytes, openExperimentalCLIFile)
		if err != nil {
			return finish(70, "l2_storage_witness", "invalid_input")
		}
		selection, root, ok := l2Query.Selection()
		if !ok {
			return finish(70, "l2_storage_witness", "invalid_configuration")
		}
		witness, err := fetch.DecodeCandidateZenoStorageWitnessWithLimits(raw, selection, &root, l2Request.profile.ProofLimits())
		var storage verify.ExperimentalL2StorageResult
		if err == nil {
			storage, err = l2Query.VerifyWitness(witness)
		}
		switch {
		case errors.Is(err, fetch.ErrCandidateZenoStorageUnavailable):
			return finish(2, "l2_storage_witness", "unavailable")
		case errors.Is(err, fetch.ErrCandidateZenoStorageIdentity), errors.Is(err, verify.ErrExperimentalL2StorageIdentity):
			return finish(1, "l2_storage_witness", "identity_mismatch")
		case errors.Is(err, verify.ErrExperimentalVaultValue):
			return finish(1, "l2_storage_witness", "invalid_vault_value")
		case err != nil:
			return finish(1, "l2_storage_witness", "invalid_witness")
		}
		report.L2Storage = &storage
	}
	if *compare {
		comparison := result.CompareGateway(*bundle.Gateway)
		report.Gateway = &comparison
	}
	report.HeaderContext, report.QueryContext, report.Result = &headerContext, &queryContext, &result
	if export {
		// Reuse the consumer's encoding refusal before emitting any checkpoint.
		// Later output metadata contains only locally generated scalar fields.
		if _, err := json.Marshal(report); err != nil {
			return finish(70, "output", "encoding")
		}
		written, err := exportExperimentalContextState(state, stdout)
		if err != nil {
			report.Persistence = "checkpoint_output_incomplete"
			return finish(70, "checkpoint_output", "write_failed")
		}
		report.StateOutput = written
		report.Persistence = "checkpoint_streamed"
	}
	return finish(0, "", "")
}

func experimentalBatchContextQueryError(err error) (int, string) {
	switch {
	case errors.Is(err, verify.ErrExperimentalBatchContextRequiredRows):
		return 2, "required_row_absent"
	case errors.Is(err, verify.ErrExperimentalBatchEntryAbsent):
		return 2, "typed_value_absent"
	case errors.Is(err, proof.ErrCandidateSMTBounds), errors.Is(err, proof.ErrCandidateBatchEntryBounds), errors.Is(err, proof.ErrCandidateDomainBounds):
		return 2, "unsupported_bounds"
	case errors.Is(err, verify.ErrExperimentalV3HeaderUnavailable), errors.Is(err, verify.ErrExperimentalV3Depth):
		return 2, "outside_owned_scope"
	case errors.Is(err, verify.ErrExperimentalBatchContextPin), errors.Is(err, verify.ErrExperimentalBatchEntryContext), errors.Is(err, verify.ErrExperimentalBatchEntryTip), errors.Is(err, verify.ErrExperimentalV3HeaderMismatch):
		return 1, "query_identity_mismatch"
	case errors.Is(err, verify.ErrExperimentalBatchEntryGateway):
		return 1, "gateway_mismatch"
	case errors.Is(err, verify.ErrExperimentalBatchEntrySourceRule):
		return 1, "source_rule_mismatch"
	case errors.Is(err, verify.ErrExperimentalBatchEntryWitnessRoot), errors.Is(err, verify.ErrExperimentalBatchEntryWitnessValue), errors.Is(err, verify.ErrExperimentalBatchEntryCanonical), errors.Is(err, proof.ErrCandidateSMTEncoding), errors.Is(err, proof.ErrCandidateSMTPath), errors.Is(err, proof.ErrCandidateSMTMismatch), errors.Is(err, proof.ErrCandidateBatchEntryEncoding), errors.Is(err, proof.ErrCandidateDomainEncoding), errors.Is(err, verify.ErrExperimentalDomainRecordRule):
		return 1, "invalid_witness"
	default:
		return 70, "operational"
	}
}

func finishExperimentalBatchContext(report experimentalContextCLIReport, code int, stdout, stderr io.Writer) int {
	report.ExitCode = code
	switch code {
	case 0:
		report.Status = "matched"
		if report.Command == experimentalContextConfigCommand {
			report.Status = "inspected"
		}
	case 1:
		report.Status = "rejected"
	case 2:
		report.Status = "refused"
	default:
		report.Status = "error"
	}
	if code != 0 {
		report.Result, report.L2Storage = nil, nil
	}
	raw, err := json.Marshal(report)
	if err != nil {
		// In particular, opaque non-UTF-8 ABI strings must not be silently
		// replaced in JSON. Emit only an error envelope and no partial row.
		report.Result, report.L2Storage, report.Error, report.Status, report.ExitCode = nil, nil, &reportError{Stage: "output", Category: "encoding"}, "error", 70
		code = 70
		raw, err = json.Marshal(report)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "experimental query: cannot encode report")
			return 70
		}
	}
	return writeExperimentalBatch(stdout, stderr, append(raw, '\n'), code)
}
