// SPDX-License-Identifier: MIT

package fetch

import (
	"bytes"
	"context"
	"encoding/json"
	"unicode/utf8"

	"github.com/edgepillar/zenon-spv/internal/chain"
	"github.com/edgepillar/zenon-spv/internal/proof"
)

// MaxCandidateBatchBundleBytes caps the complete experimental provider document.
// It is an unsupported-work boundary, not a node or consensus parameter.
const MaxCandidateBatchBundleBytes = 8 * 1024 * 1024

// CandidateBatchCollectionSelection is caller-selected request identity, not
// trusted header state. Collection never derives these selectors from a peer's
// frontier, proof, gateway or environment. The owned verifier still requires its
// own independently selected genesis/anchor/profile/schedule and context pins.
type CandidateBatchCollectionSelection struct {
	ChainID      uint64
	AnchorHeight uint64
	AnchorHash   chain.Hash
	Height       uint64
	HeaderHash   chain.Hash
	TipHeight    uint64
	TipHash      chain.Hash
	Settlement   chain.Address
	DomainID     uint32
	BatchID      uint64
}

// Validate rejects inconsistent local identity before any RPC request. The
// explicit heights imply a complete range immediately after the given anchor;
// the existing candidate-v3 range/header/byte limits remain in force.
func (s CandidateBatchCollectionSelection) Validate() error {
	if err := s.validateIdentity(); err != nil {
		return err
	}
	if s.TipHeight-s.AnchorHeight > MaxCandidateV3RangeHeaders {
		return ErrInvalidQuery
	}
	return nil
}

func (s CandidateBatchCollectionSelection) validateIdentity() error {
	if s.ChainID == 0 || s.AnchorHeight == 0 || s.TipHeight <= s.AnchorHeight ||
		s.Height <= s.AnchorHeight || s.Height > s.TipHeight ||
		s.AnchorHash.IsZero() || s.HeaderHash.IsZero() || s.TipHash.IsZero() || s.Settlement == (chain.Address{}) ||
		s.Height == s.TipHeight && s.HeaderHash != s.TipHash {
		return ErrInvalidQuery
	}
	return nil
}

// CandidateBatchContextResume selects where candidate header transport resumes.
// It is not an accepted checkpoint or authorization. The offline verifier still
// requires its independently pinned trusted state and all original trust inputs.
type CandidateBatchContextResume struct {
	Height uint64
	Hash   chain.Hash
}

// ValidateContextResume keeps the original request/anchor identity and bounds
// only the fetched successors. A query at or before the continuation point must
// be checked against retained owned state by the separate offline verifier.
func (s CandidateBatchCollectionSelection) ValidateContextResume(after CandidateBatchContextResume) error {
	if err := s.validateIdentity(); err != nil {
		return err
	}
	if s.DomainID == 0 || after.Height < s.AnchorHeight || after.Height > s.TipHeight || after.Hash.IsZero() ||
		s.TipHeight-after.Height > MaxCandidateV3RangeHeaders ||
		after.Height == s.AnchorHeight && after.Hash != s.AnchorHash ||
		after.Height == s.Height && after.Hash != s.HeaderHash ||
		after.Height == s.TipHeight && after.Hash != s.TipHash {
		return ErrInvalidQuery
	}
	return nil
}

type collectedCandidateMomentum struct {
	header chain.CandidateV3Header
	wire   json.RawMessage
}

type collectedCandidateMomentumDecoder struct{ target *collectedCandidateMomentum }

func (d *collectedCandidateMomentumDecoder) UnmarshalJSON(raw []byte) error {
	if !utf8.Valid(raw) {
		return ErrCandidateV3Momentum
	}
	header, err := DecodeCandidateV3MomentumHeader(raw)
	if err != nil {
		return err
	}
	// The projection contains a data hash, not the original data bytes. Preserve
	// the validated wire row independently; it cannot be rebuilt from that hash.
	*d.target = collectedCandidateMomentum{header: header, wire: bytes.Clone(raw)}
	return nil
}

// FetchCandidateBatchEntryBundle performs only bounded, read-only candidate
// acquisition. Returned bytes have the existing experimental CLI provider
// schema. Success authenticates no signature, producer, network, root, proof,
// typed value or gateway finality. The offline owned verifier remains necessary.
// All selected reads must complete before any document is returned. Errors
// return nil, including missing results, later-page failure and cancellation.
func (c *Client) FetchCandidateBatchEntryBundle(ctx context.Context, selected CandidateBatchCollectionSelection, compareGateway bool) ([]byte, error) {
	return c.fetchCandidateBatchBundle(ctx, selected, compareGateway, false, nil)
}

// FetchCandidateBatchContextBundle collects three exact, locally derived keys
// at the same selected height. The command-specific witnesses object cannot
// supply profiles, contexts or keys to the offline verifier. Each RPC response
// is capped separately at 32 KiB, so the three proof responses together are
// bounded by 96 KiB, in addition to the existing header and final bundle caps.
// Missing/failed later reads return nil rather than a partial provider bundle.
func (c *Client) FetchCandidateBatchContextBundle(ctx context.Context, selected CandidateBatchCollectionSelection, compareGateway bool) ([]byte, error) {
	if selected.DomainID == 0 {
		return nil, ErrInvalidQuery
	}
	return c.fetchCandidateBatchBundle(ctx, selected, compareGateway, true, nil)
}

// FetchCandidateBatchContextBundleAfter collects only the immediate successors
// of an explicit local continuation point for the provider document. When the
// proof's height is already in the checkpoint, the collector separately checks
// the peer's height and hash before requesting witnesses. At the selected tip
// it still emits momentums:[]; no checkpoint file is read or trusted here.
func (c *Client) FetchCandidateBatchContextBundleAfter(ctx context.Context, selected CandidateBatchCollectionSelection, after CandidateBatchContextResume, compareGateway bool) ([]byte, error) {
	return c.fetchCandidateBatchBundle(ctx, selected, compareGateway, true, &after)
}

type collectedBatchContextWitnesses struct {
	BatchEntry   json.RawMessage `json:"batch_entry"`
	DomainRecord json.RawMessage `json:"domain_record"`
	DomainConfig json.RawMessage `json:"domain_config"`
}

func (c *Client) fetchCandidateBatchBundle(ctx context.Context, selected CandidateBatchCollectionSelection, compareGateway, withContext bool, after *CandidateBatchContextResume) ([]byte, error) {
	var err error
	if after == nil {
		err = selected.Validate()
	} else if !withContext {
		err = ErrInvalidQuery
	} else {
		err = selected.ValidateContextResume(*after)
	}
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c == nil || c.HTTP == nil {
		return nil, ErrInvalidQuery
	}
	height, previous := selected.AnchorHeight, selected.AnchorHash
	if after != nil {
		height, previous = after.Height, after.Hash
	}
	count := selected.TipHeight - height
	budget := &rpcResponseBudget{remaining: MaxCandidateV3RangeBytes}
	rows := make([]json.RawMessage, 0)
	if count > 0 {
		start := height + 1 // count > 0 proves height < tip, including at uint64's limit.
		rows, err = fetchHeightRange(ctx, c, "ledger.getMomentumsByHeight", start, count,
			func(height, size uint64) []any { return []any{height, size} },
			func(target *collectedCandidateMomentum) any { return &collectedCandidateMomentumDecoder{target} },
			func(row collectedCandidateMomentum, index uint64) (json.RawMessage, error) {
				h := row.header.Header
				if h.Height != start+index || h.ChainIdentifier != selected.ChainID || h.PreviousHash != previous ||
					h.Height == selected.Height && h.HeaderHash != selected.HeaderHash ||
					index == count-1 && h.HeaderHash != selected.TipHash {
					return nil, ErrQueryMismatch
				}
				previous = h.HeaderHash
				return row.wire, nil
			}, budget)
		if err != nil {
			return nil, err
		}
	}
	if selected.Height <= height {
		// The node's proof RPC selects by height. A saved checkpoint can
		// describe a different branch from the peer at the same height.
		if err := c.checkCandidateBatchProofHeader(ctx, selected, budget); err != nil {
			return nil, err
		}
	}
	key := proof.CandidateSettlementBatchEntryKey(selected.Settlement, selected.DomainID, selected.BatchID)
	witness, err := c.collectCandidateResult(ctx, "ledger.getProof", []any{selected.Height, key[:]}, func(raw []byte) error {
		_, err := DecodeCandidateStateWitness(raw)
		return err
	})
	if err != nil {
		return nil, err
	}
	var witnesses *collectedBatchContextWitnesses
	if withContext {
		recordKey := proof.CandidateSettlementDomainRecordKey(selected.Settlement, selected.DomainID)
		configKey := proof.CandidateSettlementDomainConfigKey(selected.Settlement, selected.DomainID)
		witnesses = &collectedBatchContextWitnesses{BatchEntry: witness}
		for _, next := range [...]struct {
			key    [27]byte
			target *json.RawMessage
		}{{recordKey, &witnesses.DomainRecord}, {configKey, &witnesses.DomainConfig}} {
			*next.target, err = c.collectCandidateResult(ctx, "ledger.getProof", []any{selected.Height, next.key[:]}, func(raw []byte) error {
				_, err := DecodeCandidateStateWitness(raw)
				return err
			})
			if err != nil {
				return nil, err
			}
		}
		witness = nil // The three-row schema has no legacy witness field.
	}
	var gateway json.RawMessage
	if compareGateway {
		gateway, err = c.collectCandidateResult(ctx, "embedded.settlement.getBatch", []any{selected.DomainID, selected.BatchID}, func(raw []byte) error {
			value, err := DecodeCandidateSettlementBatch(raw)
			if err != nil {
				return err
			}
			if value.DomainID != selected.DomainID || value.BatchID != selected.BatchID {
				return ErrQueryMismatch
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return encodeCandidateBatchBundle(rows, witness, witnesses, gateway)
}

func (c *Client) checkCandidateBatchProofHeader(ctx context.Context, selected CandidateBatchCollectionSelection, budget *rpcResponseBudget) error {
	_, err := fetchHeightRange(ctx, c, "ledger.getMomentumsByHeight", selected.Height, 1,
		func(height, size uint64) []any { return []any{height, size} },
		func(target *json.RawMessage) any { return target },
		func(row json.RawMessage, _ uint64) (struct{}, error) {
			var height, chainID, hash json.RawMessage
			if len(row) > MaxCandidateV3MomentumJSONBytes || !utf8.Valid(row) {
				return struct{}{}, ErrCandidateV3Momentum
			}
			if err := decodeRPCObject(row, map[string]*json.RawMessage{
				"height": &height, "chainIdentifier": &chainID, "hash": &hash,
			}); err != nil {
				return struct{}{}, err
			}
			var gotHeight, gotChainID uint64
			gotHash, err := decodeCandidateRPCHash(hash)
			if err != nil || json.Unmarshal(height, &gotHeight) != nil || json.Unmarshal(chainID, &gotChainID) != nil {
				return struct{}{}, ErrCandidateV3Momentum
			}
			if gotHeight != selected.Height || gotChainID != selected.ChainID || gotHash != selected.HeaderHash {
				return struct{}{}, ErrQueryMismatch
			}
			return struct{}{}, nil
		}, budget)
	return err
}

func encodeCandidateBatchBundle(rows []json.RawMessage, witness json.RawMessage, witnesses *collectedBatchContextWitnesses, gateway json.RawMessage) ([]byte, error) {
	const prefix = `{"version":1,"momentums":[`
	var fields bytes.Buffer
	encoder := json.NewEncoder(&fields)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(struct {
		Witness   json.RawMessage                 `json:"witness,omitempty"`
		Witnesses *collectedBatchContextWitnesses `json:"witnesses,omitempty"`
		Gateway   json.RawMessage                 `json:"gateway,omitempty"`
	}{witness, witnesses, gateway}); err != nil {
		return nil, ErrInvalidRPCResponse
	}
	suffix := fields.Bytes()
	// Join the encoded fields to the array while preserving the closing brace
	// and newline from the encoder. An empty object supplies only those bytes.
	if suffix[1] == '}' {
		suffix = suffix[1:]
	} else {
		suffix[0] = ','
	}

	size := len(prefix) + max(0, len(rows)-1) + len("]") + len(suffix)
	var compacted bytes.Buffer
	for i, row := range rows {
		compacted.Reset()
		if err := json.Compact(&compacted, row); err != nil {
			return nil, ErrInvalidRPCResponse
		}
		// The collector owns each row. Reuse its storage when removing
		// whitespace and use one row-sized buffer for all compaction.
		if compacted.Len() < len(row) {
			copy(row, compacted.Bytes())
			rows[i] = row[:compacted.Len()]
		}
		size += compacted.Len()
	}
	if size > MaxCandidateBatchBundleBytes {
		return nil, ErrResponseTooLarge
	}

	output := make([]byte, 0, size)
	output = append(output, prefix...)
	for i, row := range rows {
		if i > 0 {
			output = append(output, ',')
		}
		output = append(output, row...)
	}
	output = append(output, ']')
	return append(output, suffix...), nil
}

func (c *Client) collectCandidateResult(ctx context.Context, method string, params []any, validate func([]byte) error) (json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var raw json.RawMessage
	if err := c.callWithBudget(ctx, method, params, &raw, &rpcResponseBudget{remaining: MaxCandidateStateResponseBytes}); err != nil {
		return nil, err
	}
	if err := validate(raw); err != nil {
		return nil, err
	}
	return raw, nil
}
