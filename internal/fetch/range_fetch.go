package fetch

import (
	"context"
	"fmt"
)

// go-zenon's rpc/api/utils.go limits both height methods to 1,024 rows.
// Keep each selected peer's complete range together before quorum reconciliation.
const rpcRangePageSize = 1024

// Heights in this method count the blocks of one account, not momentums.
const accountBlocksMethod = "ledger.getAccountBlocksByHeight"

func fetchHeightRange[Wire, Parsed any](ctx context.Context, client *Client, method string,
	start, count uint64, params func(uint64, uint64) []any, rowTarget func(*Wire) any,
	convert func(Wire, uint64) (Parsed, error), budget *rpcResponseBudget,
) ([]Parsed, error) {
	var out []Parsed
	for offset := uint64(0); offset < count; {
		pageCount := min(count-offset, rpcRangePageSize)
		raw, err := client.callResultWithBudget(ctx, method, params(start+offset, pageCount), budget)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", method, err)
		}
		var rows []Wire
		decoder := rpcListDecoder[Wire]{target: &rows, count: pageCount, rowTarget: rowTarget}
		if err := decoder.UnmarshalJSON(raw); err != nil {
			return nil, fmt.Errorf("%s: %w", method, callFailure("unmarshal result", err))
		}
		// The decoder refuses extra rows. A node leaves out heights it does not have.
		if uint64(len(rows)) != pageCount {
			reason := "the peer may not have reached height"
			if method == accountBlocksMethod {
				reason = "the account may have no block at height"
			}
			return nil, fmt.Errorf("%w: rpc returned %d of %d rows; %s %d",
				ErrQueryMismatch, len(rows), pageCount, reason, start+offset+pageCount-1)
		}
		for i, row := range rows {
			parsed, err := convert(row, offset+uint64(i))
			if err != nil {
				return nil, err
			}
			out = append(out, parsed)
		}
		offset += pageCount
	}
	return out, nil
}
