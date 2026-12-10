# Pinned lint configuration schema

The schema is copied without changes from [golangci-lint v2.15.0](https://github.com/golangci/golangci-lint/blob/25c5369a93aacb8cccea0d46e1569ca4a194564d/jsonschema/golangci.next.jsonschema.json), commit `25c5369a93aacb8cccea0d46e1569ca4a194564d`. Its SHA-256 is `06ad80f5b095514fbfa2a6f093cbfea7910e21610fb24214c7b160dc04df2c92`. The versioned v2.15 schema served by the project website was byte-identical when selected.

This component is licensed under GPL-3.0; its upstream license is included in [LICENSE-golangci-lint](LICENSE-golangci-lint). The main repository license is unchanged.

CI checks the pinned digest and runs `golangci-lint config verify --schema .github/schemas/golangci.v2.15.0.jsonschema.json` with golangci-lint v2.15.0. Configuration validation and the unchanged lint run must both pass. The action's implicit website fetch is replaced by this explicit local validation; no schema or lint rules are disabled.

v2.15.0 replaces v2.6.2 because CI moved to Go 1.27, which golangci-lint supports from v2.13.0. The upstream license file is unchanged.
