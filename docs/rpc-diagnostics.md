# RPC diagnostics and private inputs

Ordinary RPC error formatting must not copy configured endpoints or free-form
transport and server messages into logs. Endpoints can contain credentials,
private hostnames, paths, or access tokens. A failed HTTP response or JSON-RPC
error can echo those inputs or contain terminal control sequences. Go's HTTP client
also quotes bytes that a peer sends after a complete answer in the standard logger.
The programs discard that logger's output.

`Client.Call` reports the failing stage and, when available, cancellation or
timeout classification. If a request did not reach its peer, the error says why:
the host name lookup failed, the host does not answer, the peer does not use TLS, its
certificate was not accepted, it closed the connection, or the operating system's own
text, such as `connection refused`. None of these contains the host name or address.
In `v0.1.0-rc2` and earlier they all read `rpc post failed` or `deadline exceeded`.
HTTP failures report the numeric status without reading
or printing the error body. JSON-RPC failures report the numeric code without
printing the remote message. Envelope parsing retains its existing fixed,
field-independent diagnostic messages.

`Client.Call` refuses all HTTP redirects, including same-origin and relative
redirects, and never forwards a query to the response's `Location`. Ordinary
redirect failures report only the numeric HTTP status. A malformed `Location`
can fail during HTTP parsing; its wrapped cause is private, like other URL
errors. No redirect or parse failure changes the caller's decoded output.

This boundary also applies when an embedder replaces `Client.HTTP` with a
custom HTTP client. Each call copies its stable configuration, shares its
transport, timeout and cookie jar, and replaces `CheckRedirect` for that call.
The supplied client and its redirect callback remain unchanged; that callback
is not invoked. Select the final RPC URL explicitly instead of configuring
redirect handling. A custom transport can still choose how it performs requests
and remains trusted. This is not remote network authentication or a general
network access policy.

A peer or proxy can close a kept-alive connection just as the next query is sent.
Queries only read, so the client lets Go's HTTP transport send that query again
on a new connection. The transport does this only for a reused connection that
closed before any response byte. A new connection that closes without a response
is still a failed call.

The client speaks HTTP/1.1 only, even if a peer offers HTTP/2. A query that times
out closes its HTTP/1.1 connection, and the next query opens a new one. An HTTP/2
connection stays in use, so one that has stopped answering, for example after a
laptop slept, would block all later queries to that peer. Opening a connection has its
own limit of 10 seconds, and the TLS handshake another 10. Go continues with both after
the query has ended, so without a limit each query could leave a connection open. Go
has no such limit for the handshake with a SOCKS proxy. If your proxy accepts
connections but never answers, they stay open.

Typed fetch methods also wrap momentum and account-block conversion failures.
The ordinary message identifies the conversion stage and, when available, a
fixed category for hash mismatch, unsupported layout/type, invalid account
envelope, or invalid amount. Invalid remote addresses, token prefixes, and
other free-form conversion values are not echoed. This prevents a response
that reflects a private value from disclosing it through collector or watch
logs, and avoids repeating large invalid strings in ordinary log messages.

Wrapped transport, codec, and parse causes remain available through
`errors.Is` and `errors.As`; cancellation and deadline handling still work.
The structured remote error retains its original message for explicit local
inspection. Those underlying objects are private data: unwrapping and printing
them bypasses the ordinary-formatting boundary.

Direct typed-client conversion failures preserve their original error chain,
including codec error types and validation sentinels. Multi-peer aggregation
retains its existing quorum/disagreement categories and safe per-peer summaries;
it does not expose every individual cause through `errors.Is`.

Multi-peer failures and disagreements identify `peer[1]`, `peer[2]`, and so on,
using one-based positions in the configured list. The genesis, checkpoint,
and producer-schedule tools use the same labels in their diagnostics. Positions
do not establish independent operators or stable peer identity. Keep the
configuration available locally to correlate an error with its endpoint.

Actual requests retain their configured URLs, credentials, and query parameters.
The change does not redact account evidence, verifier results, shell/process
arguments, explicitly inspected causes, or operator provenance files. In
particular, producer schedules still retain the scheme and host of their source
peers, and the observed heights, as audit metadata. This is a boundary for RPC
diagnostic formatting, not a general scrubber for every application input or
output.

Regression tests use synthetic private markers and loopback peers. They cover
request encoding, malformed URLs, transport/read/decode errors, cancellation,
deadlines, HTTP bodies, remote error messages, quorum failures, disagreement,
and all three diagnostic tools. They check that error classification and the
actual outgoing credentials survive while ordinary error text omits the markers.
Conversion cases additionally cover single/multi-peer queries, oversized private
strings, watch refusal without a save, and compiled collection that preserves
an existing candidate without partial stdout.
