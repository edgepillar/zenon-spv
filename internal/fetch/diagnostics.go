package fetch

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"syscall"

	"github.com/edgepillar/zenon-spv/internal/chain"
)

// PeerLabel identifies a zero-based configuration position without copying
// endpoint credentials, hostnames, paths, or query parameters into diagnostics.
// It is a display label, not a stable peer identity or independence claim.
func PeerLabel(index int) string { return fmt.Sprintf("peer[%d]", index+1) }

// rpcCallFailure has safe ordinary formatting but preserves the original cause
// for errors.Is/errors.As. Callers explicitly inspecting that cause must treat
// it as private: it can contain an endpoint, credentials, or remote payload.
type rpcCallFailure struct {
	message string
	cause   error
}

func (e *rpcCallFailure) Error() string { return e.message }
func (e *rpcCallFailure) Unwrap() error { return e.cause }

// net/http writes bytes that a peer sends after a complete answer to the standard
// logger. No program of this module uses that logger, so discard its output.
func init() { log.SetOutput(io.Discard) }

// timedOut reports whether a request ended because its peer was too slow or silent.
func timedOut(err error) bool {
	var networkError net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &networkError) && networkError.Timeout()
}

func callFailure(stage string, cause error) error {
	message := "rpc " + stage + " failed"
	var (
		networkError net.Error
		connection   *net.OpError
		lookup       *net.DNSError
		certificate  *tls.CertificateVerificationError
		plaintext    tls.RecordHeaderError
		reason       syscall.Errno
	)
	switch {
	case errors.Is(cause, context.Canceled):
		message += ": context canceled"
	case errors.As(cause, &lookup):
		message += ": host name lookup failed"
	case errors.As(cause, &connection) && connection.Op == "dial" && connection.Timeout():
		message += ": host does not answer"
	case errors.Is(cause, context.DeadlineExceeded):
		message += ": deadline exceeded"
	case errors.Is(cause, ErrQueryMismatch):
		message += ": response does not match query"
	case errors.Is(cause, ErrInvalidRPCResponse):
		message += ": invalid JSON-RPC response"
	case errors.Is(cause, ErrResponseTooComplex):
		message += ": response exceeds decoded entry limit"
	case errors.Is(cause, ErrHashMismatch):
		message += ": recomputed hash mismatch"
	case errors.Is(cause, chain.ErrUnsupportedHeaderVersion):
		message += ": unsupported momentum version"
	case errors.Is(cause, chain.ErrUnsupportedAccountBlockVersion):
		message += ": unsupported account-block version"
	case errors.Is(cause, chain.ErrUnsupportedAccountBlockType):
		message += ": unsupported account-block type"
	case errors.Is(cause, chain.ErrInvalidAccountBlockEnvelope):
		message += ": invalid account-block envelope"
	case errors.Is(cause, chain.ErrInvalidAccountAmount):
		message += ": invalid account amount"
	case errors.As(cause, &networkError) && networkError.Timeout():
		message += ": timeout"
	case errors.As(cause, &certificate):
		message += ": TLS certificate not accepted"
	case errors.Is(cause, http.ErrSchemeMismatch), errors.As(cause, &plaintext):
		message += ": peer does not use TLS"
	case errors.As(cause, &reason):
		message += ": " + reason.Error()
	case (stage == "post" || stage == "read body") && (errors.Is(cause, io.EOF) || errors.Is(cause, io.ErrUnexpectedEOF)):
		message += ": connection closed by the peer"
	}
	return &rpcCallFailure{message: message, cause: cause}
}
