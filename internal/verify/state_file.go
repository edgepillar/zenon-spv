package verify

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/edgepillar/zenon-spv/internal/chain"
)

// stateFileVersion identifies legacy state without an activation profile.
// profileStateFileVersion prevents older clients from ignoring a saved
// profile. Version 3 records explicit K in capacity, with an optional profile.
// Older clients reject it instead of reverting to W+1. An unknown version on
// load returns an error rather than best-effort parsing (mirrors
// the refusal-semantics discipline of ADR 0001).
const (
	stateFileVersion          uint32 = 1
	profileStateFileVersion   uint32 = 2
	retentionStateFileVersion uint32 = 3
)

// persistedState is the on-disk shape of HeaderState. Only the
// fields the verifier needs to resume are persisted; the Policy in
// effect at load time governs Capacity (the loaded slice is
// resized only after complete validation; explicit retention cannot be omitted).
type persistedState struct {
	ProtocolProfile *ProtocolProfile     `json:"protocol_profile,omitempty"`
	Version         uint32               `json:"version"`
	Genesis         GenesisTrustRoot     `json:"genesis"`
	Window          retainedHeaderWindow `json:"retained_window"`
	Capacity        int                  `json:"capacity"`
}

// SaveHeaderState writes state to path as JSON. The sequence is:
// write to a temporary file in the same directory, fsync(tmp),
// close, rename, then fsync the parent directory on non-Windows
// platforms. The caller must ensure exclusive ownership of path.
//
// On filesystems supporting atomic rename and directory sync, both
// syncs matter: fsync(tmp) flushes the contents, while fsync(parent)
// flushes the replacement directory entry. Neither error is ignored.
// Windows retains the existing best-effort replacement behavior;
// parent-directory sync is skipped and the same crash-durability
// guarantee is not claimed there.
//
// An error after rename does not undo the replacement: the new state
// may already be visible, but its crash durability is unconfirmed.
//
// Only call after a successful VerifyHeaders ACCEPT — persisting a
// state that wasn't proven would silently lower the SPV's trust.
// CLI writers and syncer.Loop coordinate with internal/statelock. Other
// callers must hold ownership across the whole load/verify/save operation;
// this low-level saver does not acquire a lock on their behalf.
func SaveHeaderState(path string, state HeaderState) error {
	return saveHeaderState(path, state, os.Open)
}

// openDir is injected to exercise failures after the atomic rename.
func saveHeaderState(path string, state HeaderState, openDir func(string) (*os.File, error)) error {
	if path == "" {
		return errors.New("verify: SaveHeaderState: empty path")
	}
	if err := state.validateRetainedState(); err != nil {
		return fmt.Errorf("save state: %w", err)
	}
	return writeValidatedHeaderState(path, state, openDir)
}

// writeValidatedHeaderState requires a fully validated state that cannot change
// while encoding. The public mutable-state saver validates before calling it;
// VerifiedState supplies privately owned immutable data checked at construction,
// trusted resume and successful extension. No validation result is cached for a
// caller-owned HeaderState or a file that may have changed.
func writeValidatedHeaderState(path string, state HeaderState, openDir func(string) (*os.File, error)) error {
	if path == "" {
		return errors.New("verify: SaveHeaderState: empty path")
	}
	body := persistedState{
		Version:         stateFileVersion,
		ProtocolProfile: cloneProtocolProfile(state.ProtocolProfile),
		Genesis:         state.Genesis,
		Window:          state.RetainedWindow,
		Capacity:        state.Capacity,
	}
	if body.ProtocolProfile != nil {
		body.Version = profileStateFileVersion
	}
	if state.RetainHeaders != 0 {
		body.Version = retentionStateFileVersion
	}
	return writeAtomicStateFile(path, func(w io.Writer) error {
		return encodePersistedState(w, body)
	}, openDir)
}

// The caller supplies its schema and byte bound. Owned-state formats share the
// native temp/sync/rename/parent-sync sequence and its failure semantics.
func writeAtomicStateFile(path string, encode func(io.Writer) error, openDir func(string) (*os.File, error)) error {
	if path == "" {
		return errors.New("state destination is empty")
	}
	// Do not clean the path: Unix follows link/.. through the link, and the
	// temporary file and the sync belong in the directory of the final rename.
	dir, _ := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	tmp, err := os.CreateTemp(dir, ".spv-state-*")
	if err != nil {
		return fmt.Errorf("create temp: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }
	if err := encode(tmp); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("encode: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("fsync: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close: %w", err)
	}
	if err := replaceStateFile(tmpPath, path); err != nil {
		cleanup()
		return fmt.Errorf("rename: %w", err)
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := openDir(dir)
	if err != nil {
		return fmt.Errorf("open parent directory: %w", err)
	}
	if err := d.Sync(); err != nil {
		_ = d.Close()
		return fmt.Errorf("sync parent directory: %w", err)
	}
	if err := d.Close(); err != nil {
		return fmt.Errorf("close parent directory: %w", err)
	}
	return nil
}

// replaceStateFile renames within one directory. On Windows, os.Rename refuses
// to replace a file that any reader holds open. os.Root.Rename asks for POSIX
// semantics, which allow it when every reader shares deletion, as
// openReadOnlyStateFile does. A failed rename leaves both files in place, so
// the second attempt only adds a way to succeed.
func replaceStateFile(tmpPath, path string) error {
	err := os.Rename(tmpPath, path)
	if err == nil || runtime.GOOS != "windows" {
		return err
	}
	root, retryErr := os.OpenRoot(filepath.Dir(path))
	if retryErr == nil {
		retryErr = root.Rename(filepath.Base(tmpPath), filepath.Base(path))
		_ = root.Close()
	}
	if retryErr != nil {
		return fmt.Errorf("%w (second attempt: %w)", err, retryErr)
	}
	return nil
}

// LoadHeaderState reads a persisted state file. Returns an error if
// the file does not exist (callers wanting "load if present" should
// use LoadOrInit). Refuses unknown wire versions per ADR 0001's
// versioning policy. It bounds input size and decoded header count, and rechecks
// every retained header's layout, activation profile, identity, hash, signature,
// linkage, time, and applicable checkpoints before any policy-driven truncation.
// Only regular file targets are accepted; stream inputs have no read deadline.
// This cannot authenticate the source of the file or re-prove evicted ancestry.
func LoadHeaderState(path string) (HeaderState, error) {
	f, _, err := openStateInput(path, openReadOnlyStateFile)
	if err != nil {
		return HeaderState{}, err
	}
	defer func() { _ = f.Close() }()
	return decodeHeaderState(f, MaxStateFileBytes)
}

func decodeHeaderState(r io.Reader, maxBytes int64) (HeaderState, error) {
	var body persistedState
	var parseErr error
	if _, err := readBoundedState(r, maxBytes, func(input io.Reader) {
		parseErr = body.decodeJSON(json.NewDecoder(bufio.NewReader(input)))
	}); err != nil {
		return HeaderState{}, err
	}
	if parseErr != nil {
		return HeaderState{}, fmt.Errorf("parse: %w", parseErr)
	}
	if body.Version != stateFileVersion && body.Version != profileStateFileVersion && body.Version != retentionStateFileVersion {
		return HeaderState{}, fmt.Errorf("unsupported state-file version %d (supported 1, 2, and 3)", body.Version)
	}
	if body.Version != retentionStateFileVersion && (body.Version == profileStateFileVersion) != (body.ProtocolProfile != nil) {
		return HeaderState{}, errors.New("state file schema/profile mismatch")
	}
	if body.Genesis.HeaderHash.IsZero() {
		return HeaderState{}, errors.New("state file: genesis HeaderHash is zero — likely corrupted")
	}
	state := HeaderState{
		ProtocolProfile: cloneProtocolProfile(body.ProtocolProfile),
		Genesis:         body.Genesis,
		RetainedWindow:  body.Window,
		Capacity:        body.Capacity,
	}
	if body.Version == retentionStateFileVersion {
		state.RetainHeaders = body.Capacity
	}
	if err := state.validateRetainedState(); err != nil {
		return HeaderState{}, fmt.Errorf("load state: %w", err)
	}
	return state, nil
}

// LoadOrInit returns the persisted state at path if it exists and
// matches the supplied genesis trust root, or a fresh state anchored
// at genesis if the file does not exist.
//
// A genesis-trust-root mismatch on the loaded file is fatal — it's
// either a corrupted file, a deliberate trust-root change (which
// requires a new state file by policy), or an attempt to point a
// mainnet verifier at testnet state.
//
// Explicit K, or legacy W+1, controls the resulting capacity. Increasing it
// cannot recover evicted history. Schema 3 requires explicit K on resume.
// The owned loader also authorizes the full saved window before resizing.
func LoadOrInit(path string, genesis GenesisTrustRoot, policy Policy) (HeaderState, error) {
	state, err := loadRetainedState(path, genesis, policy, true, nil)
	if errors.Is(err, os.ErrNotExist) {
		return newHeaderState(genesis, policy, true), nil
	}
	return state, err
}

// A sound state file can still need other settings.
var (
	ErrStateAnchorMismatch = errors.New("the state was saved with another anchor")
	ErrRetentionRequired   = errors.New("the state was saved with an explicit number of retained headers; set --retain-headers, or RetainHeaders in the Go API")
)

func loadRetainedState(path string, genesis GenesisTrustRoot, policy Policy, reserveCapacity bool, authorize func(HeaderState) error) (HeaderState, error) {
	if err := policy.ValidateRetention(); err != nil {
		return HeaderState{}, fmt.Errorf("%w: %w", ErrInvalidRetainedState, err)
	}
	if err := validateProfileAnchor(policy.ProtocolProfile, genesis); err != nil {
		return HeaderState{}, err
	}
	loaded, err := LoadHeaderState(path)
	if err != nil {
		return HeaderState{}, err
	}
	if !sameProtocolProfile(loaded.ProtocolProfile, policy.ProtocolProfile) {
		return HeaderState{}, ErrProtocolProfileMismatch
	}
	if loaded.Genesis.ChainID != genesis.ChainID {
		return HeaderState{}, fmt.Errorf("%w: chain ID %d, configured %d", ErrStateAnchorMismatch, loaded.Genesis.ChainID, genesis.ChainID)
	}
	if loaded.Genesis.Height != genesis.Height {
		return HeaderState{}, fmt.Errorf("%w: height %d, configured %d", ErrStateAnchorMismatch, loaded.Genesis.Height, genesis.Height)
	}
	if loaded.Genesis.HeaderHash != genesis.HeaderHash {
		return HeaderState{}, fmt.Errorf("%w: hash %x, configured %x", ErrStateAnchorMismatch, loaded.Genesis.HeaderHash, genesis.HeaderHash)
	}
	if loaded.RetainHeaders != 0 && policy.RetainHeaders == 0 {
		return HeaderState{}, ErrRetentionRequired
	}
	// Authenticate all stored producer slots before resizing can evict any.
	if authorize != nil {
		if err := authorize(loaded); err != nil {
			return HeaderState{}, err
		}
	}
	capacity := capacityForPolicy(policy)
	loaded.Capacity = capacity
	loaded.RetainHeaders = policy.RetainHeaders
	window := loaded.RetainedWindow
	retainedCount := min(len(window), capacity)
	// The decoded window is already private. Copy its suffix when shrinking
	// would otherwise keep evicted envelopes or capacity above the new limit.
	// Preserve the raw API's append capacity and the non-nil empty window.
	if reserveCapacity || cap(window) > capacity || window == nil {
		storageCapacity := retainedCount
		if reserveCapacity {
			storageCapacity = capacity
		}
		loaded.RetainedWindow = make([]chain.Header, retainedCount, storageCapacity)
		copy(loaded.RetainedWindow, window[len(window)-retainedCount:])
	}
	return loaded, nil
}
