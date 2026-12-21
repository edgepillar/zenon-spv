package verify

import (
	"os"
	"syscall"
)

// os.Open withholds FILE_SHARE_DELETE, so a reader would block a concurrent
// writer's replaceStateFile and could itself fail to open during one. With
// deletion shared, the reader keeps the file it opened while the path moves to
// the new state.
func openReadOnlyStateFile(path string) (*os.File, error) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}
