//go:build linux

// Package state saves an unfinished watch of one or more keys, so that a restart can continue it.
package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/swayam5342/whouses/internal/report"
)

// File is the saved state of a watch. It is locked until Close.
type File struct {
	path string
	lock *os.File
}

// Open returns the unfinished watch of that name in dir, with an entry for each
// key, or nil if there is none.
func Open(dir, name string) (*File, []report.Watch, error) {
	f := &File{path: filepath.Join(dir, name+".json")}
	var err error
	// The lock has its own file, because saving replaces the state file.
	f.lock, err = os.OpenFile(filepath.Join(dir, name+".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, nil, fmt.Errorf("lock state: %w", err)
	}
	if err := syscall.Flock(int(f.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.lock.Close()
		return nil, nil, errors.New("another watch of this key is already running")
	}
	b, err := os.ReadFile(f.path)
	if errors.Is(err, os.ErrNotExist) {
		return f, nil, nil
	}
	var w []report.Watch
	if err == nil {
		err = json.Unmarshal(b, &w)
	}
	if err != nil {
		f.lock.Close()
		return nil, nil, fmt.Errorf("resume the watch saved in %s (delete it to start over): %w", f.path, err)
	}
	return f, w, nil
}

// Path is where the state is saved.
func (f *File) Path() string { return f.path }

// Save replaces the state in one step, unless hasKey finds a key in it.
func (f *File) Save(w []report.Watch, hasKey func([]byte) bool) error {
	b, err := json.Marshal(w)
	if err != nil {
		return err
	}
	if hasKey(b) {
		return errors.New("a path or process name in it contains the key")
	}
	tmp, err := os.CreateTemp(filepath.Dir(f.path), filepath.Base(f.path)+".*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err := errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), f.path)
}

// Remove ends the watch, so that the next one starts fresh.
func (f *File) Remove() error {
	if err := os.Remove(f.path); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (f *File) Close() { f.lock.Close() }
