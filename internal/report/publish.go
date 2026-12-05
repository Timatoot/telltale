package report

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"
)

func WriteConsole(ctx context.Context, dst io.Writer, data []byte) error {
	write := func() error {
		n, err := dst.Write(data)
		if err == nil && n != len(data) {
			return io.ErrShortWrite
		}
		return err
	}
	if dst != os.Stdout && dst != os.Stderr {
		return write()
	}
	// Process stdout and stderr can be blocking pipes, sockets or terminals.
	// Let main roll back and exit even if the kernel write never completes.
	// Process exit releases that write without changing inherited file flags.
	done := make(chan error, 1)
	go func() { done <- write() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

type Artifact struct {
	Name, Path   string
	Data         []byte
	SourcePath   string // Optional private spool file for large batch publications.
	temp, backup string
	published    bool
}

func (a *Artifact) stage() error {
	f, err := os.CreateTemp(filepath.Dir(a.Path), ".telltale-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	a.temp = f.Name()
	if a.SourcePath == "" {
		_, err = f.Write(a.Data)
	} else {
		var src *os.File
		src, err = os.Open(a.SourcePath) //nolint:gosec // Private spool path supplied by the report producer.
		if err == nil {
			_, err = io.Copy(f, src)
			err = errors.Join(err, src.Close())
		}
	}
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

func (a *Artifact) replace() error {
	// Link the old directory entry itself, including a symlink, without opening
	// its target. Link is exclusive: a colliding backup is never ours to delete.
	info, err := os.Lstat(a.Path)
	switch {
	case err == nil && (info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0):
		backup := a.temp + ".bak"
		if err := os.Link(a.Path, backup); err != nil {
			return fmt.Errorf("back up destination: %w", err)
		}
		a.backup = backup
	case err == nil && !info.IsDir():
		return errors.New("destination is a special file")
	case err != nil && !errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("inspect destination: %w", err)
	}
	if err := os.Rename(a.temp, a.Path); err != nil {
		return fmt.Errorf("publish staged file: %w", err)
	}
	a.temp = ""
	a.published = true
	return nil
}

func (a *Artifact) finish(rollback bool) error {
	var err error
	if rollback && a.published {
		if a.backup != "" {
			// On a restore failure retain the original backup for recovery.
			err = os.Rename(a.backup, a.Path)
			a.backup = ""
		} else {
			err = os.Remove(a.Path)
		}
	}
	if a.backup != "" {
		err = errors.Join(err, os.Remove(a.backup))
	}
	if a.temp != "" {
		err = errors.Join(err, os.Remove(a.temp))
	}
	return err
}

// Serialize cooperating publishers while their backups are needed. Directory
// locks need no persistent lockfiles and are released when the descriptors close.
func Publish(ctx context.Context, files []Artifact, writeTerminal func() error) (err error) {
	seen := make(map[string]bool)
	parentOwner := make(map[string]string)
	var parents []string
	var locked []*os.File
	defer func() {
		for _, dir := range locked {
			_ = dir.Close()
		}
	}()
	defer func() {
		rollback := err != nil
		for i := len(files) - 1; i >= 0; i-- {
			err = errors.Join(err, files[i].finish(rollback))
		}
	}()
	for i := range files {
		a := &files[i]
		dir, name := filepath.Split(a.Path)
		if name == "" || name == "." || name == ".." {
			return fmt.Errorf("write %s report: expected a file destination", a.Name)
		}
		if dir == "" {
			dir = "."
		}
		// Resolve parent aliases before testing whether two flags name the same entry.
		parent, err := filepath.EvalSymlinks(dir)
		if err != nil {
			return fmt.Errorf("write %s report: resolve directory: %w", a.Name, err)
		}
		parent, err = filepath.Abs(parent)
		if err != nil {
			return fmt.Errorf("write %s report: resolve directory: %w", a.Name, err)
		}
		a.Path = filepath.Join(parent, name)
		if seen[a.Path] {
			return errors.New("report destinations must be distinct")
		}
		seen[a.Path] = true
		if _, exists := parentOwner[parent]; !exists {
			parentOwner[parent] = a.Name
			parents = append(parents, parent)
		}
	}
	slices.Sort(parents)
	for _, parent := range parents {
		f, err := os.Open(parent) //nolint:gosec // User-selected output directory, used only for locking.
		if err != nil {
			return fmt.Errorf("write %s report: open directory: %w", parentOwner[parent], err)
		}
		locked = append(locked, f)
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
			if errors.Is(err, syscall.EWOULDBLOCK) {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(20 * time.Millisecond):
				}
				continue
			}
			if !errors.Is(err, syscall.EINTR) {
				break
			}
		}
		if err != nil {
			return fmt.Errorf("write %s report: lock directory: %w", parentOwner[parent], err)
		}
	}
	for i := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := files[i].stage(); err != nil {
			return fmt.Errorf("write %s report: %w", files[i].Name, err)
		}
	}
	for i := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := files[i].replace(); err != nil {
			return fmt.Errorf("write %s report: %w", files[i].Name, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return writeTerminal()
}
