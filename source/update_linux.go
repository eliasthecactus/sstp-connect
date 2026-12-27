package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func assetName(version string) string {
	return "sstpconnect-" + version + "-linux-" + runtime.GOARCH + ".tar.gz"
}

// installedPath returns the running program.
func installedPath() (string, error) {
	exe, err := os.Executable()
	if err == nil && strings.HasSuffix(exe, deleted) {
		err = errors.New("the program was just replaced, open it again")
	}
	return exe, err
}

// deleted is what Linux adds to the path of a running program after its file was replaced.
const deleted = " (deleted)"

func replaced() bool {
	exe, _ := os.Readlink("/proc/self/exe")
	return strings.HasSuffix(exe, deleted)
}

// installUpdate downloads and checks a release and puts it in place of the program.
func installUpdate(ctx context.Context, r *release, program string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	data, err := r.download(ctx)
	if err != nil {
		return err
	}
	b, err := unpack(data)
	if err != nil {
		return fmt.Errorf("the update is damaged: %w", err)
	}
	// Next to the program, so that the exchange is a rename on the same disk.
	f, err := os.CreateTemp(filepath.Dir(program), ".sstpconnect-")
	if err != nil {
		return fmt.Errorf("no permission to change %s, %s", filepath.Dir(program), installHint)
	}
	defer os.Remove(f.Name()) // fails if everything worked
	_, err = f.Write(b)
	if err = errors.Join(err, f.Chmod(0o755), f.Close()); err != nil {
		return err
	}
	// An old release that is offered under a new number has a valid signature too.
	out, err := exec.CommandContext(ctx, f.Name(), "version").Output()
	if err != nil {
		return fmt.Errorf("the update does not run on this computer: %w", err)
	}
	if v := strings.TrimSpace(string(out)); v != r.Version {
		return fmt.Errorf("the release says %s but contains %s, nothing was installed", r.Version, v)
	}
	return os.Rename(f.Name(), program)
}

// unpack returns the program from the archive of a release.
func unpack(data []byte) ([]byte, error) {
	z, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	t := tar.NewReader(z)
	for {
		h, err := t.Next()
		if err == io.EOF {
			return nil, errors.New("it does not contain the program")
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag == tar.TypeReg && path.Base(h.Name) == "sstpconnect" {
			return io.ReadAll(io.LimitReader(t, maxUpdate))
		}
	}
}

// relaunch does nothing here. The next window notices that the service is from the old version.
func relaunch() error { return nil }
