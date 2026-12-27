package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const appName = "SSTP Connect.app"

func assetName(version string) string { return "SSTP-Connect-" + version + ".zip" }

// installedPath returns the app that contains the running program.
func installedPath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	app := filepath.Dir(filepath.Dir(filepath.Dir(exe)))
	if !strings.HasSuffix(app, ".app") {
		return "", errors.New("the program does not run from an app, " + installHint)
	}
	if strings.Contains(app, "/AppTranslocation/") {
		return "", errors.New("move SSTP Connect to the Applications folder first")
	}
	return app, nil
}

// installUpdate downloads and checks a release and puts it in place of the app.
func installUpdate(ctx context.Context, r *release, app string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	data, err := r.download(ctx)
	if err != nil {
		return err
	}
	// Next to the app, so that the exchange is a rename on the same disk.
	tmp, err := os.MkdirTemp(filepath.Dir(app), ".sstp-connect-update-")
	if err != nil {
		return fmt.Errorf("no permission to change %s, %s", filepath.Dir(app), installHint)
	}
	defer os.RemoveAll(tmp)
	file, fresh, old := filepath.Join(tmp, "update.zip"), filepath.Join(tmp, "new", appName), filepath.Join(tmp, "old.app")
	if err := os.WriteFile(file, data, 0o600); err != nil {
		return err
	}
	run := func(name string, args ...string) (string, error) {
		out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("the update is damaged: %s", strings.TrimSpace(string(out)))
		}
		return strings.TrimSpace(string(out)), nil
	}
	if _, err := run("/usr/bin/ditto", "-x", "-k", file, filepath.Dir(fresh)); err != nil {
		return err
	}
	// An old release that is offered under a new number has a valid signature too.
	v, err := run("/usr/bin/plutil", "-extract", "CFBundleShortVersionString", "raw", "-o", "-", filepath.Join(fresh, "Contents/Info.plist"))
	if err != nil {
		return err
	}
	if v != r.Version {
		return fmt.Errorf("the release says %s but contains %s, nothing was installed", r.Version, v)
	}
	if _, err := run("/usr/bin/codesign", "--verify", "--strict", fresh); err != nil {
		return err
	}
	if err := os.Rename(app, old); err != nil {
		return fmt.Errorf("cannot replace the app (%v), %s", err, installHint)
	}
	if err := os.Rename(fresh, app); err != nil {
		if back := os.Rename(old, app); back != nil {
			return fmt.Errorf("cannot install the update (%v) and cannot restore the app (%v), %s", err, back, installHint)
		}
		return fmt.Errorf("cannot install the update (%v), the app is unchanged", err)
	}
	return nil
}

// relaunch opens the app again as soon as the running one has ended.
func relaunch() error {
	app, err := installedPath()
	if err != nil {
		return err
	}
	c := exec.Command("/bin/sh", "-c", `while kill -0 "$1" 2>/dev/null; do sleep 0.2; done; exec /usr/bin/open "$2"`, "sh", strconv.Itoa(os.Getppid()), app)
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return c.Start()
}
