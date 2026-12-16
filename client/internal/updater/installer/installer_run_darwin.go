package installer

import (
	"context"
	"fmt"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	daemonName    = "netbranch"
	updaterBinary = "updater"
	uiBinary      = "/Applications/NetBranch.app"

	defaultTempDir = "/var/lib/netbranch/tmp-install"
)

var (
	binaryExtensions = []string{"pkg"}
)

// Setup runs the installer with appropriate arguments and manages the daemon/UI state
// This will be run by the updater process
func (u *Installer) Setup(ctx context.Context, dryRun bool, installerFile string, daemonFolder string) (resultErr error) {
	if !SelfUpdateEnabled() {
		return ErrSelfUpdateDisabled
	}
	resultHandler := NewResultHandler(u.tempDir)

	// Always ensure daemon and UI are restarted after setup
	defer func() {
		log.Infof("write out result")
		var err error
		if resultErr == nil {
			err = resultHandler.WriteSuccess()
		} else {
			err = resultHandler.WriteErr(resultErr)
		}
		if err != nil {
			log.Errorf("failed to write update result: %v", err)
		}

		// skip service restart if dry-run mode is enabled
		if dryRun {
			return
		}

		log.Infof("starting daemon back")
		if err := u.startDaemon(daemonFolder); err != nil {
			log.Errorf("failed to start daemon: %v", err)
		}

		log.Infof("starting UI back")
		if err := u.startUIAsUser(); err != nil {
			log.Errorf("failed to start UI: %v", err)
		}

	}()

	if dryRun {
		time.Sleep(7 * time.Second)
		log.Infof("dry-run mode enabled, skipping actual installation")
		resultErr = fmt.Errorf("dry-run mode enabled")
		return
	}

	switch TypeOfInstaller(ctx) {
	case TypePKG:
		resultErr = u.installPkgFile(ctx, installerFile)
	case TypeHomebrew:
		resultErr = ErrSelfUpdateDisabled
	}

	return resultErr
}

func (u *Installer) startDaemon(daemonFolder string) error {
	log.Infof("starting netbranch service")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, filepath.Join(daemonFolder, daemonName), "service", "start")
	if output, err := cmd.CombinedOutput(); err != nil {
		log.Warnf("failed to start netbranch service: %v, output: %s", err, string(output))
		return err
	}
	log.Infof("netbranch service started successfully")
	return nil
}

func (u *Installer) startUIAsUser() error {
	log.Infof("starting netbranch-ui: %s", uiBinary)

	username, err := consoleUser()
	if err != nil {
		return err
	}

	userInfo, err := user.Lookup(username)
	if err != nil {
		return fmt.Errorf("lookup user %s: %w", username, err)
	}

	log.Infof("starting UI for user: %s (uid %s)", username, userInfo.Uid)

	launchCmd := exec.Command("launchctl", "asuser", userInfo.Uid, "sudo", "-u", username, "-H", "open", "-a", uiBinary)
	log.Infof("launchCmd: %s", launchCmd.String())

	if err := launchCmd.Run(); err != nil {
		return fmt.Errorf("run UI launch: %w", err)
	}

	log.Infof("netbranch-ui started successfully for user %s", username)
	return nil
}

func consoleUser() (string, error) {
	output, err := exec.Command("stat", "-f", "%Su", "/dev/console").Output()
	if err != nil {
		return "", fmt.Errorf("get console user: %w", err)
	}

	username := strings.TrimSpace(string(output))
	switch username {
	case "", "root", "loginwindow", "_mbsetupuser":
		return "", fmt.Errorf("no active GUI user session, console user: %q", username)
	}

	return username, nil
}

func (u *Installer) installPkgFile(ctx context.Context, path string) error {
	log.Infof("installing pkg file: %s", path)

	// Kill any existing UI processes before installation
	// This ensures the postinstall script's "open $APP" will start the new version
	u.killUI()

	volume := "/"

	cmd := exec.CommandContext(ctx, "installer", "-pkg", path, "-target", volume)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("error running pkg file: %w", err)
	}
	log.Infof("installer started with PID %d", cmd.Process.Pid)
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("error running pkg file: %w", err)
	}
	log.Infof("pkg file installed successfully")
	return nil
}

func (u *Installer) killUI() {
	log.Infof("killing existing netbranch-ui processes")
	cmd := exec.Command("pkill", "-x", "netbranch-ui")
	if output, err := cmd.CombinedOutput(); err != nil {
		// pkill returns exit code 1 if no processes matched, which is fine
		log.Debugf("pkill netbranch-ui result: %v, output: %s", err, string(output))
	} else {
		log.Infof("netbranch-ui processes killed")
	}
}

func urlWithVersionArch(_ Type, _ string) string { return "" }
