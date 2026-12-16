// login.go | client/cmd/login.go | rev 4.0.0
package cmd

import (
	"context"
	"fmt"

	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"

	"github.com/bitwisexornot/netbranch/client/internal"
	"github.com/bitwisexornot/netbranch/client/internal/auth"
	"github.com/bitwisexornot/netbranch/client/internal/portal"
	"github.com/bitwisexornot/netbranch/client/internal/profilemanager"
	"github.com/bitwisexornot/netbranch/client/mdm"
	nbnet "github.com/bitwisexornot/netbranch/client/net"
	"github.com/bitwisexornot/netbranch/client/proto"
	"github.com/bitwisexornot/netbranch/client/server"
	"github.com/bitwisexornot/netbranch/client/system"
	"github.com/bitwisexornot/netbranch/util"
)

// extendSessionFlag drives the `netbranch login --extend` flow: refresh the
// SSO session expiry on the management server without tearing down the
// tunnel. Mutually exclusive with setup-key login (a setup-key cannot
// refresh a human peer lease).
var extendSessionFlag bool

func init() {
	addLoginFlags(loginCmd)
	loginCmd.PersistentFlags().StringVar(&profileName, profileNameFlag, "", profileNameDesc)
	loginCmd.PersistentFlags().BoolVar(&extendSessionFlag, "extend", false,
		"Request fresh foreground approval for an active peer using a new, unused authenticator code.")
}

// validateExtendFlags rejects a setup key together with --extend. It checks the
// extension flag independently of the unconditional legacy-key refusal.
func validateExtendFlags(extend bool, setupKey, setupKeyPath string) error {
	if extend && (setupKey != "" || setupKeyPath != "") {
		return fmt.Errorf("--extend cannot be used with --setup-key or --setup-key-file because renewal requires fresh foreground approval")
	}
	return nil
}

var loginCmd = &cobra.Command{
	Use:   "login",
	Short: "Log in to the NetBranch network",
	Long:  "Log in using the paired local daemon and protected portal. Fresh approval requires a controlling terminal and a current, unused authenticator code.",
	RunE: func(cmd *cobra.Command, args []string) error {
		if _, err := getSetupKey(); err != nil {
			return err
		}
		if err := setEnvAndFlags(cmd); err != nil {
			return fmt.Errorf("set env and flags: %v", err)
		}

		if err := validateExtendFlags(extendSessionFlag, setupKey, setupKeyPath); err != nil {
			return err
		}

		ctx := internal.CtxInitState(context.Background())

		if hostName != "" {
			// nolint
			ctx = context.WithValue(ctx, system.DeviceNameCtxKey, hostName)
		}
		username, err := profilemanager.InvokingUser()
		if err != nil {
			return fmt.Errorf("get current user: %v", err)
		}

		pm := profilemanager.NewProfileManager()

		activeProf, err := getActiveProfile(cmd.Context(), pm, profileName, username.Username)
		if err != nil {
			return fmt.Errorf("get active profile: %v", err)
		}

		providedSetupKey, err := getSetupKey()
		if err != nil {
			return err
		}

		if extendSessionFlag {
			if err := doExtendSession(ctx, cmd, activeProf); err != nil {
				return fmt.Errorf("extend session failed: %v", err)
			}
			return nil
		}

		// workaround to run without service
		if util.FindFirstLogPath(logFiles) == "" {
			if err := doForegroundLogin(ctx, cmd, providedSetupKey, activeProf); err != nil {
				return fmt.Errorf("foreground login failed: %v", err)
			}
			return nil
		}

		if err := doDaemonLogin(ctx, cmd, providedSetupKey, activeProf, username.Username, pm); err != nil {
			return fmt.Errorf("daemon login failed: %v", err)
		}

		cmd.Println("Login successful")

		return nil
	},
}

func doDaemonLogin(ctx context.Context, cmd *cobra.Command, providedSetupKey string, activeProf *profilemanager.Profile, username string, pm *profilemanager.ProfileManager) error {
	conn, err := DialClientGRPCServer(ctx, daemonAddr)
	if err != nil {
		return daemonConnectError(err)
	}
	defer conn.Close()

	client := proto.NewDaemonServiceClient(conn)

	var dnsLabelsReq []string
	if dnsLabelsValidated != nil {
		dnsLabelsReq = dnsLabelsValidated.ToSafeStringList()
	}

	handle := activeProf.ID.String()

	loginRequest := proto.LoginRequest{
		SetupKey:            providedSetupKey,
		ManagementUrl:       managementURL,
		IsUnixDesktopClient: util.HasGraphicalSession(),
		Hostname:            hostName,
		DnsLabels:           dnsLabelsReq,
		ProfileName:         &handle,
		Username:            &username,
	}

	if cmd.Flags().Changed(preSharedKeyFlag) {
		loginRequest.OptionalPreSharedKey = &preSharedKey
	}

	var loginErr error

	var loginResp *proto.LoginResponse

	err = WithBackOff(func() error {
		var backOffErr error
		loginResp, backOffErr = client.Login(ctx, &loginRequest)
		if terminalLoginError(backOffErr) {
			loginErr = backOffErr
			return nil
		}
		return backOffErr
	})
	if err != nil {
		return fmt.Errorf("login backoff cycle failed: %v", err)
	}

	if loginErr != nil {
		return fmt.Errorf("login failed: %v", loginErr)
	}

	if loginResp.NeedsSSOLogin {
		if err := handleSSOLogin(ctx, cmd, loginResp, client, pm); err != nil {
			return fmt.Errorf("sso login failed: %v", err)
		}
	}

	return nil
}

// Renew the peer lease using a fresh native sign-in.
func doExtendSession(ctx context.Context, cmd *cobra.Command, activeProf *profilemanager.Profile) error {
	conn, err := DialClientGRPCServer(ctx, daemonAddr)
	if err != nil {
		return daemonConnectError(err)
	}
	defer conn.Close()

	client := proto.NewDaemonServiceClient(conn)

	startResp, err := client.RequestExtendAuthSession(ctx, &proto.RequestExtendAuthSessionRequest{})
	if err != nil {
		return err
	}
	var waitResp *proto.WaitExtendAuthSessionResponse
	err = daemonEnrollment(ctx, startResp.GetManagementOrigin(), startResp.GetOperation(), true, func(ctx context.Context, proof string) error {
		var err error
		waitResp, err = client.WaitExtendAuthSession(ctx, &proto.WaitExtendAuthSessionRequest{Operation: startResp.GetOperation(), AccessToken: proof})
		return err
	})
	if err != nil {
		return err
	}
	if ts := waitResp.GetSessionExpiresAt(); ts.IsValid() && !ts.AsTime().IsZero() {
		deadline := ts.AsTime().Local()
		cmd.Printf("Session extended. New expiry: %s\n", deadline.Format("2006-01-02 15:04:05 MST"))
	} else {
		// Management reported the peer is not eligible (e.g. login
		// expiration disabled on the account). Surface that fact
		// instead of pretending the call succeeded.
		cmd.Println("Management did not confirm a renewed lease. Reconcile the original operation before retrying.")
	}
	return nil
}

func getActiveProfile(ctx context.Context, pm *profilemanager.ProfileManager, profileName string, username string) (*profilemanager.Profile, error) {
	// switch profile if provided

	if profileName != "" {
		prof, err := switchProfileOnDaemon(ctx, pm, profileName, username)
		if err != nil {
			return nil, fmt.Errorf("switch profile: %w", err)
		}
		return prof, nil
	}

	activeProf, err := pm.GetActiveProfile()
	if err != nil {
		return nil, fmt.Errorf("get active profile: %v", err)
	}

	if activeProf == nil {
		return nil, fmt.Errorf("active profile not found, please run 'netbranch profile create' first")
	}
	return activeProf, nil
}

func switchProfileOnDaemon(ctx context.Context, pm *profilemanager.ProfileManager, handle string, username string) (*profilemanager.Profile, error) {
	resolvedID, err := switchProfile(ctx, handle, username)
	if err != nil {
		return nil, fmt.Errorf("switch profile on daemon: %v", err)
	}

	if err := pm.SwitchProfile(resolvedID); err != nil {
		return nil, fmt.Errorf("switch profile: %w", err)
	}

	conn, err := DialClientGRPCServer(ctx, daemonAddr)
	if err != nil {
		return nil, fmt.Errorf("connect to service CLI interface: %w", err)
	}
	defer conn.Close()

	client := proto.NewDaemonServiceClient(conn)

	status, err := client.Status(ctx, &proto.StatusRequest{})
	if err != nil {
		return nil, fmt.Errorf("unable to get daemon status: %v", err)
	}

	if status.Status == string(internal.StatusConnected) {
		if _, err := client.Down(ctx, &proto.DownRequest{}); err != nil {
			log.Errorf("call service down method: %v", err)
			return nil, err
		}
	}

	return &profilemanager.Profile{ID: resolvedID}, nil
}

// switchProfile asks the daemon to switch to the profile identified by
// handle (a name, ID, or unique ID prefix). Returns the resolved profile
// ID so the caller can update the local active-profile state without
// re-resolving the handle.
func switchProfile(ctx context.Context, handle string, username string) (profilemanager.ID, error) {
	conn, err := DialClientGRPCServer(ctx, daemonAddr)
	if err != nil {
		return "", daemonConnectError(err)
	}
	defer conn.Close()

	client := proto.NewDaemonServiceClient(conn)

	resp, err := client.SwitchProfile(ctx, &proto.SwitchProfileRequest{
		ProfileName: &handle,
		Username:    &username,
	})
	if err != nil {
		return "", fmt.Errorf("switch profile failed: %w", err)
	}

	return profilemanager.ID(resp.Id), nil
}

func doForegroundLogin(ctx context.Context, cmd *cobra.Command, setupKey string, activeProf *profilemanager.Profile) error {

	err := handleRebrand(cmd)
	if err != nil {
		return err
	}

	// update host's static platform and system information
	system.UpdateStaticInfoAsync()

	configFilePath, err := activeProf.FilePath()
	if err != nil {
		return fmt.Errorf("get active profile file path: %v", err)

	}

	config, err := profilemanager.ReadConfigOrDefault(configFilePath)
	if err != nil {
		return fmt.Errorf("read config file %s: %v", configFilePath, err)
	}
	// Reading a config does not provision one: this login is about to dial
	// management with the profile's identity, so mint the keys if the profile
	// has none yet and put them on disk — a key that stayed in memory would
	// come back different on the next run and register a second peer.
	//
	// Before the MDM overlay below, on purpose: the file must keep the
	// profile's own values. The overlay is runtime-only and re-derived on
	// every load, so persisting it would turn an enforced management URL or
	// pre-shared key into one the user appears to own once the policy is
	// withdrawn.
	if generated, err := config.EnsureIdentity(); err != nil {
		return fmt.Errorf("ensure profile identity: %v", err)
	} else if generated {
		if err := profilemanager.WriteOutConfig(configFilePath, config); err != nil {
			return fmt.Errorf("write out config file %s: %v", configFilePath, err)
		}
	}

	// CLI standalone login: profilemanager no longer auto-applies MDM,
	// so layer in the OS-native policy here. Desktop builds construct
	// a Loader with no fetcher — the build-tagged loadPlatform reads
	// the registry/plist directly.
	config.ApplyMDMPolicy(mdm.NewLoader(nil).Load())

	// Mirror runInForegroundMode: recover residual state (DNS, firewall,
	// ssh config, legacy routing) from a previous unclean shutdown and
	// enable advanced routing before dialing management.
	if err := server.RestoreResidualState(ctx, profilemanager.NewServiceManager(configFilePath).GetStatePath()); err != nil {
		log.Warnf("failed to restore residual state: %v", err)
	}
	nbnet.Init()

	err = foregroundLogin(ctx, cmd, config, setupKey, activeProf.ID)
	if err != nil {
		return fmt.Errorf("foreground login failed: %v", err)
	}
	cmd.Println("Login successful")
	return nil
}

func handleSSOLogin(ctx context.Context, cmd *cobra.Command, loginResp *proto.LoginResponse, client proto.DaemonServiceClient, pm *profilemanager.ProfileManager) error {
	return daemonEnrollment(ctx, loginResp.GetManagementOrigin(), loginResp.GetUserCode(), false, func(ctx context.Context, proof string) error {
		_, err := client.WaitSSOLogin(ctx, &proto.WaitSSOLoginRequest{UserCode: loginResp.UserCode, Hostname: hostName, AccessToken: proof})
		return err
	})
}

func foregroundLogin(ctx context.Context, cmd *cobra.Command, config *profilemanager.Config, setupKey string, profileID profilemanager.ID) error {
	authClient, err := auth.NewAuth(ctx, config.PrivateKey, config.ManagementURL, config)
	if err != nil {
		return fmt.Errorf("failed to create auth client: %v", err)
	}
	defer authClient.Close()

	needsLogin, err := authClient.IsLoginRequired(ctx)
	if err != nil {
		return fmt.Errorf("check login required: %v", err)
	}

	if setupKey == "" && needsLogin {
		return portal.Interactive(ctx, config.ManagementURL.String(), config.PrivateKey, terminalPrompt, func(ctx context.Context, proof string) error {
			err, _ := authClient.Login(ctx, "", proof)
			return err
		})
	}
	err, _ = authClient.Login(ctx, setupKey, "")
	return err
}

func setEnvAndFlags(cmd *cobra.Command) error {
	cmd.SetOut(cmd.OutOrStdout())

	err := util.InitLog(logLevel, "console")
	if err != nil {
		return fmt.Errorf("failed initializing log %v", err)
	}

	return nil
}
