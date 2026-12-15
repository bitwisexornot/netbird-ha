package cmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"

	"os"
	"os/signal"
	"path"
	"path/filepath"
	"strconv"

	"syscall"

	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"

	"github.com/netbirdio/netbird/formatter/hook"
	agentnetworkpricing "github.com/netbirdio/netbird/management/internals/modules/agentnetwork/pricing"
	"github.com/netbirdio/netbird/management/internals/server"
	nbconfig "github.com/netbirdio/netbird/management/internals/server/config"
	nbjwt "github.com/netbirdio/netbird/shared/auth/jwt"
	"github.com/netbirdio/netbird/shared/legacyha"
	nbdomain "github.com/netbirdio/netbird/shared/management/domain"
	"github.com/netbirdio/netbird/shared/management/grpc"
	"github.com/netbirdio/netbird/util"
	"github.com/netbirdio/netbird/util/crypt"
)

var newServer = func(cfg *server.Config) server.Server {
	return server.NewServer(cfg)
}

func SetNewServer(fn func(*server.Config) server.Server) {
	newServer = fn
}

var (
	config *nbconfig.Config

	mgmtCmd = &cobra.Command{
		Use:   "management",
		Short: "start NetBird Management Server",
		PreRunE: func(cmd *cobra.Command, args []string) error {
			flag.Parse()

			//nolint
			ctx := context.WithValue(cmd.Context(), hook.ExecutionContextKey, hook.SystemSource)

			err := util.InitLog(logLevel, logFile)
			if err != nil {
				return fmt.Errorf("failed initializing log %v", err)
			}

			// detect whether user specified a port
			userPort := cmd.Flag("port").Changed

			config, err = LoadMgmtConfig(ctx, nbconfig.MgmtConfigPath)
			if err != nil {
				return fmt.Errorf("failed reading provided config file: %s: %v", nbconfig.MgmtConfigPath, err)
			}

			tlsEnabled := config.HttpConfig != nil && (config.HttpConfig.LetsEncryptDomain != "" ||
				(config.HttpConfig.CertFile != "" && config.HttpConfig.CertKey != ""))
			mgmtPort, err = applyManagementListener(config, mgmtPort, userPort, tlsEnabled)
			if err != nil {
				return err
			}

			if !nbdomain.IsValidDomainNoWildcard(dnsDomain) {
				return fmt.Errorf("invalid dns-domain: %s", dnsDomain)
			}

			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			flag.Parse()

			ctx, cancel := context.WithCancel(cmd.Context())
			defer cancel()
			//nolint
			ctx = context.WithValue(ctx, hook.ExecutionContextKey, hook.SystemSource)

			err := handleRebrand(cmd)
			if err != nil {
				return fmt.Errorf("migrate files %v", err)
			}

			if _, err = os.Stat(config.Datadir); os.IsNotExist(err) {
				err = os.MkdirAll(config.Datadir, 0755)
				if err != nil {
					return fmt.Errorf("failed creating datadir: %s: %v", config.Datadir, err)
				}
			}

			if disableSingleAccMode {
				mgmtSingleAccModeDomain = ""
			}

			// Load the management-side LLM pricing defaults file: an
			// explicitly configured path is required to load (a typo must
			// fail startup — the operator believes those rates are live);
			// otherwise <datadir>/defaults_llm_pricing.yaml is probed and
			// may be absent (compiled-in defaults serve). A relative path
			// is resolved against the datadir so a bare filename lands
			// alongside the store. Either way the path stays watched: the
			// reloader picks up edits — and the file appearing later —
			// without a restart.
			pricingPath := config.AgentNetwork.PricingDefaultsFile
			pricingRequired := pricingPath != ""
			if !pricingRequired {
				pricingPath = agentnetworkpricing.DefaultFileName
			}
			if !filepath.IsAbs(pricingPath) {
				pricingPath = filepath.Join(config.Datadir, pricingPath)
			}
			log.Infof("loading agent-network pricing defaults from %s (required: %v)", pricingPath, pricingRequired)
			if err := agentnetworkpricing.LoadFile(pricingPath, pricingRequired); err != nil {
				return fmt.Errorf("load agent-network pricing defaults: %v", err)
			}
			agentnetworkpricing.StartReloader(ctx, agentnetworkpricing.ReloadInterval)

			srv := newServer(&server.Config{
				NbConfig:                    config,
				DNSDomain:                   dnsDomain,
				MgmtSingleAccModeDomain:     mgmtSingleAccModeDomain,
				MgmtPort:                    mgmtPort,
				ListenAddress:               config.ListenAddress,
				MgmtMetricsPort:             mgmtMetricsPort,
				DisableLegacyManagementPort: disableLegacyManagementPort,
				LetsEncryptListenAddress:    mgmtLetsencryptListen,
				DisableMetrics:              disableMetrics,
				DisableGeoliteUpdate:        disableGeoliteUpdate,
			})
			stopCtx, stopSignal := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
			defer stopSignal()
			if err := srv.Start(stopCtx); err != nil {
				return fmt.Errorf("start Management: %w", err)
			}
			select {
			case <-stopCtx.Done():
				log.Info("Received shutdown signal, stopping server...")
				return srv.Stop()
			case err := <-srv.Errors():
				return errors.Join(err, srv.Stop())
			}
		},
	}
)

func applyManagementListener(cfg *nbconfig.Config, flagPort int, portSet, tlsEnabled bool) (int, error) {
	host, port := "", 80
	if tlsEnabled {
		port = 443
	}
	if cfg.ListenAddress != "" {
		configuredHost, configuredPort, err := nbconfig.ParseListenAddress(cfg.ListenAddress)
		if err != nil {
			return 0, fmt.Errorf("Management ListenAddress: %w", err)
		}
		host, port = configuredHost, configuredPort
	}
	if portSet {
		port = flagPort
	}
	if port < 1 || port > 65535 {
		return 0, errors.New("Management port must be between 1 and 65535")
	}
	portText := strconv.Itoa(port)
	cfg.ListenAddress = net.JoinHostPort(host, portText)
	return port, nil
}

func LoadMgmtConfig(ctx context.Context, mgmtConfigPath string) (*nbconfig.Config, error) {
	loaded := struct {
		nbconfig.Config
		HA legacyha.Selection
	}{}
	file, err := os.Open(mgmtConfigPath)
	if err != nil {
		return nil, errors.New("cannot read Management JSON file")
	}
	defer file.Close()
	if err := nbjwt.DecodeConfigJSON(file, &loaded); err != nil {
		return nil, errors.New("invalid Management JSON or field value, check reverse proxy CIDRs and configuration syntax")
	}
	if err := legacyha.RequireDisabled(loaded.HA.Enabled); err != nil {
		return nil, err
	}

	loadedConfig := &loaded.Config
	ensureHttpConfig(loadedConfig)
	if err := loadedConfig.ReverseProxy.ValidateForwardingTrust(); err != nil {
		return nil, fmt.Errorf("invalid Management reverse proxy settings: %w", err)
	}
	if err := loadedConfig.Identity.Validate(); err != nil {
		return nil, err
	}
	ApplyCommandLineOverrides(loadedConfig)

	err = grpc.ValidateSyncMessageVersion(loadedConfig.HighestSupportedSyncMessageVersion)
	if err != nil {
		return nil, err
	}

	for account, version := range loadedConfig.PerAccountHighestSupportedSyncMessageVersion {
		err = grpc.ValidateSyncMessageVersion(&version)
		if err != nil {
			return nil, fmt.Errorf("unrecognized sync message version for account %s, %w", account, err)
		}
	}

	LogConfigInfo(loadedConfig)

	if err := EnsureEncryptionKey(ctx, mgmtConfigPath, loadedConfig); err != nil {
		return nil, err
	}

	return loadedConfig, nil
}

// ApplyCommandLineOverrides applies command-line flag overrides to the config
func ApplyCommandLineOverrides(cfg *nbconfig.Config) {
	if mgmtLetsencryptDomain != "" {
		ensureHttpConfig(cfg).LetsEncryptDomain = mgmtLetsencryptDomain
	}
	if mgmtDataDir != "" {
		cfg.Datadir = mgmtDataDir
	}
	if certKey != "" && certFile != "" {
		httpConfig := ensureHttpConfig(cfg)
		httpConfig.CertFile = certFile
		httpConfig.CertKey = certKey
	}
}

// ensureHttpConfig creates the HttpConfig section only when a flag writes to
// it, since the embedded IdP warns about any HttpConfig it finds.
func ensureHttpConfig(cfg *nbconfig.Config) *nbconfig.HttpServerConfig {
	if cfg.HttpConfig == nil {
		cfg.HttpConfig = &nbconfig.HttpServerConfig{}
	}
	return cfg.HttpConfig
}

func LogConfigInfo(cfg *nbconfig.Config) {
	if cfg.Relay != nil {
		log.WithField("count", len(cfg.Relay.Addresses)).Info("Relay endpoints configured")
	}
	if cfg.Signal != nil {
		log.Info("Signal endpoint configured")
	}
}

// EnsureEncryptionKey generates and saves a DataStoreEncryptionKey if not set
func EnsureEncryptionKey(ctx context.Context, configPath string, cfg *nbconfig.Config) error {
	if cfg.DataStoreEncryptionKey != "" {
		return nil
	}
	if cfg.ManagementHAConfigFile != "" {
		return errors.New("Management HA requires a shared DataStoreEncryptionKey in the configuration file")
	}

	log.WithContext(ctx).Infof("DataStoreEncryptionKey is not set, generating a new key")
	key, err := crypt.GenerateKey()
	if err != nil {
		return fmt.Errorf("failed to generate datastore encryption key: %v", err)
	}
	cfg.DataStoreEncryptionKey = key

	if err := util.DirectWriteJson(ctx, configPath, cfg); err != nil {
		return fmt.Errorf("failed to save config with new encryption key: %v", err)
	}
	log.WithContext(ctx).Infof("DataStoreEncryptionKey generated and saved to config")
	return nil
}

func handleRebrand(cmd *cobra.Command) error {
	var err error
	if logFile == defaultLogFile {
		if migrateToNetbird(oldDefaultLogFile, defaultLogFile) {
			cmd.Printf("will copy Log dir %s and its content to %s\n", oldDefaultLogDir, defaultLogDir)
			err = cpDir(oldDefaultLogDir, defaultLogDir)
			if err != nil {
				return err
			}
		}
	}
	if nbconfig.MgmtConfigPath == defaultMgmtConfig {
		if migrateToNetbird(oldDefaultMgmtConfig, defaultMgmtConfig) {
			cmd.Printf("will copy Config dir %s and its content to %s\n", oldDefaultMgmtConfigDir, defaultMgmtConfigDir)
			err = cpDir(oldDefaultMgmtConfigDir, defaultMgmtConfigDir)
			if err != nil {
				return err
			}
		}
	}
	if mgmtDataDir == defaultMgmtDataDir {
		if migrateToNetbird(oldDefaultMgmtDataDir, defaultMgmtDataDir) {
			cmd.Printf("will copy Config dir %s and its content to %s\n", oldDefaultMgmtDataDir, defaultMgmtDataDir)
			err = cpDir(oldDefaultMgmtDataDir, defaultMgmtDataDir)
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func cpFile(src, dst string) error {
	var err error
	var srcfd *os.File
	var dstfd *os.File
	var srcinfo os.FileInfo

	if srcfd, err = os.Open(src); err != nil {
		return err
	}
	defer srcfd.Close()

	if dstfd, err = os.Create(dst); err != nil {
		return err
	}
	defer dstfd.Close()

	if _, err = io.Copy(dstfd, srcfd); err != nil {
		return err
	}
	if srcinfo, err = os.Stat(src); err != nil {
		return err
	}
	return os.Chmod(dst, srcinfo.Mode())
}

func copySymLink(source, dest string) error {
	link, err := os.Readlink(source)
	if err != nil {
		return err
	}
	return os.Symlink(link, dest)
}

func cpDir(src string, dst string) error {
	var err error
	var fds []os.DirEntry
	var srcinfo os.FileInfo

	if srcinfo, err = os.Stat(src); err != nil {
		return err
	}

	if err = os.MkdirAll(dst, srcinfo.Mode()); err != nil {
		return err
	}

	if fds, err = os.ReadDir(src); err != nil {
		return err
	}
	for _, fd := range fds {
		srcfp := path.Join(src, fd.Name())
		dstfp := path.Join(dst, fd.Name())

		fileInfo, err := os.Stat(srcfp)
		if err != nil {
			log.Fatalf("Couldn't get fileInfo; %v", err)
		}

		switch fileInfo.Mode() & os.ModeType {
		case os.ModeSymlink:
			if err = copySymLink(srcfp, dstfp); err != nil {
				log.Fatalf("Failed to copy from %s to %s; %v", srcfp, dstfp, err)
			}
		case os.ModeDir:
			if err = cpDir(srcfp, dstfp); err != nil {
				log.Fatalf("Failed to copy from %s to %s; %v", srcfp, dstfp, err)
			}
		default:
			if err = cpFile(srcfp, dstfp); err != nil {
				log.Fatalf("Failed to copy from %s to %s; %v", srcfp, dstfp, err)
			}
		}
	}
	return nil
}

func migrateToNetbird(oldPath, newPath string) bool {
	_, errOld := os.Stat(oldPath)
	_, errNew := os.Stat(newPath)

	if errors.Is(errOld, fs.ErrNotExist) || errNew == nil {
		return false
	}

	return true
}
