// main.go | client/wasm/cmd/main.go | rev 4.1.0
//go:build js

package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"strconv"
	"syscall/js"
	"time"

	netbranch "github.com/bitwisexornot/netbranch/client/embed"
	"github.com/bitwisexornot/netbranch/client/wasm/internal/ssh"
	"github.com/bitwisexornot/netbranch/client/wasm/internal/vnc"
	log "github.com/sirupsen/logrus"
)

const (
	clientStartTimeout = 30 * time.Second
	clientStopTimeout  = 10 * time.Second
	defaultLogLevel    = "warn"
)

func main() {
	js.Global().Set("NetBranchClient", js.FuncOf(netBranchClientConstructor))
	js.Global().Set("netbranchGenerateVNCSessionKey", createGenerateVNCSessionKeyMethod())

	select {}
}

func startClient(ctx context.Context, nbClient *netbranch.Client) error {
	log.Info("Starting NetBranch client...")
	if err := nbClient.Start(ctx); err != nil {
		return err
	}
	log.Info("NetBranch client started successfully")
	return nil
}

// parseClientOptions extracts NetBranch options from JavaScript object
func parseClientOptions(jsOptions js.Value) (netbranch.Options, error) {
	options := netbranch.Options{
		LogLevel:     defaultLogLevel,
		BlockInbound: true, DisableClientRoutes: true,
	}

	if !jsOptions.Get("setupKey").IsUndefined() {
		return options, fmt.Errorf("setup keys are unavailable")
	}
	if token := jsOptions.Get("jwtToken"); token.Type() == js.TypeString {
		options.JWTToken = token.String()
	}
	if key := jsOptions.Get("privateKey"); key.Type() == js.TypeString {
		options.PrivateKey = key.String()
	}
	if origin := jsOptions.Get("managementURL"); origin.Type() == js.TypeString {
		loc := js.Global().Get("location")
		if !loc.Truthy() || loc.Get("protocol").String() != "https:" || loc.Get("origin").String() != origin.String() {
			return options, fmt.Errorf("Dashboard origin required")
		}
		options.ManagementURL = origin.String()
	}
	options.DeviceName = "dashboard-browser"
	disableIPv6, err := boolOption(jsOptions, "disableIPv6")
	if err != nil {
		return options, err
	}
	if disableIPv6 != nil {
		options.DisableIPv6 = *disableIPv6
	}

	// The caller decides whether this client uses lazy connections; left unset it
	// defers to the management feature flag. A short-lived, interactive caller
	// turns it off so its sessions reach the few peers their grant covers eagerly,
	// instead of the first request waiting for the connection to be established.
	lazyConnectionEnabled, err := boolOption(jsOptions, "lazyConnectionEnabled")
	if err != nil {
		return options, err
	}
	options.LazyConnectionEnabled = lazyConnectionEnabled

	return options, nil
}

// boolOption reads a boolean option, returning nil when the caller left it out.
// js.Value.Bool panics on any other type, so a wrong type is reported instead.
func boolOption(jsOptions js.Value, name string) (*bool, error) {
	v := jsOptions.Get(name)
	if v.IsNull() || v.IsUndefined() {
		return nil, nil
	}
	if v.Type() != js.TypeBoolean {
		return nil, fmt.Errorf("option %s must be a boolean, got %s", name, v.Type())
	}
	b := v.Bool()
	return &b, nil
}

// createStartMethod creates the start method for the client
func createStartMethod(client *netbranch.Client) js.Func {
	return js.FuncOf(func(this js.Value, args []js.Value) any {
		return createPromise(func(resolve, reject js.Value) {
			ctx, cancel := context.WithTimeout(context.Background(), clientStartTimeout)
			defer cancel()

			if err := startClient(ctx, client); err != nil {
				reject.Invoke(js.ValueOf(err.Error()))
				return
			}

			resolve.Invoke(js.ValueOf(true))
		})
	})
}

// createStopMethod creates the stop method for the client
func createStopMethod(client *netbranch.Client) js.Func {
	return js.FuncOf(func(this js.Value, args []js.Value) any {
		return createPromise(func(resolve, reject js.Value) {
			ctx, cancel := context.WithTimeout(context.Background(), clientStopTimeout)
			defer cancel()

			if err := client.Stop(ctx); err != nil {
				log.Errorf("Error stopping client: %v", err)
				reject.Invoke(js.ValueOf(err.Error()))
				return
			}

			log.Info("NetBranch client stopped")
			resolve.Invoke(js.ValueOf(true))
		})
	})
}

// validateSSHArgs validates SSH connection arguments
func validateSSHArgs(args []js.Value) (host string, port int, username string, err js.Value) {
	if len(args) < 2 {
		return "", 0, "", js.ValueOf("error: requires host and port")
	}

	if args[0].Type() != js.TypeString {
		return "", 0, "", js.ValueOf("host parameter must be a string")
	}
	if args[1].Type() != js.TypeNumber {
		return "", 0, "", js.ValueOf("port parameter must be a number")
	}

	host = args[0].String()
	port = args[1].Int()
	if host == "" || port != 22 || len(args) < 3 || args[2].Type() != js.TypeString || args[2].String() == "" {
		return "", 0, "", js.ValueOf("peer address, port 22 and an explicit OS account required")
	}
	username = args[2].String()
	return host, port, username, js.Undefined()
}

// createSSHMethod creates the SSH connection method
func createSSHMethod(client *netbranch.Client, jwtToken string) js.Func {
	return js.FuncOf(func(this js.Value, args []js.Value) any {
		host, port, username, validationErr := validateSSHArgs(args)
		if !validationErr.IsUndefined() {
			if validationErr.Type() == js.TypeString && validationErr.String() == "error: requires host and port" {
				return validationErr
			}
			return createPromise(func(resolve, reject js.Value) {
				reject.Invoke(validationErr)
			})
		}

		var ipVersion int
		if len(args) > 3 {
			ipVersion = jsIPVersion(args[3])
		}

		return createPromise(func(resolve, reject js.Value) {
			jsInterface, err := connectSSH(client, host, port, username, jwtToken, ipVersion)
			if err != nil {
				reject.Invoke(err.Error())
				return
			}
			resolve.Invoke(jsInterface)
		})
	})
}

func connectSSH(client *netbranch.Client, host string, port int, username, jwtToken string, ipVersion int) (js.Value, error) {
	sshClient := ssh.NewClient(client)

	if err := sshClient.Connect(host, port, username, jwtToken, ipVersion); err != nil {
		return js.Undefined(), err
	}

	if err := sshClient.StartSession(80, 24); err != nil {
		if closeErr := sshClient.Close(); closeErr != nil {
			log.Errorf("Error closing SSH client: %v", closeErr)
		}
		return js.Undefined(), err
	}

	return ssh.CreateJSInterface(sshClient), nil
}

// createGenerateVNCSessionKeyMethod returns a JS func that mints a fresh
// X25519 keypair, stashes the private half inside wasm under a random
// session id, and returns { publicKey, sessionId } to JS. The private
// key never leaves the wasm heap.
func createGenerateVNCSessionKeyMethod() js.Func {
	return js.FuncOf(func(_ js.Value, _ []js.Value) any {
		id, pub, err := vnc.NewSessionKey()
		if err != nil {
			return js.ValueOf(err.Error())
		}
		out := js.Global().Get("Object").New()
		out.Set("sessionId", id)
		out.Set("publicKey", base64.StdEncoding.EncodeToString(pub))
		return out
	})
}

// createVNCProxyMethod creates the VNC proxy method for raw TCP-over-WebSocket bridging.
// JS signature: createVNCProxy(hostname, port, mode?, username?, keySessionID?, sessionID?, width?, height?, peerPublicKey?, ipVersion?, external?)
//
//	mode:           "attach" (default) or "session"
//	username:       required when mode is "session"
//	keySessionID:   handle for the wasm-resident session keypair minted by netbranchGenerateVNCSessionKey
//	sessionID:      Windows session ID (0 = console/auto)
//	width/height:   requested viewport size for session mode (0 = server default)
//	peerPublicKey:  base64 X25519 static pubkey of the destination peer (required for auth)
//	ipVersion:      address family to dial: 4, 6, or 0/omitted for automatic
func createVNCProxyMethod(client *netbranch.Client) js.Func {
	return js.FuncOf(func(_ js.Value, args []js.Value) any {
		params, err := parseVNCProxyArgs(args)
		if err != nil {
			if params.rejectViaPromise {
				return createPromise(func(resolve, reject js.Value) {
					reject.Invoke(js.ValueOf(err.Error()))
				})
			}
			return js.ValueOf(err.Error())
		}
		proxy := vnc.NewVNCProxy(client)
		return proxy.CreateProxy(vnc.ProxyRequest{
			Hostname:      params.hostname,
			Port:          params.port,
			Mode:          params.mode,
			Username:      params.username,
			SessionID:     params.sessionID,
			Width:         params.width,
			Height:        params.height,
			PeerPublicKey: params.peerPublicKey,
			KeySessionID:  params.keySessionID,
			IPVersion:     params.ipVersion,
			External:      params.external,
		})
	})
}

type vncProxyParams struct {
	hostname         string
	port             string
	mode             string
	username         string
	keySessionID     string
	sessionID        uint32
	width            uint16
	height           uint16
	peerPublicKey    string
	ipVersion        int
	external         bool
	rejectViaPromise bool
}

// parseVNCProxyArgs validates JS args for createVNCProxyMethod and returns
// the parsed params plus the first validation error (nil on success).
// vncProxyParams.rejectViaPromise tells the caller which JS-side response
// path to use for the returned error.
func parseVNCProxyArgs(args []js.Value) (vncProxyParams, error) {
	var p vncProxyParams
	if err := parseVNCProxyRequiredArgs(args, &p); err != nil {
		return p, err
	}
	if err := parseVNCProxyOptionalStrings(args, &p); err != nil {
		return p, err
	}
	if err := parseVNCProxyOptionalNumbers(args, &p); err != nil {
		return p, err
	}
	parseVNCProxyOptionalFlags(args, &p)
	if p.external || p.port != "5900" || p.hostname == "" || p.keySessionID == "" || p.peerPublicKey == "" || p.sessionID != 0 || (p.mode == "session" && p.username == "") {
		p.rejectViaPromise = true
		return p, fmt.Errorf("authenticated VNC on port 5900 requires a target and a session key")
	}
	return p, nil
}

func parseVNCProxyOptionalFlags(args []js.Value, p *vncProxyParams) {
	if len(args) > 10 && args[10].Type() == js.TypeBoolean {
		p.external = args[10].Bool()
	}
}

func parseVNCProxyRequiredArgs(args []js.Value, p *vncProxyParams) error {
	if len(args) < 2 {
		return fmt.Errorf("hostname and port required")
	}
	if args[0].Type() != js.TypeString {
		p.rejectViaPromise = true
		return fmt.Errorf("hostname parameter must be a string")
	}
	if args[1].Type() != js.TypeString {
		p.rejectViaPromise = true
		return fmt.Errorf("port parameter must be a string")
	}
	p.hostname = args[0].String()
	p.port = args[1].String()
	p.mode = "attach"
	return nil
}

func parseVNCProxyOptionalStrings(args []js.Value, p *vncProxyParams) error {
	if len(args) > 2 && args[2].Type() == js.TypeString {
		p.mode = args[2].String()
	}
	if p.mode != "attach" && p.mode != "session" {
		p.rejectViaPromise = true
		return fmt.Errorf("invalid mode %q: expected \"attach\" or \"session\"", p.mode)
	}
	if len(args) > 3 && args[3].Type() == js.TypeString {
		p.username = args[3].String()
	}
	if len(args) > 4 && args[4].Type() == js.TypeString {
		p.keySessionID = args[4].String()
	}
	return nil
}

func parseVNCProxyOptionalNumbers(args []js.Value, p *vncProxyParams) error {
	if len(args) > 5 && args[5].Type() == js.TypeNumber {
		v := args[5].Int()
		if v < 0 || v > 0xFFFFFFFF {
			p.rejectViaPromise = true
			return fmt.Errorf("invalid sessionID %d: must be 0..0xFFFFFFFF", v)
		}
		p.sessionID = uint32(v)
	}
	// width=0 / height=0 mean "use server default"; reject only out-of-range
	// non-zero values so attach mode (which omits width/height) still works.
	if len(args) > 6 && args[6].Type() == js.TypeNumber {
		v := args[6].Int()
		if v < 0 || v > 0xFFFF {
			p.rejectViaPromise = true
			return fmt.Errorf("invalid width %d: must be 0..65535", v)
		}
		p.width = uint16(v)
	}
	if len(args) > 7 && args[7].Type() == js.TypeNumber {
		v := args[7].Int()
		if v < 0 || v > 0xFFFF {
			p.rejectViaPromise = true
			return fmt.Errorf("invalid height %d: must be 0..65535", v)
		}
		p.height = uint16(v)
	}
	if len(args) > 8 && args[8].Type() == js.TypeString {
		p.peerPublicKey = args[8].String()
	}
	if len(args) > 9 {
		p.ipVersion = jsIPVersion(args[9])
	}
	return nil
}

// jsIPVersion extracts an IP version (4 or 6) from a JS string or number.
func jsIPVersion(v js.Value) int {
	switch v.Type() {
	case js.TypeNumber:
		return v.Int()
	case js.TypeString:
		n, _ := strconv.Atoi(v.String())
		return n
	default:
		return 0
	}
}

// createPromise is a helper to create JavaScript promises
func createPromise(handler func(resolve, reject js.Value)) js.Value {
	executor := js.FuncOf(func(_ js.Value, args []js.Value) any {
		go handler(args[0], args[1])
		return nil
	})
	defer executor.Release()
	return js.Global().Get("Promise").New(executor)
}

func netBranchClientConstructor(_ js.Value, args []js.Value) any {
	return createPromise(func(resolve, reject js.Value) {
		if len(args) != 1 || args[0].Type() != js.TypeObject {
			reject.Invoke("Dashboard options required")
			return
		}
		options, err := parseClientOptions(args[0])
		if err != nil || options.ManagementURL == "" {
			reject.Invoke("invalid Dashboard options")
			return
		}
		client, err := netbranch.New(options)
		if err != nil {
			reject.Invoke("cannot initialize temporary peer")
			return
		}
		obj := js.Global().Get("Object").New()
		obj.Set("start", createStartMethod(client))
		obj.Set("stop", createStopMethod(client))
		obj.Set("createSSHConnection", createSSHMethod(client, options.JWTToken))
		obj.Set("createVNCProxy", createVNCProxyMethod(client))
		resolve.Invoke(obj)
	})
}
