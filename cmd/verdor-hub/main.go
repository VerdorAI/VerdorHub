package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/VerdorAI/VerdorHub/internal/app"
	"github.com/VerdorAI/VerdorHub/internal/auth"
	"github.com/VerdorAI/VerdorHub/internal/config"
	"github.com/VerdorAI/VerdorHub/internal/contracts"
	"github.com/VerdorAI/VerdorHub/internal/storage"
	"github.com/VerdorAI/VerdorHub/internal/token"
)

// 构建期可通过 -ldflags "-X main.version=... -X main.commit=..." 注入的版本信息。
var (
	version = config.DefaultVersion
	commit  = "dev"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// ==============================
// 轻量标准库 CLI 子命令分发器
// ==============================

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return runServe(nil, stdout, stderr)
	}

	switch args[0] {
	case "serve":
		return runServe(args[1:], stdout, stderr)
	case "init-owner":
		return runInitOwner(args[1:], stdin, stdout, stderr)
	case "token":
		return runToken(args[1:], stdout, stderr)
	case "node":
		return runNode(args[1:], stdout, stderr)
	case "mfa":
		return runMFA(args[1:], stdout, stderr)
	case "version", "-v", "--version":
		_, _ = fmt.Fprintf(stdout, "verdor-hub %s (commit %s, %s %s/%s)\n", version, commit, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return 0
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		if strings.HasPrefix(args[0], "-") {
			return runServe(args, stdout, stderr)
		}
		_, _ = fmt.Fprintf(stderr, "unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `Usage: verdor-hub <command> [flags]

Commands:
  serve         Start VerdorHub single-port RPC & zero-knowledge Relay server (default)
  init-owner    Initialize the single owner account
  token         Manage vhub_ Relay center tokens (create | list | revoke)
  node          Inspect or unbind registered Daemon nodes (list | remove)
  mfa           Inspect or emergency-reset account MFA factors (status | reset)
  version       Print version information`)
}

func runServe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "Path to JSON config file")
	dataDir := fs.String("data-dir", "", "Override data directory path")
	listenAddr := fs.String("listen", "", "Override listen address (e.g. 127.0.0.1:8787)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	cfg, err := config.Load(config.LoadOptions{
		ConfigPath: *cfgPath,
		DataDir:    *dataDir,
		ListenAddr: *listenAddr,
		Version:    version,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "load config failed: %v\n", err)
		return 1
	}

	logger := slog.New(slog.NewTextHandler(stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	rt, err := app.New(cfg, app.Options{Logger: logger})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "initialize verdor-hub failed: %v\n", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := rt.Run(ctx); err != nil {
		_, _ = fmt.Fprintf(stderr, "verdor-hub exited with error: %v\n", err)
		return 1
	}
	return 0
}

func runInitOwner(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init-owner", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "Path to JSON config file")
	dataDir := fs.String("data-dir", "", "Override data directory path")
	username := fs.String("username", "", "Owner username (3-64 chars)")
	password := fs.String("password", "", "Owner password (prefer --password-stdin to avoid shell history)")
	passwordStdin := fs.Bool("password-stdin", false, "Read owner password from stdin")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	pass := *password
	if *passwordStdin {
		line, err := readLineFromReader(stdin)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "read password from stdin failed: %v\n", err)
			return 1
		}
		pass = line
	}
	if strings.TrimSpace(*username) == "" || pass == "" {
		_, _ = fmt.Fprintln(stderr, "error: --username and (--password or --password-stdin) are required")
		return 2
	}

	cfg, store, err := openConfigAndStore(*cfgPath, *dataDir)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	defer func() { _ = store.Close() }()

	jwtSecret, err := config.LoadOrCreateJWTSecret(cfg)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "load jwt secret failed: %v\n", err)
		return 1
	}
	signer, err := auth.NewJWTSigner(jwtSecret, cfg.AccessTokenTTL())
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "init jwt signer failed: %v\n", err)
		return 1
	}
	authSvc := auth.NewService(auth.ServiceConfig{
		Users:            store,
		RefreshTokens:    store,
		Signer:           signer,
		RegistrationMode: cfg.Auth.RegistrationMode,
		RefreshTokenTTL:  cfg.RefreshTokenTTL(),
		HubVersion:       cfg.Server.Version,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	owner, err := authSvc.InitOwner(ctx, *username, pass)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "init owner failed: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "Owner initialized: id=%s username=%s role=%s\n", owner.ID, owner.Username, owner.Role)
	return 0
}

func runToken(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: verdor-hub token <create|list|revoke> [flags]")
		return 2
	}
	switch args[0] {
	case "create":
		return runTokenCreate(args[1:], stdout, stderr)
	case "list":
		return runTokenList(args[1:], stdout, stderr)
	case "revoke":
		return runTokenRevoke(args[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "unknown token subcommand %q (expected create|list|revoke)\n", args[0])
		return 2
	}
}

func runTokenCreate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("token create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "Path to JSON config file")
	dataDir := fs.String("data-dir", "", "Override data directory path")
	username := fs.String("username", "", "Target account username")
	label := fs.String("label", "", "Human-readable token label (e.g. mac-studio)")
	expiresSec := fs.Int64("expires-in", 0, "Optional expiry duration in seconds (0 = never)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if strings.TrimSpace(*username) == "" || strings.TrimSpace(*label) == "" {
		_, _ = fmt.Fprintln(stderr, "error: --username and --label are required")
		return 2
	}

	_, store, err := openConfigAndStore(*cfgPath, *dataDir)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	defer func() { _ = store.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	user, err := store.GetUserByUsername(ctx, contracts.NormalizeUsername(*username))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "lookup user %q failed: %v\n", *username, err)
		return 1
	}
	tokenSvc := token.NewService(token.ServiceConfig{Repo: store})
	created, err := tokenSvc.CreateRelayToken(ctx, user.ID, *label, *expiresSec)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "create relay token failed: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "token_id: %s\nlabel: %s\nprefix: %s\ntoken: %s\n",
		created.Token.ID, created.Token.Label, created.Token.TokenPrefix, created.PlaintextToken)
	return 0
}

func runTokenList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("token list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "Path to JSON config file")
	dataDir := fs.String("data-dir", "", "Override data directory path")
	username := fs.String("username", "", "Target account username")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if strings.TrimSpace(*username) == "" {
		_, _ = fmt.Fprintln(stderr, "error: --username is required")
		return 2
	}

	_, store, err := openConfigAndStore(*cfgPath, *dataDir)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	defer func() { _ = store.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	user, err := store.GetUserByUsername(ctx, contracts.NormalizeUsername(*username))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "lookup user %q failed: %v\n", *username, err)
		return 1
	}
	tokens, err := store.ListRelayTokensByUser(ctx, user.ID)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "list relay tokens failed: %v\n", err)
		return 1
	}

	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "TOKEN_ID\tLABEL\tPREFIX\tSTATUS\tLAST_USED")
	for _, t := range tokens {
		status := "active"
		if t.RevokedAtMs > 0 {
			status = "revoked"
		} else if t.ExpiresAtMs > 0 && time.Now().UnixMilli() > t.ExpiresAtMs {
			status = "expired"
		}
		lastUsed := "-"
		if t.LastUsedAtMs > 0 {
			lastUsed = time.UnixMilli(t.LastUsedAtMs).UTC().Format(time.RFC3339)
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", t.ID, t.Label, t.TokenPrefix, status, lastUsed)
	}
	_ = tw.Flush()
	return 0
}

func runTokenRevoke(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("token revoke", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "Path to JSON config file")
	dataDir := fs.String("data-dir", "", "Override data directory path")
	tokenID := fs.String("token-id", "", "Relay token ID to revoke")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if strings.TrimSpace(*tokenID) == "" {
		_, _ = fmt.Fprintln(stderr, "error: --token-id is required")
		return 2
	}

	_, store, err := openConfigAndStore(*cfgPath, *dataDir)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	defer func() { _ = store.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	tokenSvc := token.NewService(token.ServiceConfig{Repo: store})
	if err := tokenSvc.RevokeRelayTokenByID(ctx, *tokenID); err != nil {
		_, _ = fmt.Fprintf(stderr, "revoke relay token failed: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "Relay token revoked: %s\n", *tokenID)
	return 0
}

func runNode(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: verdor-hub node <list|remove> [flags]")
		return 2
	}
	switch args[0] {
	case "list":
		return runNodeList(args[1:], stdout, stderr)
	case "remove":
		return runNodeRemove(args[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "unknown node subcommand %q (expected list|remove)\n", args[0])
		return 2
	}
}

func runNodeList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("node list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "Path to JSON config file")
	dataDir := fs.String("data-dir", "", "Override data directory path")
	username := fs.String("username", "", "Target account username")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if strings.TrimSpace(*username) == "" {
		_, _ = fmt.Fprintln(stderr, "error: --username is required")
		return 2
	}

	_, store, err := openConfigAndStore(*cfgPath, *dataDir)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	defer func() { _ = store.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	user, err := store.GetUserByUsername(ctx, contracts.NormalizeUsername(*username))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "lookup user %q failed: %v\n", *username, err)
		return 1
	}
	nodes, err := store.ListNodesByUser(ctx, user.ID)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "list nodes failed: %v\n", err)
		return 1
	}

	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "DAEMON_ID\tHOSTNAME\tOS_ARCH\tFINGERPRINT\tLAST_SEEN")
	for _, n := range nodes {
		lastSeen := "-"
		if n.LastSeenAtMs > 0 {
			lastSeen = time.UnixMilli(n.LastSeenAtMs).UTC().Format(time.RFC3339)
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
			n.DaemonID, n.Hostname, n.OSArch, contracts.FormatPubKeyFingerprint(n.DaemonStaticPubKey), lastSeen)
	}
	_ = tw.Flush()
	return 0
}

func runNodeRemove(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("node remove", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "Path to JSON config file")
	dataDir := fs.String("data-dir", "", "Override data directory path")
	username := fs.String("username", "", "Target account username")
	daemonID := fs.String("daemon-id", "", "Daemon node ID to unbind")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if strings.TrimSpace(*username) == "" || strings.TrimSpace(*daemonID) == "" {
		_, _ = fmt.Fprintln(stderr, "error: --username and --daemon-id are required")
		return 2
	}

	_, store, err := openConfigAndStore(*cfgPath, *dataDir)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	defer func() { _ = store.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	user, err := store.GetUserByUsername(ctx, contracts.NormalizeUsername(*username))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "lookup user %q failed: %v\n", *username, err)
		return 1
	}
	if err := store.DeleteNode(ctx, user.ID, strings.TrimSpace(*daemonID)); err != nil {
		_, _ = fmt.Fprintf(stderr, "remove node failed: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "Node removed: %s\n", strings.TrimSpace(*daemonID))
	return 0
}

func runMFA(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: verdor-hub mfa <status|reset> [flags]")
		return 2
	}
	switch args[0] {
	case "status":
		return runMFAStatus(args[1:], stdout, stderr)
	case "reset":
		return runMFAReset(args[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "unknown mfa subcommand %q (expected status|reset)\n", args[0])
		return 2
	}
}

func runMFAStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mfa status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "Path to JSON config file")
	dataDir := fs.String("data-dir", "", "Override data directory path")
	username := fs.String("username", "", "Target account username")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if strings.TrimSpace(*username) == "" {
		_, _ = fmt.Fprintln(stderr, "error: --username is required")
		return 2
	}

	cfg, store, err := openConfigAndStore(*cfgPath, *dataDir)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	defer func() { _ = store.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	user, err := store.GetUserByUsername(ctx, contracts.NormalizeUsername(*username))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "lookup user %q failed: %v\n", *username, err)
		return 1
	}

	totpState := "disabled"
	if factor, err := store.GetTotpFactor(ctx, user.ID); err == nil {
		if factor.Enabled {
			totpState = "enabled"
		} else {
			totpState = "pending"
		}
	} else if !errors.Is(err, contracts.ErrNotFound) {
		_, _ = fmt.Fprintf(stderr, "query totp status failed: %v\n", err)
		return 1
	}

	passkeys, err := store.ListPasskeysByUser(ctx, user.ID)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "list passkeys failed: %v\n", err)
		return 1
	}
	remainingRecovery, err := store.CountUnusedRecoveryCodes(ctx, user.ID)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "count recovery codes failed: %v\n", err)
		return 1
	}

	policy := contracts.MfaPolicyOptional
	if cfg.Auth.MfaRequired {
		policy = contracts.MfaPolicyRequired
	}

	_, _ = fmt.Fprintf(stdout, "username: %s\nmfa_policy: %s\ntotp: %s\npasskeys: %d\nrecovery_codes_remaining: %d\n",
		user.Username, policy, totpState, len(passkeys), remainingRecovery)
	return 0
}

func runMFAReset(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mfa reset", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "Path to JSON config file")
	dataDir := fs.String("data-dir", "", "Override data directory path")
	username := fs.String("username", "", "Target account username")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if strings.TrimSpace(*username) == "" {
		_, _ = fmt.Fprintln(stderr, "error: --username is required")
		return 2
	}

	_, store, err := openConfigAndStore(*cfgPath, *dataDir)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	defer func() { _ = store.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	user, err := store.GetUserByUsername(ctx, contracts.NormalizeUsername(*username))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "lookup user %q failed: %v\n", *username, err)
		return 1
	}

	if err := store.ResetUserMFA(ctx, user.ID); err != nil {
		_, _ = fmt.Fprintf(stderr, "reset user mfa failed: %v\n", err)
		return 1
	}
	if err := store.RevokeAllUserRefreshTokens(ctx, user.ID, time.Now().UTC().UnixMilli()); err != nil {
		_, _ = fmt.Fprintf(stderr, "revoke user refresh tokens failed: %v\n", err)
		return 1
	}

	_, _ = fmt.Fprintf(stdout, "MFA reset completed: username=%s\n", user.Username)
	return 0
}

// ==============================
// 私有通用配置与输入读取助手
// ==============================

func openConfigAndStore(cfgPath, dataDir string) (*config.Config, *storage.DBStore, error) {
	cfg, err := config.Load(config.LoadOptions{
		ConfigPath: cfgPath,
		DataDir:    dataDir,
		Version:    version,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("load config failed: %w", err)
	}
	store, err := storage.Open(cfg.Storage)
	if err != nil {
		return nil, nil, fmt.Errorf("open storage failed: %w", err)
	}
	return cfg, store, nil
}

func readLineFromReader(r io.Reader) (string, error) {
	reader := bufio.NewReader(r)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
