package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/anyflow/model-subscription-proxy/internal/proxy"
	"github.com/anyflow/model-subscription-proxy/internal/siwc"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	switch provider := os.Getenv("PROXY_PROVIDER"); provider {
	case "", "openai":
		stateFile := os.Getenv("OPENAI_STATE_FILE")
		if len(args) != 0 {
			return openAICommand(ctx, stateFile, args, stdin, stdout, stderr)
		}
		if stateFile == "" {
			return errors.New("OPENAI_STATE_FILE is required")
		}
		store := siwc.NewStore(stateFile)
		return serve(ctx, proxy.NewOpenAI(store.AccessToken, store.RejectToken))
	default:
		return fmt.Errorf("unsupported PROXY_PROVIDER %q", provider)
	}
}

func openAICommand(ctx context.Context, stateFile string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	command, args := args[0], args[1:]
	if command != "login" && command != "import" && command != "host-id" {
		return errors.New("usage: model-subscription-proxy [login|import|host-id] [--state <file>] [--host-id <id>]")
	}
	if stateFile == "" {
		configDir, err := os.UserConfigDir()
		if err != nil {
			return fmt.Errorf("find user configuration directory: %w", err)
		}
		stateFile = filepath.Join(configDir, "model-subscription-proxy", "openai.credentials.json")
	}
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	state := flags.String("state", stateFile, "protected credential file")
	hostID := flags.String("host-id", "", "stable host identifier for authorization or import")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("%s accepts only flags", command)
	}
	switch command {
	case "login":
		return siwc.Login(ctx, *state, *hostID, stderr)
	case "import":
		return siwc.Import(ctx, *state, *hostID, stdin)
	default:
		if *hostID != "" {
			return errors.New("host-id accepts only --state")
		}
		id, err := siwc.HostID(ctx, *state)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, id)
		return err
	}
}

func serve(ctx context.Context, responses http.Handler) error {
	handler, err := proxy.New(responses, os.Getenv("EMBEDDINGS_URL"))
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.Handle("/", handler)

	addr := os.Getenv("PROXY_LISTEN")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	server := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       90 * time.Second,
	}
	serverDone := make(chan error, 1)
	go func() { serverDone <- server.ListenAndServe() }()

	select {
	case err := <-serverDone:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return server.Shutdown(shutdown)
	}
}
