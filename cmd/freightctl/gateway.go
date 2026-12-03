package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/gateway"
)

// runGateway serves the three gateway commands:
//
//	gateway-identity  create a link identity and print its fingerprint
//	gateway           run the perimeter edge
//	gateway-link      run the internal link
func runGateway(command string, args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	f.SetOutput(stderr)
	switch command {
	case "gateway-identity":
		cert := f.String("cert", "", "certificate file to create")
		key := f.String("key", "", "private key file to create (mode 0600)")
		name := f.String("name", "", "label for the certificate subject")
		if err := f.Parse(args); err != nil {
			return err
		}
		if *cert == "" || *key == "" || *name == "" || f.NArg() != 0 {
			return errors.New("gateway-identity needs --cert, --key and --name")
		}
		pin, err := secure.GenerateGatewayIdentity(*cert, *key, *name)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(map[string]string{"fingerprint": pin})
	case "gateway", "gateway-link":
		config := f.String("config", "", "JSON configuration file")
		if err := f.Parse(args); err != nil {
			return err
		}
		if *config == "" || f.NArg() != 0 {
			return errors.New(command + " needs --config")
		}
		log := slog.New(slog.NewJSONHandler(stderr, nil))
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		var err error
		if command == "gateway" {
			var cfg *gateway.EdgeConfig
			if cfg, err = gateway.LoadEdgeConfig(*config); err != nil {
				return err
			}
			var edge *gateway.Edge
			if edge, err = gateway.NewEdge(cfg, log); err != nil {
				return err
			}
			err = edge.Run(ctx)
		} else {
			var cfg *gateway.LinkConfig
			if cfg, err = gateway.LoadLinkConfig(*config); err != nil {
				return err
			}
			var link *gateway.Link
			if link, err = gateway.NewLink(cfg, log); err != nil {
				return err
			}
			err = link.Run(ctx)
		}
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return err
	}
	return errors.New("unknown gateway command")
}
