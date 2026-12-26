package cli

import (
	"fmt"
	"io"
	"time"

	"aidanwoods.dev/go-paseto"
	"github.com/alecthomas/kong"
	"github.com/mandelsoft/vfs/pkg/vfs"

	actx "go.hackfix.me/paseto-cli/app/context"
	"go.hackfix.me/paseto-cli/xpaseto"
)

// Encrypt generates a new encrypted token.
//
//nolint:lll
type Encrypt struct {
	ProtocolVersion ProtocolVersionOption `default:"4" env:"PASETO_VERSION" short:"v" help:"Version of the PASETO protocol. Valid values: 2,3,4"`
	KeyFile         string                `required:"" short:"k" help:"Path to a symmetric key file to encrypt the token, or '-' to read the key from stdin."`
	Expiration      time.Time             `env:"PASETO_TOKEN_EXPIRATION" default:"1h" short:"e" type:"expiration" help:"Token expiration as a duration from now (e.g. 5m, 1h, 3d, 1M3d, 1Y) or a future timestamp in RFC 3339 format (e.g. %s)."`
	Claims          ClaimsOption          `name:"claim" placeholder:"CLAIM" type:"claims" short:"c" help:"key=value pair to add to the token (e.g. role=admin), or '-' to read claims as JSON from stdin. Can be specified multiple times."`
}

// Validate validates that the key and claims do not both use stdin.
func (c *Encrypt) Validate() error {
	if c.KeyFile == "-" && c.Claims.stdinRequested {
		return fmt.Errorf("cannot read key and claims from stdin at the same time")
	}

	return nil
}

// Run the encrypt command.
func (c *Encrypt) Run(kctx *kong.Context, appCtx *actx.Context) error {
	var keyData []byte
	var err error
	if c.KeyFile == "-" {
		keyData, err = io.ReadAll(appCtx.Stdin)
		if err != nil {
			return fmt.Errorf("failed reading key from stdin: %w", err)
		}
	} else {
		keyData, err = vfs.ReadFile(appCtx.FS, c.KeyFile)
		if err != nil {
			return fmt.Errorf("failed reading key file '%s': %w", c.KeyFile, err)
		}
		if loadErr := c.Claims.loadStdin(appCtx.Stdin); loadErr != nil {
			return loadErr
		}
	}
	key, err := xpaseto.LoadKey(keyData, paseto.Version(c.ProtocolVersion), paseto.Local, xpaseto.KeyTypeSymmetric)
	if err != nil {
		return err
	}

	expSet := isExpirationSet(kctx.Args)
	claims := mergeClaims(c.Claims.fromArgs, c.Claims.fromStdin, c.Expiration, expSet)
	token, err := xpaseto.NewToken(appCtx.TimeNow, claims...)
	if err != nil {
		return err
	}
	tokenEncrypted, err := key.Encrypt(token)
	if err != nil {
		return err
	}
	if _, writeErr := fmt.Fprintln(appCtx.Stdout, tokenEncrypted); writeErr != nil {
		return fmt.Errorf("failed writing encrypted token: %w", writeErr)
	}

	return nil
}
