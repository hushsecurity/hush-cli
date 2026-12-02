package gateway

import (
	"errors"
	"fmt"

	"github.com/hushsecurity/hush-cli/internal/httpx"
)

// Login signs in to the gateway in the browser, and keeps the sign-in that
// Token and the proxy use.
func Login(gw string) error {
	if err := checkGatewayURL(gw); err != nil {
		return err
	}
	_, err := signInGateway(gw, "")
	return err
}

// Token is a fresh access token for the gateway, from the saved sign-in. It
// never opens the browser: agents run it unattended for their credential
// (Claude Code's apiKeyHelper, Codex's auth command), with a short timeout.
func Token(gw string) (string, error) {
	if err := checkGatewayURL(gw); err != nil {
		return "", err
	}
	return token(gw)
}

func token(gw string) (string, error) {
	tok, err := refreshGateway(gw)
	var bad *httpx.StatusError
	if errors.Is(err, errNotSignedIn) || errors.As(err, &bad) && bad.Code < 500 {
		return "", fmt.Errorf("not signed in to %s; run: hush gateway login %s", gw, gw)
	}
	return tok, err
}
