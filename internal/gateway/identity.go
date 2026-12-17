package gateway

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/hushsecurity/hush-cli/internal/httpx"
	"github.com/hushsecurity/hush-cli/internal/oauth"
)

// Identity signs the proxy in as a service agent with the workload's own token
// (an RFC 7523 jwt-bearer grant), instead of as a user in the browser.
type Identity struct {
	assertion  func(vars map[string]string) (string, error)
	clientName string // sent as the client's name, which names the agent type

	tokenEndpoint string
	vars          map[string]string // audience, gateway, deployment_id
}

var identities = map[string]func() *Identity{
	"devin": func() *Identity {
		return &Identity{clientName: "devin", assertion: func(v map[string]string) (string, error) {
			return run(nil, "devin-oidc", "token", "--audience", v["audience"])
		}}
	},
	"github-actions": func() *Identity { return &Identity{assertion: githubActionsToken} },
}

func IdentityNames() []string {
	names := make([]string, 0, len(identities))
	for n := range identities {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

func NamedIdentity(name string) (*Identity, error) {
	if id, ok := identities[name]; ok {
		return id(), nil
	}
	return nil, fmt.Errorf("unknown identity %q (supported: %s)", name, strings.Join(IdentityNames(), ", "))
}

// CommandIdentity runs command in sh for the token, with {audience}, {gateway}
// and {deployment_id} filled in, and also set as HUSH_AUDIENCE etc.
func CommandIdentity(command string) *Identity {
	return &Identity{assertion: func(v map[string]string) (string, error) {
		env := os.Environ()
		pairs := []string{}
		for k, val := range v {
			env = append(env, "HUSH_"+strings.ToUpper(k)+"="+val)
			pairs = append(pairs, "{"+k+"}", val)
		}
		return run(env, "sh", "-c", strings.NewReplacer(pairs...).Replace(command))
	}}
}

// Only characters safe in a shell command go into one.
var safeValue = regexp.MustCompile(`^[A-Za-z0-9._~:/-]*$`)

var deploymentRe = regexp.MustCompile(`/deployments/([A-Za-z0-9][^/]*)/`)

// token exchanges a fresh workload token for a gateway access token.
func (id *Identity) token(gw, meta string) (string, error) {
	if id.tokenEndpoint == "" {
		s, err := discover(gw, meta)
		if err != nil {
			return "", err
		}
		v := map[string]string{"audience": s.issuer, "gateway": gw, "deployment_id": ""}
		if m := deploymentRe.FindStringSubmatch(s.issuer + "/"); m != nil {
			v["deployment_id"] = m[1]
		}
		for _, val := range v {
			if !safeValue.MatchString(val) {
				return "", fmt.Errorf("the gateway's metadata has an unexpected value: %q", val)
			}
		}
		id.tokenEndpoint, id.vars = s.TokenEndpoint, v
	}
	assertion, err := id.assertion(id.vars)
	if err != nil {
		return "", fmt.Errorf("couldn't get the workload's token: %w", err)
	}
	if strings.Count(assertion, ".") != 2 || strings.ContainsAny(assertion, " \t\n") {
		return "", errors.New("the workload's token isn't a JWT")
	}
	tok, err := oauth.RequestToken(id.tokenEndpoint, url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {assertion},
	})
	if err != nil {
		return "", fmt.Errorf("the gateway refused the workload's token: %w", err)
	}
	return tok.AccessToken, nil
}

// run returns a command's trimmed output; env nil inherits ours.
func run(env []string, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = env
	cmd.WaitDelay = time.Second // children holding stdout don't outlive the timeout
	out, err := cmd.Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) && len(exit.Stderr) > 0 {
		return "", fmt.Errorf("%w: %s", err, lastLine(string(exit.Stderr)))
	}
	return strings.TrimSpace(string(out)), err
}

// githubActionsToken gets the job's OIDC token; the workflow needs `permissions: id-token: write`.
func githubActionsToken(v map[string]string) (string, error) {
	reqURL, reqToken := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if reqURL == "" || reqToken == "" {
		return "", errors.New("no GitHub Actions OIDC token here (does the job have permissions: id-token: write?)")
	}
	req, err := http.NewRequest(http.MethodGet, reqURL+"&audience="+url.QueryEscape(v["audience"]), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+reqToken)
	resp, err := httpx.Client.Do(req)
	if err != nil {
		return "", err
	}
	var out struct {
		Value string `json:"value"`
	}
	err = httpx.Decode(resp, &out)
	return out.Value, err
}

// lastLine keeps an error short, and a token a failing command printed earlier out of it.
func lastLine(s string) string {
	s = strings.TrimSpace(s)
	s = s[strings.LastIndexByte(s, '\n')+1:]
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}
