package gateway

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGatewayProxyIdentity(t *testing.T) {
	g := newFakeGateway(t)
	g.signOut(t) // no saved sign-in: the workload's token is all it has
	g.at, g.assertion = "", "h.p.s"
	var vars map[string]string
	id := &Identity{clientName: "devin", assertion: func(v map[string]string) (string, error) {
		vars = v
		return "h.p.s", nil
	}}
	in := strings.Replace(session, `"params":{}`, `"params":{"clientInfo":{"name":"rmcp","version":"1"}}`, 1)
	var out strings.Builder
	if err := runProxy(g.url, id, strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != sessionOut || g.signIns != 0 || g.clientName != "devin" {
		t.Fatalf("%d sign-ins, client %q, out:\n%s", g.signIns, g.clientName, out.String())
	}
	if vars["audience"] != strings.TrimSuffix(g.url, "/mcp")+"/as" || vars["gateway"] != g.url {
		t.Fatalf("vars %v", vars)
	}

	// An expired token is replaced by a new exchange.
	g.at = "expired"
	out.Reset()
	if err := runProxy(g.url, id, strings.NewReader(session), &out); err != nil || out.String() != sessionOut {
		t.Fatalf("after expiry: %v, out:\n%s", err, out.String())
	}

	// A refused workload token is reported, without the browser.
	g.at, g.assertion = "expired", "other"
	out.Reset()
	if err := runProxy(g.url, id, strings.NewReader(session), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "refused the workload's token") || g.signIns != 0 {
		t.Fatalf("out:\n%s", out.String())
	}
}

func TestCommandIdentity(t *testing.T) {
	id := CommandIdentity(`echo "{audience}|$HUSH_DEPLOYMENT_ID|{other}"`)
	got, err := id.assertion(map[string]string{"audience": "https://h/x", "gateway": "https://g/mcp", "deployment_id": "dep-1"})
	if err != nil || got != "https://h/x|dep-1|{other}" {
		t.Fatalf("got %q, %v", got, err)
	}
	_, err = CommandIdentity("echo secret >&2; echo oops >&2; exit 3").assertion(nil)
	if err == nil || !strings.Contains(err.Error(), "oops") || strings.Contains(err.Error(), "secret") {
		t.Fatalf("err %v", err)
	}
}

func TestIdentityRefusesUnsafeValues(t *testing.T) {
	g := newFakeGateway(t)
	ran := false
	id := CommandIdentity("true")
	assertion := id.assertion
	id.assertion = func(v map[string]string) (string, error) { ran = true; return assertion(v) }
	_, err := id.token(g.url+"?x=$(id)", "")
	if err == nil || !strings.Contains(err.Error(), "unexpected value") || ran {
		t.Fatalf("ran %v, err %v", ran, err)
	}
}

func TestGitHubActionsToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer req" || r.URL.Query().Get("audience") != "https://h/a b" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"value":"h.p.s"}`))
	}))
	defer srv.Close()
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", srv.URL+"/token?api-version=2.0")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "req")
	if got, err := githubActionsToken(map[string]string{"audience": "https://h/a b"}); err != nil || got != "h.p.s" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestWithClientName(t *testing.T) {
	modern := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/clientInfo":{"name":"rmcp","version":"1"}}}}`
	got := string(withClientName([]byte(modern), "devin"))
	if !strings.Contains(got, `"io.modelcontextprotocol/clientInfo":{"name":"devin","version":"1"}`) {
		t.Fatalf("got %s", got)
	}
	plain := `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`
	if got := string(withClientName([]byte(plain), "devin")); got != plain {
		t.Fatalf("changed %s", got)
	}
}
