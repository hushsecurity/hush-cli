package gateway

import (
	"strings"
	"testing"
)

func TestToken(t *testing.T) {
	g := newFakeGateway(t)
	for range 2 { // each one trades the newest refresh token
		tok, err := token(g.url)
		if err != nil || tok != g.at {
			t.Fatalf("token = %q, %v; want %q", tok, err, g.at)
		}
	}
	if g.signIns != 1 {
		t.Fatalf("signed in %d times; want only newFakeGateway's", g.signIns)
	}
}

func TestTokenWithoutSignIn(t *testing.T) {
	g := newFakeGateway(t)
	g.signOut(t)
	if _, err := token(g.url); err == nil || !strings.Contains(err.Error(), "hush gateway login") {
		t.Fatalf("err = %v; want the login hint", err)
	}
	if _, err := signInGateway(g.url, ""); err != nil {
		t.Fatal(err)
	}
	g.rt = "revoked" // the saved refresh token no longer works
	if _, err := token(g.url); err == nil || !strings.Contains(err.Error(), "hush gateway login") {
		t.Fatalf("err = %v; want the login hint", err)
	}
	if g.signIns != 1 {
		t.Fatalf("token opened the browser: %d sign-ins", g.signIns)
	}
}
