package pkg

import "testing"

func TestOAuthReturnURLPolicy(t *testing.T) {
	registered := []string{"https://app.example.com/ad-login"}
	for _, raw := range []string{"https://app.example.com/ad-login", "https://APP.EXAMPLE.COM/ad-login"} {
		if !AllowedOAuthReturnURL(raw, registered) {
			t.Errorf("trusted callback rejected: %s", raw)
		}
	}
	for _, raw := range []string{
		"https://attacker.example/ad-login", "https://app.example.com.attacker.example/ad-login",
		"https://app.example.com@attacker.example/ad-login", "https://attacker.example@app.example.com/ad-login",
		"//app.example.com/ad-login", "javascript:alert(1)", "http://app.example.com/ad-login",
		"https://app.example.com:8443/ad-login", "https://app.example.com/redirect",
		"https://app.example.com/ad-login?token=evil", "https://app.example.com/ad-login?",
		"https://app.example.com/ad-login#", "https://app.example.com/%61d-login",
		"https://app.example.com\\@attacker.example/ad-login", " https://app.example.com/ad-login",
		"http://192.168.1.2/ad-login", "http://127.0.0.1:52190/ad-login",
	} {
		if AllowedOAuthReturnURL(raw, registered) {
			t.Errorf("untrusted callback accepted: %s", raw)
		}
	}
	if AllowedOAuthReturnURL(registered[0], nil) {
		t.Fatal("empty registration must fail closed")
	}
}

func TestMCPLoopbackReturnURLPolicy(t *testing.T) {
	for _, raw := range []string{"http://127.0.0.1:52190/ad-login", "http://[::1]:52190/"} {
		if !AllowedMCPLoopbackReturnURL(raw) {
			t.Fatal(raw)
		}
	}
	for _, raw := range []string{"https://attacker.example/ad-login", "http://localhost:123/ad-login", "http://127.0.0.1.attacker.example:123/ad-login", "http://127.0.0.1:0/ad-login", "http://127.0.0.1:65536/ad-login", "http://127.0.0.1:123/ad-login?token=x"} {
		if AllowedMCPLoopbackReturnURL(raw) {
			t.Fatal(raw)
		}
	}
}
