package handler

import "testing"

func TestDeviceCallbackPolicy(t *testing.T) {
	for _, u := range []string{"http://192.168.77.39/ad-login", "https://10.1.2.3:8443/ad-login", "http://[fd00::1]/ad-login", "https://arkkvm.local/ad-login"} {
		if !validDeviceCallback(u) {
			t.Errorf("rejected %s", u)
		}
	}
	for _, u := range []string{"https://attacker.example/ad-login", "https://8.8.8.8/ad-login", "http://127.0.0.1/ad-login", "http://192.168.1.2@attacker.example/ad-login", "http://192.168.1.2/ad-login?token=x", "http://192.168.1.2/ad-login#x", "javascript:alert(1)", "//192.168.1.2/ad-login", "http://192.168.1.2/%61d-login", "http://192.168.1.2/other"} {
		if validDeviceCallback(u) {
			t.Errorf("accepted %s", u)
		}
	}
}
