package direct

import "testing"

func TestProtected(t *testing.T) {
	for _, name := range []string{"example.ru", "x.example.su", "bank.example.org", "service.gov", "example.bank", "x.home.arpa", "x.lan", "payments.example.net"} {
		if !Protected(name) {
			t.Fatal(name)
		}
	}
	for _, name := range []string{"run.example.org", "banknote.example.net", "example.org", "vpn.example.org", "cloud.example.org"} {
		if Protected(name) {
			t.Fatal(name)
		}
	}
}
