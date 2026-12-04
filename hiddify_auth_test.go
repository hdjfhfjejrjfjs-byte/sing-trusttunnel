package trusttunnel

import (
	"net/http"
	"testing"

	"github.com/sagernet/sing/common/auth"
)

func TestHiddifyClientSendsProxyAuthorization(t *testing.T) {
	client := &Client{auth: auth.User{Username: "user", Password: "pass"}}
	request := client.buildRequest("example.com:443", "ua", nil)
	if request.Header.Get("Proxy-Authorization") != "Basic dXNlcjpwYXNz" {
		t.Fatalf("Proxy-Authorization = %q", request.Header.Get("Proxy-Authorization"))
	}
	if request.Header.Get("Authorization") != "" {
		t.Fatal("the credentials also went in Authorization")
	}
}

func TestHiddifyServerTakesBothHeaders(t *testing.T) {
	service := &Service{users: map[string]string{"user": "pass"}}
	for _, header := range []string{"Proxy-Authorization", "Authorization"} {
		request := &http.Request{Header: http.Header{header: {"Basic dXNlcjpwYXNz"}}}
		if username, ok := service.verify(request); !ok || username != "user" {
			t.Fatalf("%s: refused", header)
		}
	}
	request := &http.Request{Header: http.Header{"Proxy-Authorization": {"Basic dXNlcjp3cm9uZw=="}}}
	if _, ok := service.verify(request); ok {
		t.Fatal("a wrong password was taken")
	}
}
