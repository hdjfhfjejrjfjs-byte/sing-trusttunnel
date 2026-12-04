package trusttunnel

import (
	"encoding/base64"
	"net/http"
)

// The credentials go in Proxy-Authorization, as the TrustTunnel protocol has it (PROTOCOL.md 9.1)
// and as v0.3.x sent them. 160bdc8 moved them to Authorization (request.SetBasicAuth), so this
// client was refused by every server that follows the protocol, and its server refused their
// clients. The server takes both: Proxy-Authorization first, then Authorization for the clients
// of v0.4.0-beta.1.

func setProxyAuthorization(request *http.Request, username, password string) {
	request.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(username+":"+password)))
}

func proxyBasicAuth(request *http.Request) (username, password string, ok bool) {
	if value := request.Header.Get("Proxy-Authorization"); value != "" {
		parse := http.Request{Header: http.Header{"Authorization": {value}}}
		return parse.BasicAuth()
	}
	return request.BasicAuth()
}
