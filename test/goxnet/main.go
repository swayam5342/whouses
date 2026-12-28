// Sends a key read from stdin over HTTP/2 with golang.org/x/net, as gRPC does.
// Usage: goxnet URL
package main

import (
	"bufio"
	"crypto/tls"
	"io"
	"net/http"
	"os"
	"strings"

	"golang.org/x/net/http2"
)

func main() {
	key, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	req, err := http.NewRequest("GET", os.Args[1], nil)
	if err != nil {
		panic(err)
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(key))
	t := &http2.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	resp, err := t.RoundTrip(req)
	if err != nil {
		panic(err)
	}
	io.Copy(io.Discard, resp.Body)
}
