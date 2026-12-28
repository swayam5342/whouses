// Sends a key read from stdin over HTTP/2 with golang.org/x/net, as gRPC does.
//
//	goxnet URL
//	goxnet reuse    only encodes: a server's reply, then a request to "reused.test" with the same encoder
package main

import (
	"bufio"
	"crypto/tls"
	"io"
	"net/http"
	"os"
	"strings"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func main() {
	key, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if os.Args[1] == "reuse" {
		e := hpack.NewEncoder(io.Discard)
		for _, f := range [][2]string{
			{":status", "200"},
			{":authority", "reused.test"}, {":method", "GET"}, {"authorization", "Bearer " + strings.TrimSpace(key)},
		} {
			e.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]})
		}
		return
	}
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
