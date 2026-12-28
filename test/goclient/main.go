// A Go HTTPS client and server for the live tests. It reads the key from stdin.
//
//	goclient get h1|h2 URL      sends the key once
//	goclient twice h1|h2 URL    sends it, prints "sent", waits for a line, sends it again
//	goclient serve h1|h2 IP     prints its URL, then answers every request with the key
//
// It must build with Go 1.16.
package main

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"strings"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	in := bufio.NewReader(os.Stdin)
	key, _ := in.ReadString('\n')
	key = strings.TrimSpace(key)
	http2 := os.Args[2] == "h2"

	if os.Args[1] == "serve" {
		l, err := net.Listen("tcp4", os.Args[3]+":0")
		check(err)
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Key", key)
			io.WriteString(w, key)
		}))
		s.Listener.Close()
		s.Listener, s.EnableHTTP2 = l, http2
		s.StartTLS()
		fmt.Println(s.URL)
		in.ReadString('\n')
		return
	}

	t := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: http2}
	if !http2 {
		t.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	get := func(reused bool) {
		req, err := http.NewRequest("GET", os.Args[3], nil)
		check(err)
		req.Header.Set("Authorization", "Bearer "+key)
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) {
			if i.Reused != reused {
				panic("connection reuse is not what the test needs")
			}
		}}))
		resp, err := t.RoundTrip(req)
		check(err)
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if (resp.ProtoMajor == 2) != http2 {
			panic("wrong protocol: " + resp.Proto)
		}
	}
	get(false)
	if os.Args[1] == "twice" {
		fmt.Println("sent")
		in.ReadString('\n')
		get(true)
	}
}
