// The Go server and the load generator for run.py.
//
//	overhead serve h1|h2 ADDRESS CERT KEY
//	overhead load h1|h2 URL CONNECTIONS SECONDS    prints requests per second, then p50 and p99 in microseconds
//
// It must build with Go 1.16, whose programs whouses can't hook.
package main

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	http2 := os.Args[2] == "h2"
	if os.Args[1] == "serve" {
		body := bytes.Repeat([]byte("x"), 1024)
		s := &http.Server{Addr: os.Args[3], Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(body) })}
		if !http2 {
			s.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
		}
		check(s.ListenAndServeTLS(os.Args[4], os.Args[5]))
	}

	connections, err := strconv.Atoi(os.Args[4])
	check(err)
	seconds, err := strconv.ParseFloat(os.Args[5], 64)
	check(err)
	var mu sync.Mutex
	var all []time.Duration
	var wg sync.WaitGroup
	begin := time.Now()
	warm := begin.Add(300 * time.Millisecond)
	end := warm.Add(time.Duration(seconds * float64(time.Second)))
	for i := 0; i < connections; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// One transport each, so that HTTP/2 also uses many connections.
			t := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: http2}
			if !http2 {
				t.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
			}
			var took []time.Duration
			for start := time.Now(); start.Before(end); start = time.Now() {
				req, err := http.NewRequest("GET", os.Args[3], nil)
				check(err)
				req.Header.Set("Authorization", "Bearer "+strings.Repeat("k", 40))
				req.Header.Set("Cookie", strings.Repeat("session=0123456789abcdef; ", 12))
				resp, err := t.RoundTrip(req)
				check(err)
				n, err := io.Copy(io.Discard, resp.Body)
				check(err)
				resp.Body.Close()
				if n != 1024 || (resp.ProtoMajor == 2) != http2 {
					panic("unexpected response")
				}
				if start.After(warm) {
					took = append(took, time.Since(start))
				}
			}
			mu.Lock()
			all = append(all, took...)
			mu.Unlock()
		}()
	}
	wg.Wait()
	sort.Slice(all, func(i, j int) bool { return all[i] < all[j] })
	fmt.Println(int(float64(len(all))/seconds), all[len(all)/2].Microseconds(), all[len(all)*99/100].Microseconds())
}
