//go:build ignore

package main

import (
	"fmt"
	"net/http"
	"os"
	"time"
)

func headers(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Strict-Transport-Security", "max-age=63072000")
		h.ServeHTTP(w, r)
	})
}

func main() {
	xssOn := len(os.Args) > 1 && os.Args[1] == "xss-on"
	client := &http.Client{Timeout: 2 * time.Second}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<h1>Acme Store</h1><a href="/search?q=hello">search</a> <a href="/fetch?url=http://example.com">link preview</a>`)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		q := r.URL.Query().Get("q")
		if xssOn {
			fmt.Fprintf(w, "<p>No results for %s</p>", q) // reflected XSS
		} else {
			fmt.Fprintf(w, "<p>No results found.</p>")
		}
	})
	mux.HandleFunc("/fetch", func(w http.ResponseWriter, r *http.Request) {
		u := r.URL.Query().Get("url")
		if len(u) >= 4 && u[:4] == "http" {
			if resp, err := client.Get(u); err == nil { // SSRF: fetches arbitrary url
				resp.Body.Close()
				fmt.Fprint(w, "preview generated")
				return
			}
		}
		fmt.Fprint(w, "no preview")
	})
	http.ListenAndServe("127.0.0.1:9095", headers(mux))
}
