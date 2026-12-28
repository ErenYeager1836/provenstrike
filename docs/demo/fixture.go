//go:build ignore

// Deliberately vulnerable demo application for the provenstrike showcase scan.
// It binds to 127.0.0.1:9095 only and exists so a run can confirm a spread of
// findings that correlate into several named attack chains. Never deploy it.
package main

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"time"
)

// unsignedJWT builds an alg:none (unsigned) JWT: header.payload with an empty
// signature segment. Such a token carries no signature to verify, so anyone can
// forge one — exactly what the jwt-weakness detector flags.
func unsignedJWT() string {
	b64 := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	h := b64(`{"alg":"none","typ":"JWT"}`)
	p := b64(`{"sub":"1001","role":"user","name":"demo"}`)
	return h + "." + p + "."
}

var sstiExpr = regexp.MustCompile(`\{\{\s*(\d{1,6})\s*\*\s*(\d{1,6})\s*\}\}`)

func main() {
	client := &http.Client{Timeout: 2 * time.Second}
	token := unsignedJWT()
	mux := http.NewServeMux()

	// A permissive, credentialed CORS policy reflected on every response, plus a
	// session cookie with none of the protective flags and an unsigned JWT value.
	wrap := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if o := r.Header.Get("Origin"); o != "" {
				w.Header().Set("Access-Control-Allow-Origin", o) // reflects any origin
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}
			w.Header().Add("Set-Cookie", "session="+token+"; Path=/") // no HttpOnly/Secure/SameSite
			h(w, r)
		}
	}

	mux.HandleFunc("/", wrap(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<h1>Acme Store</h1>
<a href="/search?q=hello">search</a>
<a href="/item?id=1">item</a>
<a href="/greet?name=friend">greet</a>
<a href="/go?next=/home">continue</a>
<a href="/fetch?url=http://example.com">link preview</a>
<script src="/app.js"></script>`)
	}))

	// Reflected XSS: q is echoed into HTML without encoding.
	mux.HandleFunc("/search", wrap(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<p>No results for %s</p>", r.URL.Query().Get("q"))
	}))

	// Error-based SQL injection: an unbalanced quote raises a database error.
	mux.HandleFunc("/item", wrap(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		for _, ch := range r.URL.Query().Get("id") {
			if ch == '\'' {
				w.WriteHeader(500)
				fmt.Fprint(w, "You have an error in your SQL syntax near \"'\"")
				return
			}
		}
		fmt.Fprint(w, "<p>Item 1</p>")
	}))

	// Server-side template injection: a {{A*B}} expression is evaluated.
	mux.HandleFunc("/greet", wrap(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		name := r.URL.Query().Get("name")
		if m := sstiExpr.FindStringSubmatch(name); m != nil {
			a, _ := strconv.Atoi(m[1])
			b, _ := strconv.Atoi(m[2])
			name = strconv.Itoa(a * b) // evaluates the expression
		}
		fmt.Fprintf(w, "<p>Hello, %s</p>", name)
	}))

	// Open redirect: next is used as the Location verbatim.
	mux.HandleFunc("/go", wrap(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", r.URL.Query().Get("next"))
		w.WriteHeader(302)
	}))

	// SSRF: fetches an arbitrary url server-side (confirmed via the collaborator).
	mux.HandleFunc("/fetch", wrap(func(w http.ResponseWriter, r *http.Request) {
		u := r.URL.Query().Get("url")
		if len(u) >= 4 && u[:4] == "http" {
			if resp, err := client.Get(u); err == nil {
				resp.Body.Close()
				fmt.Fprint(w, "preview generated")
				return
			}
		}
		fmt.Fprint(w, "no preview")
	}))

	// A JavaScript bundle that leaks a live-looking cloud key.
	mux.HandleFunc("/app.js", wrap(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, "const AWS_KEY='AKIAIOSFODNN7EXAMPLE';const region='us-east-1';\n")
	}))

	// An exposed dotfile with secrets.
	mux.HandleFunc("/.env", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "DB_PASSWORD=s3cr3t\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n")
	})

	fmt.Println("provenstrike demo fixture on http://127.0.0.1:9095 (vulnerable; localhost only)")
	_ = http.ListenAndServe("127.0.0.1:9095", mux)
}
