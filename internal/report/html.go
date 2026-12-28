package report

import (
	"html/template"
	"io"
)

// HTML writes a self-contained HTML report (no external assets).
func (r Report) HTML(w io.Writer) error {
	return htmlTmpl.Execute(w, r)
}

var htmlTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"sevClass": func(s any) string {
		switch toString(s) {
		case "critical":
			return "crit"
		case "high":
			return "high"
		case "medium":
			return "med"
		case "low":
			return "low"
		}
		return "info"
	},
}).Parse(reportHTML))

func toString(v any) string {
	if s, ok := v.(interface{ String() string }); ok {
		return s.String()
	}
	return ""
}

const reportHTML = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>provenstrike report — {{.Engagement.ID}}</title>
<style>
:root{--bg:#0b0e14;--panel:#141922;--line:#232b39;--fg:#e6e9ef;--muted:#8a94a7;--crit:#ff4d6d;--high:#ff8a3d;--med:#ffd23d;--low:#6fd3ff;--info:#8a94a7;--acc:#7c5cff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.55 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
.wrap{max-width:980px;margin:0 auto;padding:40px 24px 80px}
h1{font-size:28px;margin:0 0 4px}.sub{color:var(--muted);margin:0 0 24px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:20px 22px;margin:16px 0}
.pill{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:.04em}
.crit{background:rgba(255,77,109,.16);color:var(--crit)}.high{background:rgba(255,138,61,.16);color:var(--high)}
.med{background:rgba(255,210,61,.16);color:var(--med)}.low{background:rgba(111,211,255,.16);color:var(--low)}.info{background:rgba(138,148,167,.16);color:var(--info)}
.counts{display:flex;gap:10px;flex-wrap:wrap;margin:8px 0}
.count{flex:1;min-width:90px;text-align:center;background:var(--bg);border:1px solid var(--line);border-radius:10px;padding:12px}
.count b{display:block;font-size:24px}.count span{color:var(--muted);font-size:12px;text-transform:uppercase}
code{background:#0b0e14;border:1px solid var(--line);border-radius:6px;padding:1px 6px;font-size:12px;word-break:break-all}
.finding{border-left:3px solid var(--line);padding-left:16px;margin:22px 0}
.finding.crit{border-color:var(--crit)}.finding.high{border-color:var(--high)}.finding.med{border-color:var(--med)}.finding.low{border-color:var(--low)}
.finding h3{margin:0 0 6px;font-size:18px}.meta{color:var(--muted);font-size:13px;margin-bottom:8px}
.ledger{font-family:ui-monospace,monospace;font-size:12px;color:var(--acc)}
.verified{color:#51d88a;font-weight:600}
.chain{border:1px solid var(--crit);border-left-width:3px;border-radius:10px;padding:16px 18px;margin:16px 0;background:linear-gradient(180deg,rgba(255,77,109,.06),transparent)}
.chain h3{margin:0 0 4px;font-size:17px}
.hops{list-style:none;margin:12px 0 0;padding:0;counter-reset:hop}
.hops li{position:relative;padding:8px 0 8px 34px;border-left:2px solid var(--line);margin-left:10px}
.hops li::before{counter-increment:hop;content:counter(hop);position:absolute;left:-13px;top:8px;width:24px;height:24px;border-radius:50%;background:var(--crit);color:#fff;font-size:12px;font-weight:700;display:flex;align-items:center;justify-content:center}
.hops .role{display:inline-block;font-size:11px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);border:1px solid var(--line);border-radius:999px;padding:0 7px;margin-left:6px}
.impact{margin:12px 0 0;padding:10px 12px;background:rgba(255,77,109,.1);border-radius:8px}
.exec{border:1px solid var(--acc);border-left-width:4px;border-radius:12px;padding:16px 20px;margin:16px 0;background:linear-gradient(180deg,rgba(124,92,255,.1),transparent)}
.exec.exec-chain{border-color:var(--crit);background:linear-gradient(180deg,rgba(255,77,109,.1),transparent)}
.exec-label{display:block;font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);margin-bottom:6px}
.exec p{margin:0;font-size:16px;font-weight:600}
a{color:var(--low)}
footer{color:var(--muted);font-size:12px;margin-top:40px;border-top:1px solid var(--line);padding-top:16px}
</style></head><body><div class="wrap">
<h1>provenstrike report</h1>
<p class="sub">Engagement <b>{{.Engagement.ID}}</b> · authorised by {{.Engagement.AuthorizedBy}} · {{.Generated}}</p>
<div class="card">
<p style="margin:0 0 10px">{{.Engagement.Statement}}</p>
<p style="margin:0" class="sub">Targets: {{range .Targets}}<code>{{.}}</code> {{end}}</p>
<p style="margin:10px 0 0">Evidence ledger head: <span class="ledger">{{.LedgerHead}}</span></p>
<p style="margin:4px 0 0" class="sub">Run <code>provenstrike verify</code> against the ledger; a matching head proves no entry was altered.</p>
</div>
<div class="exec {{if .Chains}}exec-chain{{end}}">
<span class="exec-label">Executive summary</span>
<p>{{.Executive}}</p>
</div>
<div class="counts">
<div class="count crit"><b>{{index .Counts "critical"}}</b><span>critical</span></div>
<div class="count high"><b>{{index .Counts "high"}}</b><span>high</span></div>
<div class="count med"><b>{{index .Counts "medium"}}</b><span>medium</span></div>
<div class="count low"><b>{{index .Counts "low"}}</b><span>low</span></div>
<div class="count info"><b>{{index .Counts "info"}}</b><span>info</span></div>
</div>
<p class="sub">{{.Stats.RequestsSent}} requests sent · {{.Stats.RequestsRefused}} refused by scope</p>
{{if .Chains}}
<h2>Attack chains</h2>
<p class="sub">Confirmed findings that compose into a larger attack. Every hop is a finding reproduced on its own; the chain states the impact they reach together.</p>
{{range $i, $c := .Chains}}
<div class="chain">
<h3><span class="pill crit">{{$c.Severity}}</span> {{$c.Title}}</h3>
<p style="margin:2px 0" class="sub">host <code>{{$c.Asset}}</code></p>
<p>{{$c.Rationale}}</p>
<ol class="hops">
{{range $c.Steps}}<li><b>{{.Title}}</b> <span class="role">{{.Role}}</span><br><span class="sub">{{.Narrative}}</span></li>{{end}}
</ol>
<p class="impact"><b>Impact:</b> {{$c.Impact}}</p>
{{if $c.Evidence}}<p class="sub"><b>Evidence:</b> {{range $c.Evidence}}<code>{{slice . 0 12}}…</code> {{end}}</p>{{end}}
</div>
{{end}}
{{end}}
<h2>Findings</h2>
{{if not .Findings}}<p class="sub">No findings.</p>{{end}}
{{range $i, $f := .Findings}}
<div class="finding {{sevClass $f.Severity}}">
<h3>{{$f.Title}}</h3>
<div class="meta">
<span class="pill {{sevClass $f.Severity}}">{{$f.Severity}}</span>
{{if eq (printf "%s" $f.Confidence) "confirmed"}}<span class="verified">✓ confirmed by replay</span>{{else}}<span>confidence: {{$f.Confidence}}</span>{{end}}
{{if $f.CWE}} · {{$f.CWE}}{{end}}{{if $f.OWASP}} · OWASP {{$f.OWASP}}{{end}}
</div>
<p style="margin:2px 0"><b>Location:</b> <code>{{$f.Location}}</code>{{if $f.Param}} · parameter <code>{{$f.Param}}</code>{{end}}</p>
<p>{{$f.Summary}}</p>
{{if $f.Verify}}<p class="sub"><b>Verification:</b> {{$f.Verify.Method}} — {{$f.Verify.Note}}</p>{{end}}
{{if $f.Remediation}}<p><b>Remediation:</b> {{$f.Remediation}}</p>{{end}}
{{if $f.Evidence}}<p class="sub"><b>Evidence:</b> {{range $f.Evidence}}<code>{{slice . 0 12}}…</code> {{end}}</p>{{end}}
</div>
{{end}}
<footer>Generated by provenstrike {{.Version}} — autonomous, evidence-backed penetration testing. Findings marked “confirmed” were reproduced with a fresh random marker and a passing negative control.</footer>
</div></body></html>`
