# Demo

![provenstrike demo](../demo.gif)

The GIF above is generated from a scripted run against a deliberately vulnerable
local fixture. `fixture.go` serves reflected XSS and SSRF but sets correct
security headers, so the scan surfaces only the real bugs.

Regenerate it (needs [`asciinema`](https://asciinema.org) and
[`agg`](https://github.com/asciinema/agg)):

```bash
go build -o provenstrike ../../cmd/provenstrike

# 1. seed a baseline run with the bug absent, so the recorded run shows it as new
go run fixture.go xss-off &
./provenstrike scan -policy policy.json -store dstore -ledger seed.ledger.jsonl -format json -out /dev/null
kill %1

# 2. bring the regression back and record
go run fixture.go xss-on &
asciinema rec --window-size 100x30 -c "BIN=./provenstrike bash driver.sh" demo.cast
kill %1

# 3. render
agg --theme monokai --font-size 15 --line-height 1.3 --idle-time-limit 1.6 demo.cast ../demo.gif
```
