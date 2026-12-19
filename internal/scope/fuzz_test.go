package scope

import "testing"

// FuzzParse feeds arbitrary bytes to the engagement-policy parser. A policy
// file is attacker-influenced input (it may be generated or edited), so parsing
// it must never panic — it must only ever return a policy or an error.
func FuzzParse(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"engagement":{"id":"a","authorized_by":"b","statement":"c","expires":"2999-01-01"},"targets":["http://127.0.0.1/"],"allow_hosts":["127.0.0.1"],"allow_ports":[80],"max_requests":10}`))
	f.Add([]byte(`{"targets":["http://[::1]:99999/"],"allow_cidrs":["999.0.0.0/8"]}`))
	f.Add([]byte(`{"allow_ports":[-1,70000],"rate_per_second":-5}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := Parse(data)
		if err == nil && p == nil {
			t.Fatal("Parse returned nil policy and nil error")
		}
	})
}
