// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_serve

package conffile

import (
	"encoding/json"
	"testing"

	jsonv2 "github.com/go-json-experiment/json"
	"tailscale.com/tailcfg"
)

func port(p uint16) tailcfg.PortRange { return tailcfg.PortRange{First: p, Last: p} }

// TestTargetMarshal verifies that a Target marshals to the shorthand string
// form when the back-end is the front-end's implied default, and to the object
// form otherwise so the back-end protocol is preserved.
func TestTargetMarshal(t *testing.T) {
	tests := []struct {
		name   string
		target Target
		want   string
	}{
		{
			name:   "https-front-http-backend",
			target: Target{Front: ProtoHTTPS, Backend: ProtoHTTP, Destination: "127.0.0.1", DestinationPorts: port(30123)},
			want:   `"https://127.0.0.1:30123"`,
		},
		{
			name:   "http-front-http-backend",
			target: Target{Front: ProtoHTTP, Backend: ProtoHTTP, Destination: "127.0.0.1", DestinationPorts: port(3000)},
			want:   `"http://127.0.0.1:3000"`,
		},
		{
			name:   "https-front-https-backend",
			target: Target{Front: ProtoHTTPS, Backend: ProtoHTTPS, Destination: "127.0.0.1", DestinationPorts: port(8443)},
			want:   `{"front":"https","backend":"https://127.0.0.1:8443"}`,
		},
		{
			name:   "https-front-https-insecure-backend",
			target: Target{Front: ProtoHTTPS, Backend: ProtoHTTPSInsecure, Destination: "127.0.0.1", DestinationPorts: port(8443)},
			want:   `"https+insecure://127.0.0.1:8443"`,
		},
		{
			name:   "http-front-https-backend",
			target: Target{Front: ProtoHTTP, Backend: ProtoHTTPS, Destination: "127.0.0.1", DestinationPorts: port(8443)},
			want:   `{"front":"http","backend":"https://127.0.0.1:8443"}`,
		},
		{
			name:   "https-front-file-backend",
			target: Target{Front: ProtoHTTPS, Backend: ProtoFile, Destination: "/var/www"},
			want:   `"file:///var/www"`,
		},
		{
			name:   "http-front-file-backend",
			target: Target{Front: ProtoHTTP, Backend: ProtoFile, Destination: "/var/www"},
			want:   `{"front":"http","backend":"file:///var/www"}`,
		},
		{
			name:   "tcp",
			target: Target{Front: ProtoTCP, Backend: ProtoTCP, Destination: "127.0.0.1", DestinationPorts: port(22)},
			want:   `"tcp://127.0.0.1:22"`,
		},
		{
			name:   "tls-terminated-tcp",
			target: Target{Front: ProtoTLSTerminatedTCP, Backend: ProtoTCP, Destination: "127.0.0.1", DestinationPorts: port(22)},
			want:   `"tls-terminated-tcp://127.0.0.1:22"`,
		},
		{
			name:   "tun",
			target: Target{Front: ProtoTUN, DestinationPorts: tailcfg.PortRangeAny},
			want:   `"TUN"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// serve get-config marshals with the standard library.
			got, err := json.Marshal(&tt.target)
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}
			if string(got) != tt.want {
				t.Errorf("Marshal = %s; want %s", got, tt.want)
			}
		})
	}
}

// TestTargetUnmarshal verifies parsing of both the shorthand string form
// (including the back-end-only schemes) and the object form.
func TestTargetUnmarshal(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want Target
	}{
		{
			name: "https-shorthand-defaults-to-http-backend",
			in:   `"https://127.0.0.1:30123"`,
			want: Target{Front: ProtoHTTPS, Backend: ProtoHTTP, Destination: "127.0.0.1", DestinationPorts: port(30123)},
		},
		{
			name: "http-shorthand",
			in:   `"http://127.0.0.1:3000"`,
			want: Target{Front: ProtoHTTP, Backend: ProtoHTTP, Destination: "127.0.0.1", DestinationPorts: port(3000)},
		},
		{
			name: "https-insecure-shorthand-implies-https-front",
			in:   `"https+insecure://127.0.0.1:8443"`,
			want: Target{Front: ProtoHTTPS, Backend: ProtoHTTPSInsecure, Destination: "127.0.0.1", DestinationPorts: port(8443)},
		},
		{
			name: "file-shorthand-implies-https-front",
			in:   `"file:///var/www"`,
			want: Target{Front: ProtoHTTPS, Backend: ProtoFile, Destination: "/var/www"},
		},
		{
			name: "tcp-shorthand",
			in:   `"tcp://127.0.0.1:22"`,
			want: Target{Front: ProtoTCP, Backend: ProtoTCP, Destination: "127.0.0.1", DestinationPorts: port(22)},
		},
		{
			name: "tls-terminated-tcp-shorthand",
			in:   `"tls-terminated-tcp://127.0.0.1:22"`,
			want: Target{Front: ProtoTLSTerminatedTCP, Backend: ProtoTCP, Destination: "127.0.0.1", DestinationPorts: port(22)},
		},
		{
			name: "tun",
			in:   `"TUN"`,
			want: Target{Front: ProtoTUN, DestinationPorts: tailcfg.PortRangeAny},
		},
		{
			name: "object-https-backend",
			in:   `{"front":"https","backend":"https://127.0.0.1:8443"}`,
			want: Target{Front: ProtoHTTPS, Backend: ProtoHTTPS, Destination: "127.0.0.1", DestinationPorts: port(8443)},
		},
		{
			name: "object-http-front-file-backend",
			in:   `{"front":"http","backend":"file:///var/www"}`,
			want: Target{Front: ProtoHTTP, Backend: ProtoFile, Destination: "/var/www"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got Target
			if err := jsonv2.Unmarshal([]byte(tt.in), &got); err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			if got != tt.want {
				t.Errorf("Unmarshal(%s) = %+v; want %+v", tt.in, got, tt.want)
			}
		})
	}
}

func TestTargetUnmarshalErrors(t *testing.T) {
	for _, in := range []string{
		`"bogus"`,                 // no <proto>://
		`"gopher://127.0.0.1:70"`, // unsupported protocol
		`{"front":"file","backend":"http://127.0.0.1:1"}`, // file is not a valid front
		`{"front":"TUN","backend":"http://127.0.0.1:1"}`,  // TUN has no object form
		`42`, // not a string or object
		// Incoherent front/back-end combinations: these parse field-by-field
		// but would fail at apply time, so they're rejected up front (#19724).
		`{"front":"tcp","backend":"http://127.0.0.1:80"}`,    // TCP front needs a tcp back-end
		`{"front":"tcp","backend":"file:///var/www"}`,        // TCP front can't serve a file
		`{"front":"https","backend":"tcp://127.0.0.1:22"}`,   // web front can't proxy raw tcp
		`{"front":"tls-terminated-tcp","backend":"https://127.0.0.1:1"}`, // TCP front needs a tcp back-end
	} {
		var got Target
		if err := jsonv2.Unmarshal([]byte(in), &got); err == nil {
			t.Errorf("Unmarshal(%s) = nil error; want error", in)
		}
	}
}
