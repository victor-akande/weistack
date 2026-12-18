package netx

import (
	"net"
	"testing"
)

type fakeAddr string

func (f fakeAddr) Network() string { return "fake" }
func (f fakeAddr) String() string  { return string(f) }

func TestHasIPv6LoopbackAddr(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		addrs []net.Addr
		want  bool
	}{
		{
			name:  "empty",
			addrs: nil,
			want:  false,
		},
		{
			name: "ipv4 loopback only",
			addrs: []net.Addr{
				&net.IPNet{IP: net.IPv4(127, 0, 0, 1), Mask: net.CIDRMask(8, 32)},
			},
			want: false,
		},
		{
			name: "ipv6 loopback as IPNet",
			addrs: []net.Addr{
				&net.IPNet{IP: net.IPv4(127, 0, 0, 1), Mask: net.CIDRMask(8, 32)},
				&net.IPNet{IP: net.IPv6loopback, Mask: net.CIDRMask(128, 128)},
			},
			want: true,
		},
		{
			name: "ipv6 loopback as IPAddr",
			addrs: []net.Addr{
				&net.IPAddr{IP: net.ParseIP("::1")},
			},
			want: true,
		},
		{
			name: "non-loopback ipv6 and unknown addr type",
			addrs: []net.Addr{
				fakeAddr("::1"),
				&net.IPNet{IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(64, 128)},
				&net.IPNet{IP: net.ParseIP("::ffff:127.0.0.1"), Mask: net.CIDRMask(128, 128)},
			},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := hasIPv6LoopbackAddr(tc.addrs); got != tc.want {
				t.Errorf("hasIPv6LoopbackAddr(%v) = %v, want %v", tc.addrs, got, tc.want)
			}
		})
	}
}

func TestHasIPv6LoopbackMatchesBind(t *testing.T) {
	t.Parallel()

	has := HasIPv6Loopback()
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err == nil {
		_ = ln.Close()
		if !has {
			t.Fatal("listening on [::1]:0 succeeded, but HasIPv6Loopback() returned false")
		}
		return
	}
	if has {
		t.Logf("HasIPv6Loopback() is true while tcp6 listen returned %v", err)
	}
}
