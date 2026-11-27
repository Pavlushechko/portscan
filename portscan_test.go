package portscan

import (
	"context"
	"errors"
	"net"
	"reflect"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func newTestScanner(t *testing.T, opts ...Option) *Scanner {
	t.Helper()
	s, err := New(opts...)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func collect(t *testing.T, ch <-chan Result) []Result {
	t.Helper()
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	var results []Result
	for {
		select {
		case r, ok := <-ch:
			if !ok {
				return results
			}
			results = append(results, r)
		case <-deadline.C:
			t.Fatal("results did not close")
			return nil
		}
	}
}

func TestValidation(t *testing.T) {
	for _, opt := range []Option{nil, WithConcurrency(0), WithConcurrency(-1), WithConnectTimeout(0), WithConnectTimeout(-1)} {
		if _, err := New(opt); err == nil {
			t.Fatal("invalid option accepted")
		}
	}
	s := newTestScanner(t)
	for _, hosts := range [][]string{nil, {""}, {"host:80"}, {"a b"}, {"256.1.1.1"}, {"::xyz"}, {"-bad"}, {"bad..name"}, {"ok", ""}} {
		if _, err := s.Scan(context.Background(), hosts, Ports(80)); err == nil {
			t.Fatalf("invalid hosts accepted: %q", hosts)
		}
	}
	for _, ports := range []PortSet{Ports(), Ports(0), Ports(-1), Ports(65536), Range(1000, 1), Range(-1, 20), Range(1, 65536)} {
		if _, err := s.Scan(context.Background(), []string{"localhost"}, ports); err == nil {
			t.Fatal("invalid ports accepted")
		}
	}
	if _, err := s.Scan(nil, []string{"localhost"}, Ports(80)); err == nil {
		t.Fatal("nil context accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Scan(ctx, []string{"localhost"}, Ports(80)); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	var zero Scanner
	if _, err := zero.Scan(context.Background(), []string{"localhost"}, Ports(80)); err == nil {
		t.Fatal("zero scanner accepted")
	}
}

func TestSelections(t *testing.T) {
	ports, err := selectPorts([]PortSet{Ports(80, 1, 80, 65535), Range(1, 3)})
	if err != nil || !reflect.DeepEqual(ports, []uint16{1, 2, 3, 80, 65535}) {
		t.Fatalf("%v %v", ports, err)
	}
	all, err := selectPorts([]PortSet{Range(1, 65535)})
	if err != nil || len(all) != 65535 {
		t.Fatal(len(all), err)
	}
	hosts, err := selectHosts([]string{"LOCALHOST.", "localhost", "::1", "0:0:0:0:0:0:0:1", "127.0.0.1"})
	if err != nil || !reflect.DeepEqual(hosts, []string{"localhost", "::1", "127.0.0.1"}) {
		t.Fatal(hosts, err)
	}
}

type fakeConn struct{ closed *atomic.Int32 }

func (c fakeConn) Close() error { c.closed.Add(1); return nil }

func TestDNSExpansionAndClose(t *testing.T) {
	s := newTestScanner(t, WithConcurrency(3))
	var lookups, closed atomic.Int32
	s.lookup = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		lookups.Add(1)
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}, {IP: net.ParseIP("::1")}, {IP: net.ParseIP("127.0.0.1")}}, nil
	}
	s.dial = func(context.Context, string, string) (connection, error) { return fakeConn{&closed}, nil }
	ch, err := s.Scan(context.Background(), []string{"EXAMPLE.TEST", "example.test."}, Ports(80, 80), Range(80, 81))
	if err != nil {
		t.Fatal(err)
	}
	results := collect(t, ch)
	if len(results) != 4 || lookups.Load() != 1 || closed.Load() != 4 {
		t.Fatal(len(results), lookups.Load(), closed.Load())
	}
	seen := map[string]bool{}
	for _, r := range results {
		if r.State != Open || r.Err != nil || r.Host != "example.test" {
			t.Fatal(r)
		}
		key := net.JoinHostPort(r.IP.String(), strconv.Itoa(int(r.Port)))
		if seen[key] {
			t.Fatal("duplicate result")
		}
		seen[key] = true
	}
}

func TestDNSFailure(t *testing.T) {
	for _, empty := range []bool{false, true} {
		s := newTestScanner(t)
		s.lookup = func(context.Context, string) ([]net.IPAddr, error) {
			if empty {
				return nil, nil
			}
			return nil, &net.DNSError{Name: "missing.test", IsNotFound: true}
		}
		ch, err := s.Scan(context.Background(), []string{"missing.test"}, Ports(1, 2))
		if err != nil {
			t.Fatal(err)
		}
		results := collect(t, ch)
		if len(results) != 2 {
			t.Fatal(results)
		}
		for _, r := range results {
			if r.State != Unreachable || r.IP != nil || r.Err == nil {
				t.Fatal(r)
			}
		}
	}
}

func TestClassification(t *testing.T) {
	for _, tc := range []struct {
		err   error
		state State
	}{
		{syscall.ECONNREFUSED, Closed}, {syscall.EHOSTUNREACH, Unreachable}, {syscall.ENETUNREACH, Unreachable},
		{context.DeadlineExceeded, Timeout}, {context.Canceled, Canceled}, {errors.New("connection refused"), Error},
		{&net.DNSError{IsNotFound: true}, Unreachable}, {&net.DNSError{IsTimeout: true}, Timeout},
	} {
		err := &net.OpError{Op: "dial", Net: "tcp", Err: tc.err}
		if got := classify(context.Background(), err); got != tc.state {
			t.Fatalf("%v: got %s want %s", err, got, tc.state)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if classify(ctx, context.DeadlineExceeded) != Canceled {
		t.Fatal("parent cancellation must win")
	}
}

func TestConnectTimeout(t *testing.T) {
	s := newTestScanner(t, WithConnectTimeout(10*time.Millisecond))
	s.dial = func(ctx context.Context, _, _ string) (connection, error) { <-ctx.Done(); return nil, ctx.Err() }
	ch, err := s.Scan(context.Background(), []string{"127.0.0.1"}, Ports(80))
	if err != nil {
		t.Fatal(err)
	}
	r := collect(t, ch)
	if len(r) != 1 || r[0].State != Timeout || !errors.Is(r[0].Err, context.DeadlineExceeded) {
		t.Fatal(r)
	}
}

func TestSharedConcurrencyAndCancellation(t *testing.T) {
	s := newTestScanner(t, WithConcurrency(3))
	var active, peak, started atomic.Int32
	entered := make(chan struct{}, 3)
	s.dial = func(ctx context.Context, _, _ string) (connection, error) {
		n := active.Add(1)
		defer active.Add(-1)
		started.Add(1)
		for old := peak.Load(); n > old; old = peak.Load() {
			if peak.CompareAndSwap(old, n) {
				break
			}
		}
		entered <- struct{}{}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, err := s.Scan(ctx, []string{"127.0.0.1"}, Range(1, 65535))
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Scan(ctx, []string{"::1"}, Range(1, 65535))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("workers did not start")
		}
	}
	cancel()
	collect(t, a)
	collect(t, b)
	if peak.Load() != 3 || active.Load() != 0 || started.Load() != 3 {
		t.Fatal(peak.Load(), active.Load(), started.Load())
	}
}

func TestCancelWithUnreadResults(t *testing.T) {
	s := newTestScanner(t, WithConcurrency(2))
	var closed atomic.Int32
	s.dial = func(context.Context, string, string) (connection, error) { return fakeConn{&closed}, nil }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch, err := s.Scan(ctx, []string{"127.0.0.1"}, Range(1, 65535))
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.After(time.Second)
	for closed.Load() < 4 {
		select {
		case <-deadline:
			t.Fatal("workers did not fill result buffer")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	cancel()
	collect(t, ch)
}

func TestCancelDNS(t *testing.T) {
	s := newTestScanner(t)
	entered := make(chan struct{})
	s.lookup = func(ctx context.Context, _ string) ([]net.IPAddr, error) {
		close(entered)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch, err := s.Scan(ctx, []string{"example.test"}, Ports(80))
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("lookup did not start")
	}
	cancel()
	collect(t, ch)
}

func TestLoopback(t *testing.T) {
	for _, network := range []string{"tcp4", "tcp6"} {
		t.Run(network, func(t *testing.T) {
			listener, err := net.Listen(network, net.JoinHostPort(map[string]string{"tcp4": "127.0.0.1", "tcp6": "::1"}[network], "0"))
			if err != nil {
				if network == "tcp6" {
					t.Skipf("IPv6 unavailable: %v", err)
				}
				t.Fatal(err)
			}
			defer listener.Close()
			addr := listener.Addr().(*net.TCPAddr)
			s := newTestScanner(t, WithConnectTimeout(time.Second))
			for i := 0; i < 2; i++ {
				ch, err := s.Scan(context.Background(), []string{addr.IP.String()}, Ports(addr.Port))
				if err != nil {
					t.Fatal(err)
				}
				r := collect(t, ch)
				if len(r) != 1 || r[0].State != Open {
					t.Fatal(r)
				}
			}
			if err := listener.Close(); err != nil {
				t.Fatal(err)
			}
			ch, err := s.Scan(context.Background(), []string{addr.IP.String()}, Ports(addr.Port))
			if err != nil {
				t.Fatal(err)
			}
			r := collect(t, ch)
			if len(r) != 1 || r[0].State != Closed {
				t.Fatal(r)
			}
		})
	}
}
