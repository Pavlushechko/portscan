// Package portscan проверяет TCP-порты с ограничением числа подключений и отменой через контекст.
package portscan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// State - результат попытки подключения.
type State string

const (
	Open        State = "open"
	Closed      State = "closed"
	Timeout     State = "timeout"
	Unreachable State = "unreachable"
	Canceled    State = "canceled"
	Error       State = "error"
)

// Result содержит результат проверки одного порта на одном IP.
// При ошибке DNS поле IP равно nil, а Duration - время разрешения имени.
// В остальных случаях Duration - время подключения, без ожидания в очереди и DNS.
type Result struct {
	Host     string
	IP       net.IP
	Port     uint16
	State    State
	Duration time.Duration
	Err      error
}

// PortSet задаёт порты для проверки. Нулевое значение - пустая выборка.
// Корректность портов проверяется при вызове Scan.
type PortSet struct{ ranges [][2]int }

// Ports задаёт отдельные порты. Scan уберёт повторы.
func Ports(ports ...int) PortSet {
	s := PortSet{}
	for _, p := range ports {
		s.ranges = append(s.ranges, [2]int{p, p})
	}
	return s
}

// Range задаёт диапазон с обеими границами включительно. Границы проверит Scan.
func Range(first, last int) PortSet { return PortSet{ranges: [][2]int{{first, last}}} }

// Option задаёт настройку для New.
type Option func(*config) error

type config struct {
	concurrency int
	timeout     time.Duration
}

// WithConcurrency ограничивает число подключений. По умолчанию - 100.
// Лимит общий для всех одновременных Scan одного сканера.
func WithConcurrency(n int) Option {
	return func(s *config) error {
		if n <= 0 {
			return fmt.Errorf("concurrency must be positive: %d", n)
		}
		s.concurrency = n
		return nil
	}
}

// WithConnectTimeout задаёт таймаут отдельного подключения. По умолчанию - 500 мс.
// Такой же таймаут отдельно применяется к разрешению каждого DNS-имени.
func WithConnectTimeout(d time.Duration) Option {
	return func(s *config) error {
		if d <= 0 {
			return fmt.Errorf("connect timeout must be positive: %s", d)
		}
		s.timeout = d
		return nil
	}
}

// От установленного соединения нам нужен только Close.
// Узкий интерфейс позволяет в тестах подставить соединение-счётчик.
type connection interface{ Close() error }
type dialFunc func(context.Context, string, string) (connection, error)
type lookupFunc func(context.Context, string) ([]net.IPAddr, error)

// Scanner можно использовать повторно и из нескольких горутин.
// Создавайте его через New и передавайте по указателю, не копируя значение.
type Scanner struct {
	config
	slots  chan struct{} // Общий лимит подключений, в том числе между разными Scan.
	dial   dialFunc
	lookup lookupFunc
}

// New создаёт сканер и проверяет настройки.
func New(options ...Option) (*Scanner, error) {
	cfg := config{concurrency: 100, timeout: 500 * time.Millisecond}
	for _, option := range options {
		if option == nil {
			return nil, errors.New("nil option")
		}
		if err := option(&cfg); err != nil {
			return nil, err
		}
	}
	s := &Scanner{config: cfg, slots: make(chan struct{}, cfg.concurrency)}
	d := &net.Dialer{}
	// Храним сетевые операции в полях, чтобы тесты могли подменить их без реальной сети.
	s.dial = func(ctx context.Context, network, address string) (connection, error) {
		return d.DialContext(ctx, network, address)
	}
	s.lookup = net.DefaultResolver.LookupIPAddr
	return s, nil
}

func selectPorts(sets []PortSet) ([]uint16, error) {
	var selected [65536]bool
	for _, set := range sets {
		for _, span := range set.ranges {
			if span[0] < 1 || span[1] > 65535 || span[0] > span[1] {
				return nil, fmt.Errorf("invalid port range %d..%d", span[0], span[1])
			}
			for p := span[0]; p <= span[1]; p++ {
				selected[p] = true
			}
		}
	}
	var ports []uint16
	for p := 1; p <= 65535; p++ {
		if selected[p] {
			ports = append(ports, uint16(p))
		}
	}
	if len(ports) == 0 {
		return nil, errors.New("empty port selection")
	}
	return ports, nil
}

func selectHosts(hosts []string) ([]string, error) {
	if len(hosts) == 0 {
		return nil, errors.New("empty host selection")
	}
	seen := make(map[string]bool)
	var result []string
	for _, host := range hosts {
		if ip := net.ParseIP(host); ip != nil {
			host = ip.String()
		} else {
			host = strings.ToLower(strings.TrimSuffix(host, "."))
			if len(host) == 0 || len(host) > 253 {
				return nil, fmt.Errorf("invalid host %q", host)
			}
			numeric := true
			for _, c := range host {
				if c != '.' && (c < '0' || c > '9') {
					numeric = false
				}
			}
			if numeric && strings.Contains(host, ".") {
				return nil, fmt.Errorf("invalid IP address %q", host)
			}
			for _, label := range strings.Split(host, ".") {
				if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
					return nil, fmt.Errorf("invalid host %q", host)
				}
				for _, c := range label {
					if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
						return nil, fmt.Errorf("invalid host %q", host)
					}
				}
			}
		}
		if !seen[host] {
			seen[host] = true
			result = append(result, host)
		}
	}
	return result, nil
}
