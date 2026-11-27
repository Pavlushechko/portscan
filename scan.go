package portscan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"
)

// Scan проверяет аргументы и запускает проверки в фоне. Порядок результатов произвольный.
// Выборки портов объединяются, DNS-имена разрешаются во все уникальные IP.
// Если прекращаете читать результаты до закрытия канала, отмените ctx.
// При отмене результаты частичные: незапущенные проверки пропускаются,
// а доставка уже полученных результатов не гарантируется.
func (s *Scanner) Scan(ctx context.Context, hosts []string, sets ...PortSet) (<-chan Result, error) {
	if s == nil || s.slots == nil {
		return nil, errors.New("scanner must be constructed with New")
	}
	if ctx == nil {
		return nil, errors.New("nil context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	targets, err := selectHosts(hosts)
	if err != nil {
		return nil, err
	}
	ports, err := selectPorts(sets)
	if err != nil {
		return nil, err
	}
	out := make(chan Result, s.concurrency)
	jobs := make(chan Result)
	var workers sync.WaitGroup
	for i := 0; i < s.concurrency; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case job, ok := <-jobs:
					if !ok || ctx.Err() != nil {
						return
					}
					if job.Err == nil {
						select {
						case s.slots <- struct{}{}:
						case <-ctx.Done():
							return
						}
						if ctx.Err() != nil {
							<-s.slots
							return
						}
						job = s.connect(ctx, job)
						<-s.slots
					}
					select {
					case out <- job:
					case <-ctx.Done():
						return
					}
				}
			}
		}()
	}
	go func() {
		// Только производитель отправляет задания, поэтому он же закрывает jobs.
		defer close(jobs)
		send := func(r Result) bool {
			if ctx.Err() != nil {
				return false
			}
			select {
			case jobs <- r:
				return true
			case <-ctx.Done():
				return false
			}
		}
		for _, host := range targets {
			if ctx.Err() != nil {
				return
			}
			start := time.Now()
			addresses := []net.IPAddr{{IP: net.ParseIP(host)}}
			var lookupErr error
			if addresses[0].IP == nil {
				lookupCtx, cancel := context.WithTimeout(ctx, s.timeout)
				addresses, lookupErr = s.lookup(lookupCtx, host)
				cancel()
				if lookupErr == nil && len(addresses) == 0 {
					lookupErr = &net.DNSError{Err: "no addresses", Name: host, IsNotFound: true}
				}
			}
			if lookupErr != nil {
				duration := time.Since(start)
				for _, port := range ports {
					if !send(Result{Host: host, Port: port, State: classify(ctx, lookupErr), Duration: duration, Err: fmt.Errorf("resolve %s: %w", host, lookupErr)}) {
						return
					}
				}
				continue
			}
			seen := make(map[string]bool)
			for _, address := range addresses {
				if address.IP == nil || seen[address.IP.String()] {
					continue
				}
				seen[address.IP.String()] = true
				for _, port := range ports {
					if !send(Result{Host: host, IP: append(net.IP(nil), address.IP...), Port: port}) {
						return
					}
				}
			}
		}
	}()
	// После завершения всех воркеров отправлять результаты уже некому.
	go func() { workers.Wait(); close(out) }()
	return out, nil
}

func (s *Scanner) connect(ctx context.Context, r Result) Result {
	start := time.Now()
	attempt, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	c, err := s.dial(attempt, "tcp", net.JoinHostPort(r.IP.String(), strconv.Itoa(int(r.Port))))
	if c != nil {
		_ = c.Close()
	}
	r.Duration = time.Since(start)
	r.State = Open
	if err != nil {
		r.State = classify(ctx, err)
		r.Err = fmt.Errorf("connect %s: %w", net.JoinHostPort(r.IP.String(), strconv.Itoa(int(r.Port))), err)
	}
	return r
}

func classify(ctx context.Context, err error) State {
	if ctx.Err() != nil || errors.Is(err, context.Canceled) {
		return Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return Timeout
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return Timeout
	}
	if refused(err) {
		return Closed
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return Unreachable
	}
	if noRoute(err) {
		return Unreachable
	}
	return Error
}
