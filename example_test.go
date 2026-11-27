package portscan_test

import (
	"context"
	"fmt"
	"time"

	"github.com/Pavlushechko/portscan"
)

func ExampleScanner_Scan() {
	scanner, err := portscan.New(
		portscan.WithConcurrency(10),
		portscan.WithConnectTimeout(500*time.Millisecond),
	)
	if err != nil {
		panic(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	results, err := scanner.Scan(ctx, []string{"127.0.0.1", "::1"},
		portscan.Range(80, 82), portscan.Ports(443, 8080))
	if err != nil {
		panic(err)
	}
	for result := range results {
		fmt.Printf("%s [%s]:%d %s\n", result.Host, result.IP, result.Port, result.State)
	}
}
