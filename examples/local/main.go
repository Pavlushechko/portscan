// Локальная проверка пакета: сначала сканируем работающий сервер, затем закрываем его.
package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"time"

	"github.com/Pavlushechko/portscan"
)

func main() {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()
	address := listener.Addr().(*net.TCPAddr)
	fmt.Printf("Подняли TCP-сервер на %s\n", address)

	scanner, err := portscan.New(
		portscan.WithConcurrency(2),
		portscan.WithConnectTimeout(500*time.Millisecond),
	)
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	scan := func() {
		results, err := scanner.Scan(ctx, []string{"127.0.0.1"}, portscan.Ports(address.Port))
		if err != nil {
			log.Fatal(err)
		}
		for result := range results {
			fmt.Printf("%s:%d %s (%s)\n", result.Host, result.Port, result.State, result.Duration)
			if result.Err != nil {
				fmt.Printf("Причина: %v\n", result.Err)
			}
		}
		if err := ctx.Err(); err != nil {
			log.Fatal(err)
		}
	}

	scan()
	fmt.Println("Закрыли TCP-сервер. Проверяем тот же порт ещё раз.")
	if err := listener.Close(); err != nil {
		log.Fatal(err)
	}
	scan()
}
