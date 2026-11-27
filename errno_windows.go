package portscan

import (
	"errors"
	"syscall"
)

// Коды Winsock: WSAECONNREFUSED, WSAEHOSTUNREACH и WSAENETUNREACH.
// Пакет syscall не экспортирует эти константы в Windows.
const (
	wsaConnRefused     = syscall.Errno(10061)
	wsaHostUnreachable = syscall.Errno(10065)
	wsaNetUnreachable  = syscall.Errno(10051)
)

func refused(err error) bool {
	return errors.Is(err, wsaConnRefused) || errors.Is(err, syscall.ECONNREFUSED)
}
func noRoute(err error) bool {
	return errors.Is(err, wsaHostUnreachable) || errors.Is(err, wsaNetUnreachable) || errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH)
}
