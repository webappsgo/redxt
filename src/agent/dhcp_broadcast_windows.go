//go:build windows

package main

import (
	"fmt"
	"net"
	"syscall"

	"golang.org/x/sys/windows"
)

func enableAgentDHCPv4Broadcast(conn net.PacketConn) error {
	socket, ok := conn.(syscall.Conn)
	if !ok {
		return fmt.Errorf("DHCPv4 socket does not expose its system descriptor")
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return err
	}
	var optionErr error
	if err := raw.Control(func(descriptor uintptr) {
		optionErr = windows.SetsockoptInt(windows.Handle(descriptor), windows.SOL_SOCKET, windows.SO_BROADCAST, 1)
	}); err != nil {
		return err
	}
	return optionErr
}
