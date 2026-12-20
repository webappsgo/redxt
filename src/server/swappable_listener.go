package server

import (
	"errors"
	"net"
	"sync"
)

var errListenerGenerationClosed = errors.New("server: listener generation closed")

// swappableListener keeps one operating-system listener while routing newly
// accepted connections to the current HTTP server generation.
type swappableListener struct {
	mu      sync.Mutex
	raw     net.Listener
	active  *listenerGeneration
	done    chan struct{}
	once    sync.Once
	onError func(error)
}

type listenerGeneration struct {
	mu     sync.Mutex
	conns  chan net.Conn
	closed bool
	addr   net.Addr
}

func newSwappableListener(raw net.Listener, onError func(error)) (*swappableListener, *listenerGeneration) {
	generation := &listenerGeneration{conns: make(chan net.Conn, 64), addr: raw.Addr()}
	listener := &swappableListener{raw: raw, active: generation, done: make(chan struct{}), onError: onError}
	go listener.dispatch()
	return listener, generation
}

func (l *swappableListener) dispatch() {
	for {
		conn, err := l.raw.Accept()
		if err != nil {
			select {
			case <-l.done:
				return
			default:
			}
			if l.onError != nil {
				l.onError(err)
			}
			return
		}
		l.mu.Lock()
		generation := l.active
		generation.mu.Lock()
		if generation.closed {
			generation.mu.Unlock()
			l.mu.Unlock()
			_ = conn.Close()
			continue
		}
		select {
		case generation.conns <- conn:
			generation.mu.Unlock()
			l.mu.Unlock()
		default:
			generation.mu.Unlock()
			l.mu.Unlock()
			_ = conn.Close()
		}
	}
}

func (l *swappableListener) swap() *listenerGeneration {
	l.mu.Lock()
	defer l.mu.Unlock()
	old := l.active
	next := &listenerGeneration{conns: make(chan net.Conn, 64), addr: l.raw.Addr()}
	l.active = next
	old.closeInto(next)
	return l.active
}

func (l *swappableListener) close() error {
	var err error
	l.once.Do(func() {
		close(l.done)
		l.mu.Lock()
		l.active.close()
		l.mu.Unlock()
		err = l.raw.Close()
	})
	return err
}

func (g *listenerGeneration) close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return
	}
	g.closed = true
	close(g.conns)
	for conn := range g.conns {
		_ = conn.Close()
	}
}

func (g *listenerGeneration) closeInto(next *listenerGeneration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return
	}
	g.closed = true
	close(g.conns)
	for conn := range g.conns {
		next.conns <- conn
	}
}

func (g *listenerGeneration) Accept() (net.Conn, error) {
	conn, ok := <-g.conns
	if !ok {
		return nil, errListenerGenerationClosed
	}
	return conn, nil
}

func (g *listenerGeneration) Close() error {
	g.close()
	return nil
}

func (g *listenerGeneration) Addr() net.Addr { return g.addr }
