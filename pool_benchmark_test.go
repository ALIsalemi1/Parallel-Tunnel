package main

import (
	"net"
	"testing"

	"github.com/hashicorp/yamux"
)

func BenchmarkPoolTurnover(b *testing.B) {
	a, z := net.Pipe()
	defer z.Close()
	cfg := yamux.DefaultConfig()
	cfg.EnableKeepAlive = false
	session, err := yamux.Client(a, cfg)
	if err != nil {
		b.Fatal(err)
	}
	defer session.Close()
	p := newPool()
	for range 16 {
		p.add(&carrier{session: session})
	}
	b.ReportAllocs()
	for b.Loop() {
		c, _ := p.acquire(32, nil)
		p.release(c)
	}
}
