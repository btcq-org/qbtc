package main

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestRun_ReturnsListenError(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()

	svc := testService(&stubVerifier{}, &stubChain{})
	svc.cfg.HTTPListenAddr = l.Addr().String()

	// The timeout only bounds the test if Run ignores the error.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := svc.Run(ctx); err == nil {
		t.Fatal("Run returned no error with its address in use")
	}
}

func TestRun_StopsWhenContextIsDone(t *testing.T) {
	svc := testService(&stubVerifier{}, &stubChain{})
	svc.cfg.HTTPListenAddr = "127.0.0.1:0"

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := svc.Run(ctx); err != nil {
		t.Fatalf("Run: %v", err)
	}
}
