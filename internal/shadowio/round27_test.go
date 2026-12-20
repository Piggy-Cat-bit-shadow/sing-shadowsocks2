package shadowio

import (
	"crypto/aes"
	"crypto/cipher"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
)

// blockingWriter parks the first underlying Write until the test releases it.
// The second Write must not enter while WriteBuffer is running concurrently with
// Write: both mutate the shared AEAD nonce and must share Writer.access.
type blockingWriter struct {
	first    chan struct{}
	second   chan struct{}
	release  chan struct{}
	firstOne atomic.Bool
}

func (w *blockingWriter) Write(p []byte) (int, error) {
	if w.firstOne.CompareAndSwap(false, true) {
		close(w.first)
		<-w.release
	} else {
		close(w.second)
	}
	return len(p), nil
}

func TestRound27WriteBufferSharesWriteLock(t *testing.T) {
	block, err := aes.NewCipher(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	underlying := &blockingWriter{
		first:   make(chan struct{}),
		second:  make(chan struct{}),
		release: make(chan struct{}),
	}
	writer := NewWriter(underlying, aead, nil, 1<<14)

	writeDone := make(chan error, 1)
	go func() {
		_, err := writer.Write([]byte("payload-one"))
		writeDone <- err
	}()
	select {
	case <-underlying.first:
	case <-time.After(2 * time.Second):
		t.Fatal("Write never reached the underlying writer")
	}

	buffer := buf.NewSize(64)
	buffer.Resize(18, 0)
	_, _ = buffer.Write([]byte("payload-two"))
	bufferDone := make(chan error, 1)
	go func() {
		bufferDone <- writer.WriteBuffer(buffer)
	}()

	select {
	case <-underlying.second:
		close(underlying.release)
		<-writeDone
		<-bufferDone
		t.Fatal("WriteBuffer entered the underlying writer while Write still held the Writer.access mutex")
	case <-time.After(100 * time.Millisecond):
	}
	close(underlying.release)
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	if err := <-bufferDone; err != nil {
		t.Fatal(err)
	}
}

var _ io.Writer = (*blockingWriter)(nil)
