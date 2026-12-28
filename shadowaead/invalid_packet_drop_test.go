package shadowaead

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	C "github.com/sagernet/sing-shadowsocks2/cipher"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type invalidDropTestConn struct {
	packets [][]byte
	reads   int
	writes  bytes.Buffer
}

func (c *invalidDropTestConn) Read(p []byte) (int, error) {
	if c.reads >= len(c.packets) {
		return 0, io.EOF
	}
	n := copy(p, c.packets[c.reads])
	c.reads++
	return n, nil
}

func (c *invalidDropTestConn) ReadBuffer(buffer *buf.Buffer) error {
	if c.reads >= len(c.packets) {
		return io.EOF
	}
	_, err := buffer.Write(c.packets[c.reads])
	c.reads++
	return err
}

func (c *invalidDropTestConn) Write(p []byte) (int, error) {
	return c.writes.Write(p)
}

func (c *invalidDropTestConn) WriteBuffer(buffer *buf.Buffer) error {
	_, err := c.writes.Write(buffer.Bytes())
	return err
}

func (c *invalidDropTestConn) Close() error                     { return nil }
func (c *invalidDropTestConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *invalidDropTestConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *invalidDropTestConn) SetDeadline(time.Time) error      { return nil }
func (c *invalidDropTestConn) SetReadDeadline(time.Time) error  { return nil }
func (c *invalidDropTestConn) SetWriteDeadline(time.Time) error { return nil }

type invalidDropTestWaiter struct {
	packets [][]byte
	reads   int
}

func (w *invalidDropTestWaiter) InitializeReadWaiter(N.ReadWaitOptions) bool { return false }

func (w *invalidDropTestWaiter) WaitReadBuffer() (*buf.Buffer, error) {
	if w.reads >= len(w.packets) {
		return nil, io.EOF
	}
	packet := w.packets[w.reads]
	w.reads++
	buffer := buf.NewSize(1024)
	if _, err := buffer.Write(packet); err != nil {
		buffer.Release()
		return nil, err
	}
	return buffer, nil
}

func invalidDropTestMethod(t *testing.T) *Method {
	t.Helper()
	method, err := NewMethod(context.Background(), "aes-128-gcm", C.MethodOptions{Key: bytes.Repeat([]byte{0x42}, 16)})
	if err != nil {
		t.Fatal(err)
	}
	return method
}

func invalidDropTestPacket(t *testing.T, method *Method, destination M.Socksaddr, payload []byte) []byte {
	t.Helper()
	capture := &invalidDropTestConn{}
	conn := &clientPacketConn{AbstractConn: capture, writer: capture, method: method}
	buffer := buf.NewSize(1024)
	buffer.Resize(128, len(payload))
	copy(buffer.Bytes(), payload)
	if err := conn.WritePacket(buffer, destination); err != nil {
		t.Fatal(err)
	}
	packet := append([]byte(nil), capture.writes.Bytes()...)
	buffer.Release()
	return packet
}

func TestAEADInvalidPacketDropRecovery(t *testing.T) {
	method := invalidDropTestMethod(t)
	destination := M.ParseSocksaddr("example.com:53")
	payload := []byte("valid-aead-packet")
	valid := invalidDropTestPacket(t, method, destination, payload)
	conn := &invalidDropTestConn{packets: [][]byte{{0x01}, valid}}
	packetConn := &clientPacketConn{AbstractConn: conn, reader: conn, writer: conn, method: method}
	buffer := buf.NewSize(1024)
	defer buffer.Release()
	gotDestination, err := packetConn.ReadPacket(buffer)
	if err != nil {
		t.Fatalf("ReadPacket after malformed packet: %v", err)
	}
	if gotDestination.String() != destination.String() {
		t.Fatalf("destination = %v, want %v", gotDestination, destination)
	}
	if !bytes.Equal(buffer.Bytes(), payload) {
		t.Fatalf("payload = %q, want %q", buffer.Bytes(), payload)
	}
	if conn.reads != 2 {
		t.Fatalf("reads = %d, want malformed packet followed by valid packet", conn.reads)
	}
}

func TestAEADWaitInvalidPacketDropRecovery(t *testing.T) {
	method := invalidDropTestMethod(t)
	destination := M.ParseSocksaddr("example.com:53")
	payload := []byte("valid-aead-waiter-packet")
	valid := invalidDropTestPacket(t, method, destination, payload)
	waiter := &invalidDropTestWaiter{packets: [][]byte{{0x01}, valid}}
	packetWaiter := &clientPacketReadWaiter{
		clientPacketConn: &clientPacketConn{method: method},
		readWaiter:       waiter,
	}
	buffer, gotDestination, err := packetWaiter.WaitReadPacket()
	if err != nil {
		t.Fatalf("WaitReadPacket after malformed packet: %v", err)
	}
	defer buffer.Release()
	if gotDestination.String() != destination.String() {
		t.Fatalf("destination = %v, want %v", gotDestination, destination)
	}
	if !bytes.Equal(buffer.Bytes(), payload) {
		t.Fatalf("payload = %q, want %q", buffer.Bytes(), payload)
	}
	if waiter.reads != 2 {
		t.Fatalf("reads = %d, want malformed packet followed by valid packet", waiter.reads)
	}
}
