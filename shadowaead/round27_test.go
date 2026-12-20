package shadowaead

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	C "github.com/sagernet/sing-shadowsocks2/cipher"
	"github.com/sagernet/sing-shadowsocks2/internal/legacykey"
	"github.com/sagernet/sing-shadowsocks2/internal/shadowio"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

type round27CaptureConn struct {
	bytes.Buffer
}

func (c *round27CaptureConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *round27CaptureConn) Write(p []byte) (int, error)      { return c.Buffer.Write(p) }
func (c *round27CaptureConn) Close() error                     { return nil }
func (c *round27CaptureConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *round27CaptureConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *round27CaptureConn) SetDeadline(time.Time) error      { return nil }
func (c *round27CaptureConn) SetReadDeadline(time.Time) error  { return nil }
func (c *round27CaptureConn) SetWriteDeadline(time.Time) error { return nil }

// TestRound27LegacyAEADRequestFramingAndKeyDerivation pins the positive path of
// the legacy AEAD client: salt -> HKDF-SHA1("ss-subkey") -> AES-128-GCM chunks,
// first chunk destination, subsequent chunk payload; a wrong key/salt fails the
// tag rather than returning plaintext.
func TestRound27LegacyAEADRequestFramingAndKeyDerivation(t *testing.T) {
	method, err := NewMethod(context.Background(), "aes-128-gcm", C.MethodOptions{Password: "round27-password"})
	if err != nil {
		t.Fatal(err)
	}
	capture := &round27CaptureConn{}
	destination := M.ParseSocksaddr("example.com:443")
	conn, err := method.DialConn(capture, destination)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("round27-legacy-aead-payload")
	if _, err = conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	data := append([]byte(nil), capture.Bytes()...)
	if len(data) < method.keySaltLength+shadowio.Overhead {
		t.Fatalf("short encrypted request: %d", len(data))
	}
	salt := data[:method.keySaltLength]
	key := make([]byte, method.keySaltLength)
	legacykey.Kdf(method.key, salt, key)
	aead, err := method.constructor(key)
	if err != nil {
		t.Fatal(err)
	}
	reader := shadowio.NewReader(bytes.NewReader(data[method.keySaltLength:]), aead)
	buffer := buf.NewSize(256)
	defer buffer.Release()
	if err = reader.ReadBuffer(buffer); err != nil {
		t.Fatalf("read destination chunk: %v", err)
	}
	gotDestination, err := M.SocksaddrSerializer.ReadAddrPort(buffer)
	if err != nil {
		t.Fatal(err)
	}
	if gotDestination != destination {
		t.Fatalf("destination = %v, want %v", gotDestination, destination)
	}
	if !buffer.IsEmpty() {
		t.Fatalf("unexpected first chunk payload: %q", buffer.Bytes())
	}
	next := buf.NewSize(256)
	defer next.Release()
	if err = reader.ReadBuffer(next); err != nil {
		t.Fatalf("read payload chunk: %v", err)
	}
	if string(next.Bytes()) != string(payload) {
		t.Fatalf("payload = %q, want %q", next.Bytes(), payload)
	}

	wrongKey := append([]byte(nil), key...)
	wrongKey[0] ^= 0xff
	wrongAEAD, err := method.constructor(wrongKey)
	if err != nil {
		t.Fatal(err)
	}
	wrongReader := shadowio.NewReader(bytes.NewReader(data[method.keySaltLength:]), wrongAEAD)
	wrongBuffer := buf.NewSize(256)
	defer wrongBuffer.Release()
	if err = wrongReader.ReadBuffer(wrongBuffer); err == nil {
		t.Fatal("wrong key decrypted a legacy AEAD chunk successfully")
	}
}
