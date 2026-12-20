package shadowstream

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"

	C "github.com/sagernet/sing-shadowsocks2/cipher"
	M "github.com/sagernet/sing/common/metadata"
)

// TestRound27WriteDoesNotMutateCallerSlice pins the io.Writer contract: Write
// must not modify the caller's slice, even temporarily. After the request header
// has been sent, clientConn.Write XORs the stream cipher in place over p.
func TestRound27WriteDoesNotMutateCallerSlice(t *testing.T) {
	method, err := NewMethod(context.Background(), "aes-128-ctr", C.MethodOptions{Password: "round27-password"})
	if err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() { _, _ = io.Copy(io.Discard, server) }()
	conn, err := method.DialConn(client, M.ParseSocksaddr("example.com:80"))
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("round27-plaintext-must-stay-plaintext")
	want := append([]byte(nil), payload...)
	if _, err = conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(payload, want) {
		t.Fatalf("Write modified caller slice: got %x want %x", payload, want)
	}
}
