package shadowaead_2022

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-shadowsocks2/internal/shadowio"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

type round27CountingAllocator struct {
	mu    sync.Mutex
	inner buf.Allocator
	live  int
	gets  int
	puts  int
}

func (a *round27CountingAllocator) Get(size int) []byte {
	data := a.inner.Get(size)
	if data != nil {
		a.mu.Lock()
		a.live++
		a.gets++
		a.mu.Unlock()
	}
	return data
}

func (a *round27CountingAllocator) Put(data []byte) error {
	err := a.inner.Put(data)
	if err == nil && data != nil {
		a.mu.Lock()
		a.live--
		a.puts++
		a.mu.Unlock()
	}
	return err
}

func (a *round27CountingAllocator) snapshot() (live, gets, puts int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.live, a.gets, a.puts
}

type round27DuplexConn struct {
	read  *bytes.Reader
	write bytes.Buffer
}

func (c *round27DuplexConn) Read(p []byte) (int, error) {
	if c.read == nil {
		return 0, io.EOF
	}
	return c.read.Read(p)
}
func (c *round27DuplexConn) Write(p []byte) (int, error)      { return c.write.Write(p) }
func (c *round27DuplexConn) Close() error                     { return nil }
func (c *round27DuplexConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *round27DuplexConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *round27DuplexConn) SetDeadline(time.Time) error      { return nil }
func (c *round27DuplexConn) SetReadDeadline(time.Time) error  { return nil }
func (c *round27DuplexConn) SetWriteDeadline(time.Time) error { return nil }

// TestRound27ResponseFixedBufferIsReleased checks that readResponse returns the
// first ReadFixedBuffer (the fixed response header chunk) to the allocator. The
// second ReadFixedBuffer replaced reader.cache, so the first buffer had no owner
// left and its pooled array was lost to GC for every 2022 connection.
func TestRound27ResponseFixedBufferIsReleased(t *testing.T) {
	m := round27TestMethod(t)
	fakeNow := time.Unix(1700000000, 0)
	m.timeFunc = func() time.Time { return fakeNow }
	conn := &round27DuplexConn{}
	client := &clientConn{Conn: conn, method: m, destination: M.ParseSocksaddr("example.com:443")}
	if err := client.writeRequest(nil); err != nil {
		t.Fatal(err)
	}
	responseSalt := bytes.Repeat([]byte{0x55}, m.keySaltLength)
	readCipher, err := m.constructor(SessionKey(m.pskList[len(m.pskList)-1], responseSalt, m.keySaltLength))
	if err != nil {
		t.Fatal(err)
	}
	responseWriter := shadowio.NewWriter(nil, readCipher, nil, 16383)
	payload := []byte("round27-response")
	fixed := make([]byte, 1+8+m.keySaltLength+2)
	fixed[0] = HeaderTypeServer
	binary.BigEndian.PutUint64(fixed[1:9], uint64(fakeNow.Unix()))
	copy(fixed[9:9+m.keySaltLength], client.requestSalt)
	binary.BigEndian.PutUint16(fixed[len(fixed)-2:], uint16(len(payload)))
	// The 2022 fixed response uses raw AEAD blocks without the ordinary 2-byte
	// encrypted length prefix: fixed header chunk then one length-sized chunk.
	encryptedFixed := make([]byte, len(fixed)+shadowio.Overhead)
	responseWriter.Encrypt(encryptedFixed[:0], fixed)
	encryptedPayload := make([]byte, len(payload)+shadowio.Overhead)
	responseWriter.Encrypt(encryptedPayload[:0], payload)
	response := bytes.NewBuffer(nil)
	response.Write(responseSalt)
	response.Write(encryptedFixed)
	response.Write(encryptedPayload)
	conn.read = bytes.NewReader(append([]byte(nil), response.Bytes()...))

	allocator := &round27CountingAllocator{inner: buf.DefaultAllocator}
	buf.DefaultAllocator = allocator
	t.Cleanup(func() { buf.DefaultAllocator = allocator.inner })
	beforeLive, _, beforePuts := allocator.snapshot()
	if err = client.readResponse(); err != nil {
		t.Fatal(err)
	}
	afterLive, _, afterPuts := allocator.snapshot()
	// One live buffer is legitimate: the second fixed response chunk stays in
	// reader.cache as the first decrypted application data. The first header
	// buffer must already be back in the pool.
	if afterLive-beforeLive > 1 {
		t.Fatalf("readResponse left %d extra live pooled buffers (want at most 1 cached data chunk); puts delta %d",
			afterLive-beforeLive, afterPuts-beforePuts)
	}
	if afterPuts-beforePuts < 1 {
		t.Fatalf("readResponse released no pooled buffer; puts delta %d", afterPuts-beforePuts)
	}
}
