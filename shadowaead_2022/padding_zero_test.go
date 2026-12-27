package shadowaead_2022

import (
	"bytes"
	"context"
	"crypto/aes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	C "github.com/sagernet/sing-shadowsocks2/cipher"
	"github.com/sagernet/sing-shadowsocks2/internal/shadowio"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	paddingTestPoison      = byte(0xA5)
	paddingTestEpoch       = int64(1700000000)
	paddingTestUDPHeadroom = 2048
)

// paddingTestPoisonAllocator models a pool whose returned storage contains
// stale bytes. Every allocation is poisoned after it leaves the real pool so
// the test does not depend on sync.Pool reuse or garbage-collector timing.
type paddingTestPoisonAllocator struct {
	inner buf.Allocator
}

func (a *paddingTestPoisonAllocator) Get(size int) []byte {
	data := a.inner.Get(size)
	for i := range data {
		data[i] = paddingTestPoison
	}
	return data
}

func (a *paddingTestPoisonAllocator) Put(data []byte) error {
	return a.inner.Put(data)
}

func paddingTestInstallPoisonAllocator(t *testing.T) {
	t.Helper()
	previous := buf.DefaultAllocator
	buf.DefaultAllocator = &paddingTestPoisonAllocator{inner: previous}
	t.Cleanup(func() {
		buf.DefaultAllocator = previous
	})
}

func paddingTestNewMethod(t *testing.T) *Method {
	t.Helper()
	created, err := NewMethod(context.Background(), "2022-blake3-aes-128-gcm",
		C.MethodOptions{KeyList: [][]byte{bytes.Repeat([]byte{0x42}, 16)}})
	if err != nil {
		t.Fatal(err)
	}
	method := created.(*Method)
	method.timeFunc = func() time.Time {
		return time.Unix(paddingTestEpoch, 0)
	}
	return method
}

// paddingTestNetConn captures the raw request written by clientConn.
type paddingTestNetConn struct {
	written bytes.Buffer
}

func (c *paddingTestNetConn) Read(p []byte) (int, error)       { return 0, io.EOF }
func (c *paddingTestNetConn) Write(p []byte) (int, error)      { return c.written.Write(p) }
func (c *paddingTestNetConn) Close() error                     { return nil }
func (c *paddingTestNetConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *paddingTestNetConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *paddingTestNetConn) SetDeadline(time.Time) error      { return nil }
func (c *paddingTestNetConn) SetReadDeadline(time.Time) error  { return nil }
func (c *paddingTestNetConn) SetWriteDeadline(time.Time) error { return nil }

// paddingTestWriter captures the packet before the network framing writer.
type paddingTestWriter struct {
	packets [][]byte
}

func (w *paddingTestWriter) Write(p []byte) (int, error) {
	w.packets = append(w.packets, append([]byte(nil), p...))
	return len(p), nil
}

func (w *paddingTestWriter) WriteBuffer(buffer *buf.Buffer) error {
	w.packets = append(w.packets, append([]byte(nil), buffer.Bytes()...))
	return nil
}

func (w *paddingTestWriter) last(t *testing.T) []byte {
	t.Helper()
	if len(w.packets) == 0 {
		t.Fatal("packet writer received no packet")
	}
	return w.packets[len(w.packets)-1]
}

type paddingTestDecoded struct {
	headerType byte
	timestamp  uint64
	paddingLen int
	padding    []byte
	payload    []byte
}

func paddingTestExpectedAddress(t *testing.T, destination M.Socksaddr) []byte {
	t.Helper()
	var address bytes.Buffer
	if err := M.SocksaddrSerializer.WriteAddrPort(&address, destination); err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), address.Bytes()...)
}

func paddingTestAssertZero(t *testing.T, site string, padding []byte) {
	t.Helper()
	for i, value := range padding {
		if value != 0 {
			t.Fatalf("%s: padding byte %d = 0x%02x, want 0x00 (stale storage leaked)", site, i, value)
		}
	}
}

func paddingTestAssertBase(t *testing.T, site string, decoded paddingTestDecoded, payload []byte) {
	t.Helper()
	if decoded.headerType != HeaderTypeClient {
		t.Fatalf("%s: header type = %d, want %d", site, decoded.headerType, HeaderTypeClient)
	}
	if decoded.timestamp != uint64(paddingTestEpoch) {
		t.Fatalf("%s: timestamp = %d, want %d", site, decoded.timestamp, paddingTestEpoch)
	}
	if len(decoded.padding) != decoded.paddingLen {
		t.Fatalf("%s: declared padding length %d, got %d bytes", site, decoded.paddingLen, len(decoded.padding))
	}
	if !bytes.Equal(decoded.payload, payload) {
		t.Fatalf("%s: payload changed (got %d bytes, want %d)", site, len(decoded.payload), len(payload))
	}
}

func paddingTestIncreaseNonce(nonce []byte) {
	for i := range nonce {
		nonce[i]++
		if nonce[i] != 0 {
			return
		}
	}
}

func paddingTestDecodeTCPRequest(t *testing.T, method *Method, destination M.Socksaddr, raw []byte) paddingTestDecoded {
	t.Helper()
	saltLength := method.keySaltLength
	fixedCipherEnd := saltLength + RequestHeaderFixedChunkLength + shadowio.Overhead
	if len(raw) <= fixedCipherEnd {
		t.Fatalf("request too short: got %d bytes, fixed encrypted prefix needs %d", len(raw), fixedCipherEnd)
	}
	sessionCipher, err := method.constructor(SessionKey(method.pskList[len(method.pskList)-1], raw[:saltLength], saltLength))
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, sessionCipher.NonceSize())
	fixedPlain, err := sessionCipher.Open(nil, nonce, raw[saltLength:fixedCipherEnd], nil)
	if err != nil {
		t.Fatalf("decrypt fixed request header: %v", err)
	}
	if len(fixedPlain) != RequestHeaderFixedChunkLength {
		t.Fatalf("fixed request header length = %d, want %d", len(fixedPlain), RequestHeaderFixedChunkLength)
	}
	paddingTestIncreaseNonce(nonce)
	variableLength := int(binary.BigEndian.Uint16(fixedPlain[RequestHeaderFixedChunkLength-2:]))
	variableCipherEnd := fixedCipherEnd + variableLength + shadowio.Overhead
	if variableCipherEnd != len(raw) {
		t.Fatalf("declared variable length %d gives request size %d, got %d bytes", variableLength, variableCipherEnd, len(raw))
	}
	variablePlain, err := sessionCipher.Open(nil, nonce, raw[fixedCipherEnd:variableCipherEnd], nil)
	if err != nil {
		t.Fatalf("decrypt variable request header: %v", err)
	}
	if len(variablePlain) != variableLength {
		t.Fatalf("variable request header length = %d, want declared %d", len(variablePlain), variableLength)
	}
	addressLength := M.SocksaddrSerializer.AddrPortLen(destination)
	if len(variablePlain) < addressLength+2 {
		t.Fatalf("variable request header too short: got %d bytes, address needs %d plus padding length", len(variablePlain), addressLength)
	}
	if !bytes.Equal(variablePlain[:addressLength], paddingTestExpectedAddress(t, destination)) {
		t.Fatal("serialized destination changed")
	}
	paddingLength := int(binary.BigEndian.Uint16(variablePlain[addressLength : addressLength+2]))
	paddingStart := addressLength + 2
	paddingEnd := paddingStart + paddingLength
	if paddingEnd > len(variablePlain) {
		t.Fatalf("declared padding length %d exceeds variable header length %d", paddingLength, len(variablePlain))
	}
	return paddingTestDecoded{
		headerType: fixedPlain[0],
		timestamp:  binary.BigEndian.Uint64(fixedPlain[1:9]),
		paddingLen: paddingLength,
		padding:    variablePlain[paddingStart:paddingEnd],
		payload:    variablePlain[paddingEnd:],
	}
}

func paddingTestWriteRequest(t *testing.T, method *Method, destination M.Socksaddr, payload []byte) paddingTestDecoded {
	t.Helper()
	conn := &paddingTestNetConn{}
	client := &clientConn{Conn: conn, method: method, destination: destination}
	if err := client.writeRequest(payload); err != nil {
		t.Fatalf("writeRequest: %v", err)
	}
	return paddingTestDecodeTCPRequest(t, method, destination, conn.written.Bytes())
}

func paddingTestDecodeUDPPacket(t *testing.T, method *Method, conn *clientPacketConn, destination M.Socksaddr, raw []byte) paddingTestDecoded {
	t.Helper()
	var variablePlain []byte
	if method.udpCipher != nil {
		if len(raw) < PacketNonceSize+shadowio.Overhead {
			t.Fatalf("packet too short: got %d bytes", len(raw))
		}
		opened, err := method.udpCipher.Open(nil, raw[:PacketNonceSize], raw[PacketNonceSize:], nil)
		if err != nil {
			t.Fatalf("decrypt packet: %v", err)
		}
		variablePlain = opened
	} else {
		if len(raw) < aes.BlockSize+shadowio.Overhead {
			t.Fatalf("packet too short: got %d bytes", len(raw))
		}
		headerPlain := make([]byte, aes.BlockSize)
		method.udpBlockDecryptCipher.Decrypt(headerPlain, raw[:aes.BlockSize])
		if got := binary.BigEndian.Uint64(headerPlain[:8]); got != conn.session.sessionId {
			t.Fatalf("packet session id = %x, want %x", got, conn.session.sessionId)
		}
		opened, err := conn.session.cipher.Open(nil, headerPlain[4:16], raw[aes.BlockSize:], nil)
		if err != nil {
			t.Fatalf("decrypt packet: %v", err)
		}
		variablePlain = opened
	}
	if len(variablePlain) < 11 {
		t.Fatalf("variable packet header too short: got %d bytes", len(variablePlain))
	}
	paddingLength := int(binary.BigEndian.Uint16(variablePlain[9:11]))
	addressStart := 11 + paddingLength
	addressLength := M.SocksaddrSerializer.AddrPortLen(destination)
	if addressStart+addressLength > len(variablePlain) {
		t.Fatalf("declared padding length %d exceeds packet plaintext length %d", paddingLength, len(variablePlain))
	}
	if !bytes.Equal(variablePlain[addressStart:addressStart+addressLength], paddingTestExpectedAddress(t, destination)) {
		t.Fatal("serialized destination changed")
	}
	return paddingTestDecoded{
		headerType: variablePlain[0],
		timestamp:  binary.BigEndian.Uint64(variablePlain[1:9]),
		paddingLen: paddingLength,
		padding:    variablePlain[11:addressStart],
		payload:    variablePlain[addressStart+addressLength:],
	}
}

func paddingTestWritePacket(t *testing.T, method *Method, conn *clientPacketConn, writer *paddingTestWriter, destination M.Socksaddr, buffer *buf.Buffer) paddingTestDecoded {
	t.Helper()
	if err := conn.WritePacket(buffer, destination); err != nil {
		t.Fatalf("WritePacket: %v", err)
	}
	return paddingTestDecodeUDPPacket(t, method, conn, destination, writer.last(t))
}

// paddingTestNewBuffer returns a caller-owned buffer whose entire free storage
// is 0xA5. The payload is written by the caller before invoking WritePacket.
func paddingTestNewBuffer(payload []byte) *buf.Buffer {
	data := make([]byte, paddingTestUDPHeadroom+len(payload)+shadowio.Overhead)
	for i := range data {
		data[i] = paddingTestPoison
	}
	buffer := buf.With(data)
	buffer.Resize(paddingTestUDPHeadroom, len(payload))
	copy(buffer.Bytes(), payload)
	return buffer
}

// TestPaddingZeroRequestAndPacket covers both production padding sites with
// positive padding lengths. Before the fix, Extend exposes 0xA5 from pooled or
// caller-owned storage inside the encrypted wire padding.
func TestPaddingZeroRequestAndPacket(t *testing.T) {
	paddingTestInstallPoisonAllocator(t)
	method := paddingTestNewMethod(t)
	destination := M.ParseSocksaddr("example.com:53")

	t.Run("TCP writeRequest", func(t *testing.T) {
		for _, size := range []int{0, 1, 17, 63, 512, MaxPaddingLength - 1} {
			payload := bytes.Repeat([]byte{0x3C}, size)
			decoded := paddingTestWriteRequest(t, method, destination, payload)
			paddingTestAssertBase(t, "TCP writeRequest", decoded, payload)
			if decoded.paddingLen <= 0 || decoded.paddingLen > MaxPaddingLength {
				t.Fatalf("TCP writeRequest payload length %d: padding length = %d, want 1..%d", size, decoded.paddingLen, MaxPaddingLength)
			}
			paddingTestAssertZero(t, "TCP writeRequest", decoded.padding)
		}
	})

	t.Run("UDP WritePacket", func(t *testing.T) {
		writer := &paddingTestWriter{}
		conn := &clientPacketConn{method: method, session: method.newUDPSession(), writer: writer}
		for _, size := range []int{0, 1, 17, 63, 512, MaxPaddingLength - 1} {
			payload := bytes.Repeat([]byte{0x3C}, size)
			decoded := paddingTestWritePacket(t, method, conn, writer, destination, paddingTestNewBuffer(payload))
			paddingTestAssertBase(t, "UDP WritePacket", decoded, payload)
			if decoded.paddingLen <= 0 || decoded.paddingLen > MaxPaddingLength-size {
				t.Fatalf("UDP WritePacket payload length %d: padding length = %d, want 1..%d", size, decoded.paddingLen, MaxPaddingLength-size)
			}
			paddingTestAssertZero(t, "UDP WritePacket", decoded.padding)
		}
	})
}

// TestPaddingZeroLengthBoundaries checks the exact payload-length threshold
// where padding becomes zero, plus zero-length UDP payloads with and without
// DNS padding. These paths must remain byte-for-byte framed without padding.
func TestPaddingZeroLengthBoundaries(t *testing.T) {
	paddingTestInstallPoisonAllocator(t)
	method := paddingTestNewMethod(t)
	destination53 := M.ParseSocksaddr("example.com:53")
	destination443 := M.ParseSocksaddr("example.com:443")

	t.Run("TCP below threshold", func(t *testing.T) {
		payload := bytes.Repeat([]byte{0x31}, MaxPaddingLength-1)
		decoded := paddingTestWriteRequest(t, method, destination53, payload)
		paddingTestAssertBase(t, "TCP below threshold", decoded, payload)
		if decoded.paddingLen <= 0 || decoded.paddingLen > MaxPaddingLength {
			t.Fatalf("padding length = %d, want positive", decoded.paddingLen)
		}
		paddingTestAssertZero(t, "TCP below threshold", decoded.padding)
	})
	t.Run("TCP at threshold", func(t *testing.T) {
		payload := bytes.Repeat([]byte{0x31}, MaxPaddingLength)
		decoded := paddingTestWriteRequest(t, method, destination53, payload)
		paddingTestAssertBase(t, "TCP at threshold", decoded, payload)
		if decoded.paddingLen != 0 {
			t.Fatalf("padding length = %d, want 0", decoded.paddingLen)
		}
	})

	writer := &paddingTestWriter{}
	conn := &clientPacketConn{method: method, session: method.newUDPSession(), writer: writer}
	t.Run("UDP DNS below threshold", func(t *testing.T) {
		payload := bytes.Repeat([]byte{0x31}, MaxPaddingLength-1)
		decoded := paddingTestWritePacket(t, method, conn, writer, destination53, paddingTestNewBuffer(payload))
		paddingTestAssertBase(t, "UDP DNS below threshold", decoded, payload)
		if decoded.paddingLen != 1 {
			t.Fatalf("padding length = %d, want 1 at the threshold", decoded.paddingLen)
		}
		paddingTestAssertZero(t, "UDP DNS below threshold", decoded.padding)
	})
	t.Run("UDP DNS at threshold", func(t *testing.T) {
		payload := bytes.Repeat([]byte{0x31}, MaxPaddingLength)
		decoded := paddingTestWritePacket(t, method, conn, writer, destination53, paddingTestNewBuffer(payload))
		paddingTestAssertBase(t, "UDP DNS at threshold", decoded, payload)
		if decoded.paddingLen != 0 {
			t.Fatalf("padding length = %d, want 0", decoded.paddingLen)
		}
	})
	t.Run("UDP non-DNS empty payload", func(t *testing.T) {
		decoded := paddingTestWritePacket(t, method, conn, writer, destination443, paddingTestNewBuffer(nil))
		paddingTestAssertBase(t, "UDP non-DNS empty payload", decoded, nil)
		if decoded.paddingLen != 0 {
			t.Fatalf("padding length = %d, want 0", decoded.paddingLen)
		}
	})
	t.Run("UDP DNS empty payload", func(t *testing.T) {
		decoded := paddingTestWritePacket(t, method, conn, writer, destination53, paddingTestNewBuffer(nil))
		paddingTestAssertBase(t, "UDP DNS empty payload", decoded, nil)
		if decoded.paddingLen <= 0 || decoded.paddingLen > MaxPaddingLength {
			t.Fatalf("padding length = %d, want 1..%d", decoded.paddingLen, MaxPaddingLength)
		}
		paddingTestAssertZero(t, "UDP DNS empty payload", decoded.padding)
	})
}

// TestPaddingZeroShortenedReusedBuffer reuses one backing array after a padded
// packet, shortens its payload twice, and finally uses a shortened zero-length
// view with exactly enough tail capacity for the AEAD tag. The free headroom is
// explicitly restored to 0xA5 before each shortened call to keep stale-storage
// detection deterministic instead of relying on earlier ciphertext bytes.
func TestPaddingZeroShortenedReusedBuffer(t *testing.T) {
	paddingTestInstallPoisonAllocator(t)
	method := paddingTestNewMethod(t)
	destination53 := M.ParseSocksaddr("example.com:53")
	destination443 := M.ParseSocksaddr("example.com:443")
	writer := &paddingTestWriter{}
	conn := &clientPacketConn{method: method, session: method.newUDPSession(), writer: writer}

	firstPayload := []byte("first-padded-payload")
	secondPayload := []byte("shorter")
	data := make([]byte, paddingTestUDPHeadroom+len(firstPayload)+shadowio.Overhead)
	for i := range data {
		data[i] = paddingTestPoison
	}
	buffer := buf.With(data)
	buffer.Resize(paddingTestUDPHeadroom, len(firstPayload))
	copy(buffer.Bytes(), firstPayload)

	decoded := paddingTestWritePacket(t, method, conn, writer, destination53, buffer)
	paddingTestAssertBase(t, "first padded use", decoded, firstPayload)
	if decoded.paddingLen <= 0 {
		t.Fatalf("first padded use: padding length = %d, want positive", decoded.paddingLen)
	}
	paddingTestAssertZero(t, "first padded use", decoded.padding)

	for i := 0; i < paddingTestUDPHeadroom; i++ {
		data[i] = paddingTestPoison
	}
	buffer.Resize(paddingTestUDPHeadroom, len(secondPayload))
	copy(buffer.Bytes(), secondPayload)
	decoded = paddingTestWritePacket(t, method, conn, writer, destination53, buffer)
	paddingTestAssertBase(t, "shortened reused buffer", decoded, secondPayload)
	if decoded.paddingLen <= 0 || decoded.paddingLen > MaxPaddingLength-len(secondPayload) {
		t.Fatalf("shortened reused buffer: padding length = %d, want positive", decoded.paddingLen)
	}
	paddingTestAssertZero(t, "shortened reused buffer", decoded.padding)

	for i := 0; i < paddingTestUDPHeadroom; i++ {
		data[i] = paddingTestPoison
	}
	buffer.Resize(paddingTestUDPHeadroom, 0)
	decoded = paddingTestWritePacket(t, method, conn, writer, destination53, buffer)
	paddingTestAssertBase(t, "zero-length payload on reused buffer", decoded, nil)
	if decoded.paddingLen <= 0 {
		t.Fatalf("zero-length payload on reused buffer: padding length = %d, want positive", decoded.paddingLen)
	}
	paddingTestAssertZero(t, "zero-length payload on reused buffer", decoded.padding)

	for i := 0; i < paddingTestUDPHeadroom; i++ {
		data[i] = paddingTestPoison
	}
	tight := buf.With(data[:paddingTestUDPHeadroom+shadowio.Overhead])
	tight.Resize(paddingTestUDPHeadroom, 0)
	decoded = paddingTestWritePacket(t, method, conn, writer, destination443, tight)
	paddingTestAssertBase(t, "shortened zero-length view at capacity", decoded, nil)
	if decoded.paddingLen != 0 {
		t.Fatalf("shortened zero-length view at capacity: padding length = %d, want 0", decoded.paddingLen)
	}
}
