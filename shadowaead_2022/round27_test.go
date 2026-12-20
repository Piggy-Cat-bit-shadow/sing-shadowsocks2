package shadowaead_2022

import (
	"bytes"
	"context"
	"crypto/aes"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	C "github.com/sagernet/sing-shadowsocks2/cipher"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

func round27TestMethod(t *testing.T) *Method {
	t.Helper()
	key := bytes.Repeat([]byte{0x42}, 16)
	created, err := NewMethod(context.Background(), "2022-blake3-aes-128-gcm", C.MethodOptions{KeyList: [][]byte{key}})
	if err != nil {
		t.Fatal(err)
	}
	return created.(*Method)
}

func round27ServerPacket(t *testing.T, m *Method, session *udpSession, serverSession, packetID, epoch uint64) *buf.Buffer {
	t.Helper()
	headerPlain := make([]byte, aes.BlockSize)
	binary.BigEndian.PutUint64(headerPlain[0:8], serverSession)
	binary.BigEndian.PutUint64(headerPlain[8:16], packetID)
	key := SessionKey(m.pskList[len(m.pskList)-1], headerPlain[0:8], m.keySaltLength)
	aead, err := m.constructor(key)
	if err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	body.WriteByte(HeaderTypeServer)
	_ = binary.Write(&body, binary.BigEndian, epoch)
	_ = binary.Write(&body, binary.BigEndian, session.sessionId)
	_ = binary.Write(&body, binary.BigEndian, uint16(0))
	if err = M.SocksaddrSerializer.WriteAddrPort(&body, M.ParseSocksaddr("example.com:53")); err != nil {
		t.Fatal(err)
	}
	ciphertext := aead.Seal(nil, headerPlain[4:16], body.Bytes(), nil)
	encryptedHeader := make([]byte, aes.BlockSize)
	m.udpBlockDecryptCipher.Encrypt(encryptedHeader, headerPlain)
	packet := append(encryptedHeader, ciphertext...)
	buffer := buf.NewSize(len(packet))
	if _, err = buffer.Write(packet); err != nil {
		t.Fatal(err)
	}
	return buffer
}

func TestRound27UDPRejectsImmediateSecondServerSession(t *testing.T) {
	m := round27TestMethod(t)
	fakeNow := time.Unix(1700000000, 0)
	m.timeFunc = func() time.Time { return fakeNow }
	session := m.newUDPSession()
	conn := &clientPacketConn{method: m, session: session}
	packet := round27ServerPacket(t, m, session, 0x1111111111111111, 1, uint64(fakeNow.Unix()))
	if _, err := conn.readPacket(packet); err != nil {
		t.Fatalf("first server session: %v", err)
	}
	packet.Release()
	packet = round27ServerPacket(t, m, session, 0x2222222222222222, 1, uint64(fakeNow.Unix()))
	_, err := conn.readPacket(packet)
	packet.Release()
	if !errors.Is(err, ErrTooManyServerSessions) {
		t.Fatalf("immediate second server session error = %v, want ErrTooManyServerSessions", err)
	}
}

func TestRound27UDPRejectsReplayAndBadTimestamp(t *testing.T) {
	m := round27TestMethod(t)
	fakeNow := time.Unix(1700000000, 0)
	m.timeFunc = func() time.Time { return fakeNow }
	session := m.newUDPSession()
	conn := &clientPacketConn{method: m, session: session}
	epoch := uint64(fakeNow.Unix())
	packet := round27ServerPacket(t, m, session, 0x3333333333333333, 1, epoch)
	if _, err := conn.readPacket(packet); err != nil {
		t.Fatalf("first valid packet: %v", err)
	}
	packet.Release()
	replay := round27ServerPacket(t, m, session, 0x3333333333333333, 1, epoch)
	if _, err := conn.readPacket(replay); !errors.Is(err, ErrPacketIdNotUnique) {
		t.Fatalf("duplicate packet error = %v, want ErrPacketIdNotUnique", err)
	}
	replay.Release()

	freshSession := m.newUDPSession()
	freshConn := &clientPacketConn{method: m, session: freshSession}
	old := round27ServerPacket(t, m, freshSession, 0x4444444444444444, 1, epoch-31)
	if _, err := freshConn.readPacket(old); !errors.Is(err, ErrBadTimestamp) {
		t.Fatalf("stale timestamp error = %v, want ErrBadTimestamp", err)
	}
	old.Release()
}

func TestRound27UDPRejectsShortMalformedPacket(t *testing.T) {
	m := round27TestMethod(t)
	conn := &clientPacketConn{method: m, session: m.newUDPSession()}
	buffer := buf.NewSize(10)
	defer buffer.Release()
	if _, err := conn.readPacket(buffer); !errors.Is(err, C.ErrPacketTooShort) {
		t.Fatalf("short packet error = %v, want ErrPacketTooShort", err)
	}
}
