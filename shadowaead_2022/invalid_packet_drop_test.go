package shadowaead_2022

import (
	"errors"
	"io"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type invalidDrop2022Reader struct {
	packets [][]byte
	reads   int
}

func (r *invalidDrop2022Reader) Read(p []byte) (int, error) {
	if r.reads >= len(r.packets) {
		return 0, io.EOF
	}
	n := copy(p, r.packets[r.reads])
	r.reads++
	return n, nil
}

func (r *invalidDrop2022Reader) ReadBuffer(buffer *buf.Buffer) error {
	if r.reads >= len(r.packets) {
		return io.EOF
	}
	_, err := buffer.Write(r.packets[r.reads])
	r.reads++
	return err
}

type invalidDrop2022Waiter struct {
	packets [][]byte
	reads   int
}

func (w *invalidDrop2022Waiter) InitializeReadWaiter(N.ReadWaitOptions) bool { return false }

func (w *invalidDrop2022Waiter) WaitReadBuffer() (*buf.Buffer, error) {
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

func invalidDrop2022Packet(t *testing.T, method *Method, session *udpSession, serverSession, packetID, epoch uint64) []byte {
	t.Helper()
	packet := round27ServerPacket(t, method, session, serverSession, packetID, epoch)
	data := append([]byte(nil), packet.Bytes()...)
	packet.Release()
	return data
}

func invalidDrop2022Expected(t *testing.T, destination M.Socksaddr) {
	t.Helper()
	if destination.String() != "example.com:53" {
		t.Fatalf("destination = %v, want example.com:53", destination)
	}
}

func TestUDPInvalidPacketDropRecovery2022(t *testing.T) {
	method := round27TestMethod(t)
	fakeNow := time.Unix(1700000000, 0)
	method.timeFunc = func() time.Time { return fakeNow }
	session := method.newUDPSession()
	const (
		serverSession = uint64(0x1111111111111111)
		epoch         = uint64(1700000000)
	)
	valid1 := invalidDrop2022Packet(t, method, session, serverSession, 1, epoch)
	valid2 := invalidDrop2022Packet(t, method, session, serverSession, 2, epoch)
	reader := &invalidDrop2022Reader{packets: [][]byte{{0x01}, valid1, valid1, valid2}}
	packetConn := &clientPacketConn{method: method, session: session, reader: reader}

	buffer1 := buf.NewSize(1024)
	destination1, err := packetConn.ReadPacket(buffer1)
	if err != nil {
		t.Fatalf("ReadPacket after malformed packet: %v", err)
	}
	invalidDrop2022Expected(t, destination1)
	buffer1.Release()

	// The duplicate valid1 packet must still be retried as an invalid packet. The
	// next distinct packet in the same server session must be read successfully.
	buffer2 := buf.NewSize(1024)
	destination2, err := packetConn.ReadPacket(buffer2)
	if err != nil {
		t.Fatalf("ReadPacket after malformed, valid and duplicate packets: %v", err)
	}
	invalidDrop2022Expected(t, destination2)
	buffer2.Release()
	if reader.reads != 4 {
		t.Fatalf("reads = %d, want malformed + valid + duplicate + valid", reader.reads)
	}
}

func TestUDPWaitInvalidPacketDropRecovery2022(t *testing.T) {
	method := round27TestMethod(t)
	fakeNow := time.Unix(1700000000, 0)
	method.timeFunc = func() time.Time { return fakeNow }
	session := method.newUDPSession()
	const (
		serverSession = uint64(0x2222222222222222)
		epoch         = uint64(1700000000)
	)
	valid1 := invalidDrop2022Packet(t, method, session, serverSession, 1, epoch)
	valid2 := invalidDrop2022Packet(t, method, session, serverSession, 2, epoch)
	waiter := &invalidDrop2022Waiter{packets: [][]byte{{0x01}, valid1, valid1, valid2}}
	packetWaiter := &clientPacketReadWaiter{
		clientPacketConn: &clientPacketConn{method: method, session: session},
		readWaiter:       waiter,
	}
	buffer1, destination1, err := packetWaiter.WaitReadPacket()
	if err != nil {
		t.Fatalf("WaitReadPacket after malformed packet: %v", err)
	}
	invalidDrop2022Expected(t, destination1)
	buffer1.Release()
	buffer2, destination2, err := packetWaiter.WaitReadPacket()
	if err != nil {
		t.Fatalf("WaitReadPacket after malformed, valid and duplicate packets: %v", err)
	}
	invalidDrop2022Expected(t, destination2)
	buffer2.Release()
	if waiter.reads != 4 {
		t.Fatalf("reads = %d, want malformed + valid + duplicate + valid", waiter.reads)
	}
}

func TestUDPTerminalServerSessionErrorNotRetried2022(t *testing.T) {
	method := round27TestMethod(t)
	fakeNow := time.Unix(1700000000, 0)
	method.timeFunc = func() time.Time { return fakeNow }
	session := method.newUDPSession()
	const (
		firstServerSession  = uint64(0x3333333333333333)
		secondServerSession = uint64(0x4444444444444444)
		epoch               = uint64(1700000000)
	)
	first := invalidDrop2022Packet(t, method, session, firstServerSession, 1, epoch)
	second := invalidDrop2022Packet(t, method, session, secondServerSession, 1, epoch)
	trailing := invalidDrop2022Packet(t, method, session, firstServerSession, 2, epoch)
	reader := &invalidDrop2022Reader{packets: [][]byte{{0x01}, first, second, trailing}}
	packetConn := &clientPacketConn{method: method, session: session, reader: reader}
	buffer1 := buf.NewSize(1024)
	if _, err := packetConn.ReadPacket(buffer1); err != nil {
		t.Fatalf("first server session packet: %v", err)
	}
	buffer1.Release()
	buffer2 := buf.NewSize(1024)
	if _, err := packetConn.ReadPacket(buffer2); !errors.Is(err, ErrTooManyServerSessions) {
		t.Fatalf("second server session error = %v, want ErrTooManyServerSessions", err)
	}
	buffer2.Release()
	if reader.reads != 3 {
		t.Fatalf("reads = %d, want malformed + first session + terminal second session", reader.reads)
	}
}

func TestUDPWaitTerminalServerSessionErrorNotRetried2022(t *testing.T) {
	method := round27TestMethod(t)
	fakeNow := time.Unix(1700000000, 0)
	method.timeFunc = func() time.Time { return fakeNow }
	session := method.newUDPSession()
	const (
		firstServerSession  = uint64(0x5555555555555555)
		secondServerSession = uint64(0x6666666666666666)
		epoch               = uint64(1700000000)
	)
	first := invalidDrop2022Packet(t, method, session, firstServerSession, 1, epoch)
	second := invalidDrop2022Packet(t, method, session, secondServerSession, 1, epoch)
	trailing := invalidDrop2022Packet(t, method, session, firstServerSession, 2, epoch)
	waiter := &invalidDrop2022Waiter{packets: [][]byte{{0x01}, first, second, trailing}}
	packetWaiter := &clientPacketReadWaiter{
		clientPacketConn: &clientPacketConn{method: method, session: session},
		readWaiter:       waiter,
	}
	buffer1, _, err := packetWaiter.WaitReadPacket()
	if err != nil {
		t.Fatalf("first server session packet: %v", err)
	}
	buffer1.Release()
	if _, _, err = packetWaiter.WaitReadPacket(); !errors.Is(err, ErrTooManyServerSessions) {
		t.Fatalf("second server session error = %v, want ErrTooManyServerSessions", err)
	}
	if waiter.reads != 3 {
		t.Fatalf("reads = %d, want malformed + first session + terminal second session", waiter.reads)
	}
}
