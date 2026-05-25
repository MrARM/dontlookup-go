package main

import (
	"encoding/binary"
	"testing"
)

func makeIPv4Packet(t *testing.T) []byte {
	t.Helper()
	header := make([]byte, 20)
	header[0] = 0x45
	header[1] = 0
	binary.BigEndian.PutUint16(header[2:4], 40)
	binary.BigEndian.PutUint16(header[4:6], 0x1234)
	binary.BigEndian.PutUint16(header[6:8], 0)
	header[8] = 64
	header[9] = 17
	copy(header[12:16], []byte{192, 168, 0, 1})
	copy(header[16:20], []byte{192, 168, 0, 2})
	binary.BigEndian.PutUint16(header[10:12], ipv4Checksum(header))
	payload := make([]byte, 20)
	for i := range payload {
		payload[i] = 'A'
	}
	return append(header, payload...)
}

func TestValidIPv4Packet(t *testing.T) {
	packet := makeIPv4Packet(t)
	n, ok := validIPv4Packet(packet)
	if !ok {
		t.Fatalf("expected valid IPv4 packet")
	}
	if n != len(packet) {
		t.Fatalf("packet length = %d, want %d", n, len(packet))
	}
	packet[10] ^= 0xff
	if _, ok := validIPv4Packet(packet); ok {
		t.Fatalf("expected corrupted checksum to be rejected")
	}
}

func TestParseBBFrameAt(t *testing.T) {
	payload := []byte{0x45, 0, 0, 20, 0, 0, 0, 0}
	header := make([]byte, bbHeaderLen)
	header[0] = 0xb8
	header[1] = 0x00
	binary.BigEndian.PutUint16(header[2:4], 188*8)
	binary.BigEndian.PutUint16(header[4:6], uint16(len(payload)*8))
	header[6] = 0x47
	binary.BigEndian.PutUint16(header[7:9], 0)
	header[9] = crc8DVBS2(header[:9])
	frameData := append(header, payload...)
	frame, ok := parseBBFrameAt(append([]byte{0xff, 0xee}, frameData...), 2)
	if !ok {
		t.Fatalf("expected valid BBFrame")
	}
	if frame.uplBytes != 188 {
		t.Fatalf("uplBytes = %d, want 188", frame.uplBytes)
	}
	if string(frame.payload) != string(payload) {
		t.Fatalf("payload mismatch")
	}
}

func TestParseGSEWholePDU(t *testing.T) {
	payload := []byte{0x08, 0x00, 0xde, 0xad, 0xbe, 0xef}
	header := []byte{0xe0, byte(len(payload))}
	packet, ok := parseGSEPacket(append(header, payload...), false, false, false)
	if !ok {
		t.Fatalf("expected valid whole GSE packet")
	}
	if packet.se != 3 || packet.protocolType != 0x0800 {
		t.Fatalf("unexpected packet metadata: se=%d protocol=%#x", packet.se, packet.protocolType)
	}
	if string(packet.data) != string(payload[2:]) {
		t.Fatalf("payload mismatch")
	}
}

func TestParseArgsAllowsPythonStyleOrdering(t *testing.T) {
	capture, parsers, err := parseArgs([]string{
		"capture.ts",
		"-p", "dvbs2-ip",
		"--parser=dvbs2-mpegts",
		"-vvv",
		"--no-progress",
	})
	if err != nil {
		t.Fatalf("parseArgs failed: %v", err)
	}
	if capture != "capture.ts" {
		t.Fatalf("capture = %q, want capture.ts", capture)
	}
	if len(parsers) != 2 || parsers[0] != "dvbs2-ip" || parsers[1] != "dvbs2-mpegts" {
		t.Fatalf("parsers = %#v", parsers)
	}
}

func TestNewtecCRCClampsOversizedSyncDistance(t *testing.T) {
	parser := newNewtecCRC("test.ts.dvbs2")
	parser.process(make([]byte, 256), 188, 4096)
	if len(parser.prevTrailer) != 0 {
		t.Fatalf("prevTrailer length = %d, want 0", len(parser.prevTrailer))
	}
}

func TestMPEGTSAcceptsKaitaiCompatibleAFCZero(t *testing.T) {
	packet := make([]byte, mpegFrameSize)
	packet[0] = 0x47
	if !validMPEGTS(packet) {
		t.Fatalf("expected sync-only MPEG-TS validation to match Python Kaitai parser")
	}
}
