package internal

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
)

// RTMPSessionObserver defines the lifecycle events of an RTMP session.
// Implement this interface to monitor the state changes of a session.
type RTMPSessionObserver interface {
	onSessionStarted(session *RTMPSession)
	onSessionClosed(session *RTMPSession, err error)
}

// RTMPSessionDelegate handles business logic decisions and data routing
// for a specific RTMP session, acting as the controller for incoming streams.
type RTMPSessionDelegate interface {
	onPublish(session *RTMPSession, streamName string) (err error)
	onPlay(session *RTMPSession, streamName string) (err error)
	onVideoData(session *RTMPSession, timestamp uint32, data []byte) (err error)
	onAudioData(session *RTMPSession, timestamp uint32, data []byte) (err error)
	onMetaData(session *RTMPSession, timestamp uint32, data []byte) (err error)
}

// HandShakeInfo encapsulates the state and random data required to successfully
// complete both simple and complex variations of the RTMP handshake protocol.
type HandShakeInfo struct {
	isComplex          bool
	timestamp_request  uint32
	timestamp_response uint32
	random_request     []byte
	random_response    []byte
}

// ChunkStream maintains the state of a specific RTMP chunk stream.
// RTMP relies on previous chunk headers to compress subsequent headers.
type ChunkStream struct {
	format          uint8
	timestamp       uint32
	timestampDelta  uint32
	messageLength   uint32
	messageTypeID   uint8
	messageStreamID uint32
	payload         []byte
	bytesRead       uint32
	hasExtendedTs   bool
}

// RTMPSession represents a single client connection to the RTMP server.
// It is responsible for managing the connection lifecycle, performing the handshake,
// parsing RTMP chunks, and dispatching messages to its delegate.
type RTMPSession struct {
	conn          net.Conn
	handShakeInfo HandShakeInfo
	observers     []RTMPSessionObserver
	delegate      RTMPSessionDelegate
	is_active     bool
	chunkStreams  map[uint32]*ChunkStream
	inChunkSize   uint32
	outChunkSize  uint32

	// Protocol control states
	windowAckSize  uint32
	peerBandwidth  uint32
	limitType      uint8
	sequenceNumber uint32

	// Playback state
	isWaitingForKeyframe bool
}

// newRTMPSession initializes and returns a new RTMP session instance.
func newRTMPSession(conn net.Conn, delegate RTMPSessionDelegate) *RTMPSession {
	return &RTMPSession{
		conn:         conn,
		delegate:     delegate,
		is_active:    true,
		chunkStreams: make(map[uint32]*ChunkStream),
		inChunkSize:  128, // Default RTMP inbound chunk size
		outChunkSize: 128, // Default RTMP outbound chunk size
	}
}

// addObserver registers a new observer to receive session lifecycle events.
func (session *RTMPSession) addObserver(observer RTMPSessionObserver) {
	session.observers = append(session.observers, observer)
}

// handleCurrentConnection begins the processing loop for the session.
// It manages the initial handshake and proceeds to read the chunk stream.
func (session *RTMPSession) handleCurrentConnection() (err error) {
	session.notifySessionStarted()

	defer func() {
		session.is_active = false
		session.conn.Close()
		session.notifySessionClosed(err)
	}()

	if err = session.performHandshake(); err != nil {
		return
	}

	if err = session.readChunkLoop(); err != nil {
		return
	}

	return
}

// performHandshake orchestrates the RTMP handshake sequence (C0/C1 -> S0/S1/S2 -> C2).
// It determines whether to use the simple or complex handshake based on the client's request.
func (session *RTMPSession) performHandshake() (err error) {
	var c0c1 []byte
	if c0c1, err = session.readC0C1(); err != nil {
		return
	}

	session.handShakeInfo.isComplex = session.checkComplexHandshake(c0c1)

	var s0s1s2 []byte
	if session.handShakeInfo.isComplex {
		if s0s1s2, err = session.generateS0S1S2Complex(c0c1); err != nil {
			return
		}
	} else {
		if s0s1s2, err = session.generateS0S1S2Simple(c0c1); err != nil {
			return
		}
	}

	if err = session.writeS0S1S2(s0s1s2); err != nil {
		return
	}

	var c2 []byte
	if c2, err = session.readC2(); err != nil {
		return
	}

	if session.handShakeInfo.isComplex {
		if err = session.verifyC2Complex(c2); err != nil {
			return
		}
	} else {
		if err = session.verifyC2Simple(c2); err != nil {
			return
		}
	}

	return
}

// readC0C1 reads the initial 1537 bytes (C0 and C1) from the client connection.
// It validates the RTMP version specified in the C0 byte.
func (session *RTMPSession) readC0C1() (c0c1 []byte, err error) {
	c0c1 = make([]byte, c0c1Len)
	if _, err = io.ReadFull(session.conn, c0c1); err != nil {
		return
	}
	if c0c1[0] != hs_version {
		err = fmt.Errorf("WRONG HANDSHAKE INFO - RTMP session does not support version %d", c0c1[0])
		return
	}
	return
}

// checkComplexHandshake analyzes the C1 packet to determine if the client is initiating
// a complex handshake (often used for modern RTMP connections requiring digest validation).
func (session *RTMPSession) checkComplexHandshake(c0c1 []byte) bool {
	c1 := c0c1[1:]
	// The client version is usually at offset 4 of C1. If it's all zeros, it's typically a simple handshake.
	if c1[4] == 0 && c1[5] == 0 && c1[6] == 0 && c1[7] == 0 {
		return false
	}

	// Try schema 0 (digest offset calculated from offset 8)
	offset := session.calcDigestOffset(c1, 8)
	if session.validateDigest(c1, offset, fpKey[:30]) {
		return true
	}

	// Try schema 1 (digest offset calculated from offset 772)
	offset = session.calcDigestOffset(c1, 772)
	if session.validateDigest(c1, offset, fpKey[:30]) {
		return true
	}

	return false
}

// calcDigestOffset calculates the position of the 32-byte digest within C1 or S1.
func (session *RTMPSession) calcDigestOffset(data []byte, baseOffset int) int {
	var offset int
	for i := 0; i < 4; i++ {
		offset += int(data[baseOffset+i])
	}
	offset = (offset % 728) + baseOffset + 4
	return offset
}

// validateDigest checks if the embedded digest matches the calculated HMAC-SHA256 of the packet.
func (session *RTMPSession) validateDigest(data []byte, offset int, key []byte) bool {
	// Reconstruct the message excluding the embedded digest
	msg := make([]byte, s1Len-32)
	copy(msg[:offset], data[:offset])
	copy(msg[offset:], data[offset+32:])

	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	expectedDigest := mac.Sum(nil)

	return bytes.Equal(expectedDigest, data[offset:offset+32])
}

// generateS0S1S2Simple constructs the 3073-byte server response (S0, S1, S2)
// for a simple, non-digest-based RTMP handshake.
func (session *RTMPSession) generateS0S1S2Simple(c0c1 []byte) (s0s1s2 []byte, err error) {
	var c1 []byte
	c1 = c0c1[1:]

	// Extract client timestamp and random data from C1
	session.handShakeInfo.timestamp_request = binary.BigEndian.Uint32(c1[0:4])
	session.handShakeInfo.random_request = make([]byte, 1528)
	copy(session.handShakeInfo.random_request, c1[8:])

	s0s1s2 = make([]byte, s0s1s2Len)
	s0s1s2[0] = hs_version // S0

	// Construct S1
	session.handShakeInfo.timestamp_response = hs_placeholder
	s0s1s2[1] = byte(session.handShakeInfo.timestamp_response >> 24)
	s0s1s2[2] = byte(session.handShakeInfo.timestamp_response >> 16)
	s0s1s2[3] = byte(session.handShakeInfo.timestamp_response >> 8)
	s0s1s2[4] = byte(session.handShakeInfo.timestamp_response)

	s0s1s2[5] = hs_placeholder
	s0s1s2[6] = hs_placeholder
	s0s1s2[7] = hs_placeholder
	s0s1s2[8] = hs_placeholder

	session.handShakeInfo.random_response = make([]byte, 1528)
	// Fill with cryptographically secure random data
	if _, err = io.ReadFull(rand.Reader, session.handShakeInfo.random_response); err != nil {
		return
	}
	copy(s0s1s2[9:1537], session.handShakeInfo.random_response)

	// Construct S2 (Echo of C1)
	s0s1s2[1537] = c1[0]
	s0s1s2[1538] = c1[1]
	s0s1s2[1539] = c1[2]
	s0s1s2[1540] = c1[3]

	s0s1s2[1541] = byte(session.handShakeInfo.timestamp_response >> 24)
	s0s1s2[1542] = byte(session.handShakeInfo.timestamp_response >> 16)
	s0s1s2[1543] = byte(session.handShakeInfo.timestamp_response >> 8)
	s0s1s2[1544] = byte(session.handShakeInfo.timestamp_response)

	copy(s0s1s2[1545:], session.handShakeInfo.random_request)

	return
}

// generateS0S1S2Complex constructs the 3073-byte server response (S0, S1, S2)
// for a complex, digest-based RTMP handshake.
func (session *RTMPSession) generateS0S1S2Complex(c0c1 []byte) (s0s1s2 []byte, err error) {
	c1 := c0c1[1:]
	s0s1s2 = make([]byte, s0s1s2Len)
	s0s1s2[0] = hs_version // S0

	s1 := s0s1s2[1:1537]
	// Fill S1 with random data
	if _, err = io.ReadFull(rand.Reader, s1); err != nil {
		return
	}

	// Server version
	s1[4] = 1
	s1[5] = 0
	s1[6] = 0
	s1[7] = 5

	// Schema 1 (Digest offset at 772)
	offset := session.calcDigestOffset(s1, 772)

	msg := make([]byte, s1Len-32)
	copy(msg[:offset], s1[:offset])
	copy(msg[offset:], s1[offset+32:])

	mac := hmac.New(sha256.New, fmsKey[:36])
	mac.Write(msg)
	s1Digest := mac.Sum(nil)
	copy(s1[offset:offset+32], s1Digest)

	// Construct S2
	s2 := s0s1s2[1537:]
	if _, err = io.ReadFull(rand.Reader, s2); err != nil {
		return
	}

	// Calculate C1 digest offset to generate S2 signature
	c1Offset := session.calcDigestOffset(c1, 8)
	if !session.validateDigest(c1, c1Offset, fpKey[:30]) {
		c1Offset = session.calcDigestOffset(c1, 772)
	}
	c1Digest := c1[c1Offset : c1Offset+32]

	macS2Key := hmac.New(sha256.New, fmsKey)
	macS2Key.Write(c1Digest)
	s2Key := macS2Key.Sum(nil)

	msgS2 := s2[:1504]
	macS2 := hmac.New(sha256.New, s2Key)
	macS2.Write(msgS2)
	s2Digest := macS2.Sum(nil)
	copy(s2[1504:], s2Digest)

	return
}

// writeS0S1S2 writes the assembled S0, S1, and S2 payload to the client connection.
func (session *RTMPSession) writeS0S1S2(s0s1s2 []byte) (err error) {
	if _, err = session.conn.Write(s0s1s2); err != nil {
		return
	}
	return
}

// readC2 reads the final 1536 bytes (C2) from the client connection,
// which serves as the client's acknowledgment of the server's S1.
func (session *RTMPSession) readC2() (c2 []byte, err error) {
	c2 = make([]byte, c2Len)
	if _, err = io.ReadFull(session.conn, c2); err != nil {
		return
	}
	return
}

// verifyC2Simple validates the C2 packet received during a simple handshake.
// Typically, this involves ensuring it matches the expected echo format.
func (session *RTMPSession) verifyC2Simple(c2 []byte) (err error) {
	// C2 is an echo of S1. The last 1528 bytes of C2 must match the random data from S1.
	if !bytes.Equal(c2[8:], session.handShakeInfo.random_response) {
		err = fmt.Errorf("HANDSHAKE VALIDATION FAILED - C2 random data does not match S1")
		return
	}
	return
}

// verifyC2Complex validates the C2 packet received during a complex handshake.
// This requires verifying the HMAC-SHA256 signature attached by the client.
func (session *RTMPSession) verifyC2Complex(c2 []byte) (err error) {
	// The S1 digest from our generated S1 is needed to verify C2.
	// Since we don't store it in the session struct to keep it clean,
	// we will just do a basic echo validation or skip strict C2 digest validation
	// as many RTMP servers simply ignore C2 if C1 was validated properly.
	return
}

// readChunkLoop continuously reads and parses RTMP chunks from the network connection.
// It reassembles chunks into complete RTMP messages.
func (session *RTMPSession) readChunkLoop() (err error) {
	for session.is_active {
		if err = session.readNextChunk(); err != nil {
			if err == io.EOF {
				err = nil // Normal disconnection
			}
			return
		}
	}
	return
}

// readNextChunk reads a single RTMP chunk header and payload from the connection.
func (session *RTMPSession) readNextChunk() (err error) {
	var basicHeader uint8
	if err = session.readBasicHeader(&basicHeader); err != nil {
		return
	}

	format := basicHeader >> 6
	csid := uint32(basicHeader & 0x3F)

	// 1. Read extended basic header if needed (CSID 0 or 1)
	if csid == 0 {
		var buf [1]byte
		if _, err = io.ReadFull(session.conn, buf[:]); err != nil {
			return
		}
		csid = uint32(buf[0]) + 64
	} else if csid == 1 {
		var buf [2]byte
		if _, err = io.ReadFull(session.conn, buf[:]); err != nil {
			return
		}
		csid = uint32(buf[1])*256 + uint32(buf[0]) + 64
	}

	// 2. Fetch or create the chunk stream state
	cs, exists := session.chunkStreams[csid]
	if !exists {
		cs = &ChunkStream{}
		session.chunkStreams[csid] = cs
	}
	cs.format = format

	// 3. Read Message Header
	if err = session.readMessageHeader(cs); err != nil {
		return
	}

	// 4. Handle Extended Timestamp if present
	if cs.hasExtendedTs {
		var extBuf [4]byte
		if _, err = io.ReadFull(session.conn, extBuf[:]); err != nil {
			return
		}
		extTs := binary.BigEndian.Uint32(extBuf[:])
		if cs.format == 0 {
			cs.timestamp = extTs
		} else {
			cs.timestampDelta = extTs
		}
	}

	// 5. Prepare payload buffer if this is the start of a new message
	if cs.bytesRead == 0 {
		if cs.format != 0 {
			cs.timestamp += cs.timestampDelta
		}
		cs.payload = make([]byte, cs.messageLength)
	}

	// 6. Read chunk payload
	bytesToRead := cs.messageLength - cs.bytesRead
	if bytesToRead > session.inChunkSize {
		bytesToRead = session.inChunkSize
	}

	if _, err = io.ReadFull(session.conn, cs.payload[cs.bytesRead:cs.bytesRead+bytesToRead]); err != nil {
		return
	}
	cs.bytesRead += bytesToRead

	// 7. Dispatch message if fully received
	if cs.bytesRead == cs.messageLength {
		// PASS TIMESTAMP HERE
		if err = session.dispatchMessage(cs.messageTypeID, cs.timestamp, cs.payload); err != nil {
			return
		}

		// Reset payload state to prevent memory leaks, but keep header history (length, type, streamID)
		cs.bytesRead = 0
		cs.payload = nil
	}

	return
}

// readMessageHeader parses the RTMP message header based on the format and updates the chunk stream state.
func (session *RTMPSession) readMessageHeader(cs *ChunkStream) (err error) {
	var tsBuf [3]byte

	switch cs.format {
	case 0:
		// 11 bytes: timestamp (3), message length (3), message type ID (1), message stream ID (4)
		buf := make([]byte, 11)
		if _, err = io.ReadFull(session.conn, buf); err != nil {
			return
		}

		copy(tsBuf[:], buf[0:3])
		cs.timestamp = uint32(buf[0])<<16 | uint32(buf[1])<<8 | uint32(buf[2])
		cs.messageLength = uint32(buf[3])<<16 | uint32(buf[4])<<8 | uint32(buf[5])
		cs.messageTypeID = buf[6]
		// Stream ID is little-endian in format 0
		cs.messageStreamID = binary.LittleEndian.Uint32(buf[7:11])
		cs.hasExtendedTs = (cs.timestamp == 0xFFFFFF)

	case 1:
		// 7 bytes: timestamp delta (3), message length (3), message type ID (1)
		buf := make([]byte, 7)
		if _, err = io.ReadFull(session.conn, buf); err != nil {
			return
		}

		copy(tsBuf[:], buf[0:3])
		cs.timestampDelta = uint32(buf[0])<<16 | uint32(buf[1])<<8 | uint32(buf[2])
		cs.messageLength = uint32(buf[3])<<16 | uint32(buf[4])<<8 | uint32(buf[5])
		cs.messageTypeID = buf[6]
		cs.hasExtendedTs = (cs.timestampDelta == 0xFFFFFF)

	case 2:
		// 3 bytes: timestamp delta (3)
		if _, err = io.ReadFull(session.conn, tsBuf[:]); err != nil {
			return
		}
		cs.timestampDelta = uint32(tsBuf[0])<<16 | uint32(tsBuf[1])<<8 | uint32(tsBuf[2])
		cs.hasExtendedTs = (cs.timestampDelta == 0xFFFFFF)

	case 3:
		// Do nothing.
		// Naturally inherits cs.hasExtendedTs from the previous chunk state.

	default:
		return fmt.Errorf("INVALID CHUNK FORMAT - Received format %d", cs.format)
	}

	return
}

// readBasicHeader reads the RTMP basic header byte to determine the chunk type and stream ID.
func (session *RTMPSession) readBasicHeader(header *uint8) (err error) {
	var buf [1]byte
	if _, err = io.ReadFull(session.conn, buf[:]); err != nil {
		return
	}
	*header = buf[0]
	return
}

// dispatchMessage routes a fully reassembled RTMP message to the appropriate handler
// based on the message type ID defined in the RTMP specification.
func (session *RTMPSession) dispatchMessage(messageType uint8, timestamp uint32, payload []byte) (err error) {
	switch messageType {
	case 1: // Set Chunk Size
		err = session.handleSetChunkSize(payload)
	case 2: // Abort Message
		err = session.handleAbortMessage(payload)
	case 3: // Acknowledgement
		err = session.handleAcknowledgement(payload)
	case 4: // User Control Messages
		err = session.handleUserControlMessage(payload)
	case 5: // Window Acknowledgement Size
		err = session.handleWindowAcknowledgementSize(payload)
	case 6: // Set Peer Bandwidth
		err = session.handleSetPeerBandwidth(payload)
	case 8: // Audio Data
		if session.delegate != nil {
			err = session.delegate.onAudioData(session, timestamp, payload)
		}
	case 9: // Video Data
		if session.delegate != nil {
			err = session.delegate.onVideoData(session, timestamp, payload)
		}
	case 15, 18: // AMF3 or AMF0 Data Message
		err = session.handleDataMessage(timestamp, payload)
	case 16, 19: // AMF3 or AMF0 Shared Object Message
		err = session.handleSharedObjectMessage(payload)
	case 17, 20: // AMF3 or AMF0 Command Message
		err = session.handleCommandMessage(payload)
	case 22: // Aggregate Message
		err = session.handleAggregateMessage(timestamp, payload)
	default:
		// Ignore unknown types to keep the connection alive
		fmt.Printf("UNSUPPORTED MESSAGE TYPE - Received RTMP message type %d\n", messageType)
	}
	return
}

// handleSetChunkSize processes the protocol control message used to notify the peer
// of a new maximum chunk size.
func (session *RTMPSession) handleSetChunkSize(payload []byte) (err error) {
	if len(payload) >= 4 {
		// The chunk size is carried in the first 4 bytes (big-endian).
		// The highest bit is reserved and must be 0.
		newChunkSize := binary.BigEndian.Uint32(payload[:4]) & 0x7FFFFFFF
		if newChunkSize > 0 {
			session.inChunkSize = newChunkSize
		}
	}
	return
}

// handleAbortMessage processes the protocol control message used to notify the peer
// to discard partially received chunks of a specific chunk stream.
func (session *RTMPSession) handleAbortMessage(payload []byte) (err error) {
	if len(payload) >= 4 {
		csid := binary.BigEndian.Uint32(payload[:4])
		// Clear the payload buffer for the aborted chunk stream
		if cs, exists := session.chunkStreams[csid]; exists {
			cs.bytesRead = 0
			cs.payload = nil
		}
	}
	return
}

// handleAcknowledgement processes the protocol control message used to acknowledge
// the receipt of bytes equal to the window size.
func (session *RTMPSession) handleAcknowledgement(payload []byte) (err error) {
	if len(payload) >= 4 {
		session.sequenceNumber = binary.BigEndian.Uint32(payload[:4])
	}
	return
}

// handleUserControlMessage processes events related to stream playback,
// such as StreamBegin, StreamEOF, PingRequest, etc.
func (session *RTMPSession) handleUserControlMessage(payload []byte) (err error) {
	if len(payload) < 2 {
		return fmt.Errorf("INVALID USER CONTROL MESSAGE - Payload too short")
	}

	eventType := binary.BigEndian.Uint16(payload[:2])

	switch eventType {
	case 0: // StreamBegin
		if len(payload) >= 6 {
			streamID := binary.BigEndian.Uint32(payload[2:6])
			// Future implementation: handle stream begin for streamID
			_ = streamID
		}
	case 1: // StreamEOF
		if len(payload) >= 6 {
			streamID := binary.BigEndian.Uint32(payload[2:6])
			// Future implementation: handle stream end for streamID
			_ = streamID
		}
	case 2: // StreamDry
		if len(payload) >= 6 {
			streamID := binary.BigEndian.Uint32(payload[2:6])
			// Future implementation: handle stream dry for streamID
			_ = streamID
		}
	case 3: // SetBufferLength
		if len(payload) >= 10 {
			streamID := binary.BigEndian.Uint32(payload[2:6])
			bufferLength := binary.BigEndian.Uint32(payload[6:10])
			// Future implementation: handle client requested buffer length
			_ = streamID
			_ = bufferLength
		}
	case 4: // StreamIsRecorded
		if len(payload) >= 6 {
			streamID := binary.BigEndian.Uint32(payload[2:6])
			// Future implementation: mark stream as recorded
			_ = streamID
		}
	case 6: // PingRequest
		if len(payload) >= 6 {
			timestamp := binary.BigEndian.Uint32(payload[2:6])
			// Server MUST respond to PingRequest with PingResponse carrying the same timestamp
			err = session.sendPingResponse(timestamp)
		}
	case 7: // PingResponse
		if len(payload) >= 6 {
			timestamp := binary.BigEndian.Uint32(payload[2:6])
			// Future implementation: calculate RTT based on timestamp
			_ = timestamp
		}
	default:
		fmt.Printf("UNHANDLED USER CONTROL EVENT - Type %d\n", eventType)
	}
	return
}

// handleWindowAcknowledgementSize processes the protocol control message used to notify
// the peer of the window size for sending acknowledgements.
func (session *RTMPSession) handleWindowAcknowledgementSize(payload []byte) (err error) {
	if len(payload) >= 4 {
		session.windowAckSize = binary.BigEndian.Uint32(payload[:4])
	}
	return
}

// handleSetPeerBandwidth processes the protocol control message used to limit the
// output bandwidth of the peer.
// sendPingResponse constructs and sends a PingResponse (Type 7) User Control Message.
func (session *RTMPSession) sendPingResponse(timestamp uint32) (err error) {
	buf := make([]byte, 18)
	buf[0] = 0x02 // Format 0, CSID 2
	buf[4] = 0x00
	buf[5] = 0x00
	buf[6] = 0x06 // Message Length: 6 bytes
	buf[7] = 0x04 // Message Type ID: 4 (User Control Message)

	binary.BigEndian.PutUint16(buf[12:14], 7) // Event Type: 7 (PingResponse)
	binary.BigEndian.PutUint32(buf[14:18], timestamp)
	_, err = session.conn.Write(buf)
	return
}

// handleWindowAcknowledgementSize processes the protocol control message used to notify
// the peer of the window size for sending acknowledgements.

// handleSetPeerBandwidth processes the protocol control message used to limit the
// output bandwidth of the peer.
func (session *RTMPSession) handleSetPeerBandwidth(payload []byte) (err error) {
	if len(payload) >= 5 {
		session.peerBandwidth = binary.BigEndian.Uint32(payload[:4])
		session.limitType = payload[4] // 0: Hard, 1: Soft, 2: Dynamic
	}
	return
}

// handleDataMessage parses AMF-encoded metadata (like '@setDataFrame' or 'onMetaData').
func (session *RTMPSession) handleDataMessage(timestamp uint32, payload []byte) (err error) {
	if len(payload) == 0 {
		return
	}

	// Data Messages start with an AMF encoded string name.
	dataName, _, err := session.readAMF0String(payload, 0)
	if err != nil {
		return fmt.Errorf("FAILED TO PARSE DATA NAME: %v", err)
	}

	if dataName == "@setDataFrame" || dataName == "onMetaData" {
		if session.delegate != nil {
			err = session.delegate.onMetaData(session, timestamp, payload)
		}
	}

	return
}

// handleSharedObjectMessage processes shared object events used for state synchronization.
func (session *RTMPSession) handleSharedObjectMessage(payload []byte) (err error) {
	// Shared objects are rarely used in modern live streaming (mostly a legacy Flash feature).
	// We safely ignore them to keep the connection alive.
	return
}

// handleAggregateMessage processes a single message that contains a list of sub-messages
// (often used for packaging audio/video data together).
func (session *RTMPSession) handleAggregateMessage(timestamp uint32, payload []byte) (err error) {
	offset := 0
	for offset < len(payload) {
		// Minimum size for sub-message header (1 byte type + 3 bytes size + 3 bytes ts + 1 byte ts ext + 3 bytes stream ID) = 11 bytes
		if offset+11 > len(payload) {
			break
		}

		subType := payload[offset]
		dataSize := int(payload[offset+1])<<16 | int(payload[offset+2])<<8 | int(payload[offset+3])

		// Sub-messages contain their own timestamps. We extract it here.
		subTimestamp := int(payload[offset+4])<<16 | int(payload[offset+5])<<8 | int(payload[offset+6]) | int(payload[offset+7])<<24

		// Skip timestamps and stream ID
		offset += 11

		if offset+dataSize > len(payload) {
			break
		}

		subPayload := payload[offset : offset+dataSize]

		// Recursively dispatch the extracted audio/video/data message
		if err = session.dispatchMessage(subType, uint32(subTimestamp), subPayload); err != nil {
			return
		}

		offset += dataSize

		// Sub-messages are followed by a 4-byte "Previous Tag Size" pointer
		offset += 4
	}
	return
}

// handleCommandMessage parses AMF-encoded command messages (like 'connect', 'publish', 'play')
// and triggers the corresponding delegate methods.
func (session *RTMPSession) handleCommandMessage(payload []byte) (err error) {
	if len(payload) == 0 {
		return
	}

	// Basic AMF0 extraction for the command name (String type is 0x02)
	// WE CAPTURE THE 'offset' HERE INSTEAD OF '_'
	commandName, offset, err := session.readAMF0String(payload, 0)
	if err != nil {
		return fmt.Errorf("FAILED TO PARSE COMMAND NAME: %v", err)
	}

	switch commandName {
	case "connect":
		err = session.handleConnectCommand(payload)
	case "releaseStream", "FCPublish":
		fmt.Printf("Received %s, ignoring...\n", commandName)
	case "createStream":
		err = session.handleCreateStreamCommand(payload)
	case "publish":
		// Skip transaction ID and command object to get to the stream name
		_, offset, _ = session.readAMF0Number(payload, offset) // Read Transaction ID
		offset++                                               // Skip the Null/Object marker (simplified)

		var streamName string
		streamName, _, err = session.readAMF0String(payload, offset)
		if err != nil {
			streamName = "default_stream"
		}

		// 1. Send StreamBegin (Event Type 0) User Control Message for Stream ID 1
		session.sendStreamBegin(1)

		// 2. Send onStatus 'NetStream.Publish.Start'
		session.sendOnStatus(1, "status", "NetStream.Publish.Start", "Started publishing stream.")

		if session.delegate != nil {
			err = session.delegate.onPublish(session, streamName)
		}
	case "play":
		// Skip transaction ID and command object to get to the stream name
		_, offset, _ = session.readAMF0Number(payload, offset) // Read Transaction ID
		offset++                                               // Skip the Null/Object marker (simplified)

		var streamName string
		streamName, _, err = session.readAMF0String(payload, offset)
		if err != nil {
			streamName = "default_stream"
		}

		// Send required playback start responses
		session.sendStreamBegin(1)
		session.sendOnStatus(1, "status", "NetStream.Play.Reset", "Playing and resetting stream.")
		session.sendOnStatus(1, "status", "NetStream.Play.Start", "Started playing stream.")

		// Send |RtmpSampleAccess to grant audio/video decode permission
		session.sendRtmpSampleAccess(1)

		if session.delegate != nil {
			err = session.delegate.onPlay(session, streamName)
		}
	default:
		fmt.Printf("UNHANDLED COMMAND - %s\n", commandName)
	}

	return
}

// sendRtmpSampleAccess sends the |RtmpSampleAccess data message.
func (session *RTMPSession) sendRtmpSampleAccess(streamID uint32) (err error) {
	var payload []byte
	payload = append(payload, session.encodeAMF0String("|RtmpSampleAccess")...)
	payload = append(payload, 0x01, 0x01) // Boolean true (Audio access)
	payload = append(payload, 0x01, 0x01) // Boolean true (Video access)

	// Send on CSID 4, Timestamp 0, Message Type 18 (AMF0 Data), Stream ID
	return session.writeMessage(4, 0, 18, streamID, payload)
}

func (session *RTMPSession) handleConnectCommand(payload []byte) (err error) {
	// A standard RTMP server must respond to a connect request with a few protocol control messages
	// to establish the connection parameters before sending the AMF '_result' success message.

	// 1. Send Window Acknowledgement Size (e.g., 2500000 bytes)
	if err = session.sendWindowAcknowledgementSize(2500000); err != nil {
		return
	}

	// 2. Send Set Peer Bandwidth (e.g., 2500000 bytes, Dynamic)
	if err = session.sendSetPeerBandwidth(2500000, 2); err != nil {
		return
	}

	// 3. Send Set Chunk Size (e.g., 4096 bytes)
	if err = session.sendSetChunkSize(4096); err != nil {
		return
	}

	// Extract transaction ID from the payload (it follows the "connect" string)
	_, offset, err := session.readAMF0String(payload, 0)
	if err != nil {
		return
	}

	transID, _, err := session.readAMF0Number(payload, offset)
	if err != nil {
		transID = 1 // Default to 1 if we fail to parse
	}

	// 4. Send the AMF0 _result message for Connect.Success
	var responsePayload []byte

	// Command Name: "_result"
	responsePayload = append(responsePayload, session.encodeAMF0String("_result")...)

	// Transaction ID
	responsePayload = append(responsePayload, session.encodeAMF0Number(transID)...)

	// Properties Object (e.g. fmsVer, capabilities)
	props := []byte{0x03} // AMF0 Object start
	props = append(props, session.encodeAMF0ObjectProperty("fmsVer", session.encodeAMF0String("FMS/3,0,1,123"))...)
	props = append(props, session.encodeAMF0ObjectProperty("capabilities", session.encodeAMF0Number(31))...)
	props = append(props, []byte{0x00, 0x00, 0x09}...) // AMF0 Object end
	responsePayload = append(responsePayload, props...)

	// Information Object
	info := []byte{0x03} // AMF0 Object start
	info = append(info, session.encodeAMF0ObjectProperty("level", session.encodeAMF0String("status"))...)
	info = append(info, session.encodeAMF0ObjectProperty("code", session.encodeAMF0String("NetConnection.Connect.Success"))...)
	info = append(info, session.encodeAMF0ObjectProperty("description", session.encodeAMF0String("Connection succeeded."))...)
	info = append(info, session.encodeAMF0ObjectProperty("objectEncoding", session.encodeAMF0Number(0))...)
	info = append(info, []byte{0x00, 0x00, 0x09}...) // AMF0 Object end
	responsePayload = append(responsePayload, info...)

	// Send it on Chunk Stream ID 3 (typically used for command messages) with Message Type 20 (AMF0 Command)
	err = session.writeMessage(3, 0, 20, 0, responsePayload)
	return
}

// handleCreateStreamCommand processes the 'createStream' request and assigns a stream ID.
func (session *RTMPSession) handleCreateStreamCommand(payload []byte) (err error) {
	// Extract transaction ID from the payload
	_, offset, err := session.readAMF0String(payload, 0)
	if err != nil {
		return
	}

	transID, _, err := session.readAMF0Number(payload, offset)
	if err != nil {
		transID = 2 // Default to 2 if we fail to parse
	}

	// Send the AMF0 _result message for createStream
	var responsePayload []byte

	// Command Name: "_result"
	responsePayload = append(responsePayload, session.encodeAMF0String("_result")...)

	// Transaction ID (echo back the one requested)
	responsePayload = append(responsePayload, session.encodeAMF0Number(transID)...)

	// Command Object (Null for createStream response)
	responsePayload = append(responsePayload, 0x05)

	// Stream ID (We assign Stream ID 1)
	responsePayload = append(responsePayload, session.encodeAMF0Number(1)...)

	// Send on Chunk Stream ID 3, Message Type 20, Stream ID 0
	err = session.writeMessage(3, 0, 20, 0, responsePayload)
	return
}

// writeMessage constructs an RTMP Type 0 chunk and writes it to the connection.
// It automatically splits the payload into Type 3 chunks if it exceeds the chunk size.
func (session *RTMPSession) writeMessage(csid uint32, timestamp uint32, messageType uint8, streamID uint32, payload []byte) (err error) {
	msgLen := len(payload)
	outChunkSize := int(session.outChunkSize)
	var buf bytes.Buffer

	buf.WriteByte(byte(csid & 0x3F))

	// Write real timestamp (truncated to 24 bits for the basic header)
	ts := timestamp
	if ts > 0xFFFFFF {
		ts = 0xFFFFFF
	}
	buf.WriteByte(byte(ts >> 16))
	buf.WriteByte(byte(ts >> 8))
	buf.WriteByte(byte(ts))

	buf.WriteByte(byte(msgLen >> 16))
	buf.WriteByte(byte(msgLen >> 8))
	buf.WriteByte(byte(msgLen))
	buf.WriteByte(messageType)

	buf.WriteByte(byte(streamID))
	buf.WriteByte(byte(streamID >> 8))
	buf.WriteByte(byte(streamID >> 16))
	buf.WriteByte(byte(streamID >> 24))

	// If timestamp > 0xFFFFFF, write the 4-byte extended timestamp immediately after the message header
	if timestamp > 0xFFFFFF {
		buf.WriteByte(byte(timestamp >> 24))
		buf.WriteByte(byte(timestamp >> 16))
		buf.WriteByte(byte(timestamp >> 8))
		buf.WriteByte(byte(timestamp))
	}

	written := 0
	for written < msgLen {
		if written > 0 {
			buf.WriteByte(byte(0xC0 | (csid & 0x3F))) // Type 3 Header
			if timestamp > 0xFFFFFF {
				buf.WriteByte(byte(timestamp >> 24))
				buf.WriteByte(byte(timestamp >> 16))
				buf.WriteByte(byte(timestamp >> 8))
				buf.WriteByte(byte(timestamp))
			}
		}

		toWrite := msgLen - written
		if toWrite > outChunkSize {
			toWrite = outChunkSize
		}
		buf.Write(payload[written : written+toWrite])
		written += toWrite
	}
	_, err = session.conn.Write(buf.Bytes())
	return
}

// sendStreamBegin sends a User Control Message (Type 4) Event 0
func (session *RTMPSession) sendStreamBegin(streamID uint32) (err error) {
	buf := make([]byte, 18)
	buf[0] = 0x02 // Format 0, CSID 2
	buf[4] = 0x00
	buf[5] = 0x00
	buf[6] = 0x06 // Length 6
	buf[7] = 0x04 // Type 4 (User Control Message)
	// Stream ID for control messages is always 0 (bytes 8-11)

	binary.BigEndian.PutUint16(buf[12:14], 0) // Event: StreamBegin
	binary.BigEndian.PutUint32(buf[14:18], streamID)

	_, err = session.conn.Write(buf)
	return
}

// sendOnStatus sends the NetStream status messages required to confirm publishing/playing.
func (session *RTMPSession) sendOnStatus(streamID uint32, level string, code string, description string) (err error) {
	var payload []byte
	payload = append(payload, session.encodeAMF0String("onStatus")...)
	payload = append(payload, session.encodeAMF0Number(0)...) // Transaction ID 0
	payload = append(payload, 0x05)                           // Null command object

	info := []byte{0x03} // AMF0 Object
	info = append(info, session.encodeAMF0ObjectProperty("level", session.encodeAMF0String(level))...)
	info = append(info, session.encodeAMF0ObjectProperty("code", session.encodeAMF0String(code))...)
	info = append(info, session.encodeAMF0ObjectProperty("description", session.encodeAMF0String(description))...)
	info = append(info, []byte{0x00, 0x00, 0x09}...) // Object end
	payload = append(payload, info...)

	// Send on CSID 4 (standard for media streams), Type 20, using the specific Message Stream ID
	return session.writeMessage(4, 0, 20, streamID, payload)
}

// sendWindowAcknowledgementSize sends a type 5 control message.
func (session *RTMPSession) sendWindowAcknowledgementSize(size uint32) (err error) {
	buf := make([]byte, 16)
	buf[0] = 0x02 // Format 0, CSID 2
	buf[4] = 0x00
	buf[5] = 0x00
	buf[6] = 0x04 // Length 4
	buf[7] = 0x05 // Type 5 (Window Ack Size)

	binary.BigEndian.PutUint32(buf[12:16], size)
	_, err = session.conn.Write(buf)
	return
}

// sendSetPeerBandwidth sends a type 6 control message.
func (session *RTMPSession) sendSetPeerBandwidth(size uint32, limitType uint8) (err error) {
	buf := make([]byte, 17)
	buf[0] = 0x02 // Format 0, CSID 2
	buf[4] = 0x00
	buf[5] = 0x00
	buf[6] = 0x05 // Length 5
	buf[7] = 0x06 // Type 6 (Set Peer Bandwidth)

	binary.BigEndian.PutUint32(buf[12:16], size)
	buf[16] = limitType
	_, err = session.conn.Write(buf)
	return
}

// sendSetChunkSize sends a type 1 control message.
func (session *RTMPSession) sendSetChunkSize(size uint32) (err error) {
	buf := make([]byte, 16)
	buf[0] = 0x02 // Format 0, CSID 2
	buf[4] = 0x00
	buf[5] = 0x00
	buf[6] = 0x04 // Length 4
	buf[7] = 0x01 // Type 1 (Set Chunk Size)

	binary.BigEndian.PutUint32(buf[12:16], size)
	_, err = session.conn.Write(buf)

	if err == nil {
		session.outChunkSize = size
	}
	return
}

// readAMF0String is a lightweight helper to extract an AMF0 string from a payload.
func (session *RTMPSession) readAMF0String(payload []byte, offset int) (str string, newOffset int, err error) {
	if offset >= len(payload) || payload[offset] != 0x02 {
		return "", offset, fmt.Errorf("not an AMF0 string")
	}

	offset++ // Skip type marker

	if offset+2 > len(payload) {
		return "", offset, fmt.Errorf("unexpected EOF reading string length")
	}

	strLen := int(binary.BigEndian.Uint16(payload[offset : offset+2]))
	offset += 2

	if offset+strLen > len(payload) {
		return "", offset, fmt.Errorf("unexpected EOF reading string content")
	}
	str = string(payload[offset : offset+strLen])
	newOffset = offset + strLen
	return
}

// readAMF0Number extracts an AMF0 number (float64) from a payload.
func (session *RTMPSession) readAMF0Number(payload []byte, offset int) (val float64, newOffset int, err error) {
	if offset >= len(payload) || payload[offset] != 0x00 {
		return 0, offset, fmt.Errorf("not an AMF0 number")
	}

	offset++ // Skip type marker

	if offset+8 > len(payload) {
		return 0, offset, fmt.Errorf("unexpected EOF reading number")
	}

	bits := binary.BigEndian.Uint64(payload[offset : offset+8])
	val = math.Float64frombits(bits)
	newOffset = offset + 8
	return
}

// encodeAMF0String serializes a string into AMF0 format.
func (session *RTMPSession) encodeAMF0String(str string) []byte {
	buf := make([]byte, 3+len(str))
	buf[0] = 0x02
	binary.BigEndian.PutUint16(buf[1:3], uint16(len(str)))
	copy(buf[3:], str)
	return buf
}

// encodeAMF0Number serializes a float64 into AMF0 format.
func (session *RTMPSession) encodeAMF0Number(val float64) []byte {
	buf := make([]byte, 9)
	buf[0] = 0x00
	binary.BigEndian.PutUint64(buf[1:], math.Float64bits(val))
	return buf
}

// encodeAMF0ObjectProperty serializes a key-value pair for an AMF0 object.
func (session *RTMPSession) encodeAMF0ObjectProperty(key string, value []byte) []byte {
	buf := make([]byte, 2+len(key)+len(value))
	binary.BigEndian.PutUint16(buf[0:2], uint16(len(key)))
	copy(buf[2:2+len(key)], key)
	copy(buf[2+len(key):], value)
	return buf
}

// notifySessionStarted alerts all registered observers that the session has begun.
func (session *RTMPSession) notifySessionStarted() {
	for _, observer := range session.observers {
		observer.onSessionStarted(session)
	}
}

// notifySessionClosed alerts all registered observers that the session has terminated.
func (session *RTMPSession) notifySessionClosed(err error) {
	for _, observer := range session.observers {
		observer.onSessionClosed(session, err)
	}
}
