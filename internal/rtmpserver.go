package internal

import (
	"fmt"
	"net"
	"sync"
)

// Stream state caching
type StreamState struct {
	publisher     *RTMPSession
	subscribers   []*RTMPSession
	metaData      []byte // Cached onMetaData payload
	videoSeq      []byte // Cached AVC/HEVC sequence header
	audioSeq      []byte // Cached AAC sequence header
	videoKeyframe []byte // Cached latest keyframe
	keyframeTs    uint32 // Timestamp of the keyframe
}

type RTMPServer struct {
	port     string
	listener net.Listener
	sessions []*RTMPSession

	mu      sync.RWMutex
	streams map[string]*StreamState
}

func NewServer(port string) *RTMPServer {
	return &RTMPServer{
		port:    port,
		streams: make(map[string]*StreamState),
	}
}

func (server *RTMPServer) RunLoop() (err error) {
	if server.listener, err = net.Listen("tcp", server.port); err != nil {
		return
	}
	for {
		var conn net.Conn
		conn, err = server.listener.Accept()
		if err != nil {
			return
		}
		session := newRTMPSession(conn, server)
		server.sessions = append(server.sessions, session)

		// Launch the session handler in a separate goroutine
		// so it doesn't block the server from accepting new connections.
		go func(s *RTMPSession) {
			if err = s.handleCurrentConnection(); err != nil {
				return
			}
		}(session)
	}
}

func (server *RTMPServer) onPublish(session *RTMPSession, streamName string) (err error) {
	server.mu.Lock()
	defer server.mu.Unlock()

	if _, exists := server.streams[streamName]; !exists {
		server.streams[streamName] = &StreamState{}
	}
	server.streams[streamName].publisher = session
	fmt.Printf("Stream published: %s\n", streamName)
	return
}

func (server *RTMPServer) onPlay(session *RTMPSession, streamName string) (err error) {
	server.mu.Lock()
	defer server.mu.Unlock()

	state, exists := server.streams[streamName]
	if !exists {
		state = &StreamState{}
		server.streams[streamName] = state
	}

	// Force the player to wait for a clean Keyframe before decoding
	session.isWaitingForKeyframe = true
	state.subscribers = append(state.subscribers, session)
	fmt.Printf("Stream play requested: '%s'\n", streamName)

	// IMMEDITATELY replay initialization data to this new subscriber
	if state.metaData != nil {
		_ = session.writeMessage(4, 0, 18, 1, state.metaData)
	}
	if state.videoSeq != nil {
		_ = session.writeMessage(4, 0, 9, 1, state.videoSeq)
	}
	if state.audioSeq != nil {
		_ = session.writeMessage(4, 0, 8, 1, state.audioSeq)
	}

	return
}

func (server *RTMPServer) onVideoData(session *RTMPSession, timestamp uint32, data []byte) (err error) {
	server.mu.Lock() // FIXED: Changed from RLock to Lock
	defer server.mu.Unlock()

	for _, state := range server.streams {
		if state.publisher == session {
			// Cache Video Sequence Header
			if len(data) >= 2 && data[0]&0x0F == 7 && data[1] == 0 {
				state.videoSeq = make([]byte, len(data))
				copy(state.videoSeq, data)
			}

			// Check if this packet is a Keyframe (FrameType == 1)
			isKeyframe := len(data) >= 1 && (data[0]>>4) == 1

			for _, sub := range state.subscribers {
				if sub.is_active {
					if sub.isWaitingForKeyframe {
						if isKeyframe && (len(data) >= 2 && data[1] == 1) {
							// It's a keyframe NALU (not a sequence header), we can start forwarding!
							sub.isWaitingForKeyframe = false
						} else {
							// Drop delta frames (P/B frames) until we see a Keyframe
							continue
						}
					}
					_ = sub.writeMessage(4, timestamp, 9, 1, data)
				}
			}
			break
		}
	}
	return
}

func (server *RTMPServer) onAudioData(session *RTMPSession, timestamp uint32, data []byte) (err error) {
	server.mu.Lock() // FIXED: Changed from RLock to Lock
	defer server.mu.Unlock()

	for _, state := range server.streams {
		if state.publisher == session {
			// Cache Audio Sequence Header
			if len(data) >= 2 && data[0]>>4 == 10 && data[1] == 0 {
				state.audioSeq = make([]byte, len(data))
				copy(state.audioSeq, data)
			}

			for _, sub := range state.subscribers {
				if sub.is_active {
					// Don't send audio until the video decoder is primed with a keyframe
					if !sub.isWaitingForKeyframe {
						_ = sub.writeMessage(4, timestamp, 8, 1, data)
					}
				}
			}
			break
		}
	}
	return
}

func (server *RTMPServer) onMetaData(session *RTMPSession, timestamp uint32, data []byte) (err error) {
	server.mu.Lock() // FIXED: Changed from RLock to Lock
	defer server.mu.Unlock()

	for _, state := range server.streams {
		if state.publisher == session {
			// Cache metadata
			state.metaData = make([]byte, len(data))
			copy(state.metaData, data)

			for _, sub := range state.subscribers {
				if sub.is_active {
					_ = sub.writeMessage(4, timestamp, 18, 1, data)
				}
			}
			break
		}
	}
	return
}
