package livebridge

import (
	"fmt"
	"net"
	"slices"
	"sync"

	"LiveBridge_RTMP/internal/protocol/rtmp"
)

// Stream state caching
type StreamState struct {
	publisher     *rtmp.RTMPSession
	subscribers   []*rtmp.RTMPSession
	metaData      []byte // Cached onMetaData payload
	videoSeq      []byte // Cached AVC/HEVC sequence header
	audioSeq      []byte // Cached AAC sequence header
	videoKeyframe []byte // Cached latest keyframe
	keyframeTs    uint32 // Timestamp of the keyframe
}

type RTMPServer struct {
	port string

	mu      sync.RWMutex
	streams map[string]*StreamState
}

func NewServer(port string) *RTMPServer {
	return &RTMPServer{
		port:    port,
		streams: make(map[string]*StreamState),
	}
}

func (server *RTMPServer) RunLoop() error {
	listener, err := net.Listen("tcp", server.port)
	if err != nil {
		return err
	}
	defer listener.Close()

	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		session := rtmp.NewRTMPSession(conn, server)
		go func(s *rtmp.RTMPSession) {
			defer server.removeSession(s)
			_ = s.HandleCurrentConnection()
		}(session)
	}
}

func (server *RTMPServer) removeSession(session *rtmp.RTMPSession) {
	server.mu.Lock()
	defer server.mu.Unlock()

	for name, state := range server.streams {
		state.subscribers = slices.DeleteFunc(state.subscribers, func(sub *rtmp.RTMPSession) bool {
			return sub == session
		})
		if state.publisher == session {
			for _, sub := range state.subscribers {
				sub.IsWaitingForKeyframe = true
			}
			state = &StreamState{subscribers: state.subscribers}
			server.streams[name] = state
		}
		if state.publisher == nil && len(state.subscribers) == 0 {
			delete(server.streams, name)
		}
	}
}

func (server *RTMPServer) OnPublish(session *rtmp.RTMPSession, streamName string) (err error) {
	server.mu.Lock()
	defer server.mu.Unlock()

	if _, exists := server.streams[streamName]; !exists {
		server.streams[streamName] = &StreamState{}
	}
	server.streams[streamName].publisher = session
	fmt.Printf("Stream published: %s\n", streamName)
	return
}

func (server *RTMPServer) OnPlay(session *rtmp.RTMPSession, streamName string) (err error) {
	server.mu.Lock()
	defer server.mu.Unlock()

	state, exists := server.streams[streamName]
	if !exists {
		state = &StreamState{}
		server.streams[streamName] = state
	}

	// Force the player to wait for a clean Keyframe before decoding
	session.IsWaitingForKeyframe = true
	state.subscribers = append(state.subscribers, session)
	fmt.Printf("Stream play requested: '%s'\n", streamName)

	// IMMEDITATELY replay initialization data to this new subscriber
	if state.metaData != nil {
		_ = session.WriteMessage(4, 0, 18, 1, state.metaData)
	}
	if state.videoSeq != nil {
		_ = session.WriteMessage(4, 0, 9, 1, state.videoSeq)
	}
	if state.audioSeq != nil {
		_ = session.WriteMessage(4, 0, 8, 1, state.audioSeq)
	}

	return
}

func (server *RTMPServer) OnVideoData(session *rtmp.RTMPSession, timestamp uint32, data []byte) (err error) {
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
				if sub.IsActive() {
					if sub.IsWaitingForKeyframe {
						if isKeyframe && (len(data) >= 2 && data[1] == 1) {
							// It's a keyframe NALU (not a sequence header), we can start forwarding!
							sub.IsWaitingForKeyframe = false
						} else {
							// Drop delta frames (P/B frames) until we see a Keyframe
							continue
						}
					}
					_ = sub.WriteMessage(4, timestamp, 9, 1, data)
				}
			}
			break
		}
	}
	return
}

func (server *RTMPServer) OnAudioData(session *rtmp.RTMPSession, timestamp uint32, data []byte) (err error) {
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
				if sub.IsActive() {
					// Don't send audio until the video decoder is primed with a keyframe
					if !sub.IsWaitingForKeyframe {
						_ = sub.WriteMessage(4, timestamp, 8, 1, data)
					}
				}
			}
			break
		}
	}
	return
}

func (server *RTMPServer) OnMetaData(session *rtmp.RTMPSession, timestamp uint32, data []byte) (err error) {
	server.mu.Lock() // FIXED: Changed from RLock to Lock
	defer server.mu.Unlock()

	for _, state := range server.streams {
		if state.publisher == session {
			// Cache metadata
			state.metaData = make([]byte, len(data))
			copy(state.metaData, data)

			for _, sub := range state.subscribers {
				if sub.IsActive() {
					_ = sub.WriteMessage(4, timestamp, 18, 1, data)
				}
			}
			break
		}
	}
	return
}
