// Discordgo - Discord bindings for Go
// Available at https://github.com/bwmarrin/discordgo

// Copyright 2015-2016 Bruce Marriner <bruce@sqls.net>.  All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// This file contains code related to Discord voice suppport

package discordgo

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/disgoorg/godave"
	"github.com/gorilla/websocket"
	"golang.org/x/crypto/chacha20poly1305"
)

// ------------------------------------------------------------------------------------------------
// Code related to both VoiceConnection Websocket and UDP connections.
// ------------------------------------------------------------------------------------------------

// voiceGatewayVersion is the version of the voice gateway this code speaks.
// Version 8 is the one that carries the DAVE (end-to-end encryption) messages.
const voiceGatewayVersion = 8

// Voice gateway opcodes.
const (
	voiceOpIdentify           = 0
	voiceOpSelectProtocol     = 1
	voiceOpReady              = 2
	voiceOpHeartbeat          = 3
	voiceOpSessionDescription = 4
	voiceOpSpeaking           = 5
	voiceOpHeartbeatACK       = 6
	voiceOpHello              = 8
	voiceOpClientsConnect     = 11
	voiceOpClientConnect      = 12
	voiceOpClientDisconnect   = 13

	voiceOpDAVEPrepareTransition            = 21
	voiceOpDAVEExecuteTransition            = 22
	voiceOpDAVETransitionReady              = 23
	voiceOpDAVEPrepareEpoch                 = 24
	voiceOpDAVEMLSExternalSender            = 25
	voiceOpDAVEMLSKeyPackage                = 26
	voiceOpDAVEMLSProposals                 = 27
	voiceOpDAVEMLSCommitWelcome             = 28
	voiceOpDAVEMLSAnnounceCommit            = 29
	voiceOpDAVEMLSWelcome                   = 30
	voiceOpDAVEMLSInvalidCommitWelcome      = 31
	voiceModeAES256GCM                      = "aead_aes256_gcm_rtpsize"
	voiceModeXChaCha20Poly1305              = "aead_xchacha20_poly1305_rtpsize"
	voiceCloseDisconnected                  = 4014
	voiceCloseDAVERequired                  = 4017
	voiceRTPPayloadTypeOpus            byte = 0x78
)

// voiceFatalCloseCodes are the close codes after which reconnecting can't help.
var voiceFatalCloseCodes = []int{
	4004,                   // authentication failed
	4011,                   // server not found
	4016,                   // unknown encryption mode
	voiceCloseDAVERequired, // the channel needs DAVE and no DAVE session is configured
	4021,                   // rate limited
	4022,                   // call terminated (the channel was deleted)
}

// A VoiceConnection struct holds all the data and functions related to a Discord Voice Connection.
type VoiceConnection struct {
	sync.RWMutex

	Debug        bool // If true, print extra logging -- DEPRECATED
	LogLevel     int
	Ready        bool // If true, voice is ready to send/receive audio
	UserID       string
	GuildID      string
	ChannelID    string
	deaf         bool
	mute         bool
	speaking     bool
	reconnecting bool // If true, voice connection is trying to reconnect

	OpusSend chan []byte  // Chan for sending opus audio
	OpusRecv chan *Packet // Chan for receiving opus audio

	wsConn  *websocket.Conn
	wsMutex sync.Mutex
	udpConn *net.UDPConn
	session *Session

	sessionID string
	token     string
	endpoint  string

	// Used to send a close signal to goroutines
	close chan struct{}

	// Used to allow blocking until connected
	connected chan bool

	// Used to pass the sessionid from onVoiceStateUpdate
	// sessionRecv chan string UNUSED ATM

	aead         cipher.AEAD
	nonceCounter uint32

	op4 voiceOP4
	op2 voiceOP2

	voiceSpeakingUpdateHandlers []VoiceSpeakingUpdateHandler

	// seqAck is the sequence number of the last numbered message from the
	// voice gateway. It is sent back in heartbeats. -1 means none yet.
	seqMu  sync.Mutex
	seqAck int

	// dave is the end-to-end encryption session. It lives as long as the
	// VoiceConnection and is reset by the gateway on every new connection.
	daveMu sync.Mutex
	dave   godave.Session

	// ssrcUsers maps the SSRCs of the other participants to their user IDs.
	// DAVE keys are per user, so audio can't be decrypted without it.
	ssrcMu    sync.RWMutex
	ssrcUsers map[uint32]string

	// disconnected is set by Disconnect, so that a reconnect that is already
	// under way doesn't bring the connection back.
	disconnected bool

	recvPackets, recvNotAudio, recvTransportFailed, recvEmpty atomic.Uint64
	recvDAVEFailed, recvDelivered, recvUnknownUser            atomic.Uint64
	recvSpeakingUpdates                                       atomic.Uint64
	recvLastDAVEError                                         atomic.Value
}

// VoiceReceiveStats says what happened to the packets received from the voice
// server since the VoiceConnection was created. It is there to find out why
// audio isn't arriving: each packet is counted once in Packets and once in
// the stage where it ended.
type VoiceReceiveStats struct {
	Packets         uint64 // UDP packets read
	NotAudio        uint64 // not an RTP packet with Opus audio (RTCP, keep-alive replies, video)
	TransportFailed uint64 // couldn't be decrypted with the transport key
	Empty           uint64 // had nothing but padding
	DAVEFailed      uint64 // couldn't be decrypted end to end
	Delivered       uint64 // passed on to OpusRecv

	// UnknownUser counts the packets, among DAVEFailed and Delivered, from
	// streams Discord hadn't yet said the user of.
	UnknownUser uint64
	// SpeakingUpdates counts the Speaking messages received, which are what
	// tells whose stream is whose.
	SpeakingUpdates uint64
	// LastDAVEError is the most recent end-to-end decryption error.
	LastDAVEError string
}

// ReceiveStats returns the receive counters of this voice connection.
func (v *VoiceConnection) ReceiveStats() VoiceReceiveStats {
	stats := VoiceReceiveStats{
		Packets:         v.recvPackets.Load(),
		NotAudio:        v.recvNotAudio.Load(),
		TransportFailed: v.recvTransportFailed.Load(),
		Empty:           v.recvEmpty.Load(),
		DAVEFailed:      v.recvDAVEFailed.Load(),
		Delivered:       v.recvDelivered.Load(),
		UnknownUser:     v.recvUnknownUser.Load(),
		SpeakingUpdates: v.recvSpeakingUpdates.Load(),
	}
	if err, ok := v.recvLastDAVEError.Load().(string); ok {
		stats.LastDAVEError = err
	}
	return stats
}

// VoiceSpeakingUpdateHandler type provides a function definition for the
// VoiceSpeakingUpdate event
type VoiceSpeakingUpdateHandler func(vc *VoiceConnection, vs *VoiceSpeakingUpdate)

// Speaking sends a speaking notification to Discord over the voice websocket.
// This must be sent as true prior to sending audio and should be set to false
// once finished sending audio.
// b : Send true if speaking, false if not.
func (v *VoiceConnection) Speaking(b bool) (err error) {

	v.log(LogDebug, "called (%t)", b)

	type voiceSpeakingData struct {
		Speaking int    `json:"speaking"`
		Delay    int    `json:"delay"`
		SSRC     uint32 `json:"ssrc"`
	}

	v.RLock()
	ssrc := v.op2.SSRC
	v.RUnlock()

	flags := 0
	if b {
		flags = 1 // microphone
	}
	err = v.wsWriteJSON(voiceOpSpeaking, voiceSpeakingData{flags, 0, ssrc})

	v.Lock()
	defer v.Unlock()
	if err != nil {
		v.speaking = false
		v.log(LogError, "Speaking() write json error, %s", err)
		return
	}

	v.speaking = b

	return
}

// ChangeChannel sends Discord a request to change channels within a Guild
// !!! NOTE !!! This function may be removed in favour of just using ChannelVoiceJoin
func (v *VoiceConnection) ChangeChannel(channelID string, mute, deaf bool) (err error) {

	v.log(LogInformational, "called")

	data := voiceChannelJoinOp{4, voiceChannelJoinData{&v.GuildID, &channelID, mute, deaf}}
	v.session.wsMutex.Lock()
	err = v.session.wsConn.WriteJSON(data)
	v.session.wsMutex.Unlock()
	if err != nil {
		return
	}
	v.ChannelID = channelID
	v.deaf = deaf
	v.mute = mute
	v.speaking = false

	return
}

// Disconnect disconnects from this voice channel and closes the websocket
// and udp connections to Discord.
func (v *VoiceConnection) Disconnect() (err error) {

	// Send a OP4 with a nil channel to disconnect
	v.Lock()
	v.disconnected = true
	if v.sessionID != "" {
		data := voiceChannelJoinOp{4, voiceChannelJoinData{&v.GuildID, nil, true, true}}
		v.session.wsMutex.Lock()
		if v.session.wsConn != nil {
			err = v.session.wsConn.WriteJSON(data)
		}
		v.session.wsMutex.Unlock()
		v.sessionID = ""
	}
	v.Unlock()

	// Close websocket and udp connections
	v.Close()
	v.closeDAVE()

	v.log(LogInformational, "Deleting VoiceConnection %s", v.GuildID)

	v.session.Lock()
	delete(v.session.VoiceConnections, v.GuildID)
	v.session.Unlock()

	return
}

// Close closes the voice ws and udp connections
func (v *VoiceConnection) Close() {

	v.log(LogInformational, "called")

	v.Lock()
	defer v.Unlock()

	v.Ready = false
	v.speaking = false

	if v.close != nil {
		v.log(LogInformational, "closing v.close")
		close(v.close)
		v.close = nil
	}

	if v.udpConn != nil {
		v.log(LogInformational, "closing udp")
		err := v.udpConn.Close()
		if err != nil {
			v.log(LogError, "error closing udp connection, %s", err)
		}
		v.udpConn = nil
	}

	if v.wsConn != nil {
		v.log(LogInformational, "sending close frame")

		// To cleanly close a connection, a client should send a close
		// frame and wait for the server to close the connection.
		v.wsMutex.Lock()
		err := v.wsConn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
		v.wsMutex.Unlock()
		if err != nil {
			v.log(LogError, "error closing websocket, %s", err)
		}

		// TODO: Wait for Discord to actually close the connection.
		time.Sleep(1 * time.Second)

		v.log(LogInformational, "closing websocket")
		err = v.wsConn.Close()
		if err != nil {
			v.log(LogError, "error closing websocket, %s", err)
		}

		v.wsConn = nil
	}
}

// AddHandler adds a Handler for VoiceSpeakingUpdate events.
func (v *VoiceConnection) AddHandler(h VoiceSpeakingUpdateHandler) {

	v.Lock()
	defer v.Unlock()

	v.voiceSpeakingUpdateHandlers = append(v.voiceSpeakingUpdateHandlers, h)
}

// VoiceSpeakingUpdate is a struct for a VoiceSpeakingUpdate event.
type VoiceSpeakingUpdate struct {
	UserID   string `json:"user_id"`
	SSRC     int    `json:"ssrc"`
	Speaking bool   `json:"speaking"`
}

// UserIDForSSRC returns the ID of the user sending audio with the given SSRC,
// or an empty string if Discord hasn't announced that user yet.
func (v *VoiceConnection) UserIDForSSRC(ssrc uint32) string {
	v.ssrcMu.RLock()
	defer v.ssrcMu.RUnlock()
	return v.ssrcUsers[ssrc]
}

// DAVE returns the end-to-end encryption session of this voice connection.
func (v *VoiceConnection) DAVE() godave.Session {
	return v.daveSession()
}

// ------------------------------------------------------------------------------------------------
// Unexported Internal Functions Below.
// ------------------------------------------------------------------------------------------------

// A voiceOP4 stores the data for the voice operation 4 websocket event
// which provides us with the transport encryption key and the DAVE version.
type voiceOP4 struct {
	SecretKey           [32]byte `json:"secret_key"`
	Mode                string   `json:"mode"`
	DAVEProtocolVersion int      `json:"dave_protocol_version"`
}

// A voiceOP2 stores the data for the voice operation 2 websocket event
// which is sort of like the voice READY packet
type voiceOP2 struct {
	SSRC  uint32   `json:"ssrc"`
	Port  int      `json:"port"`
	Modes []string `json:"modes"`
	IP    string   `json:"ip"`
}

// voiceEvent is a text message from the voice gateway.
type voiceEvent struct {
	Operation int             `json:"op"`
	Sequence  *int            `json:"seq"`
	RawData   json.RawMessage `json:"d"`
}

// daveCallbacks lets the DAVE session send its messages over the voice websocket.
type daveCallbacks struct {
	v *VoiceConnection
}

func (c daveCallbacks) SendMLSKeyPackage(mlsKeyPackage []byte) error {
	return c.v.wsWriteBinary(voiceOpDAVEMLSKeyPackage, mlsKeyPackage)
}

func (c daveCallbacks) SendMLSCommitWelcome(mlsCommitWelcome []byte) error {
	return c.v.wsWriteBinary(voiceOpDAVEMLSCommitWelcome, mlsCommitWelcome)
}

func (c daveCallbacks) SendReadyForTransition(transitionID uint16) error {
	return c.v.wsWriteJSON(voiceOpDAVETransitionReady, struct {
		TransitionID uint16 `json:"transition_id"`
	}{transitionID})
}

func (c daveCallbacks) SendInvalidCommitWelcome(transitionID uint16) error {
	return c.v.wsWriteJSON(voiceOpDAVEMLSInvalidCommitWelcome, struct {
		TransitionID uint16 `json:"transition_id"`
	}{transitionID})
}

// daveSession returns the DAVE session of this connection, creating it on first use.
// Without Session.DAVESessionCreate it is a no-op session, which Discord only
// accepts in the (few) places that still allow calls without DAVE.
func (v *VoiceConnection) daveSession() godave.Session {
	v.daveMu.Lock()
	defer v.daveMu.Unlock()

	if v.dave != nil {
		return v.dave
	}

	create := godave.SessionCreateFunc(godave.NewNoopSession)
	var logger *slog.Logger
	if v.session != nil {
		if v.session.DAVESessionCreate != nil {
			create = v.session.DAVESessionCreate
		}
		logger = v.session.DAVELogger
	}
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	}

	v.dave = create(logger.With("guild_id", v.GuildID), godave.UserID(v.UserID), daveCallbacks{v})
	return v.dave
}

// closeDAVE releases the DAVE session. A new one is created if the connection is used again.
func (v *VoiceConnection) closeDAVE() {
	v.daveMu.Lock()
	dave := v.dave
	v.dave = nil
	v.daveMu.Unlock()

	if dave != nil {
		_ = dave.Close()
	}
}

// wsWrite sends a message over the voice websocket. It must not be called
// while holding the VoiceConnection lock.
func (v *VoiceConnection) wsWrite(messageType int, data []byte) error {
	v.RLock()
	wsConn := v.wsConn
	v.RUnlock()

	if wsConn == nil {
		return errors.New("no VoiceConnection websocket")
	}

	v.wsMutex.Lock()
	defer v.wsMutex.Unlock()
	return wsConn.WriteMessage(messageType, data)
}

func (v *VoiceConnection) wsWriteJSON(op int, d interface{}) error {
	data, err := json.Marshal(struct {
		Op   int         `json:"op"`
		Data interface{} `json:"d"`
	}{op, d})
	if err != nil {
		return err
	}
	return v.wsWrite(websocket.TextMessage, data)
}

// wsWriteBinary sends a binary voice gateway message: one byte of opcode, then the payload.
func (v *VoiceConnection) wsWriteBinary(op byte, payload []byte) error {
	data := make([]byte, 0, 1+len(payload))
	data = append(data, op)
	data = append(data, payload...)
	return v.wsWrite(websocket.BinaryMessage, data)
}

func (v *VoiceConnection) setSeqAck(seq int) {
	v.seqMu.Lock()
	v.seqAck = seq
	v.seqMu.Unlock()
}

func (v *VoiceConnection) getSeqAck() int {
	v.seqMu.Lock()
	defer v.seqMu.Unlock()
	return v.seqAck
}

// WaitUntilConnected waits for the Voice Connection to
// become ready, if it does not become ready it returns an err
func (v *VoiceConnection) waitUntilConnected() error {

	v.log(LogInformational, "called")

	i := 0
	for {
		v.RLock()
		ready := v.Ready
		v.RUnlock()
		if ready {
			return nil
		}

		if i > 10 {
			return fmt.Errorf("timeout waiting for voice")
		}

		time.Sleep(1 * time.Second)
		i++
	}
}

// Open opens a voice connection.  This should be called
// after VoiceChannelJoin is used and the data VOICE websocket events
// are captured.
func (v *VoiceConnection) open() (err error) {

	v.log(LogInformational, "called")

	// Tell the DAVE session which channel this is before any event of the
	// new connection reaches it. Done before taking the lock, because the
	// session may send over the websocket.
	v.RLock()
	channelID := v.ChannelID
	v.RUnlock()
	if id, perr := strconv.ParseUint(channelID, 10, 64); perr == nil {
		v.daveSession().SetChannelID(godave.ChannelID(id))
	}

	v.Lock()
	defer v.Unlock()

	// Don't open a websocket if one is already open
	if v.wsConn != nil {
		v.log(LogWarning, "refusing to overwrite non-nil websocket")
		return
	}

	// TODO temp? loop to wait for the SessionID
	i := 0
	for {
		if v.sessionID != "" {
			break
		}
		if i > 20 { // only loop for up to 1 second total
			return fmt.Errorf("did not receive voice Session ID in time")
		}
		// Release the lock, so sessionID can be populated upon receiving a VoiceStateUpdate event.
		v.Unlock()
		time.Sleep(50 * time.Millisecond)
		i++
		v.Lock()
	}

	v.setSeqAck(-1)
	v.ssrcMu.Lock()
	v.ssrcUsers = make(map[uint32]string)
	v.ssrcMu.Unlock()
	v.aead = nil
	v.nonceCounter = 0

	// Connect to VoiceConnection Websocket
	vg := "wss://" + strings.TrimSuffix(v.endpoint, ":80") + "/?v=" + strconv.Itoa(voiceGatewayVersion)
	v.log(LogInformational, "connecting to voice endpoint %s", vg)
	v.wsConn, _, err = v.session.Dialer.Dial(vg, nil)
	if err != nil {
		v.log(LogWarning, "error connecting to voice endpoint %s, %s", vg, err)
		v.log(LogDebug, "voice struct: %#v\n", v)
		return
	}

	// The gateway opens with a Hello (op 8); the handshake continues from wsListen.
	v.close = make(chan struct{})
	go v.wsListen(v.wsConn, v.close)

	return
}

// identify introduces this client to the voice gateway. It is sent in reply to Hello.
func (v *VoiceConnection) identify() error {
	type voiceHandshakeData struct {
		ServerID               string `json:"server_id"`
		UserID                 string `json:"user_id"`
		SessionID              string `json:"session_id"`
		Token                  string `json:"token"`
		MaxDAVEProtocolVersion int    `json:"max_dave_protocol_version"`
	}

	dave := v.daveSession()

	v.RLock()
	data := voiceHandshakeData{v.GuildID, v.UserID, v.sessionID, v.token, dave.MaxSupportedProtocolVersion()}
	v.RUnlock()

	return v.wsWriteJSON(voiceOpIdentify, data)
}

// wsListen listens on the voice websocket for messages and passes them
// to the voice event handler.  This is automatically called by the Open func
func (v *VoiceConnection) wsListen(wsConn *websocket.Conn, close <-chan struct{}) {

	v.log(LogInformational, "called")

	for {
		messageType, message, err := wsConn.ReadMessage()
		if err != nil {
			// 4014 indicates a manual disconnection by someone in the guild;
			// we shouldn't reconnect.
			if websocket.IsCloseError(err, voiceCloseDisconnected) {
				v.log(LogInformational, "received 4014 manual disconnection")

				// Abandon the voice WS connection
				v.Lock()
				v.wsConn = nil
				v.Unlock()

				// Wait for VOICE_SERVER_UPDATE.
				// When the bot is moved by the user to another voice channel,
				// VOICE_SERVER_UPDATE is received after the code 4014.
				for i := 0; i < 5; i++ { // TODO: temp, wait for VoiceServerUpdate.
					<-time.After(1 * time.Second)

					v.RLock()
					reconnected := v.wsConn != nil
					v.RUnlock()
					if !reconnected {
						continue
					}
					v.log(LogInformational, "successfully reconnected after 4014 manual disconnection")
					return
				}

				// When VOICE_SERVER_UPDATE is not received, disconnect as usual.
				v.log(LogInformational, "disconnect due to 4014 manual disconnection")

				v.session.Lock()
				delete(v.session.VoiceConnections, v.GuildID)
				v.session.Unlock()

				v.Close()
				v.closeDAVE()

				return
			}

			// Detect if we have been closed manually. If a Close() has already
			// happened, the websocket we are listening on will be different to the
			// current session.
			v.RLock()
			sameConnection := v.wsConn == wsConn
			v.RUnlock()
			if !sameConnection {
				return
			}

			// Some closes can't be fixed by connecting again.
			if websocket.IsCloseError(err, voiceFatalCloseCodes...) {
				if websocket.IsCloseError(err, voiceCloseDAVERequired) {
					v.log(LogError, "voice endpoint %s requires DAVE end-to-end encryption; set Session.DAVESessionCreate, %s", v.endpoint, err)
				} else {
					v.log(LogError, "voice endpoint %s closed the connection for good, %s", v.endpoint, err)
				}

				v.session.Lock()
				delete(v.session.VoiceConnections, v.GuildID)
				v.session.Unlock()

				v.Close()
				v.closeDAVE()

				return
			}

			v.log(LogError, "voice endpoint %s websocket closed unexpectantly, %s", v.endpoint, err)

			// Start reconnect goroutine then exit.
			go v.reconnect()
			return
		}

		// Stop if this connection was closed in the meantime
		select {
		case <-close:
			return
		default:
		}

		// Events are handled one by one, in the order they arrive:
		// the DAVE handshake depends on it.
		v.onEvent(wsConn, close, messageType, message)
	}
}

// wsEvent handles any voice websocket events. This is only called by the
// wsListen() function.
func (v *VoiceConnection) onEvent(wsConn *websocket.Conn, close <-chan struct{}, messageType int, message []byte) {

	if messageType == websocket.BinaryMessage {
		v.onBinaryEvent(message)
		return
	}

	v.log(LogDebug, "received: %s", string(message))

	var e voiceEvent
	if err := json.Unmarshal(message, &e); err != nil {
		v.log(LogError, "unmarshall error, %s", err)
		return
	}

	if e.Sequence != nil {
		v.setSeqAck(*e.Sequence)
	}

	switch e.Operation {

	case voiceOpHello:
		var hello struct {
			HeartbeatInterval float64 `json:"heartbeat_interval"`
		}
		if err := json.Unmarshal(e.RawData, &hello); err != nil {
			v.log(LogError, "OP8 unmarshall error, %s, %s", err, string(e.RawData))
		}
		interval := time.Duration(hello.HeartbeatInterval) * time.Millisecond
		if interval <= 0 {
			interval = 10 * time.Second
		}

		// Start the voice websocket heartbeat to keep the connection alive
		go v.wsHeartbeat(wsConn, close, interval)

		if err := v.identify(); err != nil {
			v.log(LogWarning, "error sending init packet, %s", err)
		}
		return

	case voiceOpReady:

		v.Lock()
		err := json.Unmarshal(e.RawData, &v.op2)
		ssrc := v.op2.SSRC
		v.Unlock()
		if err != nil {
			v.log(LogError, "OP2 unmarshall error, %s, %s", err, string(e.RawData))
			return
		}

		v.daveSession().AssignSsrcToCodec(ssrc, godave.CodecOpus)

		// Start the UDP connection
		err = v.udpOpen()
		if err != nil {
			v.log(LogError, "error opening udp connection, %s", err)
			return
		}

		v.Lock()
		udpConn := v.udpConn
		if v.OpusSend == nil {
			v.OpusSend = make(chan []byte, 2)
		}
		opusSend := v.OpusSend
		deaf := v.deaf
		if !deaf && v.OpusRecv == nil {
			v.OpusRecv = make(chan *Packet, 2)
		}
		opusRecv := v.OpusRecv
		v.Unlock()

		// Start the opusSender.
		// TODO: Should we allow 48000/960 values to be user defined?
		// answer: no, 48k is required as per discord documentaiton and 960 is the most optimal frame size (based on testing)
		go v.opusSender(udpConn, close, opusSend, 48000, 960)

		// Start the opusReceiver
		if !deaf {
			go v.opusReceiver(udpConn, close, opusRecv)
		}

		return

	case voiceOpHeartbeatACK:
		// add code to use this to track latency?
		return

	case voiceOpSessionDescription: // udp encryption secret key

		var op4 voiceOP4
		if err := json.Unmarshal(e.RawData, &op4); err != nil {
			v.log(LogError, "OP4 unmarshall error, %s, %s", err, string(e.RawData))
			return
		}

		aead, err := newVoiceAEAD(op4.Mode, op4.SecretKey[:])
		if err != nil {
			v.log(LogError, "can't set up voice encryption, %s", err)
			return
		}

		v.Lock()
		v.op4 = op4
		v.aead = aead
		v.Unlock()

		// This starts (or restarts) the end-to-end encryption handshake.
		v.daveSession().OnSelectProtocolAck(uint16(op4.DAVEProtocolVersion))
		return

	case voiceOpSpeaking:

		var speaking struct {
			UserID   string          `json:"user_id"`
			SSRC     uint32          `json:"ssrc"`
			Speaking json.RawMessage `json:"speaking"`
		}
		if err := json.Unmarshal(e.RawData, &speaking); err != nil {
			v.log(LogError, "OP5 unmarshall error, %s, %s", err, string(e.RawData))
			return
		}

		v.recvSpeakingUpdates.Add(1)
		if speaking.UserID != "" && speaking.SSRC != 0 {
			v.ssrcMu.Lock()
			v.ssrcUsers[speaking.SSRC] = speaking.UserID
			v.ssrcMu.Unlock()
		}

		v.RLock()
		handlers := append([]VoiceSpeakingUpdateHandler(nil), v.voiceSpeakingUpdateHandlers...)
		v.RUnlock()
		if len(handlers) == 0 {
			return
		}

		// "speaking" is a bitmask in current gateway versions and was a boolean before.
		flags := strings.TrimSpace(string(speaking.Speaking))
		voiceSpeakingUpdate := &VoiceSpeakingUpdate{
			UserID:   speaking.UserID,
			SSRC:     int(speaking.SSRC),
			Speaking: flags != "" && flags != "0" && flags != "false" && flags != "null",
		}

		for _, h := range handlers {
			h(v, voiceSpeakingUpdate)
		}
		return

	case voiceOpClientsConnect:
		var d struct {
			UserIDs []string `json:"user_ids"`
		}
		if err := json.Unmarshal(e.RawData, &d); err != nil {
			v.log(LogError, "OP11 unmarshall error, %s, %s", err, string(e.RawData))
			return
		}
		dave := v.daveSession()
		for _, userID := range d.UserIDs {
			dave.AddUser(godave.UserID(userID))
		}
		return

	case voiceOpClientConnect:
		// Sent by some gateway versions when a participant's streams change.
		// It is another place that says which SSRC belongs to which user.
		var d struct {
			UserID    string `json:"user_id"`
			AudioSSRC uint32 `json:"audio_ssrc"`
		}
		if err := json.Unmarshal(e.RawData, &d); err != nil {
			return
		}
		if d.UserID != "" && d.AudioSSRC != 0 {
			v.ssrcMu.Lock()
			v.ssrcUsers[d.AudioSSRC] = d.UserID
			v.ssrcMu.Unlock()
		}
		return

	case voiceOpClientDisconnect:
		var d struct {
			UserID string `json:"user_id"`
		}
		if err := json.Unmarshal(e.RawData, &d); err != nil {
			v.log(LogError, "OP13 unmarshall error, %s, %s", err, string(e.RawData))
			return
		}
		v.daveSession().RemoveUser(godave.UserID(d.UserID))

		v.ssrcMu.Lock()
		for ssrc, userID := range v.ssrcUsers {
			if userID == d.UserID {
				delete(v.ssrcUsers, ssrc)
			}
		}
		v.ssrcMu.Unlock()
		return

	case voiceOpDAVEPrepareTransition:
		var d struct {
			TransitionID    uint16 `json:"transition_id"`
			ProtocolVersion uint16 `json:"protocol_version"`
		}
		if err := json.Unmarshal(e.RawData, &d); err != nil {
			v.log(LogError, "OP21 unmarshall error, %s, %s", err, string(e.RawData))
			return
		}
		v.daveSession().OnDavePrepareTransition(d.TransitionID, d.ProtocolVersion)
		return

	case voiceOpDAVEExecuteTransition:
		var d struct {
			TransitionID uint16 `json:"transition_id"`
		}
		if err := json.Unmarshal(e.RawData, &d); err != nil {
			v.log(LogError, "OP22 unmarshall error, %s, %s", err, string(e.RawData))
			return
		}
		v.daveSession().OnDaveExecuteTransition(d.TransitionID)
		return

	case voiceOpDAVEPrepareEpoch:
		var d struct {
			Epoch           int    `json:"epoch"`
			ProtocolVersion uint16 `json:"protocol_version"`
		}
		if err := json.Unmarshal(e.RawData, &d); err != nil {
			v.log(LogError, "OP24 unmarshall error, %s, %s", err, string(e.RawData))
			return
		}
		v.daveSession().OnDavePrepareEpoch(d.Epoch, d.ProtocolVersion)
		return

	default:
		v.log(LogDebug, "unknown voice operation, %d, %s", e.Operation, string(e.RawData))
	}

	return
}

// onBinaryEvent handles the binary voice gateway messages, which carry the
// MLS part of the DAVE handshake: two bytes of sequence number, one byte of
// opcode, then the payload.
func (v *VoiceConnection) onBinaryEvent(message []byte) {
	if len(message) < 3 {
		return
	}

	v.setSeqAck(int(binary.BigEndian.Uint16(message)))
	op := int(message[2])
	payload := message[3:]

	v.log(LogDebug, "received binary voice operation %d, %d bytes", op, len(payload))

	dave := v.daveSession()

	switch op {
	case voiceOpDAVEMLSExternalSender:
		dave.OnDaveMLSExternalSenderPackage(payload)

	case voiceOpDAVEMLSProposals:
		dave.OnDaveMLSProposals(payload)

	case voiceOpDAVEMLSAnnounceCommit:
		if len(payload) < 2 {
			return
		}
		dave.OnDaveMLSPrepareCommitTransition(binary.BigEndian.Uint16(payload), payload[2:])

	case voiceOpDAVEMLSWelcome:
		if len(payload) < 2 {
			return
		}
		dave.OnDaveMLSWelcome(binary.BigEndian.Uint16(payload), payload[2:])

	default:
		v.log(LogDebug, "unknown binary voice operation, %d", op)
	}
}

type voiceHeartbeatData struct {
	T      int64 `json:"t"`
	SeqAck int   `json:"seq_ack"`
}

type voiceHeartbeatOp struct {
	Op   int                `json:"op"` // Always 3
	Data voiceHeartbeatData `json:"d"`
}

// NOTE :: When a guild voice server changes how do we shut this down
// properly, so a new connection can be setup without fuss?
//
// wsHeartbeat sends regular heartbeats to voice Discord so it knows the client
// is still connected.  If you do not send these heartbeats Discord will
// disconnect the websocket connection after a few seconds.
func (v *VoiceConnection) wsHeartbeat(wsConn *websocket.Conn, close <-chan struct{}, i time.Duration) {

	if close == nil || wsConn == nil {
		return
	}

	var err error
	ticker := time.NewTicker(i)
	defer ticker.Stop()
	for {
		v.log(LogDebug, "sending heartbeat packet")
		v.wsMutex.Lock()
		err = wsConn.WriteJSON(voiceHeartbeatOp{voiceOpHeartbeat, voiceHeartbeatData{time.Now().UnixMilli(), v.getSeqAck()}})
		v.wsMutex.Unlock()
		if err != nil {
			v.log(LogError, "error sending heartbeat to voice endpoint %s, %s", v.endpoint, err)
			return
		}

		select {
		case <-ticker.C:
			// continue loop and send heartbeat
		case <-close:
			return
		}
	}
}

// ------------------------------------------------------------------------------------------------
// Code related to the VoiceConnection UDP connection
// ------------------------------------------------------------------------------------------------

type voiceUDPData struct {
	Address string `json:"address"` // Public IP of machine running this code
	Port    uint16 `json:"port"`    // UDP Port of machine running this code
	Mode    string `json:"mode"`    // one of the modes the voice server offered
}

type voiceUDPD struct {
	Protocol string       `json:"protocol"` // Always "udp" ?
	Data     voiceUDPData `json:"data"`
}

// chooseVoiceMode picks the transport encryption mode: AES-256-GCM when the
// voice server offers it, XChaCha20-Poly1305 (which it always offers) otherwise.
func chooseVoiceMode(modes []string) (string, error) {
	for _, preferred := range []string{voiceModeAES256GCM, voiceModeXChaCha20Poly1305} {
		for _, mode := range modes {
			if mode == preferred {
				return mode, nil
			}
		}
	}
	return "", fmt.Errorf("no supported encryption mode in %v", modes)
}

// newVoiceAEAD creates the cipher for the transport encryption of voice packets.
func newVoiceAEAD(mode string, key []byte) (cipher.AEAD, error) {
	switch mode {
	case voiceModeAES256GCM:
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	case voiceModeXChaCha20Poly1305:
		return chacha20poly1305.NewX(key)
	default:
		return nil, fmt.Errorf("unsupported encryption mode %q", mode)
	}
}

// udpOpen opens a UDP connection to the voice server and completes the
// initial required handshake.  This connection is left open in the session
// and can be used to send or receive audio.  This should only be called
// from voice.wsEvent OP2
func (v *VoiceConnection) udpOpen() (err error) {

	v.Lock()
	defer v.Unlock()

	if v.wsConn == nil {
		return fmt.Errorf("nil voice websocket")
	}

	if v.udpConn != nil {
		return fmt.Errorf("udp connection already open")
	}

	if v.close == nil {
		return fmt.Errorf("nil close channel")
	}

	if v.endpoint == "" {
		return fmt.Errorf("empty endpoint")
	}

	mode, err := chooseVoiceMode(v.op2.Modes)
	if err != nil {
		return err
	}

	host := v.op2.IP + ":" + strconv.Itoa(v.op2.Port)
	addr, err := net.ResolveUDPAddr("udp", host)
	if err != nil {
		v.log(LogWarning, "error resolving udp host %s, %s", host, err)
		return
	}

	v.log(LogInformational, "connecting to udp addr %s", addr.String())
	v.udpConn, err = net.DialUDP("udp", nil, addr)
	if err != nil {
		v.log(LogWarning, "error connecting to udp addr %s, %s", addr.String(), err)
		return
	}

	// Create a 74 byte array to store the packet data
	sb := make([]byte, 74)
	binary.BigEndian.PutUint16(sb, 1)              // Packet type (0x1 is request, 0x2 is response)
	binary.BigEndian.PutUint16(sb[2:], 70)         // Packet length (excluding type and length fields)
	binary.BigEndian.PutUint32(sb[4:], v.op2.SSRC) // The SSRC code from the Op 2 VoiceConnection event

	// And send that data over the UDP connection to Discord.
	_, err = v.udpConn.Write(sb)
	if err != nil {
		v.log(LogWarning, "udp write error to %s, %s", addr.String(), err)
		return
	}

	// Create a 74-byte array and listen for the initial handshake response
	// from Discord.  Once we get it parse the IP and PORT information out
	// of the response.  This should be our public IP and PORT as Discord
	// saw us.
	rb := make([]byte, 74)
	_ = v.udpConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	rlen, _, err := v.udpConn.ReadFromUDP(rb)
	_ = v.udpConn.SetReadDeadline(time.Time{})
	if err != nil {
		v.log(LogWarning, "udp read error, %s, %s", addr.String(), err)
		return
	}

	if rlen < 74 {
		v.log(LogWarning, "received udp packet too small")
		return fmt.Errorf("received udp packet too small")
	}

	// Loop over position 8 through 71 to grab the IP address.
	var ip string
	for i := 8; i < len(rb)-2; i++ {
		if rb[i] == 0 {
			break
		}
		ip += string(rb[i])
	}

	// Grab port from position 72 and 73
	port := binary.BigEndian.Uint16(rb[len(rb)-2:])

	// Take the data from above and send it back to Discord to finalize
	// the UDP connection handshake.
	data, err := json.Marshal(struct {
		Op   int       `json:"op"` // Always 1
		Data voiceUDPD `json:"d"`
	}{voiceOpSelectProtocol, voiceUDPD{"udp", voiceUDPData{ip, port, mode}}})
	if err != nil {
		return
	}

	v.wsMutex.Lock()
	err = v.wsConn.WriteMessage(websocket.TextMessage, data)
	v.wsMutex.Unlock()
	if err != nil {
		v.log(LogWarning, "udp write error, %s, %s", string(data), err)
		return
	}

	// start udpKeepAlive
	go v.udpKeepAlive(v.udpConn, v.close, 5*time.Second)
	// TODO: find a way to check that it fired off okay

	return
}

// udpKeepAlive sends a udp packet to keep the udp connection open
// This is still a bit of a "proof of concept"
func (v *VoiceConnection) udpKeepAlive(udpConn *net.UDPConn, close <-chan struct{}, i time.Duration) {

	if udpConn == nil || close == nil {
		return
	}

	var err error
	var sequence uint64

	packet := make([]byte, 8)

	ticker := time.NewTicker(i)
	defer ticker.Stop()
	for {

		binary.LittleEndian.PutUint64(packet, sequence)
		sequence++

		_, err = udpConn.Write(packet)
		if err != nil {
			v.log(LogError, "write error, %s", err)
			return
		}

		select {
		case <-ticker.C:
			// continue loop and send keepalive
		case <-close:
			return
		}
	}
}

// opusSender will listen on the given channel and send any
// pre-encoded opus audio to Discord.  Supposedly.
func (v *VoiceConnection) opusSender(udpConn *net.UDPConn, close <-chan struct{}, opus <-chan []byte, rate, size int) {

	if udpConn == nil || close == nil {
		return
	}

	// VoiceConnection is now ready to receive audio packets
	// TODO: this needs reviewing as I think there must be a better way.
	v.Lock()
	v.Ready = true
	ssrc := v.op2.SSRC
	v.Unlock()
	defer func() {
		v.Lock()
		v.Ready = false
		v.Unlock()
	}()

	var sequence uint16
	var timestamp uint32
	var recvbuf []byte
	var ok bool
	udpHeader := make([]byte, 12)

	// build the parts that don't change in the udpHeader
	udpHeader[0] = 0x80
	udpHeader[1] = voiceRTPPayloadTypeOpus
	binary.BigEndian.PutUint32(udpHeader[8:], ssrc)

	// start a send loop that loops until buf chan is closed
	ticker := time.NewTicker(time.Millisecond * time.Duration(size/(rate/1000)))
	defer ticker.Stop()
	for {

		// Get data from chan.  If chan is closed, return.
		select {
		case <-close:
			return
		case recvbuf, ok = <-opus:
			if !ok {
				return
			}
			// else, continue loop
		}

		v.RLock()
		speaking := v.speaking
		aead := v.aead
		v.RUnlock()
		if aead == nil {
			// The encryption key hasn't arrived yet.
			continue
		}
		if !speaking {
			err := v.Speaking(true)
			if err != nil {
				v.log(LogError, "error sending speaking packet, %s", err)
			}
		}

		// End-to-end encrypt the frame (a no-op when the call has no DAVE).
		dave := v.daveSession()
		frame := make([]byte, dave.MaxEncryptedFrameSize(len(recvbuf)))
		n, err := dave.Encrypt(ssrc, recvbuf, frame)
		if err != nil {
			v.log(LogWarning, "error encrypting the frame for DAVE, %s", err)
			continue
		}
		frame = frame[:n]

		// Add sequence and timestamp to udpPacket
		binary.BigEndian.PutUint16(udpHeader[2:], sequence)
		binary.BigEndian.PutUint32(udpHeader[4:], timestamp)

		// encrypt the opus data
		// add incrementing nonce counter as per discord's requirements
		nonce := make([]byte, aead.NonceSize())
		binary.LittleEndian.PutUint32(nonce[:4], v.nonceCounter)
		v.nonceCounter++

		sendbuf := aead.Seal(nil, nonce, frame, udpHeader)
		sendbuf = append(sendbuf, nonce[:4]...) // 4 byte nonce to ciphertext appended
		sendbuf = append(append([]byte(nil), udpHeader...), sendbuf...)

		// block here until we're exactly at the right time :)
		// Then send rtp audio packet to Discord over UDP
		select {
		case <-close:
			return
		case <-ticker.C:
			// continue
		}
		_, err = udpConn.Write(sendbuf)

		if err != nil {
			v.log(LogError, "udp write error, %s", err)
			v.log(LogDebug, "voice struct: %#v\n", v)
			return
		}

		if (sequence) == 0xFFFF {
			sequence = 0
		} else {
			sequence++
		}

		if (timestamp + uint32(size)) >= 0xFFFFFFFF {
			timestamp = 0
		} else {
			timestamp += uint32(size)
		}
	}
}

// A Packet contains the headers and content of a received voice packet.
type Packet struct {
	SSRC      uint32
	Sequence  uint16
	Timestamp uint32
	Type      []byte
	Opus      []byte
	PCM       []int16
}

// opusReceiver listens on the UDP socket for incoming packets
// and sends them across the given channel
// NOTE :: This function may change names later.
func (v *VoiceConnection) opusReceiver(udpConn *net.UDPConn, close <-chan struct{}, c chan *Packet) {

	if udpConn == nil || close == nil {
		return
	}

	recvbuf := make([]byte, 2048)

	for {
		rlen, err := udpConn.Read(recvbuf)
		if err != nil {
			// Detect if we have been closed manually. If a Close() has already
			// happened, the udp connection we are listening on will be different
			// to the current session.
			v.RLock()
			sameConnection := v.udpConn == udpConn
			v.RUnlock()
			if sameConnection {

				v.log(LogError, "udp read error, %s, %s", v.endpoint, err)
				v.log(LogDebug, "voice struct: %#v\n", v)

				go v.reconnect()
			}
			return
		}

		select {
		case <-close:
			return
		default:
			// continue loop
		}

		v.recvPackets.Add(1)

		// Skip anything except RTP v2 packets that carry Opus audio.
		// RTP v2 => top two bits are 10 (0x80).
		if rlen < 12 || (recvbuf[0]&0xC0) != 0x80 || (recvbuf[1]&0x7F) != voiceRTPPayloadTypeOpus {
			v.recvNotAudio.Add(1)
			continue
		}

		// build a audio packet struct
		p := Packet{}
		p.Type = []byte{recvbuf[0], recvbuf[1]}
		p.Sequence = binary.BigEndian.Uint16(recvbuf[2:4])
		p.Timestamp = binary.BigEndian.Uint32(recvbuf[4:8])
		p.SSRC = binary.BigEndian.Uint32(recvbuf[8:12])

		// RTP header parsing for *_rtpsize AEAD modes:
		// - base RTP header is 12 bytes + 4 bytes per CSRC (CC).
		// - if extension bit (X) is set, ONLY the 4-byte extension preamble is unencrypted/AAD;
		//   the extension payload is encrypted and must be stripped after decryption.
		cc := int(recvbuf[0] & 0x0F)
		hasExt := (recvbuf[0] & 0x10) != 0
		hasPadding := (recvbuf[0] & 0x20) != 0

		baseHeaderLen := 12 + (4 * cc)
		if rlen < baseHeaderLen {
			v.recvNotAudio.Add(1)
			continue
		}

		aadLen := baseHeaderLen
		extPayloadBytes := 0

		if hasExt {
			if rlen < baseHeaderLen+4 {
				v.recvNotAudio.Add(1)
				continue
			}
			// Extension length is in 32-bit words at the end of the extension preamble.
			extLenWords := int(binary.BigEndian.Uint16(recvbuf[baseHeaderLen+2 : baseHeaderLen+4]))
			extPayloadBytes = extLenWords * 4
			aadLen = baseHeaderLen + 4
		}

		// decrypt opus data
		payload := recvbuf[aadLen:rlen]
		if len(payload) < 4 {
			v.recvNotAudio.Add(1)
			continue
		}

		v.RLock()
		aead := v.aead
		v.RUnlock()
		if aead == nil {
			v.recvTransportFailed.Add(1)
			continue
		}

		nonce := make([]byte, aead.NonceSize())
		copy(nonce, payload[len(payload)-4:])
		cipherTextPayload := payload[:len(payload)-4]

		// AAD must cover the unencrypted header portion.
		plain, err := aead.Open(nil, nonce, cipherTextPayload, recvbuf[:aadLen])
		if err != nil {
			v.recvTransportFailed.Add(1)
			continue
		}

		// If header extensions are present, strip decrypted extension payload to get to Opus.
		if extPayloadBytes > 0 {
			if len(plain) < extPayloadBytes {
				v.recvEmpty.Add(1)
				continue
			}
			plain = plain[extPayloadBytes:]
		}

		// RTP padding is at the end of the payload; its last byte is its length.
		if hasPadding && len(plain) > 0 {
			paddingLen := int(plain[len(plain)-1])
			if paddingLen > 0 && paddingLen <= len(plain) {
				plain = plain[:len(plain)-paddingLen]
			}
		}

		// A packet with nothing but padding carries no audio.
		if len(plain) == 0 {
			v.recvEmpty.Add(1)
			continue
		}

		// Decrypt the end-to-end encryption layer. The keys are per user, so
		// until Discord says who an SSRC belongs to, the frame can't be decrypted.
		dave := v.daveSession()
		userID := godave.UserID(v.UserIDForSSRC(p.SSRC))
		if userID == "" {
			v.recvUnknownUser.Add(1)
		}
		opus := make([]byte, dave.MaxDecryptedFrameSize(userID, len(plain)))
		n, err := dave.Decrypt(userID, plain, opus)
		if err != nil {
			v.recvDAVEFailed.Add(1)
			v.recvLastDAVEError.Store(err.Error())
			v.log(LogDebug, "can't decrypt a DAVE frame from SSRC %d, %s", p.SSRC, err)
			continue
		}
		p.Opus = opus[:n]
		v.recvDelivered.Add(1)

		if c != nil {
			select {
			case c <- &p:
			case <-close:
				return
			}
		}
	}
}

// Reconnect will close down a voice connection then immediately try to
// reconnect to that session.
// NOTE : This func is messy and a WIP while I find what works.
// It will be cleaned up once a proven stable option is flushed out.
// aka: this is ugly shit code, please don't judge too harshly.
func (v *VoiceConnection) reconnect() {

	v.log(LogInformational, "called")

	v.Lock()
	if v.reconnecting {
		v.log(LogInformational, "already reconnecting to channel %s, exiting", v.ChannelID)
		v.Unlock()
		return
	}
	v.reconnecting = true
	v.Unlock()

	defer func() {
		v.Lock()
		v.reconnecting = false
		v.Unlock()
	}()

	// Close any currently open connections
	v.Close()

	wait := time.Duration(1)

	for {

		<-time.After(wait * time.Second)
		wait *= 2
		if wait > 600 {
			wait = 600
		}

		// Don't come back to a channel the application has left in the meantime.
		v.RLock()
		disconnected := v.disconnected
		v.RUnlock()
		if disconnected {
			v.log(LogInformational, "not reconnecting to channel %s: the connection was disconnected", v.ChannelID)
			return
		}

		if v.session.DataReady == false || v.session.wsConn == nil {
			v.log(LogInformational, "cannot reconnect to channel %s with unready session", v.ChannelID)
			continue
		}

		v.log(LogInformational, "trying to reconnect to channel %s", v.ChannelID)

		_, err := v.session.ChannelVoiceJoin(v.GuildID, v.ChannelID, v.mute, v.deaf)
		if err == nil {
			v.log(LogInformational, "successfully reconnected to channel %s", v.ChannelID)
			return
		}

		v.log(LogInformational, "error reconnecting to channel %s, %s", v.ChannelID, err)

		// if the reconnect above didn't work lets just send a disconnect
		// packet to reset things.
		// Send a OP4 with a nil channel to disconnect
		data := voiceChannelJoinOp{4, voiceChannelJoinData{&v.GuildID, nil, true, true}}
		v.session.wsMutex.Lock()
		err = v.session.wsConn.WriteJSON(data)
		v.session.wsMutex.Unlock()
		if err != nil {
			v.log(LogError, "error sending disconnect packet, %s", err)
		}

	}
}
