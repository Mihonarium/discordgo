package discordgo

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/disgoorg/godave"
	"github.com/gorilla/websocket"
)

// fakeDAVE is a DAVE session that records what the voice connection tells it
// and "encrypts" by flipping every bit and appending the sender's user ID.
type fakeDAVE struct {
	mu        sync.Mutex
	calls     []string
	callbacks godave.Callbacks
	userID    godave.UserID
}

func (f *fakeDAVE) record(format string, args ...interface{}) {
	f.mu.Lock()
	f.calls = append(f.calls, fmt.Sprintf(format, args...))
	f.mu.Unlock()
}

func (f *fakeDAVE) has(call string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if c == call {
			return true
		}
	}
	return false
}

func (f *fakeDAVE) MaxSupportedProtocolVersion() int { return 1 }
func (f *fakeDAVE) Ready() bool                      { return true }
func (f *fakeDAVE) Close() error                     { f.record("close"); return nil }
func (f *fakeDAVE) SetChannelID(id godave.ChannelID) { f.record("channel %d", id) }
func (f *fakeDAVE) AssignSsrcToCodec(ssrc uint32, codec godave.Codec) {
	f.record("codec %d %d", ssrc, codec)
}
func (f *fakeDAVE) MaxEncryptedFrameSize(frameSize int) int { return frameSize + 32 }
func (f *fakeDAVE) Encrypt(_ uint32, frame []byte, out []byte) (int, error) {
	return copy(out, fakeDAVESeal(string(f.userID), frame)), nil
}
func (f *fakeDAVE) MaxDecryptedFrameSize(_ godave.UserID, frameSize int) int { return frameSize }
func (f *fakeDAVE) Decrypt(userID godave.UserID, frame []byte, out []byte) (int, error) {
	suffix := []byte("|" + string(userID))
	if userID == "" || !bytes.HasSuffix(frame, suffix) {
		return 0, fmt.Errorf("no key for user %q", userID)
	}
	body := frame[:len(frame)-len(suffix)]
	for i := range body {
		out[i] = ^body[i]
	}
	return len(body), nil
}
func (f *fakeDAVE) AddUser(userID godave.UserID)    { f.record("add %s", userID) }
func (f *fakeDAVE) RemoveUser(userID godave.UserID) { f.record("remove %s", userID) }
func (f *fakeDAVE) OnSelectProtocolAck(version uint16) {
	f.record("ack %d", version)
	_ = f.callbacks.SendMLSKeyPackage([]byte{9, 9})
}
func (f *fakeDAVE) OnDavePrepareTransition(id uint16, version uint16) {
	f.record("prepare transition %d %d", id, version)
}
func (f *fakeDAVE) OnDaveExecuteTransition(id uint16) { f.record("execute transition %d", id) }
func (f *fakeDAVE) OnDavePrepareEpoch(epoch int, version uint16) {
	f.record("prepare epoch %d %d", epoch, version)
}
func (f *fakeDAVE) OnDaveMLSExternalSenderPackage(p []byte) { f.record("external sender %x", p) }
func (f *fakeDAVE) OnDaveMLSProposals(p []byte) {
	f.record("proposals %x", p)
	_ = f.callbacks.SendMLSCommitWelcome([]byte{8})
}
func (f *fakeDAVE) OnDaveMLSPrepareCommitTransition(id uint16, p []byte) {
	f.record("commit %d %x", id, p)
	_ = f.callbacks.SendInvalidCommitWelcome(id)
}
func (f *fakeDAVE) OnDaveMLSWelcome(id uint16, p []byte) {
	f.record("welcome %d %x", id, p)
	_ = f.callbacks.SendReadyForTransition(id)
}

func fakeDAVESeal(userID string, frame []byte) []byte {
	out := make([]byte, len(frame))
	for i := range frame {
		out[i] = ^frame[i]
	}
	return append(out, []byte("|"+userID)...)
}

// TestVoiceGatewayV8WithDAVE runs a voice connection against a fake voice
// server and checks the whole handshake, the DAVE messages in both directions,
// and that audio is decrypted on receive and encrypted on send.
func TestVoiceGatewayV8WithDAVE(t *testing.T) {
	for _, mode := range []string{voiceModeAES256GCM, voiceModeXChaCha20Poly1305} {
		t.Run(mode, func(t *testing.T) { testVoiceGateway(t, mode) })
	}
}

func testVoiceGateway(t *testing.T, mode string) {
	const (
		ourSSRC   = 111
		theirSSRC = 222
		theirUser = "4242"
	)
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	aead, err := newVoiceAEAD(mode, secret)
	if err != nil {
		t.Fatal(err)
	}

	// The fake voice server's UDP side.
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	udpPort := udp.LocalAddr().(*net.UDPAddr).Port

	// What the fake gateway received from the client, by opcode.
	type received struct {
		op      int
		data    json.RawMessage
		payload []byte
	}
	fromClient := make(chan received, 64)
	toClient := make(chan []byte, 64)
	sendJSON := func(op int, seq int, d interface{}) {
		msg := map[string]interface{}{"op": op, "d": d}
		if seq > 0 {
			msg["seq"] = seq
		}
		raw, _ := json.Marshal(msg)
		toClient <- raw
	}
	sendBinary := func(op byte, seq uint16, payload []byte) {
		raw := []byte{0, 0, op}
		binary.BigEndian.PutUint16(raw, seq)
		toClient <- append([]byte{0xB1}, append(raw, payload...)...) // 0xB1 marks a binary message for the writer below
	}

	var requestURL string
	upgrader := websocket.Upgrader{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestURL = r.URL.String()
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		go func() {
			for raw := range toClient {
				if len(raw) > 0 && raw[0] == 0xB1 {
					_ = ws.WriteMessage(websocket.BinaryMessage, raw[1:])
				} else {
					_ = ws.WriteMessage(websocket.TextMessage, raw)
				}
			}
		}()
		for {
			messageType, raw, err := ws.ReadMessage()
			if err != nil {
				return
			}
			if messageType == websocket.BinaryMessage {
				fromClient <- received{op: int(raw[0]), payload: raw[1:]}
				continue
			}
			var e struct {
				Op int             `json:"op"`
				D  json.RawMessage `json:"d"`
			}
			if json.Unmarshal(raw, &e) == nil {
				fromClient <- received{op: e.Op, data: e.D}
			}
		}
	}))
	defer server.Close()
	defer close(toClient)

	expect := func(op int) received {
		t.Helper()
		deadline := time.After(5 * time.Second)
		for {
			select {
			case got := <-fromClient:
				if got.op == op {
					return got
				}
				if got.op != voiceOpHeartbeat {
					t.Logf("skipping op %d while waiting for op %d", got.op, op)
				}
			case <-deadline:
				t.Fatalf("the client didn't send op %d", op)
			}
		}
	}

	dave := &fakeDAVE{}
	s := &Session{
		Dialer:           &websocket.Dialer{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		VoiceConnections: map[string]*VoiceConnection{},
		DAVESessionCreate: func(_ *slog.Logger, userID godave.UserID, callbacks godave.Callbacks) godave.Session {
			dave.userID, dave.callbacks = userID, callbacks
			return dave
		},
	}
	v := &VoiceConnection{
		session: s, UserID: "1000", GuildID: "2000", ChannelID: "3000",
		sessionID: "session", token: "token", endpoint: strings.TrimPrefix(server.URL, "https://"),
	}
	s.VoiceConnections[v.GuildID] = v
	if err := v.open(); err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	// Hello -> Identify
	sendJSON(voiceOpHello, 0, map[string]interface{}{"v": 8, "heartbeat_interval": 50})
	var identify struct {
		ServerID string `json:"server_id"`
		UserID   string `json:"user_id"`
		Session  string `json:"session_id"`
		Token    string `json:"token"`
		MaxDAVE  *int   `json:"max_dave_protocol_version"`
	}
	if err := json.Unmarshal(expect(voiceOpIdentify).data, &identify); err != nil {
		t.Fatal(err)
	}
	if identify.ServerID != "2000" || identify.UserID != "1000" || identify.Session != "session" ||
		identify.Token != "token" || identify.MaxDAVE == nil || *identify.MaxDAVE != 1 {
		t.Fatalf("unexpected identify: %+v", identify)
	}
	if requestURL != "/?v=8" {
		t.Errorf("connected to %q; want gateway version 8", requestURL)
	}
	if !dave.has("channel 3000") {
		t.Error("the DAVE session wasn't told the channel before the handshake")
	}

	// Ready -> IP discovery over UDP -> Select Protocol
	sendJSON(voiceOpReady, 1, map[string]interface{}{
		"ssrc": ourSSRC, "ip": "127.0.0.1", "port": udpPort,
		"modes": []string{"xsalsa20_poly1305", voiceModeXChaCha20Poly1305, mode},
	})
	discovery := make([]byte, 128)
	_ = udp.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, clientAddr, err := udp.ReadFromUDP(discovery)
	if err != nil || n != 74 || binary.BigEndian.Uint32(discovery[4:]) != ourSSRC {
		t.Fatalf("unexpected IP discovery packet: %d bytes, %v", n, err)
	}
	reply := make([]byte, 74)
	binary.BigEndian.PutUint16(reply, 2)
	binary.BigEndian.PutUint16(reply[2:], 70)
	copy(reply[8:], "203.0.113.7")
	binary.BigEndian.PutUint16(reply[72:], 54321)
	if _, err := udp.WriteToUDP(reply, clientAddr); err != nil {
		t.Fatal(err)
	}
	var selected struct {
		Protocol string `json:"protocol"`
		Data     struct {
			Address string `json:"address"`
			Port    int    `json:"port"`
			Mode    string `json:"mode"`
		} `json:"data"`
	}
	if err := json.Unmarshal(expect(voiceOpSelectProtocol).data, &selected); err != nil {
		t.Fatal(err)
	}
	wantMode := voiceModeAES256GCM // preferred whenever it is offered
	if mode == voiceModeXChaCha20Poly1305 {
		wantMode = voiceModeXChaCha20Poly1305
	}
	if selected.Protocol != "udp" || selected.Data.Address != "203.0.113.7" || selected.Data.Port != 54321 || selected.Data.Mode != wantMode {
		t.Fatalf("unexpected select protocol: %+v", selected)
	}

	// Session Description -> the DAVE session starts and sends its key package
	key := make([]int, len(secret))
	for i, b := range secret {
		key[i] = int(b)
	}
	sendJSON(voiceOpSessionDescription, 2, map[string]interface{}{"mode": mode, "secret_key": key, "dave_protocol_version": 1})
	if got := expect(voiceOpDAVEMLSKeyPackage); !bytes.Equal(got.payload, []byte{9, 9}) {
		t.Errorf("unexpected key package: %x", got.payload)
	}
	if !dave.has("ack 1") || !dave.has(fmt.Sprintf("codec %d %d", ourSSRC, godave.CodecOpus)) {
		t.Errorf("the DAVE session wasn't started: %v", dave.calls)
	}

	// The DAVE messages from the gateway, text and binary, and the replies to them
	sendJSON(voiceOpClientsConnect, 3, map[string]interface{}{"user_ids": []string{theirUser, "777"}})
	sendJSON(voiceOpSpeaking, 4, map[string]interface{}{"user_id": theirUser, "ssrc": theirSSRC, "speaking": 1})
	sendJSON(voiceOpDAVEPrepareEpoch, 5, map[string]interface{}{"epoch": 1, "protocol_version": 1})
	sendBinary(voiceOpDAVEMLSExternalSender, 6, []byte{0xE5})
	sendBinary(voiceOpDAVEMLSProposals, 7, []byte{0x01, 0x02})
	if got := expect(voiceOpDAVEMLSCommitWelcome); !bytes.Equal(got.payload, []byte{8}) {
		t.Errorf("unexpected commit: %x", got.payload)
	}
	sendBinary(voiceOpDAVEMLSAnnounceCommit, 8, []byte{0, 5, 0xC0})
	if got := expect(voiceOpDAVEMLSInvalidCommitWelcome); string(got.data) != `{"transition_id":5}` {
		t.Errorf("unexpected invalid-commit message: %s", got.data)
	}
	sendBinary(voiceOpDAVEMLSWelcome, 9, []byte{0, 7, 0xAA, 0xBB})
	if got := expect(voiceOpDAVETransitionReady); string(got.data) != `{"transition_id":7}` {
		t.Errorf("unexpected ready-for-transition message: %s", got.data)
	}
	sendJSON(voiceOpDAVEPrepareTransition, 10, map[string]interface{}{"transition_id": 7, "protocol_version": 1})
	sendJSON(voiceOpDAVEExecuteTransition, 11, map[string]interface{}{"transition_id": 7})
	sendJSON(voiceOpClientDisconnect, 12, map[string]interface{}{"user_id": "777"})

	// Heartbeats acknowledge the last sequence number
	deadline := time.Now().Add(5 * time.Second)
	for {
		var hb voiceHeartbeatData
		if err := json.Unmarshal(expect(voiceOpHeartbeat).data, &hb); err != nil {
			t.Fatal(err)
		}
		if hb.SeqAck == 12 && hb.T > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("heartbeats don't acknowledge sequence 12; last was %d", hb.SeqAck)
		}
	}
	for _, call := range []string{
		"add " + theirUser, "add 777", "prepare epoch 1 1", "external sender e5", "proposals 0102",
		"commit 5 c0", "welcome 7 aabb", "prepare transition 7 1", "execute transition 7", "remove 777",
	} {
		if !dave.has(call) {
			t.Errorf("the DAVE session didn't get %q; it got %v", call, dave.calls)
		}
	}
	if got := v.UserIDForSSRC(theirSSRC); got != theirUser {
		t.Errorf("SSRC %d is mapped to %q", theirSSRC, got)
	}

	// Receiving: an RTP packet with a header extension and padding, encrypted
	// for transport, carrying a DAVE frame from the other user.
	opus := []byte("opus frame from the other user")
	rtp := func(ssrc uint32, frame []byte) []byte {
		header := []byte{0x80 | 0x10 | 0x20, voiceRTPPayloadTypeOpus, 0, 7, 0, 0, 3, 0xC0, 0, 0, 0, 0, 0xBE, 0xDE, 0, 1}
		binary.BigEndian.PutUint32(header[8:], ssrc)
		body := append([]byte{1, 2, 3, 4}, frame...) // 4 bytes of (encrypted) extension payload
		body = append(body, 0, 0, 3)                 // 3 bytes of RTP padding
		nonce := make([]byte, aead.NonceSize())
		binary.LittleEndian.PutUint32(nonce, 99)
		packet := aead.Seal(append([]byte(nil), header...), nonce, body, header)
		return append(packet, nonce[:4]...)
	}
	if _, err := udp.WriteToUDP(rtp(theirSSRC, fakeDAVESeal(theirUser, opus)), clientAddr); err != nil {
		t.Fatal(err)
	}
	select {
	case p := <-v.OpusRecv:
		if p.SSRC != theirSSRC || p.Sequence != 7 || p.Timestamp != 960 || !bytes.Equal(p.Opus, opus) {
			t.Errorf("unexpected packet: %+v, opus %q", p, p.Opus)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no audio was received")
	}
	// A frame from an SSRC Discord hasn't announced can't be decrypted and is dropped.
	if _, err := udp.WriteToUDP(rtp(333, fakeDAVESeal("555", opus)), clientAddr); err != nil {
		t.Fatal(err)
	}
	select {
	case p := <-v.OpusRecv:
		t.Errorf("audio from an unknown SSRC was passed on: %+v", p)
	case <-time.After(200 * time.Millisecond):
	}

	// A packet that doesn't decrypt with the transport key, and one that isn't audio.
	broken := rtp(theirSSRC, fakeDAVESeal(theirUser, opus))
	broken[len(broken)-6] ^= 0xFF
	if _, err := udp.WriteToUDP(broken, clientAddr); err != nil {
		t.Fatal(err)
	}
	if _, err := udp.WriteToUDP([]byte{0x80, 0xC9, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, clientAddr); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for {
		stats := v.ReceiveStats()
		if stats.Packets == 4 && stats.Delivered == 1 && stats.DAVEFailed == 1 && stats.UnknownUser == 1 &&
			stats.TransportFailed == 1 && stats.NotAudio == 1 && stats.SpeakingUpdates == 1 && stats.LastDAVEError != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("unexpected receive counters: %+v", stats)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Sending: the frame is DAVE-encrypted, then encrypted for transport.
	v.OpusSend <- []byte("our opus frame")
	var speaking struct {
		Speaking int    `json:"speaking"`
		SSRC     uint32 `json:"ssrc"`
	}
	if err := json.Unmarshal(expect(voiceOpSpeaking).data, &speaking); err != nil || speaking.Speaking != 1 || speaking.SSRC != ourSSRC {
		t.Errorf("unexpected speaking message: %+v, %v", speaking, err)
	}
	packet := make([]byte, 2048)
	for {
		_ = udp.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, _, err = udp.ReadFromUDP(packet)
		if err != nil {
			t.Fatalf("no audio was sent: %v", err)
		}
		if n > 12 && packet[1] == voiceRTPPayloadTypeOpus {
			break // not a keep-alive
		}
	}
	nonce := make([]byte, aead.NonceSize())
	copy(nonce, packet[n-4:n])
	sent, err := aead.Open(nil, nonce, packet[12:n-4], packet[:12])
	if err != nil {
		t.Fatalf("the sent packet doesn't decrypt: %v", err)
	}
	if binary.BigEndian.Uint32(packet[8:]) != ourSSRC || !bytes.Equal(sent, fakeDAVESeal("1000", []byte("our opus frame"))) {
		t.Errorf("unexpected sent frame: %q", sent)
	}

	// There is no main gateway in this test to announce the leave to.
	v.Lock()
	v.sessionID = ""
	v.Unlock()
	if err := v.Disconnect(); err != nil || !dave.has("close") {
		t.Errorf("the DAVE session wasn't closed on disconnect: %v", err)
	}
	if _, exists := s.VoiceConnections[v.GuildID]; exists {
		t.Error("the voice connection wasn't forgotten on disconnect")
	}

	// A reconnect that was already under way must not bring the connection back.
	v.reconnect()
	if _, exists := s.VoiceConnections[v.GuildID]; exists {
		t.Error("the voice connection came back after a disconnect")
	}
}

func TestChooseVoiceMode(t *testing.T) {
	if mode, err := chooseVoiceMode([]string{"xsalsa20_poly1305", voiceModeXChaCha20Poly1305}); err != nil || mode != voiceModeXChaCha20Poly1305 {
		t.Errorf("got %q, %v", mode, err)
	}
	if mode, err := chooseVoiceMode([]string{voiceModeXChaCha20Poly1305, voiceModeAES256GCM}); err != nil || mode != voiceModeAES256GCM {
		t.Errorf("got %q, %v", mode, err)
	}
	if _, err := chooseVoiceMode([]string{"xsalsa20_poly1305"}); err == nil {
		t.Error("an unsupported mode was accepted")
	}
}
