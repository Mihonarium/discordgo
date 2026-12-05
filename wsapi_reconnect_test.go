package discordgo

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// TestOpenWhenTheSessionIsRejected checks that Open returns when Discord answers a Resume
// with Invalid Session. It used to wait forever for a lock it was holding itself, which
// left the session disconnected for good after a dropped connection.
func TestOpenWhenTheSessionIsRejected(t *testing.T) {
	var connections atomic.Int32
	ops := make(chan int, 4)
	upgrader := websocket.Upgrader{}
	var wsURL string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		n := connections.Add(1)
		_ = ws.WriteJSON(map[string]interface{}{"op": 10, "d": map[string]interface{}{"heartbeat_interval": 45000}})
		var first struct {
			Op int `json:"op"`
		}
		if err := ws.ReadJSON(&first); err != nil {
			return
		}
		ops <- first.Op
		if n == 1 {
			_ = ws.WriteJSON(map[string]interface{}{"op": 9, "d": false})
		} else {
			_ = ws.WriteJSON(map[string]interface{}{"op": 0, "s": 1, "t": "READY", "d": map[string]interface{}{
				"v": 9, "session_id": "new-session", "resume_gateway_url": wsURL, "user": map[string]interface{}{"id": "1"},
			}})
		}
		for {
			if _, _, err := ws.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer server.Close()
	wsURL = "ws" + strings.TrimPrefix(server.URL, "http")

	s, err := New("Bot test")
	if err != nil {
		t.Fatal(err)
	}
	// A session that was connected before and will try to resume.
	s.gateway, s.resumeGatewayURL, s.sessionID = wsURL, wsURL, "old-session"
	atomic.StoreInt64(s.sequence, 42)

	open := func() error {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- s.Open() }()
		select {
		case err := <-done:
			return err
		case <-time.After(5 * time.Second):
			t.Fatal("Open didn't return: it is stuck")
			return nil
		}
	}

	if err := open(); !errors.Is(err, ErrGatewaySessionRejected) {
		t.Fatalf("Open returned %v; want ErrGatewaySessionRejected", err)
	}
	if op := <-ops; op != 6 {
		t.Errorf("the first connection sent op %d; want a Resume (6)", op)
	}
	if !s.TryLock() {
		t.Fatal("the session is still locked after Open returned")
	}
	if s.sessionID != "" || atomic.LoadInt64(s.sequence) != 0 || s.wsConn != nil {
		t.Errorf("the rejected session wasn't forgotten: id %q, sequence %d, connection %v", s.sessionID, atomic.LoadInt64(s.sequence), s.wsConn != nil)
	}
	s.Unlock()

	// The next attempt starts over with an Identify and succeeds.
	if err := open(); err != nil {
		t.Fatalf("the second Open failed: %v", err)
	}
	if op := <-ops; op != 2 {
		t.Errorf("the second connection sent op %d; want an Identify (2)", op)
	}
	_ = s.Close()
}
