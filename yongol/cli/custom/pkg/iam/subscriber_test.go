package iam

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/tongmun/tongmun/go/pkg/tongmun"
)

func TestSubscriberConfig(t *testing.T) {
	s := new(server)
	t.Setenv("TONGMUN_CLIENT_URL", "")
	if err := s.subscribe(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TONGMUN_CLIENT_INSTANCE", "roleman")
	for _, k := range []string{"CA", "KEY", "CERT"} {
		t.Setenv("TONGMUN_CLIENT_"+k+"_FILE", t.TempDir()+"/missing")
	}
	for _, bad := range []string{"ws://127.0.0.1:8443/ws", "wss://user@host:8443/ws", "wss://host:8443/ws?x", "wss://host:8443/ws#x", "wss://host/ws", "wss://host:8443/foo"} {
		t.Setenv("TONGMUN_CLIENT_URL", bad)
		if checkSubscriber() == nil {
			t.Error("invalid URL accepted")
		}
	}
	t.Setenv("TONGMUN_CLIENT_URL", "wss://msgman.msgman.svc:8443/ws")
	if err := checkSubscriber(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := s.subscribe(ctx); err != nil || ctx.Err() == nil {
		t.Fatal("retry must wait for cancellation", err)
	}
	t.Setenv("TONGMUN_CLIENT_INSTANCE", "other")
	if checkSubscriber() == nil {
		t.Fatal("instance accepted")
	}
	t.Setenv("TONGMUN_CLIENT_INSTANCE", "roleman")
	t.Setenv("TONGMUN_CLIENT_KEY_FILE", "")
	if checkSubscriber() == nil {
		t.Fatal("missing key accepted")
	}
}

func TestSubscriberConsumption(t *testing.T) {
	self, other := "roleman", "other"
	dbError := errors.New("transaction failed")
	for _, tc := range []struct {
		name    string
		mutate  func(*tongmun.Message)
		failure error
		want    string
	}{
		{"broadcast", func(*tongmun.Message) {}, nil, "review ack"},
		{"addressed", func(m *tongmun.Message) { m.Recipient = &self }, nil, "review ack"},
		{"other", func(m *tongmun.Message) { m.Recipient = &other }, nil, "ack"},
		{"publisher", func(m *tongmun.Message) { m.Publisher = "other" }, nil, "ack"},
		{"topic", func(m *tongmun.Message) { m.Topic = "other" }, nil, "ack"},
		{"command", func(m *tongmun.Message) { m.Kind = "command" }, nil, "ack"},
		{"failure", func(*tongmun.Message) {}, dbError, "review "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := tongmun.Message{ID: "x", Publisher: "auditman", Topic: "audit.incident", Kind: "report"}
			tc.mutate(&m)
			var got string
			review := func(context.Context, tongmun.Message) error { got += "review "; return tc.failure }
			ack := func(_ context.Context, msg tongmun.Message) error {
				if msg.ID != "x" {
					t.Fatal("wrong receipt")
				}
				got += "ack"
				return nil
			}
			if err := consumeAudit(context.Background(), m, review, ack); err != tc.failure || got != tc.want {
				t.Fatal(got, err)
			}
		})
	}
}
