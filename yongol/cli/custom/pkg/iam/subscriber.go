package iam

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/tongmun/tongmun/go/pkg/tongmun"
)

const auditTopic = "audit.incident"

// 설정 자체의 오류와 일시적인 Secret 마운트·인증서 갱신 실패를 구분한다.
func checkSubscriber() error {
	raw := os.Getenv("TONGMUN_CLIENT_URL")
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "wss" || u.Hostname() == "" || u.User != nil || u.EscapedPath() != "/ws" || strings.ContainsAny(raw, "?#") {
		return errors.New("MsgMan 주소는 wss://host:port/ws 형식이어야 합니다")
	}
	if port, err := strconv.ParseUint(u.Port(), 10, 16); err != nil || port == 0 {
		return errors.New("MsgMan 포트를 확인하세요")
	}
	if os.Getenv("TONGMUN_CLIENT_INSTANCE") != "roleman" {
		return errors.New("감사 구독 인스턴스는 roleman이어야 합니다")
	}
	for _, name := range []string{"TONGMUN_CLIENT_CA_FILE", "TONGMUN_CLIENT_CERT_FILE", "TONGMUN_CLIENT_KEY_FILE"} {
		if strings.TrimSpace(os.Getenv(name)) == "" {
			return errors.New("감사 구독에 필요한 인증서 설정이 없습니다")
		}
	}
	return nil
}

func (s *server) subscribe(ctx context.Context) error {
	if err := checkSubscriber(); err != nil {
		return err
	}
	raw := os.Getenv("TONGMUN_CLIENT_URL")
	if raw == "" {
		return nil
	}
	delay := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		s.runSubscriber(ctx, raw)
		if ctx.Err() != nil {
			return nil
		}
		if time.Since(start) >= time.Minute {
			delay = time.Second
		}
		log.Printf("RoleMan 감사 구독이 끊겼습니다. %s 후 다시 연결합니다.", delay)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
		delay = min(30*time.Second, delay*2)
	}
	return nil
}

func (s *server) runSubscriber(ctx context.Context, raw string) {
	roots := x509.NewCertPool()
	ca, err := os.ReadFile(os.Getenv("TONGMUN_CLIENT_CA_FILE"))
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return
	}
	cert, err := tls.LoadX509KeyPair(os.Getenv("TONGMUN_CLIENT_CERT_FILE"), os.Getenv("TONGMUN_CLIENT_KEY_FILE"))
	if err != nil {
		return
	}
	dial, cancel := context.WithTimeout(ctx, 10*time.Second)
	client, err := tongmun.Connect(dial, tongmun.Config{URL: raw, Instance: "roleman", RootCAs: roots, ClientCertificate: &cert, Subscribe: []string{auditTopic}})
	cancel()
	if err != nil {
		return
	}
	defer client.Close()
	for ctx.Err() == nil {
		msg, err := client.Receive(ctx)
		if err != nil {
			return
		}
		if consumeAudit(ctx, msg, s.reviewIncident, client.Ack) != nil {
			return
		}
	}
}

// 잘못 배달된 건은 소비만 한다. 검토 중 저장 오류가 난 건은 ACK 없이 재연결한다.
func consumeAudit(ctx context.Context, msg tongmun.Message, review, ack func(context.Context, tongmun.Message) error) error {
	if msg.Publisher == "auditman" && msg.Topic == auditTopic && msg.Kind == "report" && (msg.Recipient == nil || *msg.Recipient == "roleman") {
		work, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := review(work, msg)
		cancel()
		if err != nil {
			return err
		}
	}
	confirm, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return ack(confirm, msg)
}
