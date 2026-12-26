package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	webhookPathPrefix        = "/telltale-wh/"
	webhookMaxRequests       = 32
	webhookMaxBodyBytes      = 64 << 10
	webhookReadHeaderTimeout = 5 * time.Second
	webhookMaxHeaderBytes    = 16 << 10
	webhookCertValidity      = 10 * time.Minute
	webhookMaxRefreshWindow  = 7 * 24 * time.Hour
	webhookRefreshSkew       = time.Minute
	webhookAbsurdTTLMs       = int64(864000000) * 1000
	webhookEventDeliveryWait = time.Second
	webhookShutdownTimeout   = 5 * time.Second
	webhookRequestTimeout    = 10 * time.Second
	webhookIdleTimeout       = 15 * time.Second
)

type webhookHarnessConfig struct {
	ListenAddr  string
	CallbackURL string
	TLSCertFile string
	TLSKeyFile  string
}

type webhookHarnessSnapshot struct {
	challengeReceived bool
	challengeVerified bool
	challengeFailed   bool
	eventsReceived    int
	signatureWeak     bool
	webhookIDInvalid  bool
}

type webhookHarness struct {
	server       *http.Server
	listener     net.Listener
	callbackURL  string
	callbackPath string
	secret       string
	secretKey    []byte
	pathToken    string

	mu                sync.Mutex
	requestCount      int
	challengeReceived bool
	challengeVerified bool
	challengeFailed   bool
	eventsReceived    int
	signatureWeak     bool
	webhookIDInvalid  bool

	activity     chan struct{}
	serveDone    chan struct{}
	shutdownOnce sync.Once
}

func startWebhookHarness(cfg webhookHarnessConfig) (*webhookHarness, error) {
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		return nil, errors.New("webhook harness listen address is required")
	}
	base, err := url.Parse(strings.TrimSpace(cfg.CallbackURL))
	if err != nil || base.Scheme != "https" || base.Host == "" || base.Hostname() == "" {
		return nil, errors.New("webhook harness callback URL must be a valid https:// URL")
	}
	if base.User != nil {
		return nil, errors.New("webhook harness callback URL must not contain userinfo")
	}

	var tokenBytes [16]byte
	if _, err := rand.Read(tokenBytes[:]); err != nil {
		return nil, fmt.Errorf("generate webhook callback path token: %w", err)
	}
	pathToken := hex.EncodeToString(tokenBytes[:])
	callbackPath := strings.TrimSuffix(base.Path, "/") + webhookPathPrefix + pathToken

	callbackURL := *base
	callbackURL.User = nil
	callbackURL.Path = callbackPath
	callbackURL.RawPath = ""
	callbackURL.RawQuery = ""
	callbackURL.ForceQuery = false
	callbackURL.Fragment = ""

	var secretBytes [32]byte
	if _, err := rand.Read(secretBytes[:]); err != nil {
		return nil, fmt.Errorf("generate webhook signing secret: %w", err)
	}
	secret := "whsec_" + base64.StdEncoding.EncodeToString(secretBytes[:])

	cert, err := loadWebhookCertificate(cfg, base.Hostname())
	if err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen on webhook address: %w", err)
	}
	if base.Port() == "0" {
		tcpAddr, ok := listener.Addr().(*net.TCPAddr)
		if !ok || tcpAddr.Port <= 0 {
			_ = listener.Close()
			return nil, errors.New("webhook listener did not bind a valid TCP port")
		}
		callbackURL.Host = net.JoinHostPort(base.Hostname(), strconv.Itoa(tcpAddr.Port))
	}
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}
	tlsListener := tls.NewListener(listener, tlsConfig)

	h := &webhookHarness{
		listener:     listener,
		callbackURL:  callbackURL.String(),
		callbackPath: callbackPath,
		secret:       secret,
		secretKey:    secretBytes[:],
		pathToken:    pathToken,
		activity:     make(chan struct{}, 1),
		serveDone:    make(chan struct{}),
	}
	h.server = &http.Server{
		Handler:           http.HandlerFunc(h.handleHTTP),
		ReadHeaderTimeout: webhookReadHeaderTimeout,
		ReadTimeout:       webhookRequestTimeout,
		WriteTimeout:      webhookRequestTimeout,
		IdleTimeout:       webhookIdleTimeout,
		MaxHeaderBytes:    webhookMaxHeaderBytes,
		TLSConfig:         tlsConfig,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	go func() {
		defer close(h.serveDone)
		_ = h.server.Serve(tlsListener)
	}()
	return h, nil
}

func loadWebhookCertificate(cfg webhookHarnessConfig, callbackHost string) (tls.Certificate, error) {
	certFile := strings.TrimSpace(cfg.TLSCertFile)
	keyFile := strings.TrimSpace(cfg.TLSKeyFile)
	switch {
	case certFile == "" && keyFile == "":
		return generateWebhookSelfSignedCertificate(callbackHost)
	case certFile == "" || keyFile == "":
		return tls.Certificate{}, errors.New("webhook TLS certificate and key must be provided together")
	default:
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("load webhook TLS certificate: %w", err)
		}
		return cert, nil
	}
}

func generateWebhookSelfSignedCertificate(callbackHost string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate webhook TLS key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate webhook TLS serial: %w", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "telltale-webhook-harness", Organization: []string{"telltale"}},
		NotBefore:             now,
		NotAfter:              now.Add(webhookCertValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	if host := strings.TrimSpace(callbackHost); host != "" {
		if ip := net.ParseIP(host); ip != nil {
			template.IPAddresses = appendUniqueIP(template.IPAddresses, ip)
		} else {
			template.DNSNames = append(template.DNSNames, host)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("create webhook TLS certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func appendUniqueIP(ips []net.IP, want net.IP) []net.IP {
	for _, ip := range ips {
		if ip.Equal(want) {
			return ips
		}
	}
	return append(ips, want)
}

func (h *webhookHarness) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if !h.beginRequest() {
		_ = r.Body.Close()
		w.Header().Set("Connection", "close")
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	if r.URL.Path != h.callbackPath {
		w.Header().Set("Connection", "close")
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.Header().Set("Connection", "close")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, tooLarge, err := readWebhookBody(r.Body)
	if err != nil {
		w.Header().Set("Connection", "close")
		http.Error(w, "cannot read body", http.StatusBadRequest)
		return
	}
	if tooLarge {
		w.Header().Set("Connection", "close")
		http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
		return
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(body, &envelope); err != nil || envelope == nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if webhookEnvelopeType(envelope) == "verification" {
		h.handleVerification(w, r, body, envelope)
		return
	}
	h.handleDelivery(w, r, body, envelope)
}

func (h *webhookHarness) beginRequest() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.requestCount >= webhookMaxRequests {
		return false
	}
	h.requestCount++
	return true
}

func readWebhookBody(reader io.Reader) ([]byte, bool, error) {
	body, err := io.ReadAll(io.LimitReader(reader, webhookMaxBodyBytes+1))
	if err != nil {
		return nil, false, err
	}
	if len(body) > webhookMaxBodyBytes {
		return nil, true, nil
	}
	return body, false, nil
}

func webhookEnvelopeType(envelope map[string]json.RawMessage) string {
	raw, ok := envelope["type"]
	if !ok {
		return ""
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return ""
	}
	return value
}

func (h *webhookHarness) handleVerification(w http.ResponseWriter, r *http.Request, body []byte, envelope map[string]json.RawMessage) {
	signaturePresent := len(r.Header.Values("webhook-signature")) > 0
	signatureOK := true
	if signaturePresent {
		signatureOK = verifyWebhookRequestSignature(h.secret, h.secretKey, r, body)
	}
	h.mu.Lock()
	h.challengeReceived = true
	if !signatureOK {
		h.challengeFailed = true
		h.signatureWeak = true
		h.mu.Unlock()
		h.signalActivity()
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}
	h.mu.Unlock()

	var challenge string
	rawChallenge, ok := envelope["challenge"]
	if !ok || json.Unmarshal(rawChallenge, &challenge) != nil || strings.TrimSpace(challenge) == "" {
		h.mu.Lock()
		h.challengeFailed = true
		h.mu.Unlock()
		h.signalActivity()
		http.Error(w, "invalid challenge", http.StatusBadRequest)
		return
	}
	payload, err := json.Marshal(map[string]string{"challenge": challenge})
	if err != nil {
		http.Error(w, "cannot encode challenge", http.StatusInternalServerError)
		return
	}
	h.mu.Lock()
	h.challengeVerified = true
	h.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
	h.signalActivity()
}

func (h *webhookHarness) handleDelivery(w http.ResponseWriter, r *http.Request, body []byte, envelope map[string]json.RawMessage) {
	envelopeType := webhookEnvelopeType(envelope)
	isControl := envelopeType == "gap" || envelopeType == "terminated"
	signatureOK := verifyWebhookRequestSignature(h.secret, h.secretKey, r, body)

	if isControl {
		h.mu.Lock()
		if !signatureOK {
			h.signatureWeak = true
		}
		h.mu.Unlock()
		if !signatureOK {
			http.Error(w, "invalid signature", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}

	webhookID := strings.TrimSpace(r.Header.Get("webhook-id"))
	eventID := ""
	if rawEventID, ok := envelope["eventId"]; ok {
		_ = json.Unmarshal(rawEventID, &eventID)
	}
	h.mu.Lock()
	h.eventsReceived++
	if !signatureOK && (webhookID != "" || len(r.Header.Values("webhook-signature")) == 0) {
		h.signatureWeak = true
	}
	if webhookID == "" || (eventID != "" && webhookID == eventID) {
		h.webhookIDInvalid = true
	}
	h.mu.Unlock()
	h.signalActivity()
	if !signatureOK {
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *webhookHarness) signalActivity() {
	select {
	case h.activity <- struct{}{}:
	default:
	}
}

func verifyWebhookRequestSignature(secretText string, secretKey []byte, r *http.Request, rawBody []byte) bool {
	signatureValues := r.Header.Values("webhook-signature")
	if len(signatureValues) == 0 {
		return false
	}
	webhookID := r.Header.Get("webhook-id")
	timestamp := r.Header.Get("webhook-timestamp")

	keys := make([][]byte, 0, 2)
	if len(secretKey) > 0 {
		keys = append(keys, secretKey)
	}
	if secretText != "" {
		keys = append(keys, []byte(secretText))
	}
	if len(keys) == 0 {
		return false
	}

	for _, headerValue := range signatureValues {
		for _, token := range strings.Fields(headerValue) {
			if version, payload, hasVersion := strings.Cut(token, ","); hasVersion {
				if version != "v1" {
					continue
				}
				if decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(payload)); err == nil {
					if verifyWebhookHMAC(keys, webhookID, timestamp, rawBody, decoded) {
						return true
					}
				}
				continue
			}
			if decoded, err := base64.StdEncoding.DecodeString(token); err == nil {
				if verifyWebhookHMAC(keys, webhookID, timestamp, rawBody, decoded) {
					return true
				}
			}
			if decoded, err := hex.DecodeString(token); err == nil {
				if verifyWebhookHMAC(keys, webhookID, timestamp, rawBody, decoded) {
					return true
				}
			}
		}
	}
	return false
}

func verifyWebhookHMAC(keys [][]byte, webhookID, timestamp string, rawBody, want []byte) bool {
	for _, key := range keys {
		if webhookID != "" && timestamp != "" {
			standard := hmac.New(sha256.New, key)
			_, _ = standard.Write([]byte(webhookID + "." + timestamp + "."))
			_, _ = standard.Write(rawBody)
			if hmac.Equal(standard.Sum(nil), want) {
				return true
			}
		}
		rawOnly := hmac.New(sha256.New, key)
		_, _ = rawOnly.Write(rawBody)
		if hmac.Equal(rawOnly.Sum(nil), want) {
			return true
		}
	}
	return false
}

func (h *webhookHarness) snapshot() webhookHarnessSnapshot {
	h.mu.Lock()
	defer h.mu.Unlock()
	return webhookHarnessSnapshot{
		challengeReceived: h.challengeReceived,
		challengeVerified: h.challengeVerified,
		challengeFailed:   h.challengeFailed,
		eventsReceived:    h.eventsReceived,
		signatureWeak:     h.signatureWeak,
		webhookIDInvalid:  h.webhookIDInvalid,
	}
}

func (h *webhookHarness) hasEventReceived() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.eventsReceived > 0
}

func (h *webhookHarness) waitForEvent(ctx context.Context, timeout time.Duration) {
	if h.hasEventReceived() {
		return
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case <-h.activity:
			if h.hasEventReceived() {
				return
			}
		case <-timer.C:
			return
		case <-ctx.Done():
			return
		}
	}
}

func (h *webhookHarness) redactionSecrets() []string {
	secretBase64 := strings.TrimPrefix(h.secret, "whsec_")
	candidates := []string{h.secret, secretBase64, h.pathToken}
	secrets := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		if candidate != "" && !slices.Contains(secrets, candidate) {
			secrets = append(secrets, candidate)
		}
	}
	return secrets
}

func (h *webhookHarness) shutdown(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	h.shutdownOnce.Do(func() {
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), webhookShutdownTimeout)
		defer cancel()
		if err := h.server.Shutdown(shutdownCtx); err != nil {
			_ = h.server.Close()
		}
		_ = h.listener.Close()
		select {
		case <-h.serveDone:
		case <-time.After(time.Second):
		}
	})
}
