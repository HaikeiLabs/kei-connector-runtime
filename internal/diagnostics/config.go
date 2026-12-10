package diagnostics

import (
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	EndpointEnv       = "KEI_DIAGNOSTICS_OTLP_ENDPOINT"
	HeadersEnv        = "KEI_DIAGNOSTICS_OTLP_HEADERS"
	SampleRatioEnv    = "KEI_DIAGNOSTICS_SAMPLE_RATIO"
	MaxQueueSizeEnv   = "KEI_DIAGNOSTICS_MAX_QUEUE_SIZE"
	MaxBatchSizeEnv   = "KEI_DIAGNOSTICS_MAX_BATCH_SIZE"
	BatchIntervalEnv  = "KEI_DIAGNOSTICS_BATCH_INTERVAL"
	ExportTimeoutEnv  = "KEI_DIAGNOSTICS_EXPORT_TIMEOUT"
	RetryInitialEnv   = "KEI_DIAGNOSTICS_RETRY_INITIAL_INTERVAL"
	RetryMaximumEnv   = "KEI_DIAGNOSTICS_RETRY_MAX_INTERVAL"
	RetryElapsedEnv   = "KEI_DIAGNOSTICS_RETRY_MAX_ELAPSED"
	defaultService    = "kei-connector-runtime"
	maxQueueSize      = 4096
	maxExportDuration = 5 * time.Minute
)

// RetryConfig bounds exponential retry for transient OTLP export failures.
type RetryConfig struct {
	Enabled         bool
	InitialInterval time.Duration
	MaxInterval     time.Duration
	MaxElapsedTime  time.Duration
}

// Config explicitly opts diagnostics into OTLP export. An empty Endpoint keeps
// the exporter disabled. Use DefaultConfig before setting Endpoint.
type Config struct {
	Endpoint           string
	Headers            map[string]string
	ServiceName        string
	SampleRatio        float64
	MaxQueueSize       int
	MaxExportBatchSize int
	BatchInterval      time.Duration
	ExportTimeout      time.Duration
	Retry              RetryConfig
}

// DefaultConfig returns bounded settings. It does not enable export until an
// endpoint is explicitly supplied.
func DefaultConfig() Config {
	return Config{
		ServiceName:        defaultService,
		SampleRatio:        1,
		MaxQueueSize:       512,
		MaxExportBatchSize: 64,
		BatchInterval:      time.Second,
		ExportTimeout:      5 * time.Second,
		Retry: RetryConfig{
			Enabled:         true,
			InitialInterval: 500 * time.Millisecond,
			MaxInterval:     5 * time.Second,
			MaxElapsedTime:  30 * time.Second,
		},
	}
}

// ConfigFromEnv reads only Kei-specific diagnostics settings. It does not
// consult generic OTEL_* variables, so unrelated process configuration cannot
// implicitly enable export. enabled is false when no endpoint is configured.
func ConfigFromEnv(getenv func(string) string) (cfg Config, enabled bool, err error) {
	if getenv == nil {
		return Config{}, false, errors.New("diagnostics environment reader is nil")
	}
	endpoint := strings.TrimSpace(getenv(EndpointEnv))
	if endpoint == "" {
		return Config{}, false, nil
	}

	cfg = DefaultConfig()
	cfg.Endpoint = endpoint
	if raw := strings.TrimSpace(getenv(HeadersEnv)); raw != "" {
		cfg.Headers, err = parseHeaders(raw)
		if err != nil {
			return Config{}, false, errors.New("invalid diagnostics OTLP headers")
		}
	}
	if raw := strings.TrimSpace(getenv(SampleRatioEnv)); raw != "" {
		cfg.SampleRatio, err = strconv.ParseFloat(raw, 64)
		if err != nil {
			return Config{}, false, errors.New("invalid diagnostics sample ratio")
		}
	}
	if cfg.MaxQueueSize, err = envInt(getenv, MaxQueueSizeEnv, cfg.MaxQueueSize); err != nil {
		return Config{}, false, errors.New("invalid diagnostics queue size")
	}
	if cfg.MaxExportBatchSize, err = envInt(getenv, MaxBatchSizeEnv, cfg.MaxExportBatchSize); err != nil {
		return Config{}, false, errors.New("invalid diagnostics batch size")
	}
	if cfg.BatchInterval, err = envDuration(getenv, BatchIntervalEnv, cfg.BatchInterval); err != nil {
		return Config{}, false, errors.New("invalid diagnostics batch interval")
	}
	if cfg.ExportTimeout, err = envDuration(getenv, ExportTimeoutEnv, cfg.ExportTimeout); err != nil {
		return Config{}, false, errors.New("invalid diagnostics export timeout")
	}
	if cfg.Retry.InitialInterval, err = envDuration(getenv, RetryInitialEnv, cfg.Retry.InitialInterval); err != nil {
		return Config{}, false, errors.New("invalid diagnostics retry interval")
	}
	if cfg.Retry.MaxInterval, err = envDuration(getenv, RetryMaximumEnv, cfg.Retry.MaxInterval); err != nil {
		return Config{}, false, errors.New("invalid diagnostics retry maximum")
	}
	if cfg.Retry.MaxElapsedTime, err = envDuration(getenv, RetryElapsedEnv, cfg.Retry.MaxElapsedTime); err != nil {
		return Config{}, false, errors.New("invalid diagnostics retry elapsed limit")
	}
	return cfg, true, nil
}

func envInt(getenv func(string) string, key string, fallback int) (int, error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return fallback, nil
	}
	return strconv.Atoi(raw)
}

func envDuration(getenv func(string) string, key string, fallback time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return fallback, nil
	}
	return time.ParseDuration(raw)
}

func parseHeaders(raw string) (map[string]string, error) {
	headers := make(map[string]string)
	for _, item := range strings.Split(raw, ",") {
		key, value, ok := strings.Cut(strings.TrimSpace(item), "=")
		key, value = strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(value)
		if !ok || !validHeaderKey(key) || value == "" || strings.ContainsAny(value, "\r\n") {
			return nil, errors.New("invalid header")
		}
		if _, exists := headers[key]; exists {
			return nil, errors.New("duplicate header")
		}
		headers[key] = value
	}
	return headers, nil
}

func validHeaderKey(key string) bool {
	if key == "" {
		return false
	}
	for _, r := range key {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

// endpointTarget validates the explicit endpoint and returns the gRPC target
// and whether cleartext is allowed. Cleartext is restricted to loopback.
func endpointTarget(raw string) (target string, insecure bool, err error) {
	if len(raw) > 2048 {
		return "", false, errors.New("invalid diagnostics OTLP endpoint")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", false, errors.New("invalid diagnostics OTLP endpoint")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false, errors.New("diagnostics OTLP endpoint must use http or https")
	}
	host := u.Hostname()
	port := u.Port()
	if host == "" || port == "" {
		return "", false, errors.New("diagnostics OTLP endpoint requires host and port")
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return "", false, errors.New("invalid diagnostics OTLP port")
	}
	insecure = scheme == "http"
	if insecure && !isLoopback(host) {
		return "", false, errors.New("cleartext diagnostics OTLP is restricted to loopback")
	}
	return net.JoinHostPort(host, port), insecure, nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validateConfig(cfg Config) (string, bool, error) {
	if cfg.Endpoint == "" {
		return "", false, nil
	}
	target, insecure, err := endpointTarget(cfg.Endpoint)
	if err != nil {
		return "", false, err
	}
	if cfg.ServiceName == "" || len(cfg.ServiceName) > 64 || !validIdentifier(cfg.ServiceName) {
		return "", false, errors.New("invalid diagnostics service name")
	}
	if cfg.SampleRatio < 0 || cfg.SampleRatio > 1 {
		return "", false, errors.New("diagnostics sample ratio must be between zero and one")
	}
	if cfg.MaxQueueSize < 1 || cfg.MaxQueueSize > maxQueueSize || cfg.MaxExportBatchSize < 1 || cfg.MaxExportBatchSize > cfg.MaxQueueSize {
		return "", false, errors.New("diagnostics queue and batch sizes are out of bounds")
	}
	if cfg.BatchInterval <= 0 || cfg.BatchInterval > time.Minute || cfg.ExportTimeout <= 0 || cfg.ExportTimeout > time.Minute {
		return "", false, errors.New("diagnostics batch and export timeouts are out of bounds")
	}
	if cfg.Retry.Enabled {
		if cfg.Retry.InitialInterval <= 0 || cfg.Retry.MaxInterval < cfg.Retry.InitialInterval || cfg.Retry.MaxElapsedTime < cfg.Retry.InitialInterval || cfg.Retry.MaxElapsedTime > maxExportDuration {
			return "", false, errors.New("diagnostics retry settings are out of bounds")
		}
	}
	if len(cfg.Headers) > 32 {
		return "", false, errors.New("invalid diagnostics OTLP headers")
	}
	normalized := make(map[string]struct{}, len(cfg.Headers))
	totalHeaderBytes := 0
	for key, value := range cfg.Headers {
		lowerKey := strings.ToLower(key)
		if !validHeaderKey(lowerKey) || value == "" || len(value) > 4096 || strings.ContainsAny(value, "\r\n") {
			return "", false, errors.New("invalid diagnostics OTLP headers")
		}
		if _, exists := normalized[lowerKey]; exists {
			return "", false, errors.New("invalid diagnostics OTLP headers")
		}
		normalized[lowerKey] = struct{}{}
		totalHeaderBytes += len(lowerKey) + len(value)
	}
	if totalHeaderBytes > 8192 {
		return "", false, errors.New("invalid diagnostics OTLP headers")
	}
	return target, insecure, nil
}

func validIdentifier(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}
