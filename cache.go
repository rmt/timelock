package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	chain "github.com/drand/drand/v2/common"
	chaininfo "github.com/drand/drand/v2/common/chain"
	"github.com/drand/drand/v2/crypto"
	dhttp "github.com/drand/go-clients/client/http"
	dclient "github.com/drand/go-clients/drand"
	"github.com/drand/kyber"
)

const networkTimeout = 5 * time.Second

type cachingNetwork struct {
	host      string
	chainHash string
	client    dclient.Client
	publicKey kyber.Point
	scheme    crypto.Scheme
	period    time.Duration
	genesis   int64
	cache     *cacheStore
}

func newCachingNetwork(host string, chainHash string, cache *cacheStore) (*cachingNetwork, error) {
	normalizedHost, err := normalizeHost(host, chainHash)
	if err != nil {
		return nil, err
	}

	hashBytes, err := hex.DecodeString(chainHash)
	if err != nil {
		return nil, fmt.Errorf("decoding chain hash: %w", err)
	}

	var client dclient.Client

	meta, err := loadMetadata(normalizedHost, chainHash, cache)
	if err != nil {
		fmt.Fprintf(os.Stderr, "metadata cache read failed: %v\n", err)
		meta = nil
	}
	if meta != nil && !meta.valid() {
		fmt.Fprintf(os.Stderr, "metadata cache invalid, refetching\n")
		meta = nil
	}

	if meta == nil {
		client, err = dhttp.New(context.Background(), nil, normalizedHost, hashBytes, transport())
		if err != nil {
			return nil, fmt.Errorf("creating client: %w", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), networkTimeout)
		defer cancel()

		info, err := client.Info(ctx)
		if err != nil {
			return nil, fmt.Errorf("getting client information: %w", err)
		}
		pubKeyBytes, err := info.PublicKey.MarshalBinary()
		if err != nil {
			return nil, fmt.Errorf("marshal public key: %w", err)
		}
		meta = &networkMetadata{
			Host:        normalizedHost,
			ChainHash:   chainHash,
			SchemeName:  info.Scheme,
			PublicKey:   base64.StdEncoding.EncodeToString(pubKeyBytes),
			PeriodNS:    int64(info.Period),
			Genesis:     info.GenesisTime,
			ChainID:     info.ID,
			GenesisSeed: base64.StdEncoding.EncodeToString(info.GenesisSeed),
		}
		if err := saveMetadata(meta, cache); err != nil {
			fmt.Fprintf(os.Stderr, "metadata cache write failed: %v\n", err)
		}
	} else {
		scheme, point, err := meta.schemeAndKey()
		if err != nil {
			return nil, err
		}
		info, err := meta.chainInfo(point)
		if err != nil {
			return nil, err
		}
		client, err = dhttp.NewWithInfo(nil, normalizedHost, info, transport())
		if err != nil {
			return nil, fmt.Errorf("creating cached client: %w", err)
		}
		return &cachingNetwork{
			host:      normalizedHost,
			chainHash: chainHash,
			client:    client,
			publicKey: point,
			scheme:    scheme,
			period:    time.Duration(meta.PeriodNS),
			genesis:   meta.Genesis,
			cache:     cache,
		}, nil
	}

	scheme, point, err := meta.schemeAndKey()
	if err != nil {
		return nil, err
	}

	return &cachingNetwork{
		host:      normalizedHost,
		chainHash: chainHash,
		client:    client,
		publicKey: point,
		scheme:    scheme,
		period:    time.Duration(meta.PeriodNS),
		genesis:   meta.Genesis,
		cache:     cache,
	}, nil
}

func (n *cachingNetwork) ChainHash() string {
	return n.chainHash
}

func (n *cachingNetwork) Current(date time.Time) uint64 {
	return chain.CurrentRound(date.Unix(), n.period, n.genesis)
}

func (n *cachingNetwork) PublicKey() kyber.Point {
	return n.publicKey
}

func (n *cachingNetwork) Scheme() crypto.Scheme {
	return n.scheme
}

func (n *cachingNetwork) Signature(roundNumber uint64) ([]byte, error) {
	if sig, err := loadSignature(n.chainHash, roundNumber, n.cache); err == nil && len(sig) > 0 {
		return sig, nil
	} else if err != nil {
		fmt.Fprintf(os.Stderr, "signature cache read failed: %v\n", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), networkTimeout)
	defer cancel()

	result, err := n.client.Get(ctx, roundNumber)
	if err != nil {
		return nil, err
	}
	signature := result.GetSignature()
	if err := saveSignature(n.chainHash, roundNumber, signature, n.cache); err != nil {
		fmt.Fprintf(os.Stderr, "signature cache write failed: %v\n", err)
	}
	return signature, nil
}

func (n *cachingNetwork) SwitchChainHash(newChain string) error {
	other, err := newCachingNetwork(n.host, newChain, n.cache)
	if err != nil {
		return err
	}
	*n = *other
	return nil
}

func (n *cachingNetwork) RoundNumber(t time.Time) uint64 {
	return n.client.RoundAt(t)
}

type networkMetadata struct {
	Host        string `json:"host"`
	ChainHash   string `json:"chain_hash"`
	SchemeName  string `json:"scheme"`
	PublicKey   string `json:"public_key"`
	PeriodNS    int64  `json:"period_ns"`
	Genesis     int64  `json:"genesis"`
	ChainID     string `json:"chain_id"`
	GenesisSeed string `json:"genesis_seed"`
}

func (m networkMetadata) valid() bool {
	return m.Host != "" && m.ChainHash != "" && m.SchemeName != "" &&
		m.PublicKey != "" && m.PeriodNS > 0 && m.Genesis > 0 &&
		m.GenesisSeed != ""
}
func (m networkMetadata) schemeAndKey() (crypto.Scheme, kyber.Point, error) {
	scheme, err := crypto.SchemeFromName(m.SchemeName)
	if err != nil {
		return crypto.Scheme{}, nil, err
	}
	keyBytes, err := base64.StdEncoding.DecodeString(m.PublicKey)
	if err != nil {
		return crypto.Scheme{}, nil, fmt.Errorf("decode cached public key: %w", err)
	}
	point := scheme.KeyGroup.Point()
	if err := point.UnmarshalBinary(keyBytes); err != nil {
		return crypto.Scheme{}, nil, fmt.Errorf("unmarshal cached public key: %w", err)
	}
	return *scheme, point, nil
}

func (m networkMetadata) chainInfo(point kyber.Point) (*chaininfo.Info, error) {
	seed, err := base64.StdEncoding.DecodeString(m.GenesisSeed)
	if err != nil {
		return nil, fmt.Errorf("decode cached genesis seed: %w", err)
	}
	return &chaininfo.Info{
		PublicKey:   point,
		ID:          m.ChainID,
		Period:      time.Duration(m.PeriodNS),
		Scheme:      m.SchemeName,
		GenesisTime: m.Genesis,
		GenesisSeed: seed,
	}, nil
}

type cacheStore struct {
	enabled bool
	root    string
}

func newCacheStore(enabled bool) (*cacheStore, error) {
	if !enabled {
		return &cacheStore{}, nil
	}
	root, err := cacheRoot()
	if err != nil {
		return nil, err
	}
	return &cacheStore{enabled: true, root: root}, nil
}

func cacheRoot() (string, error) {
	if dir := os.Getenv("XDG_CACHE_HOME"); dir != "" {
		return filepath.Join(dir, "timelock"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	switch runtime.GOOS {
	case "windows":
		base := os.Getenv("LocalAppData")
		if base == "" {
			base = filepath.Join(home, "AppData", "Local")
		}
		return filepath.Join(base, "Timelock"), nil
	case "darwin":
		return filepath.Join(home, "Library", "Caches", "Timelock"), nil
	default:
		return filepath.Join(home, ".cache", "timelock"), nil
	}
}

func loadMetadata(host, chain string, cache *cacheStore) (*networkMetadata, error) {
	if cache == nil || !cache.enabled {
		return nil, nil
	}
	path := metadataPath(cache, host, chain)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read metadata cache: %w", err)
	}
	var meta networkMetadata
	if err := json.Unmarshal(data, &meta); err != nil {
		return nil, fmt.Errorf("decode metadata cache: %w", err)
	}
	return &meta, nil
}

func saveMetadata(meta *networkMetadata, cache *cacheStore) error {
	if cache == nil || !cache.enabled {
		return nil
	}
	path := metadataPath(cache, meta.Host, meta.ChainHash)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create metadata cache dir: %w", err)
	}
	data, err := json.Marshal(meta)
	if err != nil {
		return fmt.Errorf("marshal metadata cache: %w", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write metadata cache: %w", err)
	}
	return nil
}

func loadSignature(chain string, round uint64, cache *cacheStore) ([]byte, error) {
	if cache == nil || !cache.enabled {
		return nil, nil
	}
	path := signaturePath(cache, chain, round)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read signature cache: %w", err)
	}
	var payload struct {
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, fmt.Errorf("decode signature cache: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(payload.Signature)
	if err != nil {
		return nil, fmt.Errorf("decode signature data: %w", err)
	}
	return sig, nil
}

func saveSignature(chain string, round uint64, signature []byte, cache *cacheStore) error {
	if cache == nil || !cache.enabled {
		return nil
	}
	path := signaturePath(cache, chain, round)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create signature cache dir: %w", err)
	}
	payload := struct {
		Signature string `json:"signature"`
	}{
		Signature: base64.StdEncoding.EncodeToString(signature),
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal signature cache: %w", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write signature cache: %w", err)
	}
	return nil
}

func metadataPath(cache *cacheStore, host, chain string) string {
	return filepath.Join(cache.root, "public", fmt.Sprintf("%s_%s.json", sanitize(host), chain))
}

func signaturePath(cache *cacheStore, chain string, round uint64) string {
	return filepath.Join(cache.root, "secret", sanitize(chain), fmt.Sprintf("%020d.json", round))
}

func sanitize(value string) string {
	replacer := strings.NewReplacer(":", "_", "/", "_", "\\", "_", "?", "_", "*", "_")
	return replacer.Replace(value)
}

func normalizeHost(host, chain string) (string, error) {
	target := host
	if !strings.HasPrefix(target, "http") {
		target = "https://" + target
	}
	target = strings.TrimRight(target, "/")
	if _, err := url.Parse(target + "/" + chain); err != nil {
		return "", err
	}
	return target, nil
}

func transport() *http.Transport {
	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   networkTimeout,
			KeepAlive: 5 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          2,
		IdleConnTimeout:       5 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
	}
}
