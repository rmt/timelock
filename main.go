package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"filippo.io/age/armor"
	"github.com/drand/tlock"
)

const (
	defaultNetworkAlias = "g1"
)

type cliOptions struct {
	encrypt     bool
	decrypt     bool
	output      string
	passphrase  string
	noArmor     bool
	noCache     bool
	inputFile   string
	inputString string
	timeSpec    string
	network     string
	chainHash   string
	readStdin   bool
}

type networkPreset struct {
	Alias    string
	Host     string
	Chain    string
	Readable string
}

var presets = map[string]networkPreset{
	"g1": {
		Alias:    "g1",
		Host:     "https://api.drand.sh/",
		Chain:    "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971",
		Readable: "g1",
	},
	"mainnet": {
		Alias:    "mainnet",
		Host:     "https://api.drand.sh/",
		Chain:    "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971",
		Readable: "mainnet-g1",
	},
	"fastnet": {
		Alias:    "fastnet",
		Host:     "https://api.drand.sh/",
		Chain:    "dbd506d6ef76e5f386f41c651dcb808c5bcbd75471cc4eafa3f4df7ad4e4c493",
		Readable: "fastnet",
	},
	"testnet-g1": {
		Alias:    "testnet-g1",
		Host:     "https://pl-us.testnet.drand.sh/",
		Chain:    "f3827d772c155f95a9fda8901ddd59591a082df5ac6efe3a479ddb1f5eeb202c",
		Readable: "testnet-g1",
	},
	"testnet-g2": {
		Alias:    "testnet-g2",
		Host:     "https://pl-us.testnet.drand.sh/",
		Chain:    "7672797f548f3f4748ac4bf3352fc6c6b6468c9ad40ad456a397545c6e2df5bf",
		Readable: "testnet-g2",
	},
}

func main() {
	opts, err := parseFlags()
	if err != nil {
		fail(err)
	}

	networkCfg, err := resolveNetwork(opts.network, opts.chainHash)
	if err != nil {
		fail(err)
	}

	cacheStore, err := newCacheStore(!opts.noCache)
	if err != nil {
		fail(err)
	}

	network, err := newCachingNetwork(networkCfg.Host, networkCfg.Chain, cacheStore)
	if err != nil {
		fail(err)
	}

	switch {
	case opts.encrypt:
		if err := runEncrypt(opts, networkCfg, network); err != nil {
			fail(err)
		}
	case opts.decrypt:
		if err := runDecrypt(opts, network); err != nil {
			fail(err)
		}
	default:
		fail(errors.New("either -e (encrypt) or -d (decrypt) must be specified"))
	}
}

func parseFlags() (cliOptions, error) {
	var opts cliOptions

	expanded := expandArgs(os.Args[1:])
	fs := flag.NewFlagSet(os.Args[0], flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), `timelock encrypt/decrypt

Usage:
  timelock -e (-f FILE | -s STRING | -i) -t TIME_SPEC [-o OUTPUT] [network options]
  timelock -d (-f FILE | -i) [-o OUTPUT] [network options]

Options:
  -e          Encrypt input (requires exactly one of -f, -s, or -i)
  -d          Decrypt input (requires -f or -i)
  -f string   Read input from file
  -s string   Plaintext string to encrypt
  -i          Read input from stdin
  -t string   Unlock time (duration like 1h/7d/1M or timestamp such as 2026-01-01T00:00:00Z)
  -o string   Write output to file (ciphertext when encrypting, plaintext when decrypting)
  --no-armor  Disable ASCII armor output
  --no-cache  Disable caching of drand metadata and beacons
  --passphrase string
              Encrypt/decrypt the inner payload with an AES-256-GCM encryption layer using the given passphrase
  -n string   Drand network alias or host (default "g1")
  -c string   Override chain hash (required for custom hosts)
`)
	}

	fs.BoolVar(&opts.encrypt, "e", false, "encrypt input")
	fs.BoolVar(&opts.decrypt, "d", false, "decrypt input")
	fs.StringVar(&opts.output, "o", "", "write output to file")
	fs.BoolVar(&opts.noArmor, "no-armor", false, "disable ASCII armor")
	fs.BoolVar(&opts.noCache, "no-cache", false, "disable caching")
	fs.StringVar(&opts.passphrase, "passphrase", "", "add an AES-256-GCM layer using the provided passphrase")
	fs.StringVar(&opts.inputFile, "f", "", "read input from file")
	fs.StringVar(&opts.inputString, "s", "", "plaintext string to encrypt")
	fs.BoolVar(&opts.readStdin, "i", false, "read input from stdin")
	fs.StringVar(&opts.timeSpec, "t", "", "unlock time (duration or timestamp)")
	fs.StringVar(&opts.network, "n", defaultNetworkAlias, "drand network alias or host")
	fs.StringVar(&opts.chainHash, "c", "", "drand chain hash override")

	if err := fs.Parse(expanded); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		return opts, err
	}

	if opts.encrypt == opts.decrypt {
		return opts, errors.New("exactly one of -e (encrypt) or -d (decrypt) must be specified")
	}

	if opts.encrypt {
		sourceCount := 0
		if opts.inputFile != "" {
			sourceCount++
		}
		if opts.inputString != "" {
			sourceCount++
		}
		if opts.readStdin {
			sourceCount++
		}
		if sourceCount != 1 {
			return opts, errors.New("encryption requires exactly one input source: -f, -s, or -i")
		}
		if opts.timeSpec == "" {
			return opts, errors.New("-t time specification is required when encrypting")
		}
	} else {
		sourceCount := 0
		if opts.inputFile != "" {
			sourceCount++
		}
		if opts.readStdin {
			sourceCount++
		}
		if sourceCount != 1 {
			return opts, errors.New("decryption requires exactly one input source: -f or -i")
		}
		if opts.timeSpec != "" {
			return opts, errors.New("-t applies only to encryption")
		}
		if opts.inputString != "" {
			return opts, errors.New("-s applies only to encryption")
		}
	}

	return opts, nil
}

func expandArgs(args []string) []string {
	var expanded []string
	for _, arg := range args {
		if strings.HasPrefix(arg, "--") || !strings.HasPrefix(arg, "-") || len(arg) <= 2 || strings.Contains(arg, "=") {
			expanded = append(expanded, arg)
			continue
		}
		for _, r := range arg[1:] {
			expanded = append(expanded, "-"+string(r))
		}
	}
	return expanded
}

func resolveNetwork(spec string, chainOverride string) (networkPreset, error) {
	value := strings.TrimSpace(spec)
	if value == "" {
		value = defaultNetworkAlias
	}

	if preset, ok := presets[strings.ToLower(value)]; ok {
		if chainOverride != "" {
			preset.Chain = chainOverride
		}
		return preset, nil
	}

	host, inferredChain, err := parseCustomNetwork(value)
	if err != nil {
		return networkPreset{}, err
	}
	chain := strings.TrimSpace(chainOverride)
	if chain == "" {
		chain = strings.TrimSpace(inferredChain)
	}
	if chain == "" {
		return networkPreset{}, fmt.Errorf("chain hash required for custom network %q (use -c)", value)
	}

	return networkPreset{
		Alias:    value,
		Host:     host,
		Chain:    chain,
		Readable: value,
	}, nil
}

func parseCustomNetwork(value string) (string, string, error) {
	spec := strings.TrimSpace(value)
	if spec == "" {
		return "", "", errors.New("network value cannot be empty")
	}
	var host string
	var chain string
	if idx := strings.IndexAny(spec, "#,"); idx >= 0 {
		host = strings.TrimSpace(spec[:idx])
		chain = strings.TrimSpace(spec[idx+1:])
	} else {
		host = spec
	}
	if host == "" {
		return "", "", fmt.Errorf("invalid network specification %q", value)
	}
	return host, chain, nil
}

func runEncrypt(opts cliOptions, netCfg networkPreset, network *cachingNetwork) error {
	src, closeFn, err := openPlaintextSource(opts)
	if err != nil {
		return err
	}
	if closeFn != nil {
		defer closeFn()
	}

	payload := src
	if opts.passphrase != "" {
		raw, err := io.ReadAll(src)
		if err != nil {
			return fmt.Errorf("read plaintext: %w", err)
		}
		protected, err := encryptWithPassphrase(raw, opts.passphrase)
		if err != nil {
			return fmt.Errorf("passphrase encrypt: %w", err)
		}
		payload = bytes.NewReader(protected)
	}

	targetTime, err := parseTimeSpec(opts.timeSpec, time.Now())
	if err != nil {
		return err
	}

	round := network.RoundNumber(targetTime)
	currentRound := network.RoundNumber(time.Now())
	if round <= currentRound {
		return fmt.Errorf("unlock time %s has already passed (round %d <= %d)", targetTime.Format(time.RFC3339), round, currentRound)
	}

	out, done, err := writerForPath(opts.output)
	if err != nil {
		return err
	}
	if done != nil {
		defer done()
	}

	fmt.Fprintf(os.Stderr, "# unlock_at=%s network=%s\n", targetTime.UTC().Format(time.RFC3339), netCfg.Readable)

	dst := out
	var armorWriter io.Closer
	if !opts.noArmor {
		a := armor.NewWriter(out)
		dst = a
		armorWriter = a
	}
	if armorWriter != nil {
		defer func() {
			if err := armorWriter.Close(); err != nil {
				fmt.Fprintf(os.Stderr, "armor close error: %v\n", err)
			}
		}()
	}

	if err := tlock.New(network).Encrypt(dst, payload, round); err != nil {
		return fmt.Errorf("encrypt: %w", err)
	}

	return nil
}

func runDecrypt(opts cliOptions, network *cachingNetwork) error {
	reader, closeFn, err := openCiphertextSource(opts)
	if err != nil {
		return err
	}
	if closeFn != nil {
		defer closeFn()
	}

	payload, err := readCiphertext(reader)
	if err != nil {
		return err
	}

	out, done, err := writerForPath(opts.output)
	if err != nil {
		return err
	}
	if done != nil {
		defer done()
	}

	decryptDst := out
	var passphraseBuffer *bytes.Buffer
	if opts.passphrase != "" {
		passphraseBuffer = &bytes.Buffer{}
		decryptDst = passphraseBuffer
	}

	if err := tlock.New(network).Decrypt(decryptDst, payload); err != nil {
		return fmt.Errorf("decrypt: %w", err)
	}

	if opts.passphrase != "" {
		plaintext, err := decryptWithPassphrase(passphraseBuffer.Bytes(), opts.passphrase)
		if err != nil {
			return fmt.Errorf("passphrase decrypt: %w", err)
		}
		if _, err := out.Write(plaintext); err != nil {
			return fmt.Errorf("write decrypted output: %w", err)
		}
	}

	return nil
}

func openPlaintextSource(opts cliOptions) (io.Reader, func() error, error) {
	switch {
	case opts.inputFile != "":
		f, err := os.Open(opts.inputFile)
		if err != nil {
			return nil, nil, fmt.Errorf("open plaintext file: %w", err)
		}
		return f, f.Close, nil
	case opts.readStdin:
		return readAllFromStdin()
	default:
		return strings.NewReader(opts.inputString), nil, nil
	}
}

func openCiphertextSource(opts cliOptions) (io.Reader, func() error, error) {
	switch {
	case opts.inputFile != "":
		f, err := os.Open(opts.inputFile)
		if err != nil {
			return nil, nil, fmt.Errorf("open ciphertext file: %w", err)
		}
		return f, f.Close, nil
	case opts.readStdin:
		return readAllFromStdin()
	default:
		return nil, nil, errors.New("ciphertext source not specified")
	}
}

func readAllFromStdin() (io.Reader, func() error, error) {
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		return nil, nil, fmt.Errorf("read stdin: %w", err)
	}
	return bytes.NewReader(data), nil, nil
}

func writerForPath(path string) (io.Writer, func() error, error) {
	if path == "" || path == "-" {
		return os.Stdout, nil, nil
	}
	f, err := os.Create(path)
	if err != nil {
		return nil, nil, fmt.Errorf("create %s: %w", path, err)
	}
	return f, f.Close, nil
}

func parseTimeSpec(spec string, now time.Time) (time.Time, error) {
	value := strings.TrimSpace(spec)
	if value == "" {
		return time.Time{}, errors.New("time specification cannot be empty")
	}

	if ts, handled, err := parseDuration(value, now); err != nil {
		return time.Time{}, err
	} else if handled {
		return ts.UTC(), nil
	}

	if ts, err := parseAbsoluteTime(value, now); err == nil {
		if !ts.After(now) {
			return time.Time{}, fmt.Errorf("time %s must be in the future", ts.Format(time.RFC3339))
		}
		return ts.UTC(), nil
	}

	return time.Time{}, fmt.Errorf("unable to parse time specification %q", spec)
}

func parseDuration(spec string, now time.Time) (time.Time, bool, error) {
	if len(spec) < 2 {
		return time.Time{}, false, nil
	}
	unit := spec[len(spec)-1]
	value := spec[:len(spec)-1]
	var multiplier time.Duration
	isDateUnit := false

	switch unit {
	case 's':
		multiplier = time.Second
	case 'm':
		multiplier = time.Minute
	case 'h':
		multiplier = time.Hour
	case 'd':
		multiplier = 24 * time.Hour
	case 'w':
		multiplier = 7 * 24 * time.Hour
	case 'M', 'Y':
		isDateUnit = true
	default:
		return time.Time{}, false, nil
	}

	amount, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("invalid duration %q: %w", spec, err)
	}

	if amount <= 0 {
		return time.Time{}, false, fmt.Errorf("duration %q must be positive", spec)
	}

	if isDateUnit {
		switch unit {
		case 'M':
			return now.AddDate(0, int(amount), 0), true, nil
		case 'Y':
			return now.AddDate(int(amount), 0, 0), true, nil
		}
	}

	return now.Add(time.Duration(amount) * multiplier), true, nil
}

func parseAbsoluteTime(spec string, now time.Time) (time.Time, error) {
	candidates := []struct {
		layout string
		loc    *time.Location
	}{
		{time.RFC3339, time.UTC},
		{"2006-01-02T15:04:05", time.Local},
		{"2006-01-02T15:04", time.Local},
		{"2006-01-02 15:04:05", time.Local},
		{"2006-01-02 15:04", time.Local},
		{"2006-01-02", time.Local},
	}

	for _, candidate := range candidates {
		if candidate.layout == time.RFC3339 {
			if ts, err := time.Parse(candidate.layout, spec); err == nil {
				return ts, nil
			}
			continue
		}
		if ts, err := time.ParseInLocation(candidate.layout, spec, candidate.loc); err == nil {
			return ts, nil
		}
	}

	if strings.Contains(spec, ":") && !strings.Contains(spec, "-") {
		loc := time.Local
		str := spec
		if strings.HasSuffix(str, "Z") {
			str = strings.TrimSuffix(str, "Z")
			loc = time.UTC
		}
		layouts := []string{"15:04:05", "15:04"}
		for _, layout := range layouts {
			if len(str) != len(layout) {
				continue
			}
			if tm, err := time.ParseInLocation(layout, str, loc); err == nil {
				ref := now.In(loc)
				return time.Date(ref.Year(), ref.Month(), ref.Day(),
					tm.Hour(), tm.Minute(), tm.Second(), 0, loc), nil
			}
		}
	}

	return time.Time{}, fmt.Errorf("unrecognized time %q", spec)
}

func encryptWithPassphrase(data []byte, passphrase string) ([]byte, error) {
	key := sha256.Sum256([]byte(passphrase))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("create cipher: %w", err)
	}
	gcm, err := cipher.NewGCMWithNonceSize(block, 32)
	if err != nil {
		return nil, fmt.Errorf("create gcm: %w", err)
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	ciphertext := gcm.Seal(nil, nonce, data, nil)
	result := make([]byte, 0, len(nonce)+len(ciphertext))
	result = append(result, nonce...)
	result = append(result, ciphertext...)
	return result, nil
}

func decryptWithPassphrase(data []byte, passphrase string) ([]byte, error) {
	if len(data) < 32 {
		return nil, errors.New("ciphertext shorter than nonce")
	}
	key := sha256.Sum256([]byte(passphrase))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("create cipher: %w", err)
	}
	gcm, err := cipher.NewGCMWithNonceSize(block, 32)
	if err != nil {
		return nil, fmt.Errorf("create gcm: %w", err)
	}
	nonce := data[:32]
	ciphertext := data[32:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("passphrase mismatch: %w", err)
	}
	return plaintext, nil
}

func readCiphertext(r io.Reader) (io.Reader, error) {
	br := bufio.NewReader(r)
	for {
		line, err := br.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("read ciphertext: %w", err)
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			if errors.Is(err, io.EOF) {
				return nil, fmt.Errorf("unexpected ciphertext header: %q", trimmed)
			}
			continue
		}
		switch {
		case trimmed == "age-encryption.org/v1", trimmed == "-----BEGIN AGE ENCRYPTED FILE-----":
			var buffer bytes.Buffer
			buffer.WriteString(line)
			data, _ := io.ReadAll(br)
			buffer.Write(data)
			return bufio.NewReader(bytes.NewReader(buffer.Bytes())), nil
		default:
			if errors.Is(err, io.EOF) {
				return nil, fmt.Errorf("unexpected ciphertext header: %q", trimmed)
			}
			continue
		}
	}
}

func fail(err error) {
	fmt.Fprintf(os.Stderr, "Error: %v\n", err)
	os.Exit(1)
}
