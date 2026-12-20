package main

import (
	"bufio"
	"crypto"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/common/credfile"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/dns"
)

type dnsUpdateBatch struct {
	server  string
	message *mdns.Msg
}

type dnsUpdateFlagParseError struct {
	error
}

type dnsUpdateOptions struct {
	server          string
	keyName         string
	secretFile      string
	sig0PrivateFile string
	sig0PublicFile  string
	algorithm       string
	zone            string
	network         string
	timeout         time.Duration
}

func runDNSCommand(args []string, streams IO, lang string) int {
	if len(args) == 0 || args[0] != "update" {
		message := i18n.Translate(lang, "cli.dns_update_expected")
		_, _ = fmt.Fprintf(streams.Err, "%s: %s\n", i18n.Translate(lang, "common.error"), message)
		writeDNSUpdateUsageHint(streams.Err, lang)
		return 2
	}
	return runDNSUpdate(args[1:], streams, lang)
}

func runDNSUpdate(args []string, streams IO, lang string) int {
	for _, arg := range args {
		if arg == "--help" || arg == "-h" {
			writeDNSUpdateHelp(streams.Out, lang)
			return 0
		}
	}
	options, scriptPath, err := parseDNSUpdateOptions(args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		var flagError dnsUpdateFlagParseError
		if errors.As(err, &flagError) {
			writeDNSUpdateUsageError(streams.Err, lang, "dns_update_invalid_options", nil)
			return 2
		}
		writeDNSUpdateUsageError(streams.Err, lang, "dns_update_invalid_options", nil)
		return 2
	}
	tsIGConfigured := options.secretFile != "" || options.keyName != ""
	sig0Configured := options.sig0PrivateFile != "" || options.sig0PublicFile != ""
	if tsIGConfigured == sig0Configured || tsIGConfigured && (options.secretFile == "" || options.keyName == "") ||
		sig0Configured && (options.sig0PrivateFile == "" || options.sig0PublicFile == "") {
		writeDNSUpdateUsageError(streams.Err, lang, "dns_update_required_options", nil)
		return 2
	}
	secret := ""
	keyName := ""
	algorithm := ""
	var sig0Key *mdns.KEY
	var sig0Signer crypto.Signer
	if tsIGConfigured {
		secret, err = readDNSUpdateSecret(options.secretFile)
		if err != nil {
			writeDNSUpdateError(streams.Err, lang, "dns_update_secret_read_error", map[string]string{"error": err.Error()})
			return 1
		}
		algorithm, err = canonicalTSIGAlgorithm(options.algorithm)
		if err != nil {
			writeDNSUpdateUsageError(streams.Err, lang, "dns_update_invalid_algorithm", map[string]string{"value": options.algorithm})
			return 2
		}
		keyName = mdns.Fqdn(strings.TrimSpace(options.keyName))
		if _, ok := mdns.IsDomainName(keyName); !ok {
			writeDNSUpdateUsageError(streams.Err, lang, "dns_update_invalid_key_name", nil)
			return 2
		}
	} else {
		sig0Key, sig0Signer, err = readDNSUpdateSIG0Key(options.sig0PublicFile, options.sig0PrivateFile)
		if err != nil {
			writeDNSUpdateError(streams.Err, lang, "dns_update_secret_read_error", map[string]string{"error": err.Error()})
			return 1
		}
	}
	reader := streams.In
	if scriptPath != "" && scriptPath != "-" {
		file, openErr := os.Open(scriptPath)
		if openErr != nil {
			writeDNSUpdateError(streams.Err, lang, "dns_update_script_open_error", map[string]string{"error": openErr.Error()})
			return 1
		}
		defer func() { _ = file.Close() }()
		reader = file
	}
	if reader == nil {
		reader = strings.NewReader("")
	}
	batches, err := parseDNSUpdateScript(reader, options.server, options.zone)
	if err != nil {
		writeDNSUpdateUsageError(streams.Err, lang, "dns_update_invalid_script", nil)
		return 2
	}
	if len(batches) == 0 {
		writeDNSUpdateUsageError(streams.Err, lang, "dns_update_empty_script", nil)
		return 2
	}
	for index, batch := range batches {
		if batch.server == "" {
			writeDNSUpdateUsageError(streams.Err, lang, "dns_update_server_required", nil)
			return 2
		}
		var response *mdns.Msg
		var exchangeErr error
		if tsIGConfigured {
			batch.message.SetTsig(keyName, algorithm, 300, time.Now().Unix())
			client := &mdns.Client{
				Net:        options.network,
				Timeout:    options.timeout,
				TsigSecret: map[string]string{keyName: secret},
			}
			response, _, exchangeErr = client.Exchange(batch.message, batch.server)
		} else {
			response, exchangeErr = exchangeSIG0Update(batch.message, sig0Key, sig0Signer, batch.server, options.network, options.timeout)
		}
		if exchangeErr != nil {
			writeDNSUpdateError(streams.Err, lang, "dns_update_exchange_error", map[string]string{"number": strconv.Itoa(index + 1), "error": exchangeErr.Error()})
			return 1
		}
		if response == nil {
			writeDNSUpdateError(streams.Err, lang, "dns_update_no_response", map[string]string{"number": strconv.Itoa(index + 1)})
			return 1
		}
		if response.Truncated {
			writeDNSUpdateError(streams.Err, lang, "dns_update_truncated_response", map[string]string{"number": strconv.Itoa(index + 1)})
			return 1
		}
		if response.Rcode != mdns.RcodeSuccess {
			writeDNSUpdateError(streams.Err, lang, "dns_update_rcode_error", map[string]string{"number": strconv.Itoa(index + 1), "rcode": mdns.RcodeToString[response.Rcode]})
			if response.Rcode == mdns.RcodeNotAuth || response.Rcode == mdns.RcodeRefused {
				return ExitAuthError
			}
			return 1
		}
	}
	writeDNSUpdateOutput(streams.Out, lang, "dns_update_succeeded", map[string]string{"count": strconv.Itoa(len(batches))})
	return 0
}

func writeDNSUpdateUsageHint(output io.Writer, lang string) {
	usage := i18n.TranslateFormat(lang, "cli.dns_update_usage", map[string]string{"program": BinaryName()})
	_, _ = fmt.Fprintln(output, usage)
}

func writeDNSUpdateUsageError(output io.Writer, lang, key string, values map[string]string) {
	writeDNSUpdateError(output, lang, key, values)
	writeDNSUpdateUsageHint(output, lang)
}

func writeDNSUpdateError(output io.Writer, lang, key string, values map[string]string) {
	message := i18n.TranslateFormat(lang, "cli."+key, values)
	_, _ = fmt.Fprintf(output, "%s: %s\n", i18n.Translate(lang, "common.error"), message)
}

func writeDNSUpdateOutput(output io.Writer, lang, key string, values map[string]string) {
	_, _ = fmt.Fprintln(output, i18n.TranslateFormat(lang, "cli."+key, values))
}

func parseDNSUpdateOptions(args []string) (dnsUpdateOptions, string, error) {
	options := dnsUpdateOptions{algorithm: mdns.HmacSHA512, network: "udp", timeout: 5 * time.Second}
	flags := flag.NewFlagSet("dns update", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var tcp bool
	flags.StringVar(&options.server, "server", "", "DNS server address")
	flags.StringVar(&options.zone, "zone", "", "Default update zone")
	flags.StringVar(&options.keyName, "key-name", "", "TSIG key name")
	flags.StringVar(&options.secretFile, "key-secret-file", "", "Private file containing the base64 TSIG secret")
	flags.StringVar(&options.sig0PrivateFile, "sig0-private-key-file", "", "Private BIND-format SIG(0) key file")
	flags.StringVar(&options.sig0PublicFile, "sig0-public-key-file", "", "Public BIND-format SIG(0) KEY record file")
	flags.StringVar(&options.algorithm, "algorithm", options.algorithm, "TSIG algorithm")
	flags.Var(config.NewBooleanFlagValue(&tcp, "tcp"), "tcp", "Send UPDATE messages over TCP")
	flags.DurationVar(&options.timeout, "timeout", options.timeout, "DNS request timeout")
	if err := flags.Parse(args); err != nil {
		return dnsUpdateOptions{}, "", dnsUpdateFlagParseError{error: err}
	}
	if flags.NArg() > 1 {
		return dnsUpdateOptions{}, "", errors.New("expected at most one update script path")
	}
	if tcp {
		options.network = "tcp"
	}
	if options.timeout <= 0 {
		return dnsUpdateOptions{}, "", errors.New("--timeout must be greater than zero")
	}
	scriptPath := ""
	if flags.NArg() == 1 {
		scriptPath = flags.Arg(0)
	}
	return options, scriptPath, nil
}

func writeDNSUpdateHelp(output io.Writer, lang string) {
	program := BinaryName()
	lines := []string{
		i18n.TranslateFormat(lang, "cli.dns_update_help_usage", map[string]string{"program": program}),
		i18n.Translate(lang, "cli.dns_update_help_description"),
		i18n.Translate(lang, "cli.dns_update_help_flags"),
		i18n.Translate(lang, "cli.dns_update_help_authentication"),
		i18n.Translate(lang, "cli.dns_update_help_directives"),
		i18n.TranslateFormat(lang, "cli.dns_update_help_example_tsig", map[string]string{"program": program}),
		i18n.TranslateFormat(lang, "cli.dns_update_help_example_sig0", map[string]string{"program": program}),
	}
	for _, line := range lines {
		_, _ = fmt.Fprintln(output, line)
	}
}

func readDNSUpdateSIG0Key(publicPath, privatePath string) (*mdns.KEY, crypto.Signer, error) {
	publicFile, err := os.Open(publicPath)
	if err != nil {
		return nil, nil, err
	}
	publicData, readErr := io.ReadAll(io.LimitReader(publicFile, 64*1024+1))
	closeErr := publicFile.Close()
	if readErr != nil {
		return nil, nil, readErr
	}
	if closeErr != nil {
		return nil, nil, closeErr
	}
	if len(publicData) > 64*1024 {
		return nil, nil, errors.New("public KEY file is larger than 65536 bytes")
	}
	publicRecord, err := mdns.NewRR(strings.TrimSpace(string(publicData)))
	if err != nil {
		return nil, nil, errors.New("public KEY file does not contain a valid KEY record")
	}
	key, ok := publicRecord.(*mdns.KEY)
	if !ok {
		return nil, nil, errors.New("public key file must contain a KEY record")
	}
	if _, err := dns.ParseSIG0KeyRecord(key.String()); err != nil {
		return nil, nil, errors.New("public KEY record uses an unsupported SIG(0) algorithm")
	}
	privateFile, err := os.Open(privatePath)
	if err != nil {
		return nil, nil, err
	}
	if err := credfile.CheckFile(privatePath, privateFile); err != nil {
		_ = privateFile.Close()
		return nil, nil, err
	}
	privateData, readErr := io.ReadAll(io.LimitReader(privateFile, 64*1024+1))
	closeErr = privateFile.Close()
	if readErr != nil {
		return nil, nil, readErr
	}
	if closeErr != nil {
		return nil, nil, closeErr
	}
	if len(privateData) > 64*1024 {
		return nil, nil, errors.New("private key file is larger than 65536 bytes")
	}
	private, err := key.ReadPrivateKey(strings.NewReader(string(privateData)), privatePath)
	if err != nil {
		return nil, nil, errors.New("unable to parse SIG(0) private key file")
	}
	signer, ok := private.(crypto.Signer)
	if !ok {
		return nil, nil, errors.New("SIG(0) private key cannot sign")
	}
	probe := new(mdns.Msg)
	probe.SetQuestion("sig0-key-check.example.", mdns.TypeA)
	now := time.Now().UTC()
	probeSignature := &mdns.SIG{RRSIG: mdns.RRSIG{
		TypeCovered: 0, Algorithm: key.Algorithm, Inception: uint32(now.Add(-time.Minute).Unix()),
		Expiration: uint32(now.Add(time.Minute).Unix()), KeyTag: key.KeyTag(), SignerName: key.Hdr.Name,
	}}
	probeWire, err := probeSignature.Sign(signer, probe)
	if err != nil {
		return nil, nil, errors.New("SIG(0) private key cannot sign a validation request")
	}
	decodedProbe := new(mdns.Msg)
	if err := decodedProbe.Unpack(probeWire); err != nil || dns.VerifySIG0RequestWire(decodedProbe, key, now, probeWire) != nil {
		return nil, nil, errors.New("SIG(0) private key does not match the public KEY record")
	}
	return key, signer, nil
}

func exchangeSIG0Update(message *mdns.Msg, key *mdns.KEY, signer crypto.Signer, server, network string, timeout time.Duration) (*mdns.Msg, error) {
	if message == nil || key == nil || signer == nil || network != "udp" && network != "tcp" {
		return nil, errors.New("invalid SIG(0) update parameters")
	}
	signature := &mdns.SIG{RRSIG: mdns.RRSIG{
		TypeCovered: 0, Algorithm: key.Algorithm, Inception: uint32(time.Now().Add(-time.Minute).Unix()),
		Expiration: uint32(time.Now().Add(5 * time.Minute).Unix()), KeyTag: key.KeyTag(), SignerName: key.Hdr.Name,
	}}
	wire, err := signature.Sign(signer, message)
	if err != nil {
		return nil, err
	}
	connection, err := (&net.Dialer{Timeout: timeout}).Dial(network, server)
	if err != nil {
		return nil, err
	}
	defer func() { _ = connection.Close() }()
	_ = connection.SetDeadline(time.Now().Add(timeout))
	if network == "tcp" {
		if len(wire) > int(^uint16(0)) {
			return nil, errors.New("signed DNS UPDATE exceeds the TCP message size limit")
		}
		frame := make([]byte, len(wire)+2)
		binary.BigEndian.PutUint16(frame[:2], uint16(len(wire)))
		copy(frame[2:], wire)
		if err := writeDNSUpdateBytes(connection, frame); err != nil {
			return nil, err
		}
		var size [2]byte
		if _, err := io.ReadFull(connection, size[:]); err != nil {
			return nil, err
		}
		wire = make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(connection, wire); err != nil {
			return nil, err
		}
	} else {
		if _, err := connection.Write(wire); err != nil {
			return nil, err
		}
		response := make([]byte, mdns.MaxMsgSize)
		n, err := connection.Read(response)
		if err != nil {
			return nil, err
		}
		wire = response[:n]
	}
	response := new(mdns.Msg)
	if err := response.Unpack(wire); err != nil {
		return nil, err
	}
	if response.Id != message.Id {
		return nil, errors.New("DNS UPDATE response ID does not match request")
	}
	return response, nil
}

func writeDNSUpdateBytes(writer io.Writer, data []byte) error {
	for len(data) > 0 {
		written, err := writer.Write(data)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		data = data[written:]
	}
	return nil
}

func readDNSUpdateSecret(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	if err := credfile.CheckFile(path, file); err != nil {
		return "", err
	}
	data, err := io.ReadAll(io.LimitReader(file, 4097))
	if err != nil {
		return "", err
	}
	if len(data) > 4096 {
		return "", errors.New("secret file is larger than 4096 bytes")
	}
	secret := strings.TrimSpace(string(data))
	if secret == "" {
		return "", errors.New("secret file is empty")
	}
	if _, err := base64.StdEncoding.DecodeString(secret); err != nil {
		return "", errors.New("secret file must contain a base64 TSIG secret")
	}
	return secret, nil
}

func canonicalTSIGAlgorithm(value string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "hmac-sha512", "hmac-sha512.":
		return mdns.HmacSHA512, nil
	case "hmac-sha384", "hmac-sha384.":
		return mdns.HmacSHA384, nil
	case "hmac-sha256", "hmac-sha256.":
		return mdns.HmacSHA256, nil
	case "hmac-sha224", "hmac-sha224.":
		return mdns.HmacSHA224, nil
	case "hmac-sha1", "hmac-sha1.":
		return mdns.HmacSHA1, nil
	case "hmac-md5", "hmac-md5.sig-alg.reg.int", "hmac-md5.sig-alg.reg.int.":
		return mdns.HmacMD5, nil
	default:
		return "", fmt.Errorf("unsupported TSIG algorithm %q", value)
	}
}

func parseDNSUpdateScript(input io.Reader, defaultServer, defaultZone string) ([]dnsUpdateBatch, error) {
	server := ""
	if strings.TrimSpace(defaultServer) != "" {
		address, err := dnsServerAddress(defaultServer, "53")
		if err != nil {
			return nil, fmt.Errorf("invalid DNS server: %w", err)
		}
		server = address
	}
	zone := ""
	var request *mdns.Msg
	var batches []dnsUpdateBatch
	dirty := false
	newRequest := func() {
		request = nil
		if zone != "" {
			request = new(mdns.Msg)
			request.SetUpdate(zone)
		}
	}
	flush := func() error {
		if !dirty {
			return nil
		}
		if request == nil || len(request.Question) != 1 {
			return errors.New("update script requires a zone directive or --zone before prerequisites and updates")
		}
		batches = append(batches, dnsUpdateBatch{server: server, message: request})
		dirty = false
		newRequest()
		return nil
	}
	if defaultZone != "" {
		zone = mdns.Fqdn(strings.TrimSpace(defaultZone))
		if _, ok := mdns.IsDomainName(zone); !ok {
			return nil, errors.New("invalid --zone name")
		}
		newRequest()
	}
	limitedInput := &io.LimitedReader{R: input, N: (16 << 20) + 1}
	scanner := bufio.NewScanner(limitedInput)
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	for line := 1; scanner.Scan(); line++ {
		text := stripDNSUpdateComment(scanner.Text())
		fields := strings.Fields(text)
		if len(fields) == 0 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "server":
			if len(fields) < 2 || len(fields) > 3 {
				return nil, fmt.Errorf("line %d: server expects a host and optional port", line)
			}
			port := "53"
			if len(fields) == 3 {
				port = fields[2]
			}
			address, err := dnsServerAddress(fields[1], port)
			if err != nil {
				return nil, fmt.Errorf("line %d: invalid server: %w", line, err)
			}
			server = address
		case "zone":
			if len(fields) != 2 {
				return nil, fmt.Errorf("line %d: zone expects one name", line)
			}
			canonical := mdns.Fqdn(fields[1])
			if _, ok := mdns.IsDomainName(canonical); !ok {
				return nil, fmt.Errorf("line %d: invalid zone name", line)
			}
			if dirty {
				return nil, fmt.Errorf("line %d: send the current update before changing zones", line)
			}
			zone = canonical
			newRequest()
		case "prereq":
			if request == nil {
				return nil, fmt.Errorf("line %d: set a zone before prerequisites", line)
			}
			if err := appendDNSUpdatePrerequisite(request, fields[1:]); err != nil {
				return nil, fmt.Errorf("line %d: %w", line, err)
			}
			dirty = true
		case "update":
			if request == nil {
				return nil, fmt.Errorf("line %d: set a zone before updates", line)
			}
			if err := appendDNSUpdateOperation(request, fields[1:]); err != nil {
				return nil, fmt.Errorf("line %d: %w", line, err)
			}
			dirty = true
		case "send":
			if err := flush(); err != nil {
				return nil, fmt.Errorf("line %d: %w", line, err)
			}
		default:
			return nil, fmt.Errorf("line %d: unsupported update directive %q", line, fields[0])
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read update script: %w", err)
	}
	if limitedInput.N == 0 {
		return nil, errors.New("update script exceeds the 16 MiB limit")
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return batches, nil
}

func appendDNSUpdatePrerequisite(message *mdns.Msg, fields []string) error {
	if len(fields) < 2 {
		return errors.New("prereq expects a condition and owner name")
	}
	kind := strings.ToLower(fields[0])
	name := mdns.Fqdn(fields[1])
	if _, ok := mdns.IsDomainName(name); !ok {
		return errors.New("prerequisite owner is not a valid DNS name")
	}
	if kind == "yxdomain" || kind == "nxdomain" {
		if len(fields) != 2 {
			return fmt.Errorf("prereq %s expects one owner name", kind)
		}
		class := uint16(mdns.ClassANY)
		if kind == "nxdomain" {
			class = mdns.ClassNONE
		}
		message.Answer = append(message.Answer, &mdns.ANY{Hdr: mdns.RR_Header{Name: name, Rrtype: mdns.TypeANY, Class: class}})
		return nil
	}
	if kind != "yxrrset" && kind != "nxrrset" {
		return fmt.Errorf("unknown prerequisite condition %q", kind)
	}
	if len(fields) < 3 {
		return fmt.Errorf("prereq %s expects an RR type", kind)
	}
	typ, ok := mdns.StringToType[strings.ToUpper(fields[2])]
	if !ok {
		return fmt.Errorf("unknown RR type %q", fields[2])
	}
	if kind == "nxrrset" {
		if len(fields) != 3 {
			return errors.New("prereq nxrrset does not accept RDATA")
		}
		message.Answer = append(message.Answer, &mdns.ANY{Hdr: mdns.RR_Header{Name: name, Rrtype: typ, Class: mdns.ClassNONE}})
		return nil
	}
	if len(fields) == 3 {
		message.Answer = append(message.Answer, &mdns.ANY{Hdr: mdns.RR_Header{Name: name, Rrtype: typ, Class: mdns.ClassANY}})
		return nil
	}
	record, err := mdns.NewRR(fmt.Sprintf("%s 0 IN %s %s", name, mdns.TypeToString[typ], strings.Join(fields[3:], " ")))
	if err != nil {
		return fmt.Errorf("invalid yxrrset record: %w", err)
	}
	message.Answer = append(message.Answer, record)
	return nil
}

func appendDNSUpdateOperation(message *mdns.Msg, fields []string) error {
	if len(fields) < 2 {
		return errors.New("update expects add or delete and an owner name")
	}
	operation := strings.ToLower(fields[0])
	name := mdns.Fqdn(fields[1])
	if _, ok := mdns.IsDomainName(name); !ok {
		return errors.New("update owner is not a valid DNS name")
	}
	switch operation {
	case "add":
		if len(fields) < 5 {
			return errors.New("update add expects owner, TTL, RR type, and RDATA")
		}
		if _, err := strconv.ParseUint(fields[2], 10, 32); err != nil {
			return fmt.Errorf("invalid update TTL %q", fields[2])
		}
		offset := 3
		class := "IN"
		if _, ok := mdns.StringToClass[strings.ToUpper(fields[offset])]; ok {
			class = strings.ToUpper(fields[offset])
			offset++
		}
		if class != "IN" {
			return errors.New("RFC 2136 updates currently require the IN class")
		}
		if len(fields) < offset+2 {
			return errors.New("update add expects an RR type and RDATA")
		}
		recordText := strings.Join(append([]string{name, fields[2], class}, fields[offset:]...), " ")
		record, err := mdns.NewRR(recordText)
		if err != nil {
			return fmt.Errorf("invalid update record: %w", err)
		}
		message.Ns = append(message.Ns, record)
		return nil
	case "delete":
		if len(fields) == 2 {
			message.Ns = append(message.Ns, &mdns.ANY{Hdr: mdns.RR_Header{Name: name, Rrtype: mdns.TypeANY, Class: mdns.ClassANY}})
			return nil
		}
		typeIndex := 2
		if _, ok := mdns.StringToClass[strings.ToUpper(fields[typeIndex])]; ok {
			typeIndex++
		}
		if len(fields) <= typeIndex {
			return errors.New("update delete expects an RR type")
		}
		typ, ok := mdns.StringToType[strings.ToUpper(fields[typeIndex])]
		if !ok {
			return fmt.Errorf("unknown RR type %q", fields[typeIndex])
		}
		if len(fields) == typeIndex+1 {
			message.Ns = append(message.Ns, &mdns.ANY{Hdr: mdns.RR_Header{Name: name, Rrtype: typ, Class: mdns.ClassANY}})
			return nil
		}
		record, err := mdns.NewRR(fmt.Sprintf("%s 0 NONE %s %s", name, mdns.TypeToString[typ], strings.Join(fields[typeIndex+1:], " ")))
		if err != nil {
			return fmt.Errorf("invalid record to delete: %w", err)
		}
		message.Ns = append(message.Ns, record)
		return nil
	default:
		return fmt.Errorf("unknown update operation %q", operation)
	}
}

func stripDNSUpdateComment(line string) string {
	quoted, escaped := false, false
	for index := 0; index < len(line); index++ {
		char := line[index]
		if escaped {
			escaped = false
			continue
		}
		if char == '\\' {
			escaped = true
			continue
		}
		if char == '"' {
			quoted = !quoted
			continue
		}
		if quoted {
			continue
		}
		if char == ';' || char == '#' || char == '/' && index+1 < len(line) && line[index+1] == '/' {
			return strings.TrimSpace(line[:index])
		}
	}
	return strings.TrimSpace(line)
}

func dnsServerAddress(host, port string) (string, error) {
	host = strings.TrimSpace(host)
	port = strings.TrimSpace(port)
	parsedPort, err := strconv.Atoi(port)
	if host == "" {
		return "", errors.New("empty DNS server host")
	}
	if err != nil || parsedPort < 1 || parsedPort > 65535 {
		return "", fmt.Errorf("invalid DNS port %q", port)
	}
	if address, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return net.JoinHostPort(address.String(), port), nil
	}
	if parsedHost, parsedPort, splitErr := net.SplitHostPort(host); splitErr == nil {
		value, parseErr := strconv.Atoi(parsedPort)
		if parseErr != nil || value < 1 || value > 65535 {
			return "", fmt.Errorf("invalid DNS server address %q", host)
		}
		return net.JoinHostPort(parsedHost, parsedPort), nil
	}
	if strings.Contains(host, ":") {
		return "", fmt.Errorf("invalid DNS server address %q", host)
	}
	return net.JoinHostPort(host, port), nil
}
