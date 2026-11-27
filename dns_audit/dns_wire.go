package main

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

const (
	QTypeA     uint16 = 1
	QTypeNS    uint16 = 2
	QTypeCNAME uint16 = 5
	QTypePTR   uint16 = 12
	QTypeTXT   uint16 = 16
	QTypeAAAA  uint16 = 28
	QTypeOPT   uint16 = 41

	RCodeNOERROR  uint8 = 0
	RCodeFORMERR  uint8 = 1
	RCodeSERVFAIL uint8 = 2
	RCodeNXDOMAIN uint8 = 3
	RCodeNOTIMP   uint8 = 4
	RCodeREFUSED  uint8 = 5

	OptNSID   uint16 = 3
	OptECS    uint16 = 8
	OptCookie uint16 = 10
	OptEDE    uint16 = 15
)

func RCodeName(rcode uint8) string {
	switch rcode {
	case RCodeNOERROR:
		return "NOERROR"
	case RCodeFORMERR:
		return "FORMERR"
	case RCodeSERVFAIL:
		return "SERVFAIL"
	case RCodeNXDOMAIN:
		return "NXDOMAIN"
	case RCodeNOTIMP:
		return "NOTIMP"
	case RCodeREFUSED:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE(%d)", rcode)
	}
}

var edeCodeNames = map[uint16]string{
	0:  "Other Error",
	1:  "Unsupported DNSKEY Algorithm",
	2:  "Unsupported DS Digest Type",
	3:  "Stale Answer",
	4:  "Forged Answer",
	5:  "DNSSEC Indeterminate",
	6:  "DNSSEC Bogus",
	7:  "Signature Expired",
	8:  "Signature Not Yet Valid",
	9:  "DNSKEY Missing",
	10: "RRSIGs Missing",
	11: "No Zone Key Bit Set",
	12: "NSEC Missing",
	13: "Cached Error",
	14: "Not Ready",
	15: "Blocked",
	16: "Censored",
	17: "Filtered",
	18: "Prohibited",
	19: "Stale NXDomain Answer",
	20: "Not Authoritative",
	21: "Not Supported",
	22: "No Reachable Authority",
	23: "Network Error",
	24: "Invalid Data",
	25: "Signature Expired before Valid",
	26: "Too Early",
	27: "Unsupported NSEC3 Iterations Value",
	28: "Unable to conform to policy",
	29: "Synthesized",
}

func EDECodeName(code uint16) string {
	if name, ok := edeCodeNames[code]; ok {
		return name
	}
	return fmt.Sprintf("Unassigned(%d)", code)
}

type DNSHeader struct {
	TXID    uint16
	QR      bool
	Opcode  uint8
	AA      bool
	TC      bool
	RD      bool
	RA      bool
	Z       bool
	AD      bool
	CD      bool
	RCode   uint8
	QDCount uint16
	ANCount uint16
	NSCount uint16
	ARCount uint16
}

func (h DNSHeader) PackFlags() uint16 {
	var f uint16
	if h.QR {
		f |= 1 << 15
	}
	f |= uint16(h.Opcode&0xF) << 11
	if h.AA {
		f |= 1 << 10
	}
	if h.TC {
		f |= 1 << 9
	}
	if h.RD {
		f |= 1 << 8
	}
	if h.RA {
		f |= 1 << 7
	}
	if h.Z {
		f |= 1 << 6
	}
	if h.AD {
		f |= 1 << 5
	}
	if h.CD {
		f |= 1 << 4
	}
	f |= uint16(h.RCode & 0xF)
	return f
}

func UnpackFlags(f uint16) DNSHeader {
	return DNSHeader{
		QR:     (f>>15)&1 == 1,
		Opcode: uint8((f >> 11) & 0xF),
		AA:     (f>>10)&1 == 1,
		TC:     (f>>9)&1 == 1,
		RD:     (f>>8)&1 == 1,
		RA:     (f>>7)&1 == 1,
		Z:      (f>>6)&1 == 1,
		AD:     (f>>5)&1 == 1,
		CD:     (f>>4)&1 == 1,
		RCode:  uint8(f & 0xF),
	}
}

type DNSQuestion struct {
	QName  string
	QType  uint16
	QClass uint16
}

type DNSRecord struct {
	Name   string
	Type   uint16
	Class  uint16
	TTL    uint32
	RData  []byte
	Target string   // Decoded domain name for CNAME/PTR/NS
	TXTs   []string // Decoded character-strings for TXT
}

type EDNSOption struct {
	Code uint16
	Data []byte
}

type OPTRecord struct {
	UDPPayloadSize uint16
	ExtRCode       uint8
	Version        uint8
	DOBit          bool
	Flags          uint16
	Options        []EDNSOption
}

func (o *OPTRecord) FirstOption(code uint16) (EDNSOption, bool) {
	if o == nil {
		return EDNSOption{}, false
	}
	for _, opt := range o.Options {
		if opt.Code == code {
			return opt, true
		}
	}
	return EDNSOption{}, false
}

func (o *OPTRecord) GetOptions(code uint16) []EDNSOption {
	if o == nil {
		return nil
	}
	var out []EDNSOption
	for _, opt := range o.Options {
		if opt.Code == code {
			out = append(out, opt)
		}
	}
	return out
}

type DNSMessage struct {
	Header      DNSHeader
	Questions   []DNSQuestion
	Answers     []DNSRecord
	Authorities []DNSRecord
	Additionals []DNSRecord
	OPT         *OPTRecord
}

func EncodeName(name string) ([]byte, error) {
	clean := strings.Trim(name, ".")
	if clean == "" {
		return []byte{0}, nil
	}
	var buf bytes.Buffer
	for _, label := range strings.Split(clean, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("invalid DNS label length: %q", label)
		}
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0)
	return buf.Bytes(), nil
}

func DecodeName(data []byte, offset int) (string, int, error) {
	var labels []string
	cur := offset
	nextOffset := -1
	jumps := 0
	const maxJumps = 32

	for {
		if cur >= len(data) {
			return "", 0, errors.New("truncated DNS name")
		}
		l := data[cur]
		if l == 0 {
			if nextOffset == -1 {
				nextOffset = cur + 1
			}
			break
		}
		if (l & 0xC0) == 0xC0 {
			if cur+1 >= len(data) {
				return "", 0, errors.New("truncated DNS compression pointer")
			}
			ptr := int(l&0x3F)<<8 | int(data[cur+1])
			if ptr >= len(data) {
				return "", 0, fmt.Errorf("out-of-bounds DNS compression pointer: %d", ptr)
			}
			if nextOffset == -1 {
				nextOffset = cur + 2
			}
			cur = ptr
			jumps++
			if jumps > maxJumps {
				return "", 0, errors.New("DNS compression pointer loop detected")
			}
			continue
		}
		if (l & 0xC0) != 0 {
			return "", 0, fmt.Errorf("invalid DNS label prefix 0x%02x", l)
		}
		cur++
		if cur+int(l) > len(data) {
			return "", 0, errors.New("truncated DNS label")
		}
		labels = append(labels, string(data[cur:cur+int(l)]))
		cur += int(l)
	}

	if len(labels) == 0 {
		return ".", nextOffset, nil
	}
	return strings.Join(labels, "."), nextOffset, nil
}

func EncodeMessage(msg *DNSMessage) ([]byte, error) {
	arCount := uint16(len(msg.Additionals))
	if msg.OPT != nil {
		arCount++
	}

	var buf bytes.Buffer
	hdr := msg.Header
	hdr.QDCount = uint16(len(msg.Questions))
	hdr.ANCount = uint16(len(msg.Answers))
	hdr.NSCount = uint16(len(msg.Authorities))
	hdr.ARCount = arCount

	_ = binary.Write(&buf, binary.BigEndian, hdr.TXID)
	_ = binary.Write(&buf, binary.BigEndian, hdr.PackFlags())
	_ = binary.Write(&buf, binary.BigEndian, hdr.QDCount)
	_ = binary.Write(&buf, binary.BigEndian, hdr.ANCount)
	_ = binary.Write(&buf, binary.BigEndian, hdr.NSCount)
	_ = binary.Write(&buf, binary.BigEndian, hdr.ARCount)

	for _, q := range msg.Questions {
		qn, err := EncodeName(q.QName)
		if err != nil {
			return nil, err
		}
		buf.Write(qn)
		qclass := q.QClass
		if qclass == 0 {
			qclass = 1
		}
		_ = binary.Write(&buf, binary.BigEndian, q.QType)
		_ = binary.Write(&buf, binary.BigEndian, qclass)
	}

	writeRR := func(rr DNSRecord) error {
		rn, err := EncodeName(rr.Name)
		if err != nil {
			return err
		}
		buf.Write(rn)
		_ = binary.Write(&buf, binary.BigEndian, rr.Type)
		_ = binary.Write(&buf, binary.BigEndian, rr.Class)
		_ = binary.Write(&buf, binary.BigEndian, rr.TTL)
		_ = binary.Write(&buf, binary.BigEndian, uint16(len(rr.RData)))
		buf.Write(rr.RData)
		return nil
	}

	for _, section := range [][]DNSRecord{msg.Answers, msg.Authorities, msg.Additionals} {
		for _, rr := range section {
			if err := writeRR(rr); err != nil {
				return nil, err
			}
		}
	}

	if msg.OPT != nil {
		var rdata bytes.Buffer
		for _, opt := range msg.OPT.Options {
			_ = binary.Write(&rdata, binary.BigEndian, opt.Code)
			_ = binary.Write(&rdata, binary.BigEndian, uint16(len(opt.Data)))
			rdata.Write(opt.Data)
		}
		flags := msg.OPT.Flags & 0x7FFF
		if msg.OPT.DOBit {
			flags |= 0x8000
		}
		ttl := (uint32(msg.OPT.ExtRCode) << 24) | (uint32(msg.OPT.Version) << 16) | uint32(flags)
		payloadSize := msg.OPT.UDPPayloadSize
		if payloadSize == 0 {
			payloadSize = 1232
		}
		buf.WriteByte(0) // Root name
		_ = binary.Write(&buf, binary.BigEndian, QTypeOPT)
		_ = binary.Write(&buf, binary.BigEndian, payloadSize)
		_ = binary.Write(&buf, binary.BigEndian, ttl)
		_ = binary.Write(&buf, binary.BigEndian, uint16(rdata.Len()))
		buf.Write(rdata.Bytes())
	}

	return buf.Bytes(), nil
}

func DecodeMessage(data []byte) (*DNSMessage, error) {
	if len(data) < 12 {
		return nil, errors.New("DNS packet shorter than 12 bytes")
	}
	txid := binary.BigEndian.Uint16(data[0:2])
	flags := binary.BigEndian.Uint16(data[2:4])
	hdr := UnpackFlags(flags)
	hdr.TXID = txid
	hdr.QDCount = binary.BigEndian.Uint16(data[4:6])
	hdr.ANCount = binary.BigEndian.Uint16(data[6:8])
	hdr.NSCount = binary.BigEndian.Uint16(data[8:10])
	hdr.ARCount = binary.BigEndian.Uint16(data[10:12])

	pos := 12
	questions := make([]DNSQuestion, 0, hdr.QDCount)
	for i := 0; i < int(hdr.QDCount); i++ {
		qname, next, err := DecodeName(data, pos)
		if err != nil {
			return nil, err
		}
		pos = next
		if pos+4 > len(data) {
			return nil, errors.New("truncated DNS question")
		}
		qt := binary.BigEndian.Uint16(data[pos : pos+2])
		qc := binary.BigEndian.Uint16(data[pos+2 : pos+4])
		pos += 4
		questions = append(questions, DNSQuestion{QName: qname, QType: qt, QClass: qc})
	}

	readRRs := func(count uint16) ([]DNSRecord, error) {
		out := make([]DNSRecord, 0, count)
		for i := 0; i < int(count); i++ {
			name, next, err := DecodeName(data, pos)
			if err != nil {
				return nil, err
			}
			pos = next
			if pos+10 > len(data) {
				return nil, errors.New("truncated DNS RR header")
			}
			rtype := binary.BigEndian.Uint16(data[pos : pos+2])
			rclass := binary.BigEndian.Uint16(data[pos+2 : pos+4])
			ttl := binary.BigEndian.Uint32(data[pos+4 : pos+8])
			rdlen := binary.BigEndian.Uint16(data[pos+8 : pos+10])
			pos += 10
			if pos+int(rdlen) > len(data) {
				return nil, errors.New("truncated DNS RR rdata")
			}
			rdataOffset := pos
			rdata := make([]byte, rdlen)
			copy(rdata, data[pos:pos+int(rdlen)])
			pos += int(rdlen)

			rr := DNSRecord{
				Name:  name,
				Type:  rtype,
				Class: rclass,
				TTL:   ttl,
				RData: rdata,
			}
			if rtype == QTypeCNAME || rtype == QTypePTR || rtype == QTypeNS {
				if target, _, err := DecodeName(data, rdataOffset); err == nil {
					rr.Target = target
				}
			} else if rtype == QTypeTXT {
				rr.TXTs = DecodeTXTChunks(rdata)
			}
			out = append(out, rr)
		}
		return out, nil
	}

	answers, err := readRRs(hdr.ANCount)
	if err != nil {
		return nil, err
	}
	authorities, err := readRRs(hdr.NSCount)
	if err != nil {
		return nil, err
	}
	rawAdditionals, err := readRRs(hdr.ARCount)
	if err != nil {
		return nil, err
	}

	var additionals []DNSRecord
	var opt *OPTRecord
	for _, rr := range rawAdditionals {
		if rr.Type == QTypeOPT && opt == nil {
			parsedOPT, err := decodeOPTRecord(rr.Class, rr.TTL, rr.RData)
			if err != nil {
				return nil, err
			}
			opt = parsedOPT
		} else {
			additionals = append(additionals, rr)
		}
	}

	return &DNSMessage{
		Header:      hdr,
		Questions:   questions,
		Answers:     answers,
		Authorities: authorities,
		Additionals: additionals,
		OPT:         opt,
	}, nil
}

func decodeOPTRecord(rclass uint16, ttl uint32, rdata []byte) (*OPTRecord, error) {
	rawFlags := uint16(ttl & 0xFFFF)
	opt := &OPTRecord{
		UDPPayloadSize: rclass,
		ExtRCode:       uint8((ttl >> 24) & 0xFF),
		Version:        uint8((ttl >> 16) & 0xFF),
		DOBit:          (rawFlags & 0x8000) != 0,
		Flags:          rawFlags & 0x7FFF,
	}
	pos := 0
	for pos+4 <= len(rdata) {
		code := binary.BigEndian.Uint16(rdata[pos : pos+2])
		length := binary.BigEndian.Uint16(rdata[pos+2 : pos+4])
		pos += 4
		if pos+int(length) > len(rdata) {
			return nil, errors.New("truncated EDNS0 option payload")
		}
		d := make([]byte, length)
		copy(d, rdata[pos:pos+int(length)])
		opt.Options = append(opt.Options, EDNSOption{Code: code, Data: d})
		pos += int(length)
	}
	if pos != len(rdata) {
		return nil, errors.New("trailing bytes in OPT RDATA")
	}
	return opt, nil
}

func DecodeTXTChunks(rdata []byte) []string {
	var parts []string
	pos := 0
	for pos < len(rdata) {
		slen := int(rdata[pos])
		pos++
		if pos+slen > len(rdata) {
			break
		}
		parts = append(parts, string(rdata[pos:pos+slen]))
		pos += slen
	}
	return parts
}

func DecodeIPString(rr DNSRecord) string {
	if rr.Type == QTypeA && len(rr.RData) == 4 {
		return net.IP(rr.RData).String()
	}
	if rr.Type == QTypeAAAA && len(rr.RData) == 16 {
		return net.IP(rr.RData).String()
	}
	return ""
}

// ---------------------------------------------------------------------------
// EDNS0 Option Encoders & Decoders
// ---------------------------------------------------------------------------

func EncodeNSID(data []byte) EDNSOption {
	return EDNSOption{Code: OptNSID, Data: data}
}

func DecodeNSID(data []byte) (text string, hexStr string) {
	var b strings.Builder
	for _, c := range data {
		if c >= 32 && c < 127 {
			b.WriteByte(c)
		} else {
			b.WriteByte('.')
		}
	}
	return b.String(), hex.EncodeToString(data)
}

func EncodeCookie(clientCookie []byte) (EDNSOption, error) {
	cc := clientCookie
	if len(cc) == 0 {
		cc = make([]byte, 8)
		if _, err := rand.Read(cc); err != nil {
			return EDNSOption{}, err
		}
	}
	if len(cc) != 8 {
		return EDNSOption{}, errors.New("client cookie must be 8 bytes")
	}
	return EDNSOption{Code: OptCookie, Data: cc}, nil
}

func DecodeCookie(data []byte) (clientHex string, serverHex string, valid bool) {
	if len(data) < 8 {
		return "", "", false
	}
	cc := data[:8]
	sc := data[8:]
	valid = len(sc) == 0 || (len(sc) >= 8 && len(sc) <= 32)
	return hex.EncodeToString(cc), hex.EncodeToString(sc), valid
}

type ECSInfo struct {
	Family      uint16 `json:"family"`
	IPVersion   int    `json:"ip_version"`
	Subnet      string `json:"subnet"`
	Address     string `json:"address"`
	SrcPrefix   uint8  `json:"src_prefix"`
	ScopePrefix uint8  `json:"scope_prefix"`
}

func EncodeECS(ipStr string, srcPrefix int, scopePrefix int) (EDNSOption, error) {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return EDNSOption{}, err
	}
	var family uint16
	maxBits := 32
	if addr.Is4() {
		family = 1
		maxBits = 32
		if srcPrefix < 0 {
			srcPrefix = 24
		}
	} else {
		family = 2
		maxBits = 128
		if srcPrefix < 0 {
			srcPrefix = 56
		}
	}
	if srcPrefix < 0 || srcPrefix > maxBits {
		return EDNSOption{}, fmt.Errorf("invalid prefix /%d", srcPrefix)
	}
	pfx := netip.PrefixFrom(addr, srcPrefix).Masked()
	packed := pfx.Addr().AsSlice()
	numBytes := (srcPrefix + 7) / 8
	truncated := make([]byte, numBytes)
	copy(truncated, packed[:numBytes])
	if numBytes > 0 && (srcPrefix%8) != 0 {
		keepBits := srcPrefix % 8
		mask := byte(0xFF << (8 - keepBits))
		truncated[numBytes-1] &= mask
	}

	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, family)
	buf.WriteByte(byte(srcPrefix))
	buf.WriteByte(byte(scopePrefix))
	buf.Write(truncated)
	return EDNSOption{Code: OptECS, Data: buf.Bytes()}, nil
}

func DecodeECS(data []byte) (ECSInfo, error) {
	if len(data) < 4 {
		return ECSInfo{}, errors.New("ECS option shorter than 4 bytes")
	}
	family := binary.BigEndian.Uint16(data[0:2])
	srcPrefix := data[2]
	scopePrefix := data[3]
	addrBytes := data[4:]
	totalLen := 4
	ipVer := 4
	if family == 2 {
		totalLen = 16
		ipVer = 6
	} else if family != 1 {
		return ECSInfo{}, fmt.Errorf("unsupported ECS family %d", family)
	}
	padded := make([]byte, totalLen)
	copy(padded, addrBytes)
	ipStr := net.IP(padded).String()
	return ECSInfo{
		Family:      family,
		IPVersion:   ipVer,
		Subnet:      fmt.Sprintf("%s/%d", ipStr, srcPrefix),
		Address:     ipStr,
		SrcPrefix:   srcPrefix,
		ScopePrefix: scopePrefix,
	}, nil
}

type EDEInfo struct {
	Code uint16 `json:"code"`
	Name string `json:"name"`
	Text string `json:"text"`
}

func DecodeEDE(data []byte) (EDEInfo, error) {
	if len(data) < 2 {
		return EDEInfo{}, errors.New("EDE option shorter than 2 bytes")
	}
	code := binary.BigEndian.Uint16(data[0:2])
	return EDEInfo{
		Code: code,
		Name: EDECodeName(code),
		Text: string(data[2:]),
	}, nil
}

func ReversePTRName(ipStr string) (string, error) {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return "", err
	}
	if addr.Is4() {
		b := addr.As4()
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", b[3], b[2], b[1], b[0]), nil
	}
	b := addr.As16()
	var parts []string
	for i := 15; i >= 0; i-- {
		parts = append(parts, fmt.Sprintf("%x", b[i]&0x0F))
		parts = append(parts, fmt.Sprintf("%x", (b[i]>>4)&0x0F))
	}
	return strings.Join(parts, ".") + ".ip6.arpa", nil
}

func BuildQuery(qname string, qtype uint16, doBit bool, options ...EDNSOption) (*DNSMessage, error) {
	return BuildQueryWithClass(qname, qtype, 1, doBit, options...)
}

func BuildQueryWithClass(qname string, qtype uint16, qclass uint16, doBit bool, options ...EDNSOption) (*DNSMessage, error) {
	var tx [2]byte
	if _, err := rand.Read(tx[:]); err != nil {
		return nil, err
	}
	return &DNSMessage{
		Header: DNSHeader{
			TXID: binary.BigEndian.Uint16(tx[:]),
			RD:   true,
		},
		Questions: []DNSQuestion{{QName: qname, QType: qtype, QClass: qclass}},
		OPT: &OPTRecord{
			UDPPayloadSize: 1232,
			DOBit:          doBit,
			Options:        options,
		},
	}, nil
}

// ---------------------------------------------------------------------------
// Transports: UDP/53, TCP/53, DoT (853), DoH (443)
// ---------------------------------------------------------------------------

// Semaphore limits concurrent UDP/53 queries so inline routers/proxies don't drop bursts.
var udpSem = make(chan struct{}, 6)

func SendUDP(msg *DNSMessage, server string, port int, timeout time.Duration) (*DNSMessage, time.Duration, error) {
	wire, err := EncodeMessage(msg)
	if err != nil {
		return nil, 0, err
	}
	target := net.JoinHostPort(server, fmt.Sprintf("%d", port))

	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		udpSem <- struct{}{}
		resp, elapsed, err := sendUDPOnce(wire, target, server, port, msg, timeout)
		<-udpSem
		if err == nil {
			return resp, elapsed, nil
		}
		lastErr = err
		if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
			return nil, elapsed, err
		}
	}
	return nil, 0, lastErr
}

func sendUDPOnce(wire []byte, target, server string, port int, msg *DNSMessage, timeout time.Duration) (*DNSMessage, time.Duration, error) {
	start := time.Now()
	conn, err := net.DialTimeout("udp", target, timeout)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(wire); err != nil {
		return nil, 0, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, 0, err
	}
	elapsed := time.Since(start)
	resp, err := DecodeMessage(buf[:n])
	if err != nil {
		return nil, elapsed, err
	}
	if resp.Header.TC {
		return SendTCP(msg, server, port, timeout)
	}
	return resp, elapsed, nil
}

func SendTCP(msg *DNSMessage, server string, port int, timeout time.Duration) (*DNSMessage, time.Duration, error) {
	wire, err := EncodeMessage(msg)
	if err != nil {
		return nil, 0, err
	}
	target := net.JoinHostPort(server, fmt.Sprintf("%d", port))
	start := time.Now()
	conn, err := net.DialTimeout("tcp", target, timeout)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	return exchangeFramedDNS(conn, wire, start)
}

func SendDoT(msg *DNSMessage, ip string, serverName string, timeout time.Duration) (*DNSMessage, time.Duration, error) {
	wire, err := EncodeMessage(msg)
	if err != nil {
		return nil, 0, err
	}
	target := net.JoinHostPort(ip, "853")
	start := time.Now()
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", target, &tls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	return exchangeFramedDNS(conn, wire, start)
}

func exchangeFramedDNS(conn net.Conn, wire []byte, start time.Time) (*DNSMessage, time.Duration, error) {
	var framed bytes.Buffer
	_ = binary.Write(&framed, binary.BigEndian, uint16(len(wire)))
	framed.Write(wire)
	if _, err := conn.Write(framed.Bytes()); err != nil {
		return nil, 0, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, 0, err
	}
	respLen := binary.BigEndian.Uint16(lenBuf[:])
	respBuf := make([]byte, respLen)
	if _, err := io.ReadFull(conn, respBuf); err != nil {
		return nil, 0, err
	}
	elapsed := time.Since(start)
	resp, err := DecodeMessage(respBuf)
	return resp, elapsed, err
}

func SendDoH(msg *DNSMessage, url string, timeout time.Duration) (*DNSMessage, time.Duration, error) {
	wire, err := EncodeMessage(msg)
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(wire))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("User-Agent", "dns-filter-audit/1.0")

	client := &http.Client{Timeout: timeout}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, time.Since(start), fmt.Errorf("DoH HTTP status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	elapsed := time.Since(start)
	if err != nil {
		return nil, elapsed, err
	}
	dnsResp, err := DecodeMessage(body)
	return dnsResp, elapsed, err
}
