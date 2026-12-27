package mdns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

const (
	dnsHeaderSize = 12

	typeA     uint16 = 1
	typePTR   uint16 = 12
	typeTXT   uint16 = 16
	typeAAAA  uint16 = 28
	typeSRV   uint16 = 33
	typeHTTPS uint16 = 65
	typeANY   uint16 = 255

	classIN        uint16 = 1
	classTopBit    uint16 = 0x8000 // QU bit in questions, cache-flush bit in answers
	flagResponseAA uint16 = 0x8400 // QR=1, AA=1 (RFC 6762 §18.4)
)

type dnsQuestion struct {
	Name        string
	Type        uint16
	Class       uint16
	UnicastResp bool
}

type dnsRecord struct {
	Name       string
	Type       uint16
	Class      uint16
	CacheFlush bool
	TTL        uint32
	RData      []byte
}

type dnsMessage struct {
	ID         uint16
	Flags      uint16
	Questions  []dnsQuestion
	Answers    []dnsRecord
	Additional []dnsRecord
}

func (m *dnsMessage) IsResponse() bool {
	return m.Flags&0x8000 != 0
}

func normalizeDNSName(name string) string {
	name = strings.TrimSpace(name)
	name = strings.TrimSuffix(name, ".")
	return strings.ToLower(name)
}

func encodeDNSName(name string) ([]byte, error) {
	trimmed := strings.Trim(strings.TrimSpace(name), ".")
	if trimmed == "" {
		return []byte{0}, nil
	}
	labels := strings.Split(trimmed, ".")
	out := make([]byte, 0, len(trimmed)+2)
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return nil, fmt.Errorf("invalid DNS label %q in %q", lbl, name)
		}
		out = append(out, byte(len(lbl)))
		out = append(out, lbl...)
	}
	out = append(out, 0)
	return out, nil
}

func decodeDNSName(msg []byte, offset int) (string, int, error) {
	var labels []string
	origNext := -1
	cur := offset
	jumps := 0
	totalLen := 0

	for {
		if cur < 0 || cur >= len(msg) {
			return "", 0, errors.New("truncated DNS name")
		}
		b := msg[cur]
		if b == 0 {
			cur++
			if origNext == -1 {
				origNext = cur
			}
			break
		}
		if b&0xC0 == 0xC0 {
			if cur+1 >= len(msg) {
				return "", 0, errors.New("truncated DNS compression pointer")
			}
			ptr := int(binary.BigEndian.Uint16(msg[cur:cur+2]) & 0x3FFF)
			if origNext == -1 {
				origNext = cur + 2
			}
			jumps++
			if jumps > 32 || ptr >= len(msg) {
				return "", 0, errors.New("invalid or cyclic DNS compression pointer")
			}
			cur = ptr
			continue
		}
		if b&0xC0 != 0 {
			return "", 0, errors.New("unsupported DNS label bits")
		}
		length := int(b)
		cur++
		if cur+length > len(msg) {
			return "", 0, errors.New("truncated DNS label")
		}
		totalLen += length + 1
		if totalLen > 255 {
			return "", 0, errors.New("DNS name exceeds 255 bytes")
		}
		labels = append(labels, string(msg[cur:cur+length]))
		cur += length
	}
	return strings.Join(labels, "."), origNext, nil
}

func encodeDNSMessage(m dnsMessage) ([]byte, error) {
	out := make([]byte, dnsHeaderSize, 256)
	binary.BigEndian.PutUint16(out[0:2], m.ID)
	binary.BigEndian.PutUint16(out[2:4], m.Flags)
	binary.BigEndian.PutUint16(out[4:6], uint16(len(m.Questions)))
	binary.BigEndian.PutUint16(out[6:8], uint16(len(m.Answers)))
	binary.BigEndian.PutUint16(out[8:10], 0)
	binary.BigEndian.PutUint16(out[10:12], uint16(len(m.Additional)))

	for _, q := range m.Questions {
		nameBytes, err := encodeDNSName(q.Name)
		if err != nil {
			return nil, err
		}
		out = append(out, nameBytes...)
		cls := q.Class
		if cls == 0 {
			cls = classIN
		}
		if q.UnicastResp {
			cls |= classTopBit
		}
		var tail [4]byte
		binary.BigEndian.PutUint16(tail[0:2], q.Type)
		binary.BigEndian.PutUint16(tail[2:4], cls)
		out = append(out, tail[:]...)
	}

	writeRecords := func(recs []dnsRecord) error {
		for _, rec := range recs {
			nameBytes, err := encodeDNSName(rec.Name)
			if err != nil {
				return err
			}
			out = append(out, nameBytes...)
			cls := rec.Class
			if cls == 0 {
				cls = classIN
			}
			if rec.CacheFlush {
				cls |= classTopBit
			}
			var hdr [10]byte
			binary.BigEndian.PutUint16(hdr[0:2], rec.Type)
			binary.BigEndian.PutUint16(hdr[2:4], cls)
			binary.BigEndian.PutUint32(hdr[4:8], rec.TTL)
			binary.BigEndian.PutUint16(hdr[8:10], uint16(len(rec.RData)))
			out = append(out, hdr[:]...)
			out = append(out, rec.RData...)
		}
		return nil
	}

	if err := writeRecords(m.Answers); err != nil {
		return nil, err
	}
	if err := writeRecords(m.Additional); err != nil {
		return nil, err
	}
	return out, nil
}

func decodeDNSMessage(raw []byte) (dnsMessage, error) {
	if len(raw) < dnsHeaderSize {
		return dnsMessage{}, errors.New("dns message shorter than 12 bytes")
	}
	msg := dnsMessage{
		ID:    binary.BigEndian.Uint16(raw[0:2]),
		Flags: binary.BigEndian.Uint16(raw[2:4]),
	}
	qdCount := int(binary.BigEndian.Uint16(raw[4:6]))
	anCount := int(binary.BigEndian.Uint16(raw[6:8]))
	nsCount := int(binary.BigEndian.Uint16(raw[8:10]))
	arCount := int(binary.BigEndian.Uint16(raw[10:12]))

	rem := len(raw) - dnsHeaderSize
	if qdCount > rem/5 || anCount > rem/11 || nsCount > rem/11 || arCount > rem/11 {
		return dnsMessage{}, errors.New("dns header record count exceeds packet size")
	}

	off := dnsHeaderSize
	for i := 0; i < qdCount; i++ {
		name, next, err := decodeDNSName(raw, off)
		if err != nil {
			return dnsMessage{}, err
		}
		if next+4 > len(raw) {
			return dnsMessage{}, errors.New("truncated dns question")
		}
		qtype := binary.BigEndian.Uint16(raw[next : next+2])
		qclass := binary.BigEndian.Uint16(raw[next+2 : next+4])
		msg.Questions = append(msg.Questions, dnsQuestion{
			Name:        name,
			Type:        qtype,
			Class:       qclass &^ classTopBit,
			UnicastResp: qclass&classTopBit != 0,
		})
		off = next + 4
	}

	readRecords := func(count int) ([]dnsRecord, error) {
		out := make([]dnsRecord, 0, min(count, 64))
		for i := 0; i < count; i++ {
			name, next, err := decodeDNSName(raw, off)
			if err != nil {
				return nil, err
			}
			if next+10 > len(raw) {
				return nil, errors.New("truncated dns record header")
			}
			rtype := binary.BigEndian.Uint16(raw[next : next+2])
			rclass := binary.BigEndian.Uint16(raw[next+2 : next+4])
			ttl := binary.BigEndian.Uint32(raw[next+4 : next+8])
			rdLen := int(binary.BigEndian.Uint16(raw[next+8 : next+10]))
			dataStart := next + 10
			if dataStart+rdLen > len(raw) {
				return nil, errors.New("truncated dns rdata")
			}
			rdata := append([]byte(nil), raw[dataStart:dataStart+rdLen]...)

			// Expand compressed names inside PTR / SRV rdata so callers get canonical decoded bytes.
			switch rtype {
			case typePTR:
				target, _, err := decodeDNSName(raw, dataStart)
				if err == nil {
					if enc, err2 := encodeDNSName(target); err2 == nil {
						rdata = enc
					}
				}
			case typeSRV:
				if rdLen >= 6 {
					target, _, err := decodeDNSName(raw, dataStart+6)
					if err == nil {
						if enc, err2 := encodeDNSName(target); err2 == nil {
							expanded := make([]byte, 6+len(enc))
							copy(expanded[:6], raw[dataStart:dataStart+6])
							copy(expanded[6:], enc)
							rdata = expanded
						}
					}
				}
			}

			out = append(out, dnsRecord{
				Name:       name,
				Type:       rtype,
				Class:      rclass &^ classTopBit,
				CacheFlush: rclass&classTopBit != 0,
				TTL:        ttl,
				RData:      rdata,
			})
			off = dataStart + rdLen
		}
		return out, nil
	}

	var err error
	if msg.Answers, err = readRecords(anCount); err != nil {
		return dnsMessage{}, err
	}
	if _, err = readRecords(nsCount); err != nil {
		return dnsMessage{}, err
	}
	if msg.Additional, err = readRecords(arCount); err != nil {
		return dnsMessage{}, err
	}
	return msg, nil
}

func encodeSRVRData(priority, weight, port uint16, target string) ([]byte, error) {
	tBytes, err := encodeDNSName(target)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 6+len(tBytes))
	binary.BigEndian.PutUint16(out[0:2], priority)
	binary.BigEndian.PutUint16(out[2:4], weight)
	binary.BigEndian.PutUint16(out[4:6], port)
	copy(out[6:], tBytes)
	return out, nil
}

func decodeSRVRData(rdata []byte) (port uint16, target string, err error) {
	if len(rdata) < 7 {
		return 0, "", errors.New("short SRV rdata")
	}
	port = binary.BigEndian.Uint16(rdata[4:6])
	target, _, err = decodeDNSName(rdata, 6)
	return port, target, err
}

func encodeTXTRData(kv map[string]string) []byte {
	if len(kv) == 0 {
		return []byte{0}
	}
	keys := make([]string, 0, len(kv))
	for k := range kv {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []byte
	for _, k := range keys {
		entry := k + "=" + kv[k]
		if len(entry) > 255 {
			entry = entry[:255]
		}
		out = append(out, byte(len(entry)))
		out = append(out, entry...)
	}
	return out
}

func decodeTXTRData(rdata []byte) map[string]string {
	out := make(map[string]string)
	i := 0
	for i < len(rdata) {
		n := int(rdata[i])
		i++
		if n == 0 || i+n > len(rdata) {
			break
		}
		s := string(rdata[i : i+n])
		i += n
		if eq := strings.IndexByte(s, '='); eq > 0 {
			out[s[:eq]] = s[eq+1:]
		}
	}
	return out
}

func encodeAddrRData(addr netip.Addr) (uint16, []byte) {
	addr = addr.Unmap()
	if addr.Is4() {
		a4 := addr.As4()
		return typeA, a4[:]
	}
	a16 := addr.As16()
	return typeAAAA, a16[:]
}
