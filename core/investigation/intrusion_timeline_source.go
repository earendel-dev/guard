package investigation

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/vault"
)

var errIntrusionTimelineSource = errors.New("timeline records disagree with their original log lines")

type intrusionLineClaims struct {
	dns        []modules.IntrusionNetworkLink
	connection *modules.IntrusionNetworkLink
}

// Check the literal source records for the stored links. This does not measure
// timeline completeness or recompute the adapter's candidate counts.
func verifyIntrusionTimelineLines(ctx context.Context, v *vault.Vault, timeline *modules.IntrusionNetworkTimeline) error {
	needed := make(map[string]map[int]intrusionLineClaims)
	for i := range timeline.Links {
		link := &timeline.Links[i]
		if needed[link.DNS.Artifact] == nil {
			needed[link.DNS.Artifact] = make(map[int]intrusionLineClaims)
		}
		dns := needed[link.DNS.Artifact][link.DNS.Line]
		dns.dns = append(dns.dns, *link)
		needed[link.DNS.Artifact][link.DNS.Line] = dns
		if needed[link.Connection.Artifact] == nil {
			needed[link.Connection.Artifact] = make(map[int]intrusionLineClaims)
		}
		connection := needed[link.Connection.Artifact][link.Connection.Line]
		connection.connection = link
		needed[link.Connection.Artifact][link.Connection.Line] = connection
	}
	for artifact, lines := range needed {
		if err := ctx.Err(); err != nil {
			return err
		}
		data, err := v.ReadVerified(artifact)
		if err != nil {
			return err
		}
		for number := 1; len(lines) > 0 && len(data) > 0; number++ {
			if err := ctx.Err(); err != nil {
				return err
			}
			line, rest := nextIntrusionSourceLine(data)
			data = rest
			if claims, ok := lines[number]; ok {
				if !intrusionLineMatches(line, claims) {
					return errIntrusionTimelineSource
				}
				delete(lines, number)
			}
		}
		if len(lines) != 0 {
			return errIntrusionTimelineSource
		}
	}
	return nil
}

func intrusionLineMatches(line []byte, claims intrusionLineClaims) bool {
	var envelope map[string]json.RawMessage
	if len(line) > 512<<10 || !utf8.Valid(line) || !evidenceJSONUnambiguous(line) || json.Unmarshal(line, &envelope) != nil {
		return false
	}
	if len(claims.dns) > 0 {
		dns := decodeIntrusionNetworkLine(envelope["dns_event"])
		if len(dns.ips) == 0 || slices.Contains(dns.ips, netip.Addr{}) {
			return false
		}
		for _, link := range claims.dns {
			if dns.time != link.DNS.TimeMS || dns.host != link.Hostname || dns.packageName != link.Package ||
				!slices.Contains(dns.ips, intrusionSourceIP(link.IP)) {
				return false
			}
		}
	}
	if link := claims.connection; link != nil {
		event := decodeIntrusionNetworkLine(envelope["connect_event"])
		return event.time == link.Connection.TimeMS && event.packageName == link.Package &&
			event.ip.IsValid() && event.ip == intrusionSourceIP(link.IP)
	}
	return true
}

type intrusionNetworkLine struct {
	time        int64
	packageName string
	host        string
	ips         []netip.Addr
	ip          netip.Addr
}

func decodeIntrusionNetworkLine(raw json.RawMessage) intrusionNetworkLine {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return intrusionNetworkLine{}
	}
	var timestamp int64
	var pkg, host, ip string
	var answers []string
	if json.Unmarshal(fields["event_time"], &timestamp) != nil || json.Unmarshal(fields["package_name"], &pkg) != nil {
		return intrusionNetworkLine{}
	}
	_ = json.Unmarshal(fields["hostname"], &host)
	_ = json.Unmarshal(fields["ip_address"], &ip)
	record := intrusionNetworkLine{time: timestamp, packageName: pkg, host: host, ip: intrusionSourceIP(ip)}
	if json.Unmarshal(fields["ip_addresses"], &answers) == nil && len(answers) <= 16 {
		for _, answer := range answers {
			record.ips = append(record.ips, intrusionSourceIP(answer))
		}
	}
	return record
}

func intrusionSourceIP(value string) netip.Addr {
	if len(value) > 46 || strings.Contains(value, "%") {
		return netip.Addr{}
	}
	address, _ := netip.ParseAddr(strings.TrimPrefix(value, "/"))
	return address
}
