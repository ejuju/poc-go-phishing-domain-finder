package phishing

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/ejuju/poc-go-phishing-domain-finder/pkg/sec"
)

type DomainInfo struct {
	Domain      string
	NS          []*net.NS
	IPAddresses []netip.Addr
	MX          []*net.MX
	TXT         []string
	HasHTTP     bool
	HasHTTPS    bool
}

func ScanDomain(ctx context.Context, domain string) *DomainInfo {
	r := &net.Resolver{PreferGo: true}
	ns, _ := r.LookupNS(ctx, domain)
	ipAddrs, _ := r.LookupNetIP(ctx, "ip", domain)
	mx, _ := r.LookupMX(ctx, domain)
	txt, _ := r.LookupTXT(ctx, domain)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+domain, nil)
	if err != nil {
		panic(fmt.Errorf("prepare HTTP request: %w", err))
	}
	http80Resp, _ := http.DefaultClient.Do(req)

	req, err = http.NewRequestWithContext(ctx, http.MethodGet, "https://"+domain, nil)
	if err != nil {
		panic(fmt.Errorf("prepare HTTP request: %w", err))
	}
	https443Resp, _ := http.DefaultClient.Do(req)

	return &DomainInfo{
		Domain:      domain,
		NS:          ns,
		IPAddresses: ipAddrs,
		MX:          mx,
		TXT:         txt,
		HasHTTP:     http80Resp != nil,
		HasHTTPS:    https443Resp != nil,
	}
}

func (info *DomainInfo) String() (v string) {
	v += "Domain: " + sec.Defang(info.Domain) + "\n"
	v += "In use: " + fmt.Sprintf("%v", info.InUse()) + "\n"
	for _, ns := range info.NS {
		v += "NS: " + sec.Defang(ns.Host) + "\n"
	}
	for _, ipAddr := range info.IPAddresses {
		v += "IP Addresses: " + sec.Defang(ipAddr.String()) + "\n"
	}
	for _, mx := range info.MX {
		v += "MX: " + sec.Defang(mx.Host) + "\n"
	}
	for _, txt := range info.TXT {
		v += "TXT: " + sec.Defang(txt) + "\n"
	}
	v += "Has HTTP: " + fmt.Sprintf("%v", info.HasHTTP) + "\n"
	v += "Has HTTPS: " + fmt.Sprintf("%v", info.HasHTTPS) + "\n"
	v += "Has SPF: " + fmt.Sprintf("%v", info.HasSPF()) + "\n"
	return v
}

func (info *DomainInfo) HasSPF() bool {
	for _, txt := range info.TXT {
		if strings.Contains(txt, "v=spf1") {
			return true
		}
	}
	return false
}

func (info *DomainInfo) InUse() bool { return len(info.IPAddresses) > 0 }

func DomainHasHTTP(ctx context.Context, domain string) (ok bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+domain, nil)
	if err != nil {
		panic(fmt.Errorf("prepare HTTP request: %w", err))
	}
	resp, _ := http.DefaultClient.Do(req)
	return resp != nil
}

func DomainHasHTTPS(ctx context.Context, domain string) (ok bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+domain, nil)
	if err != nil {
		panic(fmt.Errorf("prepare HTTP request: %w", err))
	}
	resp, _ := http.DefaultClient.Do(req)
	return resp != nil
}
