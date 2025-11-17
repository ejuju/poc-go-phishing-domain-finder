package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"

	"github.com/ejuju/poc-go-phishing-domain-finder/pkg/phishing"
	"github.com/ejuju/poc-go-phishing-domain-finder/pkg/sec"
	"github.com/ejuju/poc-go-phishing-domain-finder/pkg/wordlist"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	workDir := "tmp"
	brandDomains := wordlist.Read(filepath.Join(workDir, "brand.domains.txt"))
	ignoredDomains := wordlist.Read(filepath.Join(workDir, "ignore.domains.txt"))

	var domains []string
	for _, brandDomain := range brandDomains {
		v, err := phishing.Domains(brandDomain)
		if err != nil {
			panic(err)
		}
		for _, potentialPhishingDomain := range v {
			if slices.Contains(ignoredDomains, potentialPhishingDomain) {
				continue
			}
			domains = append(domains, potentialPhishingDomain)
		}
	}

	var phishingDomainsInUse []*phishing.DomainInfo
	for _, v := range domains {
		logger.Debug("scanning domain", "domain", v)
		info := phishing.ScanDomain(context.Background(), v)
		if !info.InUse() {
			continue
		}
		phishingDomainsInUse = append(phishingDomainsInUse, info)
	}

	for _, v := range phishingDomainsInUse {
		fmt.Printf("⚠️ %s is in use!\n%s\n", sec.Defang(v.Domain), v)
	}
}
