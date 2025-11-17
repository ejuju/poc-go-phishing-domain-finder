package phishing

import (
	"fmt"
	"strings"

	"golang.org/x/net/publicsuffix"
)

func Domains(domain string) (alts []string, err error) {
	domain, err = publicsuffix.EffectiveTLDPlusOne(domain)
	if err != nil {
		return nil, fmt.Errorf("get etld+1 for %q: %w", domain, err)
	}
	suffix, _ := publicsuffix.PublicSuffix(domain)
	registeredLabel := strings.TrimSuffix(domain, "."+suffix)

	// Similar-looking domains in same eTLD.
	similarLabels := Homographs(registeredLabel)
	for _, v := range similarLabels {
		alts = append(alts, v+"."+suffix)
	}

	// Similar-looking domains in similar-looking eTLDs.
	for _, similarETLD := range SimilarETLDs(suffix) {
		alts = append(alts, registeredLabel+"."+similarETLD) // NB: Also keep original label + similar-looking TLD.
		for _, v := range similarLabels {
			alts = append(alts, v+"."+similarETLD)
		}
	}

	return alts, nil
}
