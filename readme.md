# POC: Finding Potential Phishing Domains in Go

Phishing attacks often use domains that look like the official domain name of a known brand.  
Let's try to find some potential phishing domains that may be used by attackers to impersonate one of your domains.

To do that, we need to:
1. Generate potential phishing domains (based on homographs)
1. Scan domains to see if they are "live" (for example, if the domain has a website)

## Usage

List domains that attackers may try to impersonate (in `tmp/brand.domains.txt`):
```
johndoe.com
johndoe.org
jdoe.org
```

List domains that you want to exclude from results (false positives) (in `tmp/ignore.domains.txt`):
```
johndoe.cm
```

Run:
```
go run .
```
