package main

import (
	"strings"
	"testing"
)

func TestPageEvidence(t *testing.T) {
	const host = "twowords.test"
	const og = `<meta content="https://twowords.test/" property="og:url">`
	const locale = `<link href="https://twowords.test/fr/" rel="alternate" hreflang="fr">`
	const links = `<a href="https://twowords.test/a"></a><a href="https://twowords.test/b"></a><a href="https://twowords.test/c"></a>`
	for _, tc := range []struct {
		name, title, extra string
		want               bool
	}{
		{"space", "Two Words | News", "", true},
		{"logo", "Two Words", `<svg><title id="logo">Access denied</title></svg>`, true},
		{"only logo", "", `<svg><title>Two Words</title></svg>`, false},
		{"nested links", "Other", "<svg>" + links + "</svg>", false},
		{"duplicate head", "Two Words</title><title>Other", "", false},
		{"blocked with logo", "Access denied", "<svg><title>Two Words</title></svg>", false},
		{"multiline", "Two\nWords", "", true},
		{"different title", "Fresh news", og + locale, true},
		{"links", "Fresh news", links, true},
		{"no evidence", "Fresh news", "", false},
		{"one signal", "Fresh news", og, false},
		{"spoofed link", "Fresh news", og + strings.ReplaceAll(locale, host, host+".example.org"), false},
		{"userinfo", "Fresh news", og + strings.ReplaceAll(locale, host, host+"@another.test"), false},
		{"challenge", "Just a moment...", og + locale, false},
		{"block", "Two Words - Access Denied", links, false},
		{"empty", "", links, false},
		{"script", "Two Words", `<script src="/cdn-cgi/challenge-platform/a.js"></script>`, false},
	} {
		raw := "<html><head><title>" + tc.title + "</title></head><body>" + tc.extra + "</body>"
		if validPage(strings.NewReader(raw+"</html>"), host) != tc.want || validPage(strings.NewReader(raw), host) {
			t.Error(tc.name)
		}
	}
}
