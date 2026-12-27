package main

import (
	"io"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/html"
)

var separators = regexp.MustCompile("[^a-z0-9]+")
var interstitial = regexp.MustCompile("(?i)just a moment|checking your browser|attention required|verify (that )?you are|captcha|access (denied|blocked)|forbidden|not found|bad gateway|service unavailable|too many requests|security check|request blocked|blocked by|temporarily unavailable|error [45][0-9][0-9]|доступ (ограничен|запрещ)|страница недоступна")

// Only inspect public HTML from a verified TLS connection. Never follow
// URLs found in metadata, accept identity hints only for the exact host.
func validPage(r io.Reader, host string) bool {
	label := strings.Split(host, ".")
	if len(label) < 2 {
		return false
	}
	brand := separators.ReplaceAllString(label[len(label)-2], "")
	z := html.NewTokenizer(io.LimitReader(r, 3000001))
	z.SetMaxBuf(3000001)
	var title string
	var inTitle, body, closed, identity, locale bool
	var headDone, titleSeen bool
	nested := 0
	links := make(map[string]bool)
	for i := 0; i < 60000; i++ {
		switch kind := z.Next(); kind {
		case html.ErrorToken:
			if z.Err() != io.EOF || !body || !closed || title == "" || interstitial.MatchString(title) {
				return false
			}
			word := separators.ReplaceAllString(strings.ToLower(title), "")
			match := len(brand) >= 3 && strings.Contains(word, brand)
			return match || (identity && (locale || len(links) > 0)) || len(links) >= 3
		case html.TextToken:
			if inTitle {
				t := z.Text()
				if len(t) > 1024 {
					return false
				}
				title = strings.Join(strings.Fields(string(t)), " ")
			}
		case html.EndTagToken:
			tag, _ := z.TagName()
			if nested > 0 {
				if string(tag) == "svg" || string(tag) == "template" {
					nested--
				}
				continue
			}
			switch string(tag) {
			case "head":
				headDone = true
			case "title":
				inTitle = false
			case "html":
				closed = true
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			name, more := z.TagName()
			tag := string(name)
			// Embedded SVG titles describe images, not the document.
			if tag == "svg" || tag == "template" {
				if kind == html.StartTagToken {
					nested++
				}
				continue
			}
			if nested > 0 {
				continue
			}
			switch tag {
			case "title":
				if body || headDone {
					continue
				}
				if titleSeen {
					return false
				}
				titleSeen = true
				inTitle = true
				continue
			case "body":
				body = true
				continue
			case "meta", "link", "a", "script":
			default:
				continue
			}
			var rel, ref, lang, prop string
			for more {
				k, v, next := z.TagAttr()
				more = next
				if len(v) > 2048 {
					continue
				}
				switch string(k) {
				case "rel":
					rel = strings.ToLower(string(v))
				case "hreflang":
					lang = string(v)
				case "property":
					prop = strings.ToLower(string(v))
				case "content":
					if tag == "meta" {
						ref = string(v)
					}
				case "href":
					if tag != "meta" {
						ref = string(v)
					}
				case "src":
					if tag == "script" && strings.Contains(string(v), "/cdn-cgi/challenge-platform/") {
						return false
					}
				}
			}
			if !strings.HasPrefix(ref, "https://") {
				continue
			}
			u, err := url.Parse(ref)
			if err != nil || u.User != nil || !strings.EqualFold(u.Host, host) {
				continue
			}
			switch tag {
			case "a":
				if u.Path != "" && u.Path != "/" && len(links) < 3 {
					links[u.Path] = true
				}
			case "link":
				identity = identity || rel == "canonical"
				locale = locale || (rel == "alternate" && lang != "")
			case "meta":
				identity = identity || prop == "og:url"
			}
		}
	}
	return false
}
