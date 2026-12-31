package main

import (
	"strings"
	"testing"
)

func TestFiles(t *testing.T) {
	raw := `<link href="https://cdn.example.org/a.css" rel="stylesheet">
 <img src="https://img.example.net/cover.jpg?x=dropped">
 <script src="https://r.example.net/app.a.js"></script>
 <a href="https://cdn.example.org/x.css">link</a>
 <script>var a='<img src="https://cdn.example.org/y.png">'</script>
 <script src="https://a@cdn.example.org/no.js"></script>
 <img src="https://cdn.example.org/../a.jpg">
 <img src="https://1.2.3.4/no.png">
 <img src="https://cdn.example.org/ads/track.png">
 <link href="https://cdn.example.org/pre.js" rel="preconnect">
 <script src="https://r.example.net/app.a.js"></script>`
	var b strings.Builder
	if e := extract(strings.NewReader(raw), &b); e != nil {
		t.Fatal(e)
	}
	if b.String() != "cdn.example.org\nimg.example.net\nr.example.net\n" {
		t.Fatal("unexpected hosts")
	}
}
func TestPrivacy(t *testing.T) {
	raw := `<img src="https://a.b.c.example.org/small,1/abcd?color=blue"><script src="https://a.b.c.example.org/x.js"></script><a href="https://blocked.test/a.js">ignored</a>`
	var b strings.Builder
	if err := extract(strings.NewReader(raw), &b); err != nil || b.String() != "a.b.c.example.org\n" {
		t.Fatal("expected one host without path or query")
	}
}

func TestPosterAndLazy(t *testing.T) {
	raw := `<video poster="https://poster.example.org/a.webp" src="https://movie.example.org/b.mp4"></video>
 <img src="data:image/gif;base64,AA" data-src="https://img.example.org/lazy.jpg">
 <img src="https://img.example.org/main.jpg" data-src="https://unused.example.org/no.jpg">
 <video poster="https://ad.example.org/account.jpg"></video>
 <script data-src="https://js.example.org/no.js"></script>`
	var out strings.Builder
	if err := extract(strings.NewReader(raw), &out); err != nil || out.String() != "poster.example.org\nmovie.example.org\nimg.example.org\n" {
		t.Fatal("unexpected dependency set", err, out.String())
	}
}

func TestResponsiveCDN(t *testing.T) {
	raw := `<picture><source srcset="https://a.example.net/p.avif 1x, https://b.example.net/p.webp 2x">
 <img data-srcset="https://c.example.net/p.jpg 300w, https://c.example.net/y.jpg 600w"></picture>
 <script src="https://d.example.net/loader.mjs"></script>
 <img src="https://e.example.net/cover.png?signature=discard">
 <source srcset="data:image/svg+xml,https://f.example.net/p.jpg">`
	var out strings.Builder
	if err := extract(strings.NewReader(raw), &out); err != nil || out.String() != "a.example.net\nb.example.net\nc.example.net\nd.example.net\n" {
		t.Fatal("unexpected candidate list")
	}
}
