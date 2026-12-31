package assets

import (
	"strings"
	"testing"
)

func TestMediaRefs(t *testing.T) {
	var out strings.Builder
	err := Extract(strings.NewReader(`<video poster="https://img.example.org/front.jpg" src="https://v.example.org/movie.mp4"></video><audio src="https://a.example.org/a.ogg"></audio><source src="https://v.example.org/a.webm"><link rel="preload" as="video" href="https://live.example.org/list.m3u8"><video src="https://bad.example.org/a.mp4?token=redacted"></video>`), &out)
	if err != nil || out.String() != "img.example.org\nv.example.org\na.example.org\nlive.example.org\n" {
		t.Fatal(err, out.String())
	}
}
