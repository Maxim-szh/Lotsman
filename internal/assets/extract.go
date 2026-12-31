// Extract a bounded list of public static files from a verified landing page.
// No network or private browser inputs. Discard parameters and fragments.
package assets

import (
	"fmt"
	"golang.org/x/net/html"
	"io"
	"net/url"
	"regexp"
	"strings"
)

var name = regexp.MustCompile(`^([a-z0-9][a-z0-9-]{0,62}[.]){1,4}[a-z][a-z0-9-]{0,60}[.][a-z]{2,18}$`)
var imagePath = regexp.MustCompile(`^/[a-zA-Z0-9_,/-]{1,250}$`)
var path = regexp.MustCompile("^/[a-zA-Z0-9_./-]{1,250}\\.(js|css|svg|jpg|jpeg|png|webp|avif|woff2|mjs)$")
var mediaPath = regexp.MustCompile(`^/[a-zA-Z0-9_./-]{1,250}\.(mp4|webm|m3u8|mpd|ogg|mp3|m4a)$`)
var sensitive = regexp.MustCompile("(?i)(login|account|auth|token|key=|session|signature|secret|captcha|checkout|tracking|analytics|advert|doubleclick|pixel|telemetry|sponsor|metrics|/ads/)")

// Extract writes hostnames only. No path, query or fragment leaves the parser.
func Extract(r io.Reader, w io.Writer) error {
	z := html.NewTokenizer(io.LimitReader(r, 3000000))
	z.SetMaxBuf(3000001)
	seen := map[string]bool{}
	for i := 0; i < 40000 && len(seen) < 96; i++ {
		kind := z.Next()
		if kind == html.ErrorToken {
			if z.Err() == io.EOF {
				return nil
			}
			return z.Err()
		}
		if kind != html.StartTagToken && kind != html.SelfClosingTagToken {
			continue
		}
		tag, more := z.TagName()
		isImage := string(tag) == "img" || string(tag) == "video"
		a := "src"
		switch string(tag) {
		case "script", "img", "source", "video", "audio":
		case "link":
			a = "href"
		default:
			continue
		}
		var poster, ref, rel, as, lazy, srcset string
		for more {
			k, v, m := z.TagAttr()
			more = m
			switch string(k) {
			case "poster":
				if string(tag) == "video" {
					poster = string(v)
				}
			case a:
				ref = string(v)
			case "srcset", "data-srcset":
				if len(v) <= 8192 && (string(tag) == "img" || string(tag) == "source") {
					srcset = string(v)
				}
			case "data-src":
				if string(tag) == "img" {
					lazy = string(v)
				}
			case "rel":
				rel = strings.ToLower(string(v))
			case "as":
				as = string(v)
			}
		}
		if ref == "" || strings.HasPrefix(ref, "data:image/") {
			ref = lazy
		}
		if a == "href" && rel != "stylesheet" && rel != "modulepreload" && !(rel == "preload" && (as == "script" || as == "style" || as == "font" || as == "image" || as == "video" || as == "audio")) {
			continue
		}
		media := string(tag) == "video" || string(tag) == "source" || string(tag) == "audio" || (a == "href" && rel == "preload" && (as == "video" || as == "audio"))
		refs := []string{poster, ref}
		if srcset != "" && !strings.Contains(strings.ToLower(srcset), "data:") {
			for _, part := range strings.SplitN(srcset, ",", 17) {
				fields := strings.Fields(part)
				if len(fields) > 0 && len(fields) <= 2 {
					refs = append(refs, fields[0])
				}
			}
		}
		for _, ref := range refs {
			if len(seen) >= 96 {
				break
			}
			if len(ref) > 2048 || !strings.HasPrefix(ref, "https://") {
				continue
			}
			u, e := url.Parse(ref)
			if e != nil || u.User != nil || u.Host != u.Hostname() || !name.MatchString(u.Host) || strings.Contains(u.Path, "..") || strings.Contains(u.Path, "//") || sensitive.MatchString(u.Host+u.Path+"?"+u.RawQuery) {
				continue
			}
			picture := isImage && imagePath.MatchString(u.EscapedPath())
			if !(media && mediaPath.MatchString(u.EscapedPath())) && !picture && !path.MatchString(u.EscapedPath()) {
				continue
			}
			if !seen[u.Host] {
				if _, err := fmt.Fprintln(w, u.Host); err != nil {
					return err
				}
				seen[u.Host] = true
			}
		}
	}
	return nil
}
