package main

import (
	"example.org/lotsman/internal/assets"
	"io"
	"os"
)

func extract(r io.Reader, w io.Writer) error { return assets.Extract(r, w) }
func main() {
	if len(os.Args) == 3 && os.Args[1] == "-page" {
		if !validPage(os.Stdin, os.Args[2]) {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 1 {
		os.Exit(2)
	}
	if extract(os.Stdin, os.Stdout) != nil {
		os.Exit(1)
	}
}
