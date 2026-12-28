// Command resolver is the standalone compatibility entry point.
package main

import (
	"example.org/lotsman/internal/resolver"
	"os"
)

func main() { resolver.Main(os.Args[1:]) }
