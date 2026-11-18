// Command sightline reviews infrastructure plans offline.
package main

import (
	"os"

	"github.com/gutehall/Sightline/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
