// Command routelookup is an IP and hostname intelligence lookup tool with a
// CLI and a REST API sharing one lookup engine.
package main

import (
	"os"

	"github.com/rtlbd/routelookup/cmd"
)

func main() {
	os.Exit(cmd.Execute(cmd.DefaultApp()))
}
