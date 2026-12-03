// Command gen-ts writes the checked-in console-web contract artifact from the
// admincontract declaration. Run via "make gen-contract".
package main

import (
	"fmt"
	"os"

	"github.com/iam-platform/iam/packages/go/platform/admincontract"
)

func main() {
	path := admincontract.GeneratedFilePath()
	generated := admincontract.GenerateTS()
	existing, err := os.ReadFile(path)
	if err == nil && string(existing) == string(generated) {
		return
	}
	if err := os.WriteFile(path, generated, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "gen-ts:", err)
		os.Exit(1)
	}
	fmt.Fprintln(os.Stderr, "gen-ts: wrote", path)
}
