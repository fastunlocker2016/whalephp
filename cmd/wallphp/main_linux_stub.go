//go:build linux && !webkit2_41 && !webkit2_40

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "WALLPHP desktop on Linux requires building with the WebKit2GTK 4.1 tag:")
	fmt.Fprintln(os.Stderr, "  go build -tags webkit2_41 ./cmd/wallphp")
	os.Exit(1)
}
