// Package conformance holds the conformance tests of the specification in ../spec: black-box
// HTTP tests of an identity provider and a survey host, with a fake Next. See README.md.
package conformance

import (
	"fmt"
	"os"
	"testing"
)

var next *FakeNext

func TestMain(m *testing.M) {
	if err := setUp(); err != nil {
		fmt.Fprintln(os.Stderr, "conformance:", err)
		os.Exit(2)
	}
	code := m.Run()
	next.stop()
	os.Exit(code)
}

func setUp() error {
	if err := loadConfig(); err != nil {
		return err
	}
	if err := loadSpec(); err != nil {
		return err
	}
	var err error
	if next, err = startNext(); err != nil {
		return fmt.Errorf("starting the fake Next at %s: %w", config.NextURL, err)
	}
	return nil
}
