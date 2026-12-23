package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/term"
)

// readPassword prompts without echo on a terminal, otherwise it reads stdin
// until EOF and removes one trailing newline.
func readPassword(stdin io.Reader, stderr io.Writer, confirm bool) ([]byte, error) {
	var pw []byte
	var err error
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		if pw, err = prompt(f, stderr, "Password: "); err != nil {
			return nil, err
		}
		if confirm {
			again, err := prompt(f, stderr, "Repeat password: ")
			if err != nil {
				return nil, err
			}
			if !bytes.Equal(pw, again) {
				return nil, errors.New("passwords don't match")
			}
		}
	} else {
		if pw, err = io.ReadAll(stdin); err != nil {
			return nil, fmt.Errorf("reading password: %w", err)
		}
		if b, ok := bytes.CutSuffix(pw, []byte("\n")); ok {
			pw = bytes.TrimSuffix(b, []byte("\r"))
		}
		if bytes.ContainsAny(pw, "\r\n") {
			return nil, errors.New("the password on stdin has more than one line")
		}
	}
	// most likely the command that should have printed it failed
	if len(pw) == 0 {
		return nil, errors.New("the password is empty")
	}
	return pw, nil
}

func prompt(f *os.File, stderr io.Writer, text string) ([]byte, error) {
	fmt.Fprint(stderr, text)
	pw, err := term.ReadPassword(int(f.Fd()))
	fmt.Fprintln(stderr)
	if err != nil {
		return nil, fmt.Errorf("reading password: %w", err)
	}
	return pw, nil
}
