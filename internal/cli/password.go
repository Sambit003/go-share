package cli

import (
	"errors"
	"fmt"
	"io"
	"strings"
)

const maxLineBytes = 4096

// ErrInterrupted is returned when an interactive terminal prompt is aborted by a signal (e.g. Ctrl-C).
var ErrInterrupted = errors.New("prompt interrupted")

// ReadPassword reads a single line of password input from r.
// When r is an interactive terminal, local echo is disabled for the duration of the read and
// guaranteed to be restored on return or interrupt; a trailing newline is printed to promptOut.
// When r is not a terminal (e.g. piped stdin or unit tests), it reads one line cleanly without echo toggles.
func ReadPassword(r io.Reader, promptOut io.Writer, prompt string) (string, error) {
	if r == nil {
		return "", errors.New("password reader is nil")
	}
	if prompt != "" && promptOut != nil {
		_, _ = fmt.Fprint(promptOut, prompt)
	}
	return readPasswordPlatform(r, promptOut)
}

// ReadLine prompts (if prompt and promptOut are non-empty) and reads a single trimmed line from r
// without buffering ahead past the newline.
func ReadLine(r io.Reader, promptOut io.Writer, prompt string) (string, error) {
	if r == nil {
		return "", errors.New("line reader is nil")
	}
	if prompt != "" && promptOut != nil {
		_, _ = fmt.Fprint(promptOut, prompt)
	}
	line, err := readLineRaw(r)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// readLineRaw reads one line byte-by-byte until '\n' or EOF so sequential prompts sharing the same
// io.Reader (such as piped stdin in tests) never lose subsequent lines to read-ahead buffering.
func readLineRaw(r io.Reader) (string, error) {
	buf := make([]byte, 0, 128)
	var b [1]byte
	for {
		n, err := r.Read(b[:])
		if n > 0 {
			if b[0] == '\n' {
				break
			}
			if len(buf) < maxLineBytes {
				buf = append(buf, b[0])
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if len(buf) == 0 {
					return "", io.EOF
				}
				break
			}
			return "", err
		}
	}
	if len(buf) > 0 && buf[len(buf)-1] == '\r' {
		buf = buf[:len(buf)-1]
	}
	return string(buf), nil
}
