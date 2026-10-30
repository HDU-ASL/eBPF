package normalize

import (
	"bytes"
	"strings"
	"unicode/utf8"
)

var secretOptions = []string{"--token", "--password", "--secret", "--api-key"}

// Linux argv consists of bytes, not necessarily UTF-8. Normalize before counting
// the bytes sent in JSON; redaction and replacement can increase that count.
func normalizeArgv(data []byte, argc int) (argv []string, size int, truncated, invalidUTF8 bool) {
	argv = []string{}
	secretNext := false
	for i := 0; i < argc; i++ {
		at := bytes.IndexByte(data, 0)
		if at < 0 {
			truncated = true
			break
		}
		value := string(data[:at])
		data = data[at+1:]
		if !utf8.ValidString(value) {
			invalidUTF8 = true
			value = strings.ToValidUTF8(value, "\uFFFD")
		}
		next := false
		if secretNext {
			value = "[REDACTED]"
		} else {
			for _, option := range secretOptions {
				if value == option {
					next = true
				}
				if strings.HasPrefix(value, option+"=") {
					value = option + "=[REDACTED]"
				}
			}
		}
		secretNext = next
		remaining := 4096 - size - 1
		if remaining < 0 {
			truncated = true
			break
		}
		cut := false
		if len(value) > remaining {
			value = value[:remaining]
			for !utf8.ValidString(value) {
				value = value[:len(value)-1]
			}
			truncated, cut = true, true
		}
		argv = append(argv, value)
		size += len(value) + 1
		if cut {
			break
		}
	}
	return
}
