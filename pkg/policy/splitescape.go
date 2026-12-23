package policy

import (
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"
)

// An unfinished escape right before a placeholder swallows the beginning of the
// real value: "%2" + "17-abc" is "%217-abc" on the wire, which the server reads as
// "!7-abc". Its echo no longer contains the value, so nothing is masked, and the
// guest can compute the missing character. Such a request is refused.

const splitEscapeReason = "placeholder follows an unfinished escape sequence (%, \\ or &#); put it behind a complete one"

var openEscape = regexp.MustCompile(`(?:%[0-9A-Fa-f]?|\\(?:u[0-9A-Fa-f]{0,3}|u\{[0-9A-Fa-f]*|x[0-9A-Fa-f]?|[0-7]{1,2})|&#(?:[0-9]*|[xX][0-9A-Fa-f]*))$`)

var completePercent = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

// endsInOpenEscape looks at the end of text, as it is and percent-decoded up to
// twice (JSON inside a query arrives encoded).
func endsInOpenEscape(text string) bool {
	if len(text) > 64 {
		text = text[len(text)-64:]
	}
	for range 3 {
		slashes := len(text) - len(strings.TrimRight(text, `\`))
		if slashes%2 == 1 || endsInHalfRune(text) {
			return true
		}
		if at := openEscape.FindStringIndex(text); at != nil && (text[at[0]] != '\\' || oddSlashes(text[:at[0]+1])) {
			return true
		}
		decoded := completePercent.ReplaceAllStringFunc(text, func(p string) string {
			return string([]byte{unhexByte(p[1])<<4 | unhexByte(p[2])})
		})
		if decoded == text {
			return false
		}
		text = decoded
	}
	return false
}

func oddSlashes(text string) bool {
	return (len(text)-len(strings.TrimRight(text, `\`)))%2 == 1
}

// endsInHalfRune reports an incomplete UTF-8 sequence at the end, which a
// decoder may close with the next byte.
func endsInHalfRune(text string) bool {
	for i := 1; i <= utf8.UTFMax && i <= len(text); i++ {
		c := text[len(text)-i]
		if utf8.RuneStart(c) {
			return c >= utf8.RuneSelf && !utf8.FullRuneInString(text[len(text)-i:])
		}
	}
	return false
}

func unhexByte(c byte) byte {
	switch {
	case c >= 'a':
		return c - 'a' + 10
	case c >= 'A':
		return c - 'A' + 10
	}
	return c - '0'
}

// splitsEscape reports whether any occurrence of placeholder in text follows an
// unfinished escape.
func splitsEscape(text, placeholder string) bool {
	if placeholder == "" {
		return false
	}
	for from := 0; ; {
		at := strings.Index(text[from:], placeholder)
		if at < 0 {
			return false
		}
		if endsInOpenEscape(text[:from+at]) {
			return true
		}
		from += at + len(placeholder)
	}
}

// requestSplitsEscape checks the places replaceInRequest writes to. Basic
// credentials are left out: they are decoded once, and DOMAIN\ in front of a
// name or password is normal there.
func requestSplitsEscape(req *http.Request, placeholder string) bool {
	for _, values := range req.Header {
		for _, v := range values {
			if splitsEscape(v, placeholder) {
				return true
			}
		}
	}
	return req.URL != nil && splitsEscape(req.URL.RawQuery, placeholder)
}
