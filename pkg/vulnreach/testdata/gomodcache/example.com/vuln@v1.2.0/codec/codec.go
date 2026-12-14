package codec

import "errors"

// Decode parses a payload; it hands the bytes to expand, which has the flaw.
func Decode(data []byte) (string, error) {
	return expand(data)
}

func expand(data []byte) (string, error) {
	if len(data) == 0 {
		return "", errors.New("empty")
	}
	return string(data), nil
}

// Render is never called by the application.
func Render(v string) string {
	return renderUnsafe(v)
}

func renderUnsafe(v string) string {
	return "<" + v + ">"
}
