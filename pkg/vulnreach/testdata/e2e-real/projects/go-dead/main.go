package main

import (
	"fmt"

	"github.com/golang-jwt/jwt"
	"gopkg.in/yaml.v3"
)

func main() {
	// Only writes YAML and signs tokens: never parses either.
	out, _ := yaml.Marshal(map[string]string{"user": "alice"})
	t := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": "alice"})
	s, err := t.SignedString([]byte("secret"))
	fmt.Println(string(out), s, err)
}

// deadVerify is never called.
func deadVerify(tok string) error {
	_, err := jwt.Parse(tok, func(*jwt.Token) (interface{}, error) { return []byte("k"), nil })
	return err
}
