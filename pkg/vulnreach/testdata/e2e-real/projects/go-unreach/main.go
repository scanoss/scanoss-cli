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
