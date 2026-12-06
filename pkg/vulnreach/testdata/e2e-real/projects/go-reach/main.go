package main

import (
	"fmt"
	"os"

	"github.com/golang-jwt/jwt"
	"gopkg.in/yaml.v3"
)

type config struct {
	Secret string `yaml:"secret"`
}

func loadConfig(path string) (*config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c config
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

func verify(token string, secret []byte) (jwt.MapClaims, error) {
	t, err := jwt.Parse(token, func(*jwt.Token) (interface{}, error) { return secret, nil })
	if err != nil {
		return nil, err
	}
	return t.Claims.(jwt.MapClaims), nil
}

func main() {
	c, err := loadConfig(os.Args[1])
	if err != nil {
		panic(err)
	}
	claims, err := verify(os.Args[2], []byte(c.Secret))
	fmt.Println(claims, err)
}
