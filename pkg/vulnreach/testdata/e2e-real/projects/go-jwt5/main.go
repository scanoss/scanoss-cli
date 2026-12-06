package main

import (
	"fmt"
	"os"

	"github.com/golang-jwt/jwt/v5"
)

func main() {
	var p *jwt.Parser = jwt.NewParser()
	t, _, err := p.ParseUnverified(os.Args[1], jwt.MapClaims{})
	fmt.Println(t, err)
}
