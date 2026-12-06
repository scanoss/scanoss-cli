package main

import (
	"fmt"
	"os"

	"github.com/golang-jwt/jwt/v5"
)

func main() {
	t, _, err := jwt.NewParser().ParseUnverified(os.Args[1], jwt.MapClaims{})
	fmt.Println(t, err)
}
