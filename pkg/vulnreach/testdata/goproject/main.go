package main

import (
	"fmt"

	"example.com/vuln/codec"
)

func main() {
	out, err := codec.Decode([]byte("payload"))
	fmt.Println(out, err)
}
