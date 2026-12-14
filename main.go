package main

import (
	"os"

	"github.com/amritraj7237/bpfcheck/command"
)

func main() {
	os.Exit(command.Run(os.Args[1:], os.Stdout, os.Stderr))
}
