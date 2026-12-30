// Static entrypoint for minimal root filesystems. Run before the original argv.
package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/inclusionAI/sandboxd/internal/controltoken"
)

func main() {
	if err := launch(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "sandboxd token init:", err)
		os.Exit(1)
	}
}

func launch(args []string) error {
	if len(args) < 3 || args[0] != "3" || args[1] != "4" {
		return errors.New("invalid launcher arguments")
	}
	timer := time.AfterFunc(controltoken.Timeout, func() { os.Exit(1) })
	defer timer.Stop()
	input := os.NewFile(3, "control")
	status := os.NewFile(4, "status")
	defer status.Close()
	syscall.CloseOnExec(4)
	token, err := controltoken.Read(input)
	input.Close()
	if err != nil {
		return err
	}
	argv := args[2:]
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return err
	}
	// EOF after the ready byte signals close-on-exec. Report exec failures
	// explicitly so the host can tear down this attempt.
	if _, err := status.Write([]byte{1}); err != nil {
		return err
	}
	err = syscall.Exec(path, argv, append(os.Environ(), controltoken.Key+"="+token))
	_, _ = status.Write([]byte{0})
	return err
}
