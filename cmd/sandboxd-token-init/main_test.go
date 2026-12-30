package main

import (
	"io"
	"os"
	"os/exec"
	"testing"

	"github.com/inclusionAI/sandboxd/internal/controltoken"
)

func TestLaunch(t *testing.T) {
	if os.Getenv("TOKEN_INIT_TEST") == "child" {
		if launch([]string{"3", "4", "/bin/sh", "-c", `test "$ADX_RUNTIME_CONTROL_TOKEN" = "$1" && test "$NORMAL" = intact && test ! -e /proc/self/fd/3 && test ! -e /proc/self/fd/4`, "entry", "test=value"}) != nil {
			os.Exit(2)
		}
	}
	for _, short := range []bool{false, true} {
		input, writer, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		status, ack, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		frame := controltoken.Frame("test=value")
		if short {
			frame = frame[:len(frame)-1]
		}
		if _, err := writer.Write(frame); err != nil {
			t.Fatal(err)
		}
		writer.Close()
		cmd := exec.Command(os.Args[0], "-test.run=^TestLaunch$")
		cmd.Env = []string{"TOKEN_INIT_TEST=child", "NORMAL=intact"}
		cmd.ExtraFiles = []*os.File{input, ack}
		err = cmd.Run()
		input.Close()
		ack.Close()
		result, readErr := io.ReadAll(status)
		status.Close()
		if readErr != nil || (short && (err == nil || len(result) != 0)) || (!short && (err != nil || string(result) != "\x01")) {
			t.Fatalf("short=%t launch=%v status read=%v", short, err, readErr)
		}
	}
}
