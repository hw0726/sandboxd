package controltoken

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestFrameValidation(t *testing.T) {
	for _, token := range []string{"value=with=equals", strings.Repeat("x", maxSize)} {
		got, err := Read(bytes.NewReader(Frame(token)))
		if err != nil || got != token {
			t.Fatal("valid frame rejected")
		}
	}
	for _, frame := range [][]byte{nil, {0, 0, 0, 0}, Frame("bad\x00value"), Frame(strings.Repeat("x", maxSize+1)), append(Frame("value"), 0)} {
		if _, err := Read(bytes.NewReader(frame)); err == nil {
			t.Fatal("invalid frame accepted")
		}
	}
	if Valid("") || Valid("bad\x00value") {
		t.Fatal("invalid credential accepted")
	}
	ctx := WithToken(context.Background(), "test-secret")
	if FromContext(ctx) != "test-secret" || strings.Contains(fmt.Sprint(ctx), "test-secret") {
		t.Fatal("unexpected context representation")
	}
}
