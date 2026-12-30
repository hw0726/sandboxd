package runsc

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/inclusionAI/sandboxd/internal/controltoken"
	"github.com/inclusionAI/sandboxd/pkg/networkmanager"
	runtimecore "github.com/inclusionAI/sandboxd/pkg/runtime"
)

type tokenClient struct {
	successfulRunscClient
	client  *Client
	deleted bool
}

func (c *tokenClient) Create(ctx context.Context, args StartArgs) error {
	return c.client.Create(ctx, args)
}

func (c *tokenClient) Delete(ctx context.Context, id string, force bool) error {
	c.deleted = force && ctx.Err() == nil
	return nil
}

func TestControlTokenRetry(t *testing.T) {
	root := t.TempDir()
	binary := filepath.Join(root, "runsc")
	client := &tokenClient{client: NewClientWithOptions(binary, root, Options{FilestoreDir: root})}
	h := Handler{runsc: client}
	args := StartArgs{ID: "same", BundleDir: root, UserStdout: os.DevNull, UserStderr: os.DevNull}
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if h.createAndStart(context.Background(), args, "first") == nil || !client.deleted {
		t.Fatal("missing acknowledgement did not trigger cleanup")
	}
	script := `#!/bin/sh
case "$*" in
 *"create --pass-fd=3:3 --pass-fd=4:4 "*) ;;
 *) exit 2 ;;
esac
test "$(tail -c +5 <&3)" = second || exit 3
printf '\001' >&4
`
	if err := os.WriteFile(binary, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	if err := h.createAndStart(context.Background(), args, "second"); err != nil {
		t.Fatal(err)
	}
}

func TestControlTokenCheckpointRejected(t *testing.T) {
	bundle := t.TempDir()
	for _, process := range []string{`{"args":["` + controltoken.Launcher + `","3","4","/execd"]}`, `{"env":["ADX_RUNTIME_CONTROL_TOKEN=legacy"]}`} {
		if err := os.WriteFile(filepath.Join(bundle, "config.json"), []byte(`{"process":`+process+`}`), 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := managedHostsCheckpointMaterial(bundle); err == nil {
			t.Fatal("accepted token checkpoint")
		}
	}
}

type cancellingTokenClient struct {
	tokenClient
	cancel context.CancelFunc
	held   *os.File
}

func (c *cancellingTokenClient) Create(ctx context.Context, args StartArgs) error {
	fd, err := syscall.Dup(int(args.controlFiles[1].Fd()))
	if err != nil {
		return err
	}
	c.held = os.NewFile(uintptr(fd), "held status")
	return nil
}

func (c *cancellingTokenClient) Start(context.Context, StartArgs) error {
	c.cancel()
	return nil
}

func TestCancelWhileWaitingForTokenLauncher(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := &cancellingTokenClient{cancel: cancel}
	h := Handler{runsc: client}
	err := h.createAndStart(ctx, StartArgs{ID: "cancel"}, "test")
	if client.held != nil {
		client.held.Close()
	}
	if !errors.Is(err, context.Canceled) || !client.deleted {
		t.Fatal("cancellation did not clean up runtime")
	}
}

func TestInstallControlLauncher(t *testing.T) {
	bundle := filepath.Join(t.TempDir(), "sandbox")
	if err := installLauncher(bundle, nil); err == nil {
		t.Fatal("accepted missing launcher")
	}
	image := []byte("test launcher")
	if err := installLauncher(bundle, image); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(bundle, launcherName)
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0555 {
		t.Fatalf("launcher mode: %v, %v", info, err)
	}
	if err := installLauncher(bundle, []byte("replacement")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("unexpected replacement result: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != string(image) {
		t.Fatal("existing launcher changed")
	}
	if err := removeLauncher(bundle); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing", path); err != nil {
		t.Fatal(err)
	}
	if err := installLauncher(bundle, image); !errors.Is(err, os.ErrExist) {
		t.Fatalf("unexpected symlink result: %v", err)
	}
	if target, err := os.Readlink(path); err != nil || target != "missing" {
		t.Fatal("replaced symlink")
	}
	entries, err := os.ReadDir(bundle)
	if err != nil || len(entries) != 1 {
		t.Fatal("temporary launcher not cleaned up")
	}
}

func TestLauncherCleanupOnFailedStart(t *testing.T) {
	root := t.TempDir()
	previous := launcherImage
	launcherImage = []byte("test launcher")
	t.Cleanup(func() { launcherImage = previous })
	h := Handler{sandboxRoot: root, filestoreDir: t.TempDir(), ociLoader: staticOciLoader{bundlePath: filepath.Join(root, "sandbox"), spec: &runtimecore.Spec{}}}
	ctx := controltoken.WithToken(context.Background(), "test")
	config := runtimecore.StartConfig{ID: "sandbox", Network: &networkmanager.NetResource{}}
	for range 2 {
		err := h.Start(ctx, config)
		if err == nil || !strings.Contains(err.Error(), "root filesystem is missing") {
			t.Fatalf("unexpected startup error: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(root, config.ID, launcherName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("launcher survived failed start")
		}
	}
}
