package runsc

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/inclusionAI/sandboxd/internal/controltoken"
	"github.com/inclusionAI/sandboxd/internal/trace"
	"golang.org/x/sys/unix"
)

const launcherName = "sandboxd-token-init"

// Publish only complete executables in the attempt's private bundle. A stale
// file or symlink must never become the entrypoint for a new credential.
func installLauncher(bundle string, image []byte) (retErr error) {
	if len(image) == 0 {
		return errors.New("missing embedded launcher: build sandboxd with make release-binary")
	}
	if err := os.Mkdir(bundle, 0755); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(bundle)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("invalid launcher bundle directory")
	}
	file, err := os.CreateTemp(bundle, ".launcher-*")
	if err != nil {
		return err
	}
	tmp := file.Name()
	defer func() {
		if retErr != nil {
			if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
				retErr = errors.Join(retErr, err)
			}
		}
	}()
	err = writeLauncher(file, image)
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	return unix.Renameat2(unix.AT_FDCWD, tmp, unix.AT_FDCWD, filepath.Join(bundle, launcherName), unix.RENAME_NOREPLACE)
}

func writeLauncher(file *os.File, image []byte) error {
	if _, err := file.Write(image); err != nil {
		return err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return err
	}
	if [sha256.Size]byte(digest.Sum(nil)) != sha256.Sum256(image) {
		return errors.New("embedded launcher checksum mismatch")
	}
	return file.Chmod(0555)
}

func removeLauncher(bundle string) error {
	err := os.Remove(filepath.Join(bundle, launcherName))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// createWithToken passes only the guest ends to create. The host keeps the
// status reader until the launcher execs or the startup context expires.
func (r *Handler) createWithToken(ctx context.Context, args StartArgs, token string) (*os.File, error) {
	if !controltoken.Valid(token) {
		return nil, errors.New("invalid runtime control token")
	}
	input, writer, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer input.Close()
	// Preload a single bounded frame into a fresh, empty Linux pipe.
	_, err = writer.Write(controltoken.Frame(token))
	writer.Close()
	if err != nil {
		return nil, fmt.Errorf("write control token: %w", err)
	}
	status, ack, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer ack.Close()
	args.controlFiles = []*os.File{input, ack}
	if err := r.runsc.Create(ctx, args); err != nil {
		status.Close()
		return nil, err
	}
	return status, nil
}

func (r *Handler) createAndStart(ctx context.Context, args StartArgs, token string) (retErr error) {
	var status *os.File
	if token != "" {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, controltoken.Timeout)
		defer cancel()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var err error
	if token == "" {
		err = r.runsc.Create(ctx, args)
	} else {
		status, err = r.createWithToken(ctx, args, token)
	}
	// A canceled create can leave a boot process after the CLI is killed.
	if err != nil && (token == "" || ctx.Err() == nil) {
		return err
	}
	defer func() {
		if retErr != nil {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), controltoken.Timeout)
			defer cancel()
			traceID, _ := trace.GetContextID(ctx)
			r.cleanupOnFailure(cleanup, traceID.String(), args.ID, "runsc start failed")
		}
	}()
	if err != nil {
		return err
	}
	if status != nil {
		defer status.Close()
	}
	if err := r.runsc.Start(ctx, args); err != nil {
		return err
	}
	if status == nil {
		return nil
	}
	stop := context.AfterFunc(ctx, func() { status.Close() })
	defer stop()
	result, err := io.ReadAll(io.LimitReader(status, 2))
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return fmt.Errorf("read control token launcher status: %w", err)
	}
	if len(result) != 1 || result[0] != 1 {
		return errors.New("control token launcher failed")
	}
	return nil
}
