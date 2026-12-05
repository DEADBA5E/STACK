package sandbox_test

import (
	"context"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/DEADBA5E/stack/sandbox"
	"github.com/DEADBA5E/stack/sandbox/lima"
	"github.com/cockroachdb/errors"
)

func newVMFixture(t *testing.T) *lima.Backend {
	t.Helper()
	if os.Getenv("STACK_VM_TEST") != "1" {
		t.Skip("real VM tests require STACK_VM_TEST=1")
	}
	home, err := os.MkdirTemp("/tmp", "stack-vm-")
	if err != nil {
		t.Fatal(err)
	}
	f, err := lima.New(home)
	if err != nil {
		os.RemoveAll(home)
		t.Fatal(err)
	}
	t.Logf("Lima home: %s", home)
	t.Cleanup(func() {
		if t.Failed() {
			if data, err := os.ReadFile(home + "/acceptance/ha.stderr.log"); err == nil {
				t.Logf("hostagent log: %s", data)
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		instances, err := f.List(ctx)
		if err != nil {
			t.Errorf("cleanup list %s: %v", home, err)
			return
		}
		for _, vm := range instances {
			if err := f.Delete(ctx, vm.Name); err != nil {
				t.Errorf("cleanup %s: %v", home, err)
				return
			}
		}
		if err := f.Delete(ctx, "acceptance"); err != nil {
			t.Errorf("cleanup partial %s: %v", home, err)
			return
		}
		os.RemoveAll(home)
	})
	return f
}

func vmContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(cancel)
	return ctx
}

func requireVM(t *testing.T, ctx context.Context, f *lima.Backend, spec sandbox.Spec) {
	t.Helper()
	got, err := f.Create(ctx, "acceptance", spec)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "acceptance" || got.State != sandbox.Stopped || !reflect.DeepEqual(got.Spec, spec) {
		t.Fatalf("created %+v; want stopped acceptance with %+v", got, spec)
	}
}

func requireState(t *testing.T, ctx context.Context, f *lima.Backend, want sandbox.State) {
	t.Helper()
	got, err := f.Inspect(ctx, "acceptance")
	if err != nil {
		t.Fatal(err)
	}
	if got.State != want {
		t.Fatalf("state %q; want %q", got.State, want)
	}
}

func TestVMCreation(t *testing.T) {
	if testing.Short() {
		t.Skip("real VM acceptance tests")
	}
	t.Run("lifecycle", func(t *testing.T) {
		f := newVMFixture(t)
		ctx := vmContext(t)
		spec := sandbox.DefaultSpec()
		requireVM(t, ctx, f, spec)
		requireVM(t, ctx, f, spec)
		requireState(t, ctx, f, sandbox.Stopped)
		for range 2 {
			if err := f.Start(ctx, "acceptance"); err != nil {
				t.Fatal(err)
			}
		}
		requireState(t, ctx, f, sandbox.Running)
		if _, err := f.Exec(ctx, "acceptance", "sh", "-c", "printf persisted > /var/tmp/stack-acceptance"); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := f.Stop(ctx, "acceptance"); err != nil {
				t.Fatal(err)
			}
		}
		requireState(t, ctx, f, sandbox.Stopped)
		if err := f.Start(ctx, "acceptance"); err != nil {
			t.Fatal(err)
		}
		got, err := f.Exec(ctx, "acceptance", "cat", "/var/tmp/stack-acceptance")
		if err != nil {
			t.Fatal(err)
		}
		if got != "persisted" {
			t.Fatalf("disk content %q; want persisted", got)
		}
		for range 2 {
			if err := f.Delete(ctx, "acceptance"); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := f.Inspect(ctx, "acceptance"); !errors.Is(err, sandbox.ErrNotFound) {
			t.Fatalf("inspect deleted: %v", err)
		}
		requireVM(t, ctx, f, spec)
		if err := f.Start(ctx, "acceptance"); err != nil {
			t.Fatal(err)
		}
		if _, err := f.Exec(ctx, "acceptance", "test", "!", "-e", "/var/tmp/stack-acceptance"); err != nil {
			t.Fatalf("new VM retained deleted disk data: %v", err)
		}
	})
	t.Run("immutable", func(t *testing.T) {
		for name, change := range map[string]func(*sandbox.Spec){
			"cpu":     func(s *sandbox.Spec) { s.VCPUs++ },
			"disk":    func(s *sandbox.Spec) { s.DiskGB++ },
			"memory":  func(s *sandbox.Spec) { s.MemoryGB++ },
			"network": func(s *sandbox.Spec) { s.Network.Publish = []sandbox.Port{{Guest: 80, Host: 8080}} },
			"os":      func(s *sandbox.Spec) { s.OS = "unknown-1" },
		} {
			t.Run(name, func(t *testing.T) {
				f := newVMFixture(t)
				ctx := vmContext(t)
				spec := sandbox.DefaultSpec()
				requireVM(t, ctx, f, spec)
				changed := spec
				change(&changed)
				if _, err := f.Create(ctx, "acceptance", changed); !errors.Is(err, sandbox.ErrConflict) {
					t.Fatalf("changed create: %v; want conflict", err)
				}
				requireVM(t, ctx, f, spec)
			})
		}
	})
	t.Run("empty_lists", func(t *testing.T) {
		f := newVMFixture(t)
		ctx := vmContext(t)
		spec := sandbox.DefaultSpec()
		requireVM(t, ctx, f, spec)
		spec.Network.Publish = []sandbox.Port{}
		if _, err := f.Create(ctx, "acceptance", spec); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("rejected_before_creation", func(t *testing.T) {
		for name, tc := range map[string]struct {
			change func(*sandbox.Spec)
			want   error
		}{
			"invalid_resources": {change: func(s *sandbox.Spec) { s.VCPUs = 0 }, want: sandbox.ErrInvalid},
			"unknown_os":        {change: func(s *sandbox.Spec) { s.OS = "unknown-1" }, want: sandbox.ErrUnsupported},
		} {
			t.Run(name, func(t *testing.T) {
				f := newVMFixture(t)
				ctx := vmContext(t)
				spec := sandbox.DefaultSpec()
				tc.change(&spec)
				if _, err := f.Create(ctx, "acceptance", spec); !errors.Is(err, tc.want) {
					t.Fatalf("create: %v; want %v", err, tc.want)
				}
				if _, err := f.Inspect(ctx, "acceptance"); !errors.Is(err, sandbox.ErrNotFound) {
					t.Fatalf("rejected VM exists: %v", err)
				}
			})
		}
	})
	t.Run("cancelled_create", func(t *testing.T) {
		f := newVMFixture(t)
		ctx := vmContext(t)
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := f.Create(cancelled, "acceptance", sandbox.DefaultSpec()); !errors.Is(err, context.Canceled) {
			t.Fatalf("create: %v; want cancellation", err)
		}
		if err := f.Delete(ctx, "acceptance"); err != nil {
			t.Fatal(err)
		}
		if _, err := f.Inspect(ctx, "acceptance"); !errors.Is(err, sandbox.ErrNotFound) {
			t.Fatalf("cleanup failed: %v", err)
		}
	})
	t.Run("list", func(t *testing.T) {
		f := newVMFixture(t)
		ctx := vmContext(t)
		for _, name := range []string{"z-last", "a-first"} {
			if _, err := f.Create(ctx, name, sandbox.DefaultSpec()); err != nil {
				t.Fatal(err)
			}
		}
		got, err := f.List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		names := make([]string, len(got))
		for i, vm := range got {
			names[i] = vm.Name
		}
		if !slices.Equal(names, []string{"a-first", "z-last"}) {
			t.Fatalf("listed %v", names)
		}
	})
}
