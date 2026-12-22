package delegatedcredentials

import (
	"context"
	"errors"
	"sync"
	"testing"
)

func TestScopeRetireRejectsUseAndLoadAndDisposesOnlyOwnValue(t *testing.T) {
	first := New[string]()
	second := New[string]()
	if err := first.Load(context.Background(), func(context.Context) (string, error) { return "first-secret", nil }, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if err := second.Load(context.Background(), func(context.Context) (string, error) { return "second-secret", nil }, func(string) {}); err != nil {
		t.Fatal(err)
	}

	var disposed []string
	first.Retire(func(value string) { disposed = append(disposed, value) })
	first.Retire(func(value string) { disposed = append(disposed, "duplicate:"+value) })
	if len(disposed) != 1 || disposed[0] != "first-secret" {
		t.Fatalf("first scope disposal = %v", disposed)
	}
	if err := first.With(func(string) error { t.Fatal("retired scope was usable"); return nil }); !errors.Is(err, ErrRetired) {
		t.Fatalf("With after retirement = %v, want ErrRetired", err)
	}
	if err := first.Load(context.Background(), func(context.Context) (string, error) { t.Fatal("loader ran for retired scope"); return "", nil }, func(string) {}); !errors.Is(err, ErrRetired) {
		t.Fatalf("Load after retirement = %v, want ErrRetired", err)
	}
	if err := second.With(func(value string) error {
		if value != "second-secret" {
			t.Fatalf("unrelated scope value = %q", value)
		}
		return nil
	}); err != nil {
		t.Fatalf("unrelated scope was affected: %v", err)
	}
}

func TestScopeLateLoadIsDisposedAndNeverPublished(t *testing.T) {
	scope := New[string]()
	started, finish := make(chan struct{}), make(chan struct{})
	var disposed []string
	var disposeMu sync.Mutex
	result := make(chan error, 1)
	go func() {
		result <- scope.Load(context.Background(), func(context.Context) (string, error) {
			close(started)
			<-finish
			return "late-secret", nil
		}, func(value string) {
			disposeMu.Lock()
			disposed = append(disposed, value)
			disposeMu.Unlock()
		})
	}()
	<-started
	scope.Retire(func(value string) {
		disposeMu.Lock()
		disposed = append(disposed, value)
		disposeMu.Unlock()
	})
	close(finish)
	if err := <-result; !errors.Is(err, ErrRetired) {
		t.Fatalf("late Load = %v, want ErrRetired", err)
	}
	if err := scope.With(func(string) error { t.Fatal("late value was published"); return nil }); !errors.Is(err, ErrRetired) {
		t.Fatalf("With after late load = %v, want ErrRetired", err)
	}
	disposeMu.Lock()
	defer disposeMu.Unlock()
	if len(disposed) != 1 || disposed[0] != "late-secret" {
		t.Fatalf("late load disposal = %v", disposed)
	}
}

func TestScopeRetireWaitsForActiveUse(t *testing.T) {
	scope := New[string]()
	if err := scope.Load(context.Background(), func(context.Context) (string, error) { return "secret", nil }, func(string) {}); err != nil {
		t.Fatal(err)
	}
	using, finishUse := make(chan struct{}), make(chan struct{})
	useDone := make(chan error, 1)
	go func() {
		useDone <- scope.With(func(string) error {
			close(using)
			<-finishUse
			return nil
		})
	}()
	<-using
	retired := make(chan struct{})
	go func() {
		scope.Retire(func(string) {})
		close(retired)
	}()
	select {
	case <-retired:
		t.Fatal("Retire returned while a callback was active")
	default:
	}
	close(finishUse)
	if err := <-useDone; err != nil {
		t.Fatal(err)
	}
	<-retired
	if err := scope.With(func(string) error { return nil }); !errors.Is(err, ErrRetired) {
		t.Fatalf("With after Retire returned = %v, want ErrRetired", err)
	}
}

func TestScopeLoadErrorDoesNotPublishValue(t *testing.T) {
	scope := New[string]()
	loadErr := errors.New("load failed")
	if err := scope.Load(context.Background(), func(context.Context) (string, error) { return "", loadErr }, func(string) {}); !errors.Is(err, loadErr) {
		t.Fatalf("Load error = %v, want %v", err, loadErr)
	}
	if err := scope.With(func(string) error { t.Fatal("value published after load error"); return nil }); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("With on empty scope = %v, want ErrUnavailable", err)
	}
}
