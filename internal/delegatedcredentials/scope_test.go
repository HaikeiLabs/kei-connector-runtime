package delegatedcredentials

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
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
	retired := make(chan struct{})
	go func() {
		scope.Retire(func(value string) {
			disposeMu.Lock()
			disposed = append(disposed, value)
			disposeMu.Unlock()
		})
		close(retired)
	}()
	select {
	case <-retired:
		t.Fatal("Retire returned while a load was active")
	case <-time.After(20 * time.Millisecond):
	}
	close(finish)
	if err := <-result; !errors.Is(err, ErrRetired) {
		t.Fatalf("late Load = %v, want ErrRetired", err)
	}
	<-retired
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
	retireStarted := make(chan struct{})
	go func() {
		close(retireStarted)
		scope.Retire(func(string) {})
		close(retired)
	}()
	<-retireStarted
	select {
	case <-retired:
		t.Fatal("Retire returned while a callback was active")
	case <-time.After(20 * time.Millisecond):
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

func TestScopeLoadErrorDisposesReturnedValueAndDoesNotPublish(t *testing.T) {
	scope := New[string]()
	loadErr := errors.New("load failed")
	var disposed []string
	if err := scope.Load(context.Background(), func(context.Context) (string, error) { return "returned-secret", loadErr }, func(value string) { disposed = append(disposed, value) }); !errors.Is(err, loadErr) {
		t.Fatalf("Load error = %v, want %v", err, loadErr)
	}
	if len(disposed) != 1 || disposed[0] != "returned-secret" {
		t.Fatalf("error result disposal = %v", disposed)
	}
	if err := scope.With(func(string) error { t.Fatal("value published after load error"); return nil }); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("With on empty scope = %v, want ErrUnavailable", err)
	}
}

func TestScopeLoadErrorHandlesZeroAndNilSafely(t *testing.T) {
	loadErr := errors.New("load failed")
	var nilInterface any
	if err := New[any]().Load(context.Background(), func(context.Context) (any, error) { return nilInterface, loadErr }, nil); !errors.Is(err, loadErr) {
		t.Fatalf("nil result Load error = %v", err)
	}
	var disposed []string
	if err := New[string]().Load(context.Background(), func(context.Context) (string, error) { return "", loadErr }, func(value string) { disposed = append(disposed, value) }); !errors.Is(err, loadErr) {
		t.Fatalf("zero result Load error = %v", err)
	}
	if len(disposed) != 0 {
		t.Fatalf("zero result should not be disposed: %v", disposed)
	}
}

func TestScopeRetireClearsStateBeforePanickingDisposer(t *testing.T) {
	scope := New[string]()
	if err := scope.Load(context.Background(), func(context.Context) (string, error) { return "secret", nil }, nil); err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected disposer panic")
			}
		}()
		scope.Retire(func(string) { panic("dispose failed") })
	}()
	called := false
	scope.Retire(func(string) { called = true })
	if called {
		t.Fatal("retry after disposer panic invoked disposal again")
	}
	if err := scope.With(func(string) error { t.Fatal("retired scope was usable"); return nil }); !errors.Is(err, ErrRetired) {
		t.Fatalf("With after panicking Retire = %v, want ErrRetired", err)
	}
}

func TestScopeWithCallbackCanReenterWith(t *testing.T) {
	scope := New[string]()
	if err := scope.Load(context.Background(), func(context.Context) (string, error) { return "secret", nil }, nil); err != nil {
		t.Fatal(err)
	}
	if err := scope.With(func(value string) error {
		if value != "secret" {
			t.Fatalf("outer value = %q", value)
		}
		return scope.With(func(nested string) error {
			if nested != value {
				t.Fatalf("nested value = %q", nested)
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
}
