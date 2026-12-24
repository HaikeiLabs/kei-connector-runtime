package delegatedcredentials

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestScopeSingleAssignmentRejectsSecondLoadBeforeLoader(t *testing.T) {
	s := New[string]()
	calls, disposals := 0, 0
	if err := s.Load(context.Background(), func(context.Context) (string, error) { calls++; return "held", nil }, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	err := s.Load(context.Background(), func(context.Context) (string, error) { calls++; return "replacement", nil }, func(string) error { disposals++; return nil })
	if !errors.Is(err, ErrAlreadyLoaded) || calls != 1 || disposals != 0 {
		t.Fatalf("second Load: err=%v loader calls=%d disposals=%d", err, calls, disposals)
	}
	if err := s.With(func(v string) error {
		if v != "held" {
			t.Fatalf("value = %q", v)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestScopeAliasCannotBeRepublishedOrDisposedBySecondLoad(t *testing.T) {
	s := New[*int]()
	value := new(int)
	disposed := 0
	if err := s.Load(context.Background(), func(context.Context) (*int, error) { return value, nil }, func(got *int) error {
		disposed++
		if got != value {
			t.Fatal("disposer received a different object")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Load(context.Background(), func(context.Context) (*int, error) { t.Fatal("alias loader invoked"); return value, nil }, func(*int) error { t.Fatal("alias disposed"); return nil }); !errors.Is(err, ErrAlreadyLoaded) {
		t.Fatalf("alias Load = %v", err)
	}
	if disposed != 0 {
		t.Fatalf("value disposed before retirement: %d", disposed)
	}
	if err := s.With(func(got *int) error {
		if got != value {
			t.Fatal("With deep-copied the referenced object")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Retire(func(got *int) error {
		disposed++
		if got != value {
			t.Fatal("retire got different object")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if disposed != 1 {
		t.Fatalf("disposal count = %d", disposed)
	}
}

func TestScopeRetireWaitsForUseAndAllConcurrentCallersWaitForDisposal(t *testing.T) {
	s := New[string]()
	if err := s.Load(context.Background(), func(context.Context) (string, error) { return "held", nil }, nil); err != nil {
		t.Fatal(err)
	}
	using, releaseUse := make(chan struct{}), make(chan struct{})
	useDone := make(chan error, 1)
	go func() { useDone <- s.With(func(string) error { close(using); <-releaseUse; return nil }) }()
	<-using

	disposeStarted, releaseDispose := make(chan struct{}), make(chan struct{})
	retireResults := make(chan error, 2)
	go func() {
		retireResults <- s.Retire(func(string) error { close(disposeStarted); <-releaseDispose; return nil })
	}()
	select {
	case <-retireResults:
		t.Fatal("Retire returned while a use was active")
	case <-time.After(20 * time.Millisecond):
	}
	close(releaseUse)
	if err := <-useDone; err != nil {
		t.Fatal(err)
	}
	<-disposeStarted
	secondStarted := make(chan struct{})
	go func() {
		close(secondStarted)
		retireResults <- s.Retire(func(string) error { t.Error("second disposer was used"); return nil })
	}()
	<-secondStarted
	select {
	case <-retireResults:
		t.Fatal("a Retire caller returned before disposal finished")
	case <-time.After(20 * time.Millisecond):
	}
	close(releaseDispose)
	for range 2 {
		if err := <-retireResults; err != nil {
			t.Fatal(err)
		}
	}
	if err := s.With(func(string) error { t.Fatal("retired scope used"); return nil }); !errors.Is(err, ErrRetired) {
		t.Fatalf("With = %v", err)
	}
}

// waitRetiring returns once a Retire call in another goroutine has begun.
func waitRetiring[T any](s *Scope[T]) {
	for {
		s.mu.Lock()
		retiring := s.retired
		s.mu.Unlock()
		if retiring {
			return
		}
		time.Sleep(time.Millisecond)
	}
}

func TestScopeLateLoadDisposedAndSecondAttemptRejected(t *testing.T) {
	s := New[string]()
	started, finish := make(chan struct{}), make(chan struct{})
	loadDone := make(chan error, 1)
	var mu sync.Mutex
	var disposed []string
	go func() {
		loadDone <- s.Load(context.Background(), func(context.Context) (string, error) { close(started); <-finish; return "late", nil }, func(v string) error { mu.Lock(); disposed = append(disposed, v); mu.Unlock(); return nil })
	}()
	<-started
	secondLoad := func() error {
		return s.Load(context.Background(), func(context.Context) (string, error) { t.Error("second loader invoked"); return "", nil }, nil)
	}
	if err := secondLoad(); !errors.Is(err, ErrAlreadyLoaded) {
		t.Fatalf("second Load = %v", err)
	}
	retireDone := make(chan error, 1)
	go func() {
		retireDone <- s.Retire(func(string) error { t.Error("no published value to retire"); return nil })
	}()
	waitRetiring(s)
	if err := secondLoad(); !errors.Is(err, ErrRetired) {
		t.Fatalf("second Load during retirement = %v", err)
	}
	select {
	case err := <-retireDone:
		t.Fatalf("Retire did not wait for load: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(finish)
	if err := <-loadDone; !errors.Is(err, ErrRetired) {
		t.Fatalf("late Load = %v", err)
	}
	if err := <-retireDone; err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(disposed) != 1 || disposed[0] != "late" {
		t.Fatalf("disposed = %v", disposed)
	}
}

func TestScopeDisposesReturnedValueOnLoadErrorIncludingZero(t *testing.T) {
	loadErr := errors.New("load failed")
	for _, value := range []string{"returned", ""} {
		s := New[string]()
		calls := 0
		err := s.Load(context.Background(), func(context.Context) (string, error) { return value, loadErr }, func(got string) error {
			calls++
			if got != value {
				t.Fatalf("disposed %q want %q", got, value)
			}
			return nil
		})
		if !errors.Is(err, loadErr) || calls != 1 {
			t.Fatalf("Load err=%v disposals=%d", err, calls)
		}
		if err := s.With(func(string) error { t.Fatal("failed value published"); return nil }); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("With = %v", err)
		}
	}
}

func TestScopeRetireReportsLateLoadDisposalFailureToAllCallers(t *testing.T) {
	testRetireWaitsForLoadDisposalFailure(t, false)
}

func TestScopeRetireReportsLoadErrorDisposalFailureToAllCallers(t *testing.T) {
	testRetireWaitsForLoadDisposalFailure(t, true)
}

func testRetireWaitsForLoadDisposalFailure(t *testing.T, loadFails bool) {
	t.Helper()
	s := New[string]()
	loadStarted, finishLoad := make(chan struct{}), make(chan struct{})
	disposeStarted, finishDispose := make(chan struct{}), make(chan struct{})
	loadResult := make(chan error, 1)
	loadErr := errors.New("load failed")
	go func() {
		loadResult <- s.Load(context.Background(), func(context.Context) (string, error) {
			close(loadStarted)
			<-finishLoad
			if loadFails {
				return "error-result", loadErr
			}
			return "late-value", nil
		}, func(string) error {
			close(disposeStarted)
			<-finishDispose
			return errors.New("disposal details must not escape")
		})
	}()
	<-loadStarted

	const callers = 3
	retireResults := make(chan error, callers)
	for range callers {
		go func() {
			retireResults <- s.Retire(func(string) error { t.Error("no value was published"); return nil })
		}()
	}
	waitRetiring(s)
	close(finishLoad)
	<-disposeStarted
	select {
	case err := <-retireResults:
		t.Fatalf("Retire returned before load disposal finished: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(finishDispose)

	if err := <-loadResult; !errors.Is(err, ErrDisposalFailed) {
		t.Fatalf("Load error = %v", err)
	}
	for range callers {
		if err := <-retireResults; !errors.Is(err, ErrDisposalFailed) {
			t.Fatalf("Retire error = %v", err)
		}
	}
	if loadFails {
		if err := s.Load(context.Background(), func(context.Context) (string, error) { t.Fatal("second loader invoked"); return "", nil }, nil); !errors.Is(err, ErrRetired) {
			t.Fatalf("Load after failed-load retirement = %v", err)
		}
	}
}

func TestScopeDisposalFailureIsSharedAndDoesNotClaimErasure(t *testing.T) {
	s := New[string]()
	if err := s.Load(context.Background(), func(context.Context) (string, error) { return "held", nil }, nil); err != nil {
		t.Fatal(err)
	}
	started, finish := make(chan struct{}), make(chan struct{})
	results := make(chan error, 2)
	go func() {
		results <- s.Retire(func(string) error { close(started); <-finish; return errors.New("sensitive detail") })
	}()
	<-started
	go func() { results <- s.Retire(nil) }()
	close(finish)
	for range 2 {
		if err := <-results; !errors.Is(err, ErrDisposalFailed) || err.Error() != ErrDisposalFailed.Error() {
			t.Fatalf("Retire error = %v", err)
		}
	}
	panicScope := New[string]()
	if err := panicScope.Load(context.Background(), func(context.Context) (string, error) { return "panic-value", nil }, nil); err != nil {
		t.Fatal(err)
	}
	if err := panicScope.Retire(func(string) error { panic("sensitive panic") }); !errors.Is(err, ErrDisposalFailed) {
		t.Fatalf("panic disposal = %v", err)
	}
	loadPanicScope := New[string]()
	if err := loadPanicScope.Load(context.Background(), func(context.Context) (string, error) { return "load-result", errors.New("load failure") }, func(string) error { panic("sensitive load disposal panic") }); !errors.Is(err, ErrDisposalFailed) {
		t.Fatalf("load-result disposal panic = %v", err)
	}
}

func TestScopeOtherScopeUnchangedAndWithReentrant(t *testing.T) {
	first, second := New[string](), New[string]()
	for _, s := range []*Scope[string]{first, second} {
		if err := s.Load(context.Background(), func(context.Context) (string, error) { return "value", nil }, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := first.With(func(v string) error {
		return first.With(func(nested string) error {
			if nested != v {
				t.Fatal("nested value mismatch")
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	if err := first.Retire(func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := second.With(func(v string) error {
		if v != "value" {
			t.Fatal("unrelated scope changed")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
