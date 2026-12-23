package transcripts

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// CursorStore persists source-local progress without storing transcript bytes.
type CursorStore interface {
	Load(string) (SourceCursor, bool, error)
	Save(SourceCursor) error
}

// FileCursorStore stores cursors in one atomically replaced, owner-only file.
type FileCursorStore struct {
	mu   sync.Mutex
	path string
}

func NewFileCursorStore(path string) *FileCursorStore { return &FileCursorStore{path: path} }

func (s *FileCursorStore) Load(sourceID string) (SourceCursor, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cursors, err := s.readLocked()
	if err != nil {
		return SourceCursor{}, false, err
	}
	cursor, ok := cursors[sourceID]
	return cursor, ok, nil
}

func (s *FileCursorStore) Save(cursor SourceCursor) error {
	if cursor.SourceID == "" {
		return errors.New("cursor source ID is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cursors, err := s.readLocked()
	if err != nil {
		return err
	}
	cursors[cursor.SourceID] = cursor
	data, err := json.Marshal(cursors)
	if err != nil {
		return fmt.Errorf("encode transcript cursors: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("create transcript cursor directory: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".cursors-*.tmp")
	if err != nil {
		return fmt.Errorf("create transcript cursor temporary file: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("secure transcript cursor file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write transcript cursor file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("sync transcript cursor file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close transcript cursor file: %w", err)
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		return fmt.Errorf("replace transcript cursor file: %w", err)
	}
	if dir, err := os.Open(filepath.Dir(s.path)); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

func (s *FileCursorStore) readLocked() (map[string]SourceCursor, error) {
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]SourceCursor{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read transcript cursors: %w", err)
	}
	var cursors map[string]SourceCursor
	if err := json.Unmarshal(data, &cursors); err != nil {
		return nil, fmt.Errorf("decode transcript cursors: %w", err)
	}
	if cursors == nil {
		cursors = map[string]SourceCursor{}
	}
	return cursors, nil
}
