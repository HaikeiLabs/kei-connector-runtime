package transcript

import (
	"log/slog"
	"reflect"
	"strings"
	"syscall"
)

// isMemoryBackedFilesystem detects tmpfs/ramfs on Linux and common in-memory
// filesystem names on BSD/macOS. Detection is conservative: an unknown mount
// keeps the disk-backed cap rather than reducing throughput speculatively.
func isMemoryBackedFilesystem(path string) bool {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return false
	}
	value := reflect.ValueOf(stat)
	if field := value.FieldByName("Fstypename"); field.IsValid() && field.Kind() == reflect.Array {
		var name strings.Builder
		for i := 0; i < field.Len(); i++ {
			c := field.Index(i).Int()
			if c == 0 {
				break
			}
			name.WriteByte(byte(c))
		}
		if isMemoryFilesystemName(name.String()) {
			return true
		}
	}
	if field := value.FieldByName("Type"); field.IsValid() {
		var fsType uint64
		switch field.Kind() {
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			fsType = uint64(field.Int())
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			fsType = field.Uint()
		}
		if isLinuxMemoryFilesystemType(fsType) {
			return true
		}
	}
	return false
}

func isLinuxMemoryFilesystemType(fsType uint64) bool {
	switch fsType {
	case 0x01021994, 0x858458f6: // Linux TMPFS_MAGIC and RAMFS_MAGIC.
		return true
	default:
		return false
	}
}

func isMemoryFilesystemName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "tmpfs", "ramfs", "memfs", "mds":
		return true
	default:
		return false
	}
}

func logMemoryBacklogCap(path string) {
	slog.Warn("transcript backlog is memory-backed; applying 8 MiB cap", "path", path)
}
