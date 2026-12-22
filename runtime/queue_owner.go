package runtime

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"
)

// errInstallationUnknown means the control plane has not confirmed which
// installation the credential belongs to, so no queued record may be sent.
var errInstallationUnknown = errors.New("nothing sent: the control plane has not confirmed this runtime's installation")

// QueueOwner keeps an audit queue with the installation that wrote it. Records
// do not name their installation, and the control plane files them under the
// one that sends them. So <queue>.owner names the queue's installation, and
// when the credential belongs to another one the whole queue is moved to
// <queue>.set-aside/<time>-<installation>/. It is never sent and never deleted.
//
// The owner is not a field of <queue>.meta: older releases rewrite that file
// and would drop it.
type QueueOwner struct {
	spool  *AuditSpool
	whoami IdentityFunc
	// previous is the installation of records that were queued before this
	// process started, when no owner file names one.
	previous string

	mu           sync.Mutex
	installation string
	reported     bool // set-aside queues were logged by this process
}

type queueOwnerFile struct {
	InstallationID string `json:"installation_id"`
}

// NewQueueOwner opens the ownership of the queue at auditPath. Call it before
// anything syncs policy: a queue from an older release has no owner file, and
// it is then given to the installation that the state directory's policy still
// names. whoami asks the control plane for the installation of the current
// credential; it is called until it succeeds once.
func NewQueueOwner(auditPath, stateDir string, whoami IdentityFunc) *QueueOwner {
	o := &QueueOwner{spool: NewAuditSpool(auditPath, 0), whoami: whoami}
	if _, err := os.Stat(filepath.Dir(auditPath)); auditPath == "" || err != nil {
		return o
	}
	if err := o.spool.withLock(func() error {
		if _, err := os.Lstat(o.path()); !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		pending, err := o.pending()
		if err != nil || !pending {
			return err
		}
		o.previous = policyInstallation(stateDir)
		if o.previous == "" {
			return nil
		}
		// Written now, because the next policy sync replaces the only other
		// trace of it.
		return o.write(o.previous)
	}); err != nil {
		slog.Warn("audit queue owner not recorded", "path", auditPath, "error", err)
	}
	return o
}

// Confirm records the installation the control plane named for the current
// credential. Never pass an identity read from disk: after a credential change
// that is still the old installation.
func (o *QueueOwner) Confirm(installationID string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.installation = installationID
}

// WithQueueOwner makes the collector send only records that belong to the
// current installation.
func WithQueueOwner(o *QueueOwner) CollectorOption {
	return func(c *Collector) { c.Owner = o }
}

func (o *QueueOwner) path() string         { return o.spool.path + ".owner" }
func (o *QueueOwner) setAsideRoot() string { return o.spool.path + ".set-aside" }

// ready reports whether the queue may be sent now. It moves a queue of another
// installation aside first. A nil QueueOwner is always ready.
func (o *QueueOwner) ready() (bool, error) {
	if o == nil {
		return true, nil
	}
	installation, idErr := o.current()
	if _, err := os.Stat(filepath.Dir(o.spool.path)); os.IsNotExist(err) {
		return false, nil
	}
	ok := false
	err := o.spool.withLock(func() error {
		pending, err := o.pending()
		if err != nil {
			return err
		}
		if installation == "" {
			if pending {
				return fmt.Errorf("%w: %w", errInstallationUnknown, idErr)
			}
			return nil
		}
		owner, err := o.read()
		if err != nil {
			return err
		}
		if owner == "" {
			owner = o.previous
		}
		moved := false
		if owner != "" && owner != installation && pending {
			if err := o.setAside(owner); err != nil {
				return fmt.Errorf("set aside the audit queue of another installation: %w", err)
			}
			moved = true
		}
		if owner != installation || o.previous != "" {
			// Last, so a crash before it leaves the old owner in place and the
			// next start moves what is left.
			if err := o.write(installation); err != nil {
				return err
			}
			o.previous = ""
		}
		o.reportEarlier(moved)
		ok = true
		return nil
	})
	return ok, err
}

func (o *QueueOwner) current() (string, error) {
	o.mu.Lock()
	installation := o.installation
	o.mu.Unlock()
	if installation != "" {
		return installation, nil
	}
	identity, err := o.whoami()
	if err != nil {
		return "", err
	}
	if identity == nil || identity.ID == "" {
		return "", errors.New("whoami named no installation")
	}
	o.Confirm(identity.ID)
	return identity.ID, nil
}

// pending reports whether the queue holds records.
func (o *QueueOwner) pending() (bool, error) {
	size, err := fileSize(o.spool.path)
	if err != nil || size > 0 {
		return size > 0, err
	}
	segs, err := o.spool.segments()
	return len(segs) > 0, err
}

// unknownInstallation labels a queue whose owner file cannot be parsed. It
// matches no installation, so that queue is set aside.
const unknownInstallation = "unknown-installation"

func (o *QueueOwner) read() (string, error) {
	data, err := os.ReadFile(o.path())
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read the audit queue's owner: %w", err)
	}
	var f queueOwnerFile
	if json.Unmarshal(data, &f) != nil || f.InstallationID == "" {
		return unknownInstallation, nil
	}
	return f.InstallationID, nil
}

func (o *QueueOwner) write(installation string) error {
	data, err := json.Marshal(queueOwnerFile{InstallationID: installation})
	if err != nil {
		return err
	}
	return writeFileAtomic(o.path(), data)
}

var folderSafeID = regexp.MustCompile(`\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z`)

// renameQueueFile is replaced by tests to stop a move part way.
var renameQueueFile = os.Rename

// setAside moves every file of the queue except its lock and owner. The caller
// holds the queue's lock, so no hook writes meanwhile. Each attempt gets its
// own folder: a move that continues after a crash can never overwrite a file.
func (o *QueueOwner) setAside(owner string) error {
	s := o.spool
	segs, err := s.segments()
	if err != nil {
		return err
	}
	sent, err := readCollectorState(s.collectorPath())
	if err != nil {
		sent = &collectorState{}
	}
	meta := s.readMeta()
	next := max(meta.NextSeq, sent.Segment+1)
	var records, bytes int64
	files := make([]string, 0, len(segs)+4)
	for _, seg := range segs {
		lines, err := countSpoolLines(seg.path)
		if err != nil {
			return err
		}
		if seg.seq == sent.Segment {
			lines = max(0, lines-int64(sent.LinesSent))
		}
		records, bytes, next = records+lines, bytes+seg.size, max(next, seg.seq+1)
		files = append(files, seg.path)
	}
	if size, err := fileSize(s.path); err != nil {
		return err
	} else if size > 0 {
		lines, err := countSpoolLines(s.path)
		if err != nil {
			return err
		}
		records, bytes = records+lines, bytes+size
	}
	files = append(files, s.path, s.path+".offset", s.metaPath(), s.collectorPath())

	label := owner
	if !folderSafeID.MatchString(label) {
		label = unknownInstallation
	}
	folder := filepath.Join(o.setAsideRoot(), time.Now().UTC().Format("20060102T150405.000000000Z")+"-"+label)
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return err
	}
	for _, file := range files {
		if err := renameQueueFile(file, filepath.Join(folder, filepath.Base(file))); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	for _, dir := range []string{folder, o.setAsideRoot()} {
		if err := syncDir(dir); err != nil {
			return err
		}
	}
	// Segment numbers go on from the old queue's, so a position saved late by
	// a collector that was still sending it never matches a new segment.
	if err := s.writeMeta(spoolMeta{NextSeq: next}); err != nil {
		return err
	}
	folders, total := o.setAsideSize()
	slog.Warn("audit queue of another installation set aside; its records are kept and will never be sent",
		"path", folder, "installation_id", owner, "records", records, "bytes", bytes,
		"set_aside_folders", folders, "set_aside_total_bytes", total,
		"note", "it can include records written after the credential changed and before the control plane confirmed the new installation")
	return nil
}

// reportEarlier logs, once per process, that set-aside queues still use disk.
// A move just logged the same totals.
func (o *QueueOwner) reportEarlier(moved bool) {
	if o.reported {
		return
	}
	o.reported = true
	if moved {
		return
	}
	if folders, total := o.setAsideSize(); folders > 0 {
		slog.Warn("audit queues set aside earlier are still on disk; they are never sent and never deleted automatically",
			"path", o.setAsideRoot(), "set_aside_folders", folders, "set_aside_total_bytes", total)
	}
}

func (o *QueueOwner) setAsideSize() (folders int, bytes int64) {
	entries, _ := os.ReadDir(o.setAsideRoot())
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		folders++
		files, _ := os.ReadDir(filepath.Join(o.setAsideRoot(), entry.Name()))
		for _, file := range files {
			if info, err := file.Info(); err == nil && info.Mode().IsRegular() {
				bytes += info.Size()
			}
		}
	}
	return folders, bytes
}

// policyInstallation is the installation the state directory's policy was last
// synced for, or "". It stays there after a revocation. The file is only read:
// opening the policy store can rewrite it.
func policyInstallation(stateDir string) string {
	if stateDir == "" {
		return ""
	}
	data, err := os.ReadFile(filepath.Join(stateDir, "policy", "state.json"))
	if err != nil {
		return ""
	}
	var state struct {
		Audience struct {
			InstallationID string `json:"installation_id"`
		} `json:"audience"`
	}
	_ = json.Unmarshal(data, &state)
	return state.Audience.InstallationID
}
