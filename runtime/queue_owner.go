package runtime

import (
	"context"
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
// <queue>.set-aside/<time>-<installation>/. The runtime neither sends nor
// deletes what is there.
//
// The owner is not a field of <queue>.meta: older releases rewrite that file
// and would drop it.
type QueueOwner struct {
	spool  *AuditSpool
	whoami func(context.Context) (*Identity, error)
	// previous is the installation of records that were queued before this
	// process started, when no owner file could name it.
	previous string

	mu           sync.Mutex
	installation string
	askEveryTime bool
	reported     bool // set-aside queues were logged by this process
}

type queueOwnerFile struct {
	InstallationID string `json:"installation_id"`
}

// NewQueueOwner opens the ownership of the queue at auditPath. Call it before
// anything syncs policy (see RecordQueueOwner). whoami asks the control plane
// for the installation of the current credential.
func NewQueueOwner(auditPath, stateDir string, whoami func(context.Context) (*Identity, error)) *QueueOwner {
	return &QueueOwner{spool: NewAuditSpool(auditPath, 0), whoami: whoami, previous: RecordQueueOwner(auditPath, stateDir)}
}

// RecordQueueOwner gives a queue without an owner file, from an older release
// or from hooks that ran before the first start, to the installation that the
// state directory's policy names, and returns that installation. The next
// policy sync replaces the only other trace of it, so call this before one.
//
// It does not wait for the queue's lock: a stopped hook that holds it must not
// keep a runtime from starting. An owner that is already recorded always wins.
func RecordQueueOwner(auditPath, stateDir string) (installation string) {
	o := &QueueOwner{spool: NewAuditSpool(auditPath, 0)}
	if auditPath == "" {
		return ""
	}
	if _, err := os.Lstat(o.path()); !errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	if pending, err := o.pending(); err != nil || !pending {
		return ""
	}
	installation = policyInstallation(stateDir)
	if installation == "" {
		return ""
	}
	if err := o.writeFirst(installation); err != nil {
		slog.Warn("audit queue owner not recorded", "path", auditPath, "error", err)
	}
	return installation
}

// AskBeforeEverySend makes the owner ask whoami before each send, for a
// process that does not call Confirm regularly. If whoami then fails, its last
// answer holds.
func (o *QueueOwner) AskBeforeEverySend() { o.askEveryTime = true }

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
func (o *QueueOwner) ready(ctx context.Context) (bool, error) {
	if o == nil {
		return true, nil
	}
	installation, idErr := o.current(ctx)
	if _, err := os.Stat(filepath.Dir(o.spool.path)); os.IsNotExist(err) {
		return false, nil
	}
	ok := false
	err := o.spool.withLockContext(ctx, func() error {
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

func (o *QueueOwner) current(ctx context.Context) (string, error) {
	o.mu.Lock()
	installation := o.installation
	o.mu.Unlock()
	if installation != "" && !o.askEveryTime {
		return installation, nil
	}
	identity, err := o.whoami(ctx)
	if err == nil && (identity == nil || identity.ID == "") {
		err = errors.New("whoami named no installation")
	}
	switch {
	case err == nil:
		o.Confirm(identity.ID)
		return identity.ID, nil
	case installation != "":
		return installation, nil
	default:
		return "", err
	}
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

// linkFile is replaced by tests to act as a disk without hard links.
var linkFile = os.Link

// writeFirst records an owner unless there is one. The link makes the file
// appear complete or not at all, and fails if another process was first. On a
// disk without hard links the file is created in place. If that stops half way,
// the file stays: it reads as damaged, so the queue is set aside, while without
// it the next policy sync would give the queue to another installation.
func (o *QueueOwner) writeFirst(installation string) error {
	data, err := json.Marshal(queueOwnerFile{InstallationID: installation})
	if err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.new-%d", o.path(), os.Getpid())
	defer func() { _ = os.Remove(tmp) }()
	if err := writeFileAtomic(tmp, data); err != nil {
		return err
	}
	if err := linkFile(tmp, o.path()); err != nil && !errors.Is(err, fs.ErrExist) {
		if err := createFile(o.path(), data); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	return syncDir(filepath.Dir(o.path()))
}

// createFile writes data to a file that must not exist yet.
func createFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Sync(), f.Close())
}

var folderSafeID = regexp.MustCompile(`\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z`)

// beforeSetAsideStep is replaced by tests to stop a move part way.
var beforeSetAsideStep = func() error { return nil }

// setAside moves every file of the queue except its lock and owner. The caller
// holds the queue's lock, so no hook writes meanwhile. The process can die
// between any two steps, so:
//   - each attempt gets its own folder, and never overwrites a file;
//   - the send position goes before .meta, whose segment numbers go on in the
//     new queue. A number is never used twice, so an old position never matches
//     a new segment, and set-aside segments can be moved back.
func (o *QueueOwner) setAside(owner string) error {
	s := o.spool
	sent, err := readCollectorState(s.collectorPath())
	if err != nil {
		return err
	}
	meta := s.readMeta()
	if _, err := s.sealActiveLocked(&meta, sent.Segment+1); err != nil {
		return err
	}
	segs, err := s.segments()
	if err != nil {
		return err
	}
	var records, bytes int64
	files := []string{s.path + ".offset", s.path + unsentSuffix}
	for _, seg := range segs {
		lines, err := countSpoolLines(seg.path)
		if err != nil {
			return err
		}
		if seg.seq == sent.Segment {
			lines = max(0, lines-int64(sent.LinesSent))
		}
		records, bytes, meta.NextSeq = records+lines, bytes+seg.size, max(meta.NextSeq, seg.seq+1)
		files = append(files, seg.path)
	}
	files = append(files, s.collectorPath())

	label := owner
	if !folderSafeID.MatchString(label) {
		label = unknownInstallation
	}
	folder := filepath.Join(o.setAsideRoot(), time.Now().UTC().Format("20060102T150405.000000000Z")+"-"+label)
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return err
	}
	inFolder := func(file string) string { return filepath.Join(folder, filepath.Base(file)) }
	for _, file := range files {
		if err := beforeSetAsideStep(); err != nil {
			return err
		}
		if err := os.Rename(file, inFolder(file)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	for _, dir := range []string{folder, o.setAsideRoot(), filepath.Dir(s.path)} {
		if err := syncDir(dir); err != nil {
			return err
		}
	}
	if err := beforeSetAsideStep(); err != nil {
		return err
	}
	if data, err := json.Marshal(meta); err != nil {
		return err
	} else if err := writeFileAtomic(inFolder(s.metaPath()), data); err != nil {
		return err
	}
	if err := beforeSetAsideStep(); err != nil {
		return err
	}
	if err := s.writeMeta(spoolMeta{NextSeq: meta.NextSeq}); err != nil {
		return err
	}
	folders, total := o.setAsideSize()
	slog.Warn("audit queue of another installation set aside; its records are kept and not sent",
		"path", folder, "installation_id", owner, "records", records, "bytes", bytes,
		"set_aside_folders", folders, "set_aside_total_bytes", total,
		"note", "it can include records written after the credential changed and before the control plane confirmed the new installation")
	return beforeSetAsideStep()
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
		slog.Warn("audit queues set aside earlier are still on disk; they are not sent and not deleted automatically",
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
