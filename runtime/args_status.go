package runtime

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"
)

// args_status says why a harness_tool record's arguments are incomplete. The
// hooks set the input values; the sender sets argsCiphertextTooLarge when it
// leaves a ciphertext out. A record with one never has a ciphertext.
const (
	argsInputUnreadable    = "input_unreadable"
	argsInputTooLarge      = "input_too_large"
	argsCiphertextTooLarge = "ciphertext_too_large"
)

// WithCatalogFeatures lets the collector send the optional record fields that
// features lists. Without it, args_status is never sent.
func WithCatalogFeatures(features FeatureSource) CollectorOption {
	return func(c *Collector) {
		if client, ok := c.HarnessAuditClient.(*harnessAuditFlushClient); ok {
			client.features = features
		}
	}
}

func (c *harnessAuditFlushClient) sendsArgsStatus() bool {
	return c.features != nil && c.features.Has(FeatureArgsStatusV1)
}

// sendableArgsStatus is the status to send with a record: none if the control
// plane would skip the record for it.
func sendableArgsStatus(status, ciphertext string) string {
	switch status {
	case argsInputUnreadable, argsInputTooLarge, argsCiphertextTooLarge:
		if ciphertext == "" {
			return status
		}
	}
	return ""
}

// sendWithoutRefusedStatus sends items, and once more without args_status if the
// control plane answers 400 to a request that has it: during an update, one of
// its servers can advertise the field and another refuse it. A second refusal
// has another cause and is returned.
func sendWithoutRefusedStatus(items []harnessAuditItem, send func([]harnessAuditItem) error) error {
	err := send(items)
	var answer *decisionFlushHTTPError
	if !errors.As(err, &answer) || answer.statusCode != http.StatusBadRequest {
		return err
	}
	removed := 0
	for i := range items {
		if items[i].rec.ArgsStatus == "" {
			continue
		}
		items[i].rec.ArgsStatus = ""
		if err := items[i].encode(); err != nil {
			return err
		}
		removed++
	}
	if removed == 0 {
		return err
	}
	if err := send(items); err != nil {
		return err
	}
	slog.Warn("audit collector: the control plane refused a field it advertised; sent the records without args_status", "records", removed)
	return nil
}

const (
	// maxToolNameChars is the control plane's limit on a tool name.
	maxToolNameChars = 255
	// maxSessionIDChars keeps a session ID, at four bytes a character, within
	// what the control plane can index.
	maxSessionIDChars = 650
	// anyLength is for text whose length the control plane does not limit.
	anyLength = math.MaxInt
)

// storableText is s as the control plane can store it: without NUL characters
// and at most limit characters long. Text that had to be changed keeps its start
// and ends in a mark with a hash of the original, so that shortening does not
// make two values the same. Text that already ends like that gets a mark too,
// or it could pass for the changed form of another.
func storableText(s string, limit int) string {
	if !strings.Contains(s, "\x00") && utf8.RuneCountInString(s) <= limit && !changedMark.MatchString(s) {
		return s
	}
	sum := sha256.Sum256([]byte(s))
	mark := "[changed:" + hex.EncodeToString(sum[:8]) + "]"
	start := []rune(strings.ReplaceAll(s, "\x00", "\ufffd"))
	return string(start[:min(len(start), limit-len(mark))]) + mark
}

var changedMark = regexp.MustCompile(`\[changed:[0-9a-f]{16}\]$`)

func storableTexts(list []string) []string {
	var out []string
	for _, s := range list {
		out = append(out, storableText(s, anyLength))
	}
	return out
}
