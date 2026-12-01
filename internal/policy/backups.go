package policy

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Backup sources: where Gatecrasher finds, by itself, the backups of a resource a request would
// delete, from records the backup tools already write. A record gives the backup's path, its
// time, the hash the tool recorded and the integrity check the tool ran; Gatecrasher re-hashes
// the file and compares (checkRecord). It never opens a database.

// BackupRecord is one backup of a live file, as its tool recorded it.
type BackupRecord struct {
	Source string    `json:"source"` // nightly, fleet-install, manifest
	Path   string    `json:"path"`
	At     time.Time `json:"at"`
	// SHA256 is the hash the tool recorded ("" when it records none).
	SHA256 string `json:"sha256,omitempty"`
	// Integrity is the check the tool ran before keeping the file.
	Integrity string `json:"integrity,omitempty"`
}

// BackupSource finds the backups of a live path.
type BackupSource interface {
	Find(live string) []BackupRecord
	Root() string
}

// NightlySource reads the nightly backup job's records: each day directory under Root holds the
// gzipped VACUUM INTO copy of every database listed in SourcesFile (name -> live path), a
// SHA256SUMS of the day's files, and only copies that passed PRAGMA quick_check (the script
// deletes the rest).
type NightlySource struct {
	Dir         string
	SourcesFile string
}

// Root is the backup directory.
func (n NightlySource) Root() string { return n.Dir }

var dbsEntry = regexp.MustCompile(`^\s*\[([A-Za-z0-9._-]+)\]=(\S+)`)
var shellVar = regexp.MustCompile(`^\s*([A-Z_]+)=(\S+)\s*$`)

// names maps live paths to backup names, from the sources file's DBS entries ($HOME and the
// file's own simple variables expanded).
func (n NightlySource) names() map[string][]string {
	f, err := os.Open(n.SourcesFile)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	home, _ := os.UserHomeDir()
	vars := map[string]string{"HOME": home}
	expand := func(s string) string {
		return os.Expand(strings.Trim(s, `"'`), func(k string) string { return vars[k] })
	}
	out := map[string][]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if m := shellVar.FindStringSubmatch(line); m != nil {
			vars[m[1]] = expand(m[2])
			continue
		}
		if m := dbsEntry.FindStringSubmatch(line); m != nil {
			p := filepath.Clean(expand(m[2]))
			out[p] = append(out[p], m[1])
		}
	}
	return out
}

// Find lists the nightly backups of live, newest day first (at most the last 14 days).
func (n NightlySource) Find(live string) []BackupRecord {
	names := n.names()[filepath.Clean(live)]
	if len(names) == 0 {
		return nil
	}
	days, err := os.ReadDir(n.Dir)
	if err != nil {
		return nil
	}
	sort.Slice(days, func(i, j int) bool { return days[i].Name() > days[j].Name() })
	var out []BackupRecord
	for i, d := range days {
		if i >= 14 || !d.IsDir() {
			break
		}
		dir := filepath.Join(n.Dir, d.Name())
		sums := readSums(filepath.Join(dir, "SHA256SUMS"))
		st, err := os.Stat(filepath.Join(dir, "SHA256SUMS"))
		if err != nil {
			continue
		}
		for _, name := range names {
			for file, sum := range sums {
				if file == name+".db.gz" || file == name+".db.zst" || file == name+".db" {
					out = append(out, BackupRecord{Source: "nightly", Path: filepath.Join(dir, file), At: st.ModTime(), SHA256: sum, Integrity: "PRAGMA quick_check ok (the nightly backup job keeps only checked copies)"})
				}
			}
		}
	}
	return out
}

func readSums(path string) map[string]string {
	f, err := os.Open(path) //nolint:gosec // a SHA256SUMS under the configured backup directory
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 2 && len(fields[0]) == 64 {
			out[strings.TrimPrefix(fields[1], "*")] = fields[0]
		}
	}
	return out
}

// FleetSource reads fleet-install's deploy records: each app's
// <Dir>/<app>/.fleet-install/state.json lists the sqlite_backup preflight copies (src -> dest)
// of its current, previous and earlier versions. fleet-install checks each copy's integrity
// before deploying, and records no hash.
type FleetSource struct {
	Dir string
}

// Root is the releases directory.
func (f FleetSource) Root() string { return f.Dir }

// Find lists the deploy backups of live.
func (f FleetSource) Find(live string) []BackupRecord {
	states, _ := filepath.Glob(filepath.Join(f.Dir, "*", ".fleet-install", "state.json"))
	live = filepath.Clean(live)
	var out []BackupRecord
	for _, s := range states {
		raw, err := os.ReadFile(s) //nolint:gosec // the configured releases directory
		if err != nil {
			continue
		}
		var st struct {
			Current  *fleetVersion  `json:"current"`
			Previous *fleetVersion  `json:"previous"`
			History  []fleetVersion `json:"history"`
		}
		if json.Unmarshal(raw, &st) != nil {
			continue
		}
		vs := st.History
		for _, v := range []*fleetVersion{st.Current, st.Previous} {
			if v != nil {
				vs = append(vs, *v)
			}
		}
		for _, v := range vs {
			for _, b := range v.Backups {
				if b.Kind != "sqlite_backup" || filepath.Clean(b.Src) != live {
					continue
				}
				fi, err := os.Stat(b.Dest)
				if err != nil {
					continue
				}
				out = append(out, BackupRecord{Source: "fleet-install", Path: b.Dest, At: fi.ModTime(), Integrity: "fleet-install sqlite_backup preflight integrity check"})
			}
		}
	}
	return out
}

type fleetVersion struct {
	Backups []struct {
		Kind string `json:"kind"`
		Src  string `json:"src"`
		Dest string `json:"dest"`
	} `json:"backups"`
}

// hashCache keeps file hashes by path, size and modification time, so a large backup is hashed
// once.
var hashCache sync.Map

type hashKey struct {
	path string
	size int64
	mod  int64
}

func cachedSHA256(path string, st os.FileInfo) (string, error) {
	k := hashKey{path, st.Size(), st.ModTime().UnixNano()}
	if v, ok := hashCache.Load(k); ok {
		return v.(string), nil
	}
	sum, err := fileSHA256(path)
	if err == nil {
		hashCache.Store(k, sum)
	}
	return sum, err
}

// checkRecord verifies a source's record itself: the file exists under the source's root, is
// non-empty and recent enough, and matches the recorded hash. Strong with a matching recorded
// hash and the tool's integrity check; weak without a recorded hash.
func checkRecord(r BackupRecord, root string, maxAge time.Duration, now time.Time) BackupCheck {
	out := BackupCheck{Ref: r.Path, Strength: "none", Source: r.Source}
	resolved, err := filepath.EvalSymlinks(r.Path)
	if err != nil {
		out.Detail = "the backup does not exist"
		return out
	}
	rootResolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		out.Detail = "the backup source's root does not exist"
		return out
	}
	if rel, rerr := filepath.Rel(rootResolved, resolved); rerr != nil || rel == "." || strings.HasPrefix(rel, "..") {
		out.Detail = "the backup is not under its source's root"
		return out
	}
	st, err := os.Stat(resolved)
	if err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
		out.Detail = "the backup is not a non-empty regular file"
		return out
	}
	if now.Sub(r.At) > maxAge {
		out.Detail = "the backup is older than " + maxAge.String()
		return out
	}
	out.At = r.At.UTC().Format(time.RFC3339)
	if r.SHA256 == "" {
		out.OK, out.Strength, out.Detail = true, "weak", "present and recent; "+r.Integrity+"; no recorded hash"
		return out
	}
	sum, err := cachedSHA256(resolved, st)
	if err != nil || !strings.EqualFold(sum, r.SHA256) {
		out.Detail = "the backup does not match its recorded SHA-256"
		return out
	}
	out.OK, out.Strength, out.SHA256 = true, "strong", sum
	out.Detail = "SHA-256 matches its record; " + r.Integrity
	return out
}
