//go:build linux && amd64

package investigation

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/earendel-dev/guard/core/acquisition"
	"github.com/earendel-dev/guard/core/broker"
	"github.com/earendel-dev/guard/core/engines"
	"github.com/earendel-dev/guard/core/model"
	"github.com/earendel-dev/guard/core/modules"
	"github.com/earendel-dev/guard/core/process"
	"github.com/earendel-dev/guard/core/vault"
)

func TestIOSUnsupportedZIPRetainsOriginalWithoutAnalysis(t *testing.T) {
	dir := t.TempDir()
	c := Config{EvidenceRoot: filepath.Join(dir, "cases"), KeyRoot: filepath.Join(dir, "keys")}
	path := filepath.Join(dir, "unreadable.zip")
	original := []byte("inert fixture with a ZIP extension and unsupported contents")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	r, casePath, err := ImportIOSBackup(ctx, c, path, true)
	if err == nil || r == nil || r.Conclusion != "INCONCLUSIVE" {
		t.Fatal("unsupported input must leave an inconclusive case and an import error", err)
	}
	saved := r.Acquisition.Saved
	if saved.Complete || saved.ArchiveBytes == nil || *saved.ArchiveBytes != int64(len(original)) ||
		saved.PreservedFiles != 0 || saved.OriginalSHA256 != fmt.Sprintf("%x", sha256.Sum256(original)) {
		t.Fatalf("report conflated original container with its members: %+v", saved)
	}
	checkScope := func(report *model.Report) {
		t.Helper()
		status := map[string]string{}
		for _, check := range report.Checks {
			status[check.ID] = check.Status
		}
		if status["ios-backup-import"] != "PARTIAL" || status["mvt"] != "NOT_RUN" || len(report.Findings) != 0 {
			t.Fatalf("incorrect recorded coverage: %+v", report.Checks)
		}
	}
	checkScope(r)
	key := filepath.Join(c.KeyRoot, r.CaseID+".key")
	v, err := vault.Open(casePath, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := v.ReadVerified("qf.zip.0000.bin")
	if err != nil || !bytes.Equal(raw, original) {
		t.Fatal("exact original ZIP was not preserved", err)
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(dir, "restored")
	recovery, err := vault.RestoreBackup(ctx, casePath, key, destination, true)
	if err != nil || recovery.Status != "COMPLETE" || recovery.SHA256 != saved.OriginalSHA256 {
		t.Fatal("verified restoration did not complete", recovery, err)
	}
	if restored, err := os.ReadFile(filepath.Join(destination, "original-backup.bin")); err != nil || !bytes.Equal(restored, original) {
		t.Fatal("restoration did not produce the exact original bytes", err)
	}
	replayed, _, err := Reanalyze(ctx, c, casePath, key)
	if err != nil {
		t.Fatal(err)
	}
	checkScope(replayed)
}

func TestIOSBackupActualImportPreservationAndReplay(t *testing.T) {
	runtimeArchive := os.Getenv("GUARD_TEST_MVT_RUNTIME")
	mvtVersion := os.Getenv("GUARD_TEST_MVT_VERSION")
	if mvtVersion == "" {
		mvtVersion = mvtNextVersion
	}
	if runtimeArchive == "" {
		if os.Getenv("GUARD_REQUIRE_IOS") == "1" {
			t.Fatal("actual isolated iOS MVT fixture required")
		}
		t.Skip("actual MVT runtime not configured")
	}
	for _, variant := range []struct {
		name                           string
		encrypted, zip, receipt, large bool
	}{
		{name: "plain-folder"},
		{name: "plain-ZIP", zip: true},
		{name: "large-plain-folder", large: true},
		{name: "encrypted-ZIP", encrypted: true, zip: true},
		{name: "MVT-plaintext-folder", receipt: true},
		{name: "MVT-plaintext-ZIP", zip: true, receipt: true},
	} {
		t.Run(variant.name, func(t *testing.T) {
			root := t.TempDir()
			source := filepath.Join(root, "source")
			fixture := `import contextlib, hashlib, json, pathlib, plistlib, sqlite3, sys
root=pathlib.Path(sys.argv[1]);root.mkdir(mode=0o700)
encrypted=sys.argv[2]=='encrypted'
receipt=sys.argv[2]=='receipt'
for name,data in {'Info.plist':{'Product Type':'iPhone15,2','Product Version':'18.0','Device Name':'Synthetic fixture'},'Manifest.plist':{'IsEncrypted':encrypted or receipt,'Version':'9.1'},'Status.plist':{'SnapshotState':'finished'}}.items():
 (root/name).write_bytes(plistlib.dumps(data))
if encrypted:(root/'Manifest.db').write_bytes(b'encrypted fixture; never interpreted as SQLite')
else:
 data_usage='0d609c54856a9bb2d56729df1d68f2958a88426b'
 identity='6b97989189901ceaa4e5be9b7f05fb584120e27b'
 chrome_history='faf971ce92c3ac508c018dce1bef2a8b8e9838f1'
 chrome_favicons='55680ab883d0fdcffd94f959b1632e5fbbb18c5b'
 firefox='2e57c396a35b0d1bcbc624725002d98bd61d142b'
 with contextlib.closing(sqlite3.connect(root/'Manifest.db')) as connection, connection:
  connection.execute('CREATE TABLE Files(fileID TEXT,domain TEXT,relativePath TEXT,flags INTEGER,file BLOB)')
  connection.executemany('INSERT INTO Files VALUES(?,?,?,?,NULL)', [
   ('a'*40,'HomeDomain','Library/example.dat',1),('b'*40,'HomeDomain','Library/missing.dat',1),
   ('c'*40,'HomeDomain','Library/Safari/History.db',1),('d'*40,'HomeDomain','Library/Safari/BrowserState.db',1),
   ('1'*40,'HomeDomain','Library/Safari/Profiles/fixture-profile/History.db',1),
   (data_usage,'WirelessDomain','Library/Databases/DataUsage.sqlite',1),
   (identity,'HomeDomain','Library/Preferences/com.apple.identityservices.idstatuscache.plist',1),
   (chrome_history,'AppDomain-com.google.chrome.ios','Library/Application Support/Google/Chrome/Default/History',1),
   (chrome_favicons,'AppDomain-com.google.chrome.ios','Library/Application Support/Google/Chrome/Default/Favicons',1),
   (firefox,'AppDomainGroup-group.org.mozilla.ios.Firefox','profile.profile/browser.db',1),
   ('e'*40,'HomeDomain','Library',2),('f'*40,'HomeDomain','Library/link',4)])
 address='https://safari-fixture.example.com/page?private_test_marker=1'
 (root/'cc').mkdir();(root/'dd').mkdir()
 with contextlib.closing(sqlite3.connect(root/'cc'/('c'*40))) as connection, connection:
  connection.execute('CREATE TABLE history_items(id INTEGER PRIMARY KEY, url TEXT)')
  connection.execute('CREATE TABLE history_visits(id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL, redirect_source INTEGER, redirect_destination INTEGER)')
  connection.execute('INSERT INTO history_items VALUES (1, ?)', (address,))
  connection.execute('INSERT INTO history_visits VALUES (7, 1, 637804800.5, NULL, NULL)')
 (root/'11').mkdir()
 with contextlib.closing(sqlite3.connect(root/'11'/('1'*40))) as connection, connection:
  connection.execute('CREATE TABLE history_items(id INTEGER PRIMARY KEY, url TEXT)')
  connection.execute('CREATE TABLE history_visits(id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL, redirect_source INTEGER, redirect_destination INTEGER)')
  connection.execute("INSERT INTO history_items VALUES (1, 'https://separate-profile.example.invalid/page')")
  connection.execute('INSERT INTO history_visits VALUES (7, 1, 637804801.5, NULL, NULL)')
 with contextlib.closing(sqlite3.connect(root/'dd'/('d'*40))) as connection, connection:
  connection.execute('CREATE TABLE tabs(uuid TEXT, title TEXT, url TEXT, user_visible_url TEXT, last_viewed_time REAL)')
  connection.execute('CREATE TABLE tab_sessions(tab_uuid TEXT, session_data BLOB)')
  connection.execute('INSERT INTO tabs VALUES (?, ?, ?, ?, 637804860.5)', ('fixture','Inert tab',address,address))
  session=b'\x00\x00\x00\x00'+plistlib.dumps({'SessionHistory':{'SessionHistoryEntries':[
   {'SessionHistoryEntryURL':'https://one.example.invalid/session'},
   {'SessionHistoryEntryURL':'https://two.example.invalid/session'}]}},fmt=plistlib.FMT_BINARY)
  connection.execute("INSERT INTO tab_sessions VALUES ('fixture', ?)",(session,))
 (root/'0d').mkdir();(root/'6b').mkdir()
 with contextlib.closing(sqlite3.connect(root/'0d'/data_usage)) as connection, connection:
  connection.execute('CREATE TABLE ZPROCESS(ZFIRSTTIMESTAMP REAL,ZTIMESTAMP REAL,ZPROCNAME TEXT,ZBUNDLENAME TEXT,Z_PK INTEGER)')
  connection.execute('CREATE TABLE ZLIVEUSAGE(ZWWANIN INTEGER,ZWWANOUT INTEGER,Z_PK INTEGER,ZHASPROCESS INTEGER,ZTIMESTAMP REAL)')
  connection.execute("INSERT INTO ZPROCESS VALUES(637804800.5,637804900,'guardfixtureprocess','org.guard.fixture',1)")
  connection.execute("INSERT INTO ZLIVEUSAGE VALUES(32,64,1,1,637805000)")
 (root/'6b'/identity).write_bytes(plistlib.dumps({'com.apple.madrid': {
  'mailto:guard-fixture@example.invalid': {'LookupDate': 637804800.5, 'IDStatus': 1}}}, fmt=plistlib.FMT_BINARY))
 browser_url='https://guard-browser.example.com/test'
 icon_url='https://icons.example.invalid/inert.png'
 for shard in ('fa','55','2e'):(root/shard).mkdir()
 with contextlib.closing(sqlite3.connect(root/'fa'/chrome_history)) as connection, connection:
  connection.execute('CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT)')
  connection.execute('CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, from_visit INTEGER)')
  connection.execute('INSERT INTO urls VALUES (1, ?)', (browser_url,))
  connection.execute('INSERT INTO urls VALUES (2, ?)', ('https://guard-browser.example.com.invalid/test?synthetic_marker=1',))
  connection.execute('INSERT INTO visits VALUES (7,1,13253932800500000,0)')
  connection.execute('INSERT INTO visits VALUES (8,2,13253932801500000,0)')
 with contextlib.closing(sqlite3.connect(root/'55'/chrome_favicons)) as connection, connection:
  connection.execute('CREATE TABLE icon_mapping(id INTEGER PRIMARY KEY, page_url TEXT, icon_id INTEGER)')
  connection.execute('CREATE TABLE favicons(id INTEGER PRIMARY KEY, url TEXT)')
  connection.execute('CREATE TABLE favicon_bitmaps(icon_id INTEGER, last_updated INTEGER, last_requested INTEGER)')
  connection.execute('INSERT INTO icon_mapping VALUES (2, ?, 1)', (browser_url,))
  connection.execute('INSERT INTO favicons VALUES (1, ?)', (icon_url,))
  connection.execute('INSERT INTO favicon_bitmaps VALUES (1,13253932800500000,0)')
 with contextlib.closing(sqlite3.connect(root/'2e'/firefox)) as connection, connection:
  connection.execute('CREATE TABLE history(id INTEGER PRIMARY KEY, url TEXT, title TEXT)')
  connection.execute('CREATE TABLE visits(id INTEGER PRIMARY KEY, date REAL, siteID INTEGER, is_local INTEGER, type INTEGER)')
  connection.execute('CREATE TABLE favicons(id INTEGER PRIMARY KEY, url TEXT, width INTEGER, height INTEGER, type INTEGER, date REAL)')
  connection.execute('CREATE TABLE favicon_sites(faviconID INTEGER, siteID INTEGER)')
  connection.execute('INSERT INTO history VALUES (1, ?, ?)', (browser_url, 'Inert visit'))
  connection.execute('INSERT INTO visits VALUES (6,1609459200500000.0,1,1,1)')
  connection.execute('INSERT INTO favicons VALUES (3, ?, 16, 16, 1, 1609459200.5)', (icon_url,))
  connection.execute('INSERT INTO favicon_sites VALUES (3,1)')
(root/'aa').mkdir();(root/'aa'/('a'*40)).write_bytes(b'GUARD_IOS_INERT_MARKER')
(root/'instructions.py').write_text('raise RuntimeError("EVIDENCE_MUST_NOT_EXECUTE")')
if receipt:
 plaintext=[{'file_path':'/synthetic/mvt-output/'+file.relative_to(root).as_posix(),
             'sha256':hashlib.sha256(file.read_bytes()).hexdigest()} for file in sorted(root.rglob('*')) if file.is_file()]
 original=[{'file_path':row['file_path'].replace('/mvt-output/','/encrypted-original/'),
            'sha256':row['sha256'] if row['file_path'].endswith('.plist') else hashlib.sha256(b'inert original fixture').hexdigest()} for row in plaintext]
 (root/'info.json').write_text(json.dumps({'encrypted':original,'decrypted':plaintext}))
`
			flag := "plain"
			if variant.encrypted {
				flag = "encrypted"
			} else if variant.receipt {
				flag = "receipt"
			}
			if out, err := exec.Command("/usr/bin/python3", "-I", "-c", fixture, source, flag).CombinedOutput(); err != nil {
				t.Fatal(err, string(out))
			}
			if variant.large {
				// The adapter must still see the complete tree past the former 128 MiB limit.
				large := filepath.Join(source, "large-unlisted.bin")
				file, err := os.OpenFile(large, os.O_CREATE|os.O_WRONLY, 0600)
				if err != nil {
					t.Fatal(err)
				}
				if err := file.Truncate(129 << 20); err != nil {
					file.Close()
					t.Fatal(err)
				}
				if _, err := file.WriteAt([]byte("inert saved file tail"), (129<<20)-21); err != nil {
					file.Close()
					t.Fatal(err)
				}
				if err := file.Close(); err != nil {
					t.Fatal(err)
				}
			}
			originals := map[string][]byte{}
			if err := filepath.WalkDir(source, func(path string, entry fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if entry.IsDir() {
					return nil
				}
				rel, e := filepath.Rel(source, path)
				if e != nil {
					return e
				}
				raw, e := os.ReadFile(path)
				originals[filepath.ToSlash(rel)] = raw
				return e
			}); err != nil {
				t.Fatal(err)
			}
			selected := source
			var originalZIP []byte
			if variant.zip {
				var buffer bytes.Buffer
				writer := zip.NewWriter(&buffer)
				for name, raw := range originals {
					file, err := writer.Create("backup/" + name)
					if err != nil {
						t.Fatal(err)
					}
					if _, err = file.Write(raw); err != nil {
						t.Fatal(err)
					}
				}
				if err := writer.Close(); err != nil {
					t.Fatal(err)
				}
				originalZIP = append([]byte(nil), buffer.Bytes()...)
				selected = filepath.Join(root, "source.zip")
				if err := os.WriteFile(selected, originalZIP, 0600); err != nil {
					t.Fatal(err)
				}
			}
			python, _ := filepath.EvalSymlinks("/usr/bin/python3")
			pythonHash, _ := broker.Digest(python)
			bwrap, _ := broker.Digest("/usr/bin/bwrap")
			prlimit, _ := broker.Digest("/usr/bin/prlimit")
			worker, _ := filepath.Abs("../../modules/mvt_offline/analyze.py")
			workerHash, _ := broker.Digest(worker)
			runtimeHash, _ := broker.Digest(runtimeArchive)
			bundle := json.RawMessage(`{"type":"bundle","id":"bundle--ccfdb201-aad2-46a0-9a11-7667e7997c42","objects":[
				{"type":"indicator","spec_version":"2.1","id":"indicator--ccfdb201-aad2-46a0-9a11-7667e7997c42","created":"2026-11-27T00:00:00Z","modified":"2026-11-27T00:00:00Z","valid_from":"2026-11-27T00:00:00Z","name":"Fixture process","pattern_type":"stix","pattern":"[process:name = 'guardfixtureprocess']"},
				{"type":"indicator","spec_version":"2.1","id":"indicator--ccfdb201-aad2-46a0-9a11-7667e7997c43","created":"2026-11-27T00:00:00Z","modified":"2026-11-27T00:00:00Z","valid_from":"2026-11-27T00:00:00Z","name":"Fixture identity","pattern_type":"stix","pattern":"[email-addr:value = 'guard-fixture@example.invalid']"},
				{"type":"indicator","spec_version":"2.1","id":"indicator--ccfdb201-aad2-46a0-9a11-7667e7997c44","created":"2026-11-27T00:00:00Z","modified":"2026-11-27T00:00:00Z","valid_from":"2026-11-27T00:00:00Z","name":"Fixture browser","pattern_type":"stix","pattern":"[domain-name:value = 'guard-browser.example.com']"},
				{"type":"indicator","spec_version":"2.1","id":"indicator--ccfdb201-aad2-46a0-9a11-7667e7997c45","created":"2026-11-27T00:00:00Z","modified":"2026-11-27T00:00:00Z","valid_from":"2026-11-27T00:00:00Z","name":"Fixture Safari","pattern_type":"stix","pattern":"[domain-name:value = 'safari-fixture.example.com']"},
				{"type":"indicator","spec_version":"2.1","id":"indicator--ccfdb201-aad2-46a0-9a11-7667e7997c46","created":"2026-11-27T00:00:00Z","modified":"2026-11-27T00:00:00Z","valid_from":"2026-11-27T00:00:00Z","name":"Fixture missing file","pattern_type":"stix","pattern":"[file:name = 'missing.dat']"}]}`)
			var compactBundle bytes.Buffer
			if err := json.Compact(&compactBundle, bundle); err != nil {
				t.Fatal(err)
			}
			c := Config{ADB: "MUST_NEVER_RUN", Python: python, PythonSHA256: pythonHash, EvidenceRoot: filepath.Join(root, "cases"), KeyRoot: filepath.Join(root, "keys"), PythonSandbox: &process.SandboxConfig{BubblewrapSHA256: bwrap, PrlimitSHA256: prlimit}, MVT: &modules.MVTConfig{Script: worker, SHA256: workerHash, Version: mvtVersion, Runtime: process.PythonRuntime{Archive: runtimeArchive, SHA256: runtimeHash}}, IOC: syntheticIOCWithBundle(t, filepath.Join(root, "ioc"), compactBundle.Bytes())}
			if os.Getenv("GUARD_REQUIRE_NATIVE") == "1" {
				marker := []byte("GUARD_IOS_INERT_MARKER")
				for _, kind := range []string{"yara", "clamav"} {
					binary, format, rules := "/usr/bin/yara", "yar", []byte(`rule IOSFixture { strings: $a="GUARD_IOS_INERT_MARKER" condition: $a }`)
					if kind == "clamav" {
						binary, format, rules = "/usr/bin/clamscan", "hdb", []byte(fmt.Sprintf("%x:%d:guard.IOSFixture\n", md5.Sum(marker), len(marker)))
					}
					path := filepath.Join(root, "fixture."+format)
					if err := os.WriteFile(path, rules, 0600); err != nil {
						t.Fatal(err)
					}
					hash, _ := broker.Digest(binary)
					rulesHash, _ := broker.Digest(path)
					c.NativeEngines = append(c.NativeEngines, engines.CapturedConfig{Kind: kind, ExecutableSHA256: hash, RulesPath: path, RulesSHA256: rulesHash, RulesFormat: format, Publisher: "inert iOS fixtures", Version: "test", License: "CC0-1.0", Expires: time.Now().Add(time.Hour)})
				}
			}
			importBackup := ImportIOSBackup
			if variant.receipt {
				importBackup = ImportIOSDecryptedBackup
			}
			if _, _, err := importBackup(context.Background(), c, selected, false); err == nil {
				t.Fatal("owner consent bypassed")
			}
			report, path, err := importBackup(context.Background(), c, selected, true)
			if err != nil || report == nil || report.Conclusion != "INCONCLUSIVE" {
				t.Fatal("backup import failed or falsely assessed whole phone", err)
			}
			opened, err := vault.Open(path, filepath.Join(c.KeyRoot, report.CaseID+".key"))
			if err != nil {
				t.Fatal(err)
			}
			requireHealthyOfflineIntegrity(t, opened, worker, runtimeArchive)
			raw, err := opened.ReadVerified("mvt.analysis.json")
			if err != nil {
				failure, _ := opened.Read("mvt.failure.json")
				t.Fatal(err, string(failure), report.Checks)
			}
			var result modules.MVTResponse
			if json.Unmarshal(raw, &result) != nil || result.Mode != "IOS_BACKUP_IMPORT" || result.Backup == nil ||
				result.Backup.Encrypted != (variant.encrypted || variant.receipt) ||
				(result.Backup.DecryptionReceipt != "") != variant.receipt || result.Executed == variant.encrypted {
				t.Fatal("wrong actual backup scope", string(raw))
			}
			if !variant.encrypted && (!result.Backup.ManifestAssessed || result.Backup.MissingFiles != 1 || len(result.Backup.ManifestRecords) != 12) {
				t.Fatal("missing manifest file hidden", result.Backup)
			}
			if !variant.encrypted {
				var records []map[string]any
				if json.Unmarshal([]byte(result.Outputs["manifest.json"]), &records) != nil || len(records) != 12 {
					t.Fatal("actual iOS MVT did not independently read the full backup manifest", result.Outputs)
				}
				missing := false
				for _, record := range records {
					if record["file_id"] == strings.Repeat("b", 40) && record["missing"] == true {
						missing = true
					}
				}
				if !missing {
					t.Fatal("MVT missing-file observation was lost", records)
				}
			}
			if variant.large {
				raw, err := opened.ReadVerified("mvt.provenance.json")
				if err != nil || !bytes.Contains(raw, []byte("authenticated read-only view")) || len(result.Backup.UnlistedArtifacts) == 0 ||
					result.Inputs["large-unlisted.bin"] == "" {
					t.Fatalf("full-size evidence tree was not available to MVT: %v", err)
				}
			}
			checkSavedSafariTimeline(t, opened, report, variant.encrypted)
			checkSavedSafariComparison(t, opened, report, variant.encrypted)
			checkSavedMVTFindingSources(t, opened, report, variant.encrypted)
			checkSavedMVTBrowserCoverage(t, opened, report, variant.encrypted)
			checkSavedIOSMVTBrowserReview(t, opened, report, variant.encrypted)
			checkSavedIOSMVTManifestCoverage(t, opened, report, variant.encrypted)
			raw, err = opened.ReadVerified("ios.import.json")
			if err != nil {
				t.Fatal(err)
			}
			var imported acquisition.Import
			if json.Unmarshal(raw, &imported) != nil || !imported.Complete || imported.Format != acquisition.FormatIOSBackup ||
				imported.IOSDecryptionReceipt != variant.receipt || len(imported.Files) != len(originals) {
				t.Fatal("complete iOS inventory missing", string(raw))
			}
			if variant.receipt {
				verifyIOSDecryptionReceipt(t, opened, report, result.Backup.DecryptionReceipt, originals["info.json"])
			}
			for _, file := range imported.Files {
				name := file.Path
				if variant.zip {
					name = name[len("backup/"):]
				}
				if len(file.Chunks) > 0 {
					reader := acquisition.NewSealedChunkReader(t.Context(), opened, file.Chunks, file.Size)
					digest := sha256.New()
					count, err := io.Copy(digest, io.NewSectionReader(reader, 0, file.Size))
					reader.Close()
					if err != nil || count != int64(len(originals[name])) || fmt.Sprintf("%x", digest.Sum(nil)) != fmt.Sprintf("%x", sha256.Sum256(originals[name])) {
						t.Fatal("original backup chunks changed or omitted", file.Path, err)
					}
					continue
				}
				preserved, err := opened.ReadVerified(file.Artifact)
				if err != nil || !bytes.Equal(preserved, originals[name]) {
					t.Fatal("original backup bytes changed or omitted", file.Path, err)
				}
			}
			if variant.zip {
				var restored bytes.Buffer
				for _, chunk := range imported.Container.Chunks {
					data, err := opened.ReadVerified(chunk)
					if err != nil {
						t.Fatal(err)
					}
					restored.Write(data)
				}
				if !bytes.Equal(restored.Bytes(), originalZIP) {
					t.Fatal("original backup ZIP metadata changed")
				}
			}
			for _, engine := range c.NativeEngines {
				raw, err := opened.ReadVerified("ios." + engine.Kind + ".json")
				if err != nil {
					t.Fatal(err)
				}
				var rows []importedScan
				if json.Unmarshal(raw, &rows) != nil || len(rows) != len(originals) {
					t.Fatal("native scanner omitted backup inputs")
				}
				if engine.Kind == "clamav" {
					shared := rows[0].Result
					if shared == "" {
						t.Fatal("ClamAV did not preserve the shared batch result")
					}
					for _, row := range rows {
						if row.Status != "COMPLETED" || !variant.large && row.Result != shared {
							t.Fatalf("ClamAV did not independently account for a batched input: %+v", row)
						}
					}
				}
				found := false
				for _, finding := range report.Findings {
					if strings.HasPrefix(finding.ID, engine.Kind+"-qf-") {
						found = true
					}
				}
				if !found {
					t.Fatal("real native scanner did not detect inert backup marker", engine.Kind)
				}
			}
			if err := vault.Export(path, filepath.Join(root, "export.zip")); err != nil {
				t.Fatal(err)
			}
			replayed, replayPath, err := Reanalyze(context.Background(), c, path, filepath.Join(c.KeyRoot, report.CaseID+".key"))
			if err != nil || replayed.Conclusion != "INCONCLUSIVE" {
				t.Fatal("iOS saved-case replay failed", err)
			}
			derivative, err := vault.Open(replayPath, filepath.Join(c.KeyRoot, replayed.CaseID+".key"))
			if err != nil {
				t.Fatal(err)
			}
			checkSavedSafariTimeline(t, derivative, replayed, variant.encrypted)
			checkSavedSafariComparison(t, derivative, replayed, variant.encrypted)
			checkSavedMVTFindingSources(t, derivative, replayed, variant.encrypted)
			checkSavedMVTBrowserCoverage(t, derivative, replayed, variant.encrypted)
			checkSavedIOSMVTBrowserReview(t, derivative, replayed, variant.encrypted)
			checkSavedIOSMVTManifestCoverage(t, derivative, replayed, variant.encrypted)
			if variant.receipt {
				var again modules.MVTResponse
				analysis, err := derivative.ReadVerified("mvt.analysis.json")
				if err != nil || json.Unmarshal(analysis, &again) != nil || again.Backup == nil || !again.Executed {
					t.Fatal("offline replay lost the authorized plaintext input mode", err)
				}
				verifyIOSDecryptionReceipt(t, derivative, replayed, again.Backup.DecryptionReceipt, originals["info.json"])
			}
			service := New(c)
			if _, err := service.OpenSavedCase(t.Context(), replayPath, filepath.Join(c.KeyRoot, replayed.CaseID+".key")); err != nil {
				t.Fatal(err)
			}
			view, err := service.IOSSafariTimeline(t.Context(), replayed.CaseID)
			if variant.encrypted {
				if err == nil || view != nil {
					t.Fatal("encrypted backup exposed a Safari view")
				}
			} else {
				if err != nil || len(view.Timeline.Links) != 1 || view.CaseID != replayed.CaseID || len(view.Timeline.Sources) != 2 {
					t.Fatalf("verified Safari preview lost evidence: %+v (%v)", view, err)
				}
				if result, err := service.IOSSafariTimeline(t.Context(), report.CaseID); err == nil || result != nil {
					t.Fatal("nonselected case was served")
				}
			}
			if err := vault.Export(replayPath, filepath.Join(root, "replay-export.zip")); err != nil {
				t.Fatal(err)
			}
			for name, original := range originals {
				after, err := os.ReadFile(filepath.Join(source, filepath.FromSlash(name)))
				if err != nil || !bytes.Equal(after, original) {
					t.Fatal("original backup was modified", name, err)
				}
			}
			if !variant.zip || variant.encrypted {
				t.Run("without-usable-indicators", func(t *testing.T) {
					limited := c
					limited.IOC = nil
					if !variant.encrypted {
						limited.IOC = syntheticIOCWithBundleUpdatedAt(t, filepath.Join(root, "expired-ioc"), compactBundle.Bytes(), time.Now().Add(-72*time.Hour))
					}
					limitedReport, limitedPath, err := importBackup(t.Context(), limited, selected, true)
					if err != nil {
						t.Fatal(err)
					}
					wantMVT := "NOT_AVAILABLE"
					if limited.IOC != nil {
						wantMVT = "BLOCKED"
					}
					checkIOSMetadataOnly(t, limited, limitedPath, limitedReport, wantMVT, variant.encrypted, originals["info.json"])
					if err := os.Rename(selected, selected+"-offline"); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						if err := os.Rename(selected+"-offline", selected); err != nil {
							t.Error(err)
						}
					})
					again, againPath, err := Reanalyze(t.Context(), limited, limitedPath, filepath.Join(limited.KeyRoot, limitedReport.CaseID+".key"))
					if err != nil {
						t.Fatal(err)
					}
					checkIOSMetadataOnly(t, limited, againPath, again, wantMVT, variant.encrypted, originals["info.json"])
					if err := vault.Export(againPath, filepath.Join(root, "structure-replay-export.zip")); err != nil {
						t.Fatal(err)
					}
				})
			}
			if variant.receipt && !variant.zip {
				marker := filepath.Join(source, "aa", strings.Repeat("a", 40))
				if err := os.WriteFile(marker, []byte("changed inert marker"), 0600); err != nil {
					t.Fatal(err)
				}
				failed, failedPath, err := importBackup(t.Context(), c, source, true)
				if err != nil || failed == nil || failed.Conclusion != "INCONCLUSIVE" {
					t.Fatal("invalid receipt did not leave a preserved case", err)
				}
				failedVault, err := vault.Open(failedPath, filepath.Join(c.KeyRoot, failed.CaseID+".key"))
				if err != nil {
					t.Fatal(err)
				}
				if _, err := failedVault.ReadVerified("mvt.analysis.json"); err == nil {
					t.Fatal("analysis ran on a mismatched receipt")
				}
				for _, check := range failed.Checks {
					if check.ID == "ios-mvt-decryption-receipt" && check.Status == "INCONCLUSIVE" {
						return
					}
				}
				t.Fatal("invalid receipt status was omitted")
			}
		})
	}
}

func checkIOSMetadataOnly(t *testing.T, c Config, path string, report *model.Report, wantMVT string, encrypted bool, receipt []byte) {
	t.Helper()
	if report == nil || report.Conclusion != "INCONCLUSIVE" {
		t.Fatal("structure-only inspection gave a device conclusion")
	}
	opened, err := vault.Open(path, filepath.Join(c.KeyRoot, report.CaseID+".key"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := opened.ReadVerified("ios.backup.json")
	if err != nil {
		diagnostic, _ := opened.ReadVerified("ios.backup.failure.json")
		t.Fatal(err, string(diagnostic), report.Checks)
	}
	var summary modules.IOSBackupSummary
	if json.Unmarshal(raw, &summary) != nil || summary.Encrypted != (encrypted || receipt != nil) || summary.ManifestAssessed == encrypted {
		t.Fatal("wrong backup structure coverage", string(raw))
	}
	state := "BLOCKED"
	if encrypted {
		if summary.Status != "ENCRYPTED_NOT_ANALYZED" || len(summary.ManifestRecords) != 0 {
			t.Fatal("encrypted Manifest.db was assessed as SQLite", summary)
		}
	} else {
		state = "PARTIAL"
		if len(summary.ManifestRecords) != 12 || summary.MissingFiles != 1 {
			t.Fatal("original manifest coverage omitted without indicators", summary)
		}
	}
	if receipt != nil {
		verifyIOSDecryptionReceipt(t, opened, report, summary.DecryptionReceipt, receipt)
	}
	for _, artifact := range []string{"mvt.analysis.json", "mvt.provenance.json", iosMVTManifestCoverageArtifact} {
		if _, err := opened.ReadVerified(artifact); err == nil {
			t.Fatal("structure-only inspection produced an indicator or engine result", artifact)
		}
	}
	statuses := make(map[string]string)
	for _, check := range report.Checks {
		statuses[check.ID] = check.Status
		if check.ID == iosBackupMetadataCheck && check.ArtifactSHA256 != fmt.Sprintf("%x", sha256.Sum256(raw)) {
			t.Fatal("metadata check does not cite the exact signed artifact")
		}
	}
	if statuses[iosBackupMetadataCheck] != state || statuses["mvt"] != wantMVT {
		t.Fatal("report conflated metadata inspection and indicator analysis", statuses)
	}
}

func verifyIOSDecryptionReceipt(t *testing.T, opened *vault.Vault, report *model.Report, artifact string, original []byte) {
	t.Helper()
	raw, err := opened.ReadVerified(artifact)
	if err != nil || !bytes.Equal(raw, original) {
		t.Fatal("original MVT decryption receipt was not preserved", err)
	}
	for _, check := range report.Checks {
		if check.ID == "ios-mvt-decryption-receipt" && check.Status == "PARTIAL" &&
			check.Artifact == artifact && check.ArtifactSHA256 == fmt.Sprintf("%x", sha256.Sum256(raw)) {
			return
		}
	}
	t.Fatal("report does not cite the MVT decryption receipt")
}

func checkSavedMVTFindingSources(t *testing.T, opened *vault.Vault, r *model.Report, encrypted bool) {
	t.Helper()
	data, err := opened.ReadVerified(iosMVTFindingSourcesArtifact)
	if encrypted {
		if err == nil {
			t.Fatal("encrypted backup returned MVT source references")
		}
		return
	}
	var sidecar struct {
		Scoped int                         `json:"scoped_observations"`
		Source map[string]mvtFindingSource `json:"source_by_finding"`
	}
	if err != nil || json.Unmarshal(data, &sidecar) != nil || sidecar.Scoped != 10 || len(sidecar.Source) != 10 {
		t.Fatalf("incorrect MVT source references: %s (%v), findings: %+v", data, err, r.Findings)
	}
	want := map[string]string{
		"datausage.json":            "Library/Databases/DataUsage.sqlite",
		"id_status_cache.json":      "Library/Preferences/com.apple.identityservices.idstatuscache.plist",
		"chrome_history.json":       "Library/Application Support/Google/Chrome/Default/History",
		"chrome_favicon.json":       "Library/Application Support/Google/Chrome/Default/Favicons",
		"firefox_history.json":      "profile.profile/browser.db",
		"firefox_favicon.json":      "profile.profile/browser.db",
		"safari_history.json":       "Library/Safari/History.db",
		"safari_browser_state.json": "Library/Safari/BrowserState.db",
		"manifest.json":             "Manifest.db",
	}
	for _, finding := range r.Findings {
		ref, ok := sidecar.Source[finding.ID]
		if !ok {
			continue
		}
		assessment := finding.Assessment
		original, err := opened.ReadVerified(ref.Artifact)
		modulePath, exists := want[ref.Output.ResultFile]
		if err != nil || !exists || modulePath != ref.Output.SourcePath || assessment == nil ||
			assessment.Classification != "UNCORROBORATED_ANOMALY" || assessment.OutputReference == nil ||
			finding.Artifact != ref.Artifact || assessment.ArtifactSHA256 != ref.SHA256 || fmt.Sprintf("%x", sha256.Sum256(original)) != ref.SHA256 {
			t.Fatalf("MVT finding failed preserved-source verification: %+v (%v)", finding, err)
		}
		row := assessment.OutputReference
		if row.SourcePath != modulePath || row.ResultFile != ref.Output.ResultFile || row.AlertRow != ref.Output.AlertRow || row.AlertRow < 1 ||
			row.ResultRow != ref.Output.ResultRow || row.ResultRow < 1 {
			t.Fatalf("MVT finding has an incorrect output reference: %+v", row)
		}
		if row.ResultFile == "manifest.json" {
			if row.ReportedAt != nil || !bytes.HasPrefix(original, []byte("SQLite format 3")) {
				t.Fatal("the missing-file observation must cite the manifest database")
			}
		} else if row.ReportedAt == nil || row.ReportedAt.Nanosecond() != 500000000 {
			t.Fatal("MVT record lost its fractional reported time", row.ResultFile)
		}
		delete(want, ref.Output.ResultFile)
	}
	if len(want) != 0 {
		t.Fatal("expected exactly one finding from each source", want)
	}
	for _, check := range r.Checks {
		if check.ID == "ios-mvt-source-references" && check.Status == "PARTIAL" &&
			check.Artifact == iosMVTFindingSourcesArtifact && check.ArtifactSHA256 == fmt.Sprintf("%x", sha256.Sum256(data)) {
			return
		}
	}
	t.Fatal("signed report did not cite the MVT source references")
}

func checkSavedIOSMVTManifestCoverage(t *testing.T, opened *vault.Vault, report *model.Report, encrypted bool) {
	t.Helper()
	raw, err := opened.ReadVerified(iosMVTManifestCoverageArtifact)
	for _, check := range report.Checks {
		if check.ID != "ios-mvt-manifest-coverage" {
			continue
		}
		if encrypted {
			if err == nil || check.Status != "NOT_RUN" || check.Artifact != "" {
				t.Fatal("encrypted manifest received assessed coverage")
			}
			return
		}
		var coverage iosMVTManifestCoverage
		if err != nil || json.Unmarshal(raw, &coverage) != nil || coverage.Schema != 1 || coverage.Status != "AGREES" ||
			coverage.Expected != 12 || coverage.Reported == nil || *coverage.Reported != 12 || coverage.Agreed != 12 ||
			check.Status != "COMPLETED" || check.Artifact != iosMVTManifestCoverageArtifact ||
			check.ArtifactSHA256 != fmt.Sprintf("%x", sha256.Sum256(raw)) {
			t.Fatalf("incorrect signed manifest coverage: %+v %s (%v)", check, raw, err)
		}
		manifest, manifestErr := opened.ReadVerified(coverage.Manifest)
		engine, engineErr := opened.ReadVerified(coverage.EngineResult)
		if manifestErr != nil || engineErr != nil || coverage.ManifestSHA256 != fmt.Sprintf("%x", sha256.Sum256(manifest)) ||
			coverage.EngineSHA256 != fmt.Sprintf("%x", sha256.Sum256(engine)) {
			t.Fatalf("original manifest or MVT output citation lost: %v %v", manifestErr, engineErr)
		}
		return
	}
	t.Fatal("signed report lacks its manifest coverage result")
}

func checkSavedIOSMVTBrowserReview(t *testing.T, opened *vault.Vault, report *model.Report, encrypted bool) {
	t.Helper()
	raw, err := opened.ReadVerified(iosMVTDomainReviewArtifact)
	if encrypted {
		if err == nil {
			t.Fatal("encrypted backup returned browser domain review")
		}
		return
	}
	var review iosMVTDomainReview
	if err != nil || json.Unmarshal(raw, &review) != nil || review.Schema != 2 ||
		review.Reviewed != 7 || len(review.Mismatches) != 1 || len(review.Unconfirmed) != 0 || bytes.Contains(raw, []byte("synthetic_marker")) {
		t.Fatalf("incorrect browser domain review: %s (%v)", raw, err)
	}
	mismatch := review.Mismatches[0]
	if !slices.Equal(mismatch.Hosts, []string{"guard-browser.example.com.invalid"}) ||
		mismatch.Indicator != "guard-browser.example.com" || mismatch.Source.Output.ResultFile != "chrome_history.json" ||
		mismatch.Source.Output.ResultRow <= 0 || mismatch.Source.Output.AlertRow <= 0 || len(mismatch.OriginalKey) != 64 {
		t.Fatalf("invalid excluded alert citation: %+v", mismatch)
	}
	analysis, err := opened.ReadVerified(review.Source)
	if err != nil || review.SourceSHA256 != fmt.Sprintf("%x", sha256.Sum256(analysis)) || !bytes.Contains(analysis, []byte("synthetic_marker")) {
		t.Fatal("the original engine alert is not available", err)
	}
	var engine modules.MVTResponse
	if json.Unmarshal(analysis, &engine) != nil ||
		!slices.Contains(engine.BrowserOriginals["chrome_history"].Keys, mismatch.OriginalKey) {
		t.Fatal("the review does not cite a projected original record")
	}
	engine.BrowserOriginals = nil
	retained, unverified := reviewIOSMVTBrowserDomains(engine, map[string]mvtFindingSource{mismatch.FindingID: mismatch.Source})
	if len(retained) != len(engine.Findings) || len(unverified.Mismatches) != 0 || len(unverified.Unconfirmed) != 1 ||
		unverified.Unconfirmed[0].FindingID != mismatch.FindingID {
		t.Fatal("the original MVT lookalike did not survive unavailable original-row verification")
	}
	original, err := opened.ReadVerified(mismatch.Source.Artifact)
	if err != nil || mismatch.Source.SHA256 != fmt.Sprintf("%x", sha256.Sum256(original)) {
		t.Fatal("the review is detached from its original database", err)
	}
	for _, finding := range report.Findings {
		if finding.ID == mismatch.FindingID {
			t.Fatal("browser lookalike counted as a finding")
		}
	}
	for _, check := range report.Checks {
		if check.ID == "ios-mvt-domain-review" && check.Artifact == iosMVTDomainReviewArtifact &&
			check.ArtifactSHA256 == fmt.Sprintf("%x", sha256.Sum256(raw)) {
			return
		}
	}
	t.Fatal("missing signed review check")
}

func checkSavedMVTBrowserCoverage(t *testing.T, opened *vault.Vault, r *model.Report, encrypted bool) {
	t.Helper()
	data, err := opened.ReadVerified(iosMVTBrowserCoverageArtifact)
	for _, check := range r.Checks {
		if check.ID != "ios-mvt-browser-coverage" {
			continue
		}
		if encrypted {
			if check.Status != "NOT_RUN" || err == nil {
				t.Fatal("encrypted backup claimed Chrome or Firefox coverage")
			}
			return
		}
		var result struct {
			Schema       int                     `json:"schema"`
			EngineSHA256 string                  `json:"engine_sha256"`
			Coverage     []iosMVTBrowserCoverage `json:"coverage"`
		}
		if err != nil || json.Unmarshal(data, &result) != nil || result.Schema != 2 || len(result.Coverage) != 4 || check.Status != "PARTIAL" ||
			check.Artifact != iosMVTBrowserCoverageArtifact || check.ArtifactSHA256 != fmt.Sprintf("%x", sha256.Sum256(data)) {
			t.Fatalf("incorrect verified browser coverage: %s (%v) %+v", data, err, check)
		}
		engineOutput, err := opened.ReadVerified("mvt.analysis.json")
		if err != nil || result.EngineSHA256 != fmt.Sprintf("%x", sha256.Sum256(engineOutput)) || check.Comparison == nil ||
			check.Comparison.OriginalCandidates != 5 || check.Comparison.EngineRows != 5 || check.Comparison.VerifiedRows != 5 {
			t.Fatalf("incorrect browser comparison provenance: %+v (%v)", check.Comparison, err)
		}
		for i, row := range result.Coverage {
			source, err := opened.ReadVerified(row.Artifact)
			expectedRows := 1
			if row.Output == "chrome_history.json" {
				expectedRows = 2
			}
			if err != nil || row.Output != iosMVTBrowserOutputs[i].module+".json" || row.Status != "EXTRACTED" || row.Rows == nil ||
				*row.Rows != expectedRows || fmt.Sprintf("%x", sha256.Sum256(source)) != row.SHA256 {
				t.Fatalf("incorrect browser source or coverage: %+v (%v)", row, err)
			}
			if row.ComparisonStatus != "AGREES" || row.Comparison == nil ||
				*row.Comparison != (iosBrowserComparison{OriginalRows: expectedRows, Matched: expectedRows}) {
				t.Fatalf("incomplete original row reconciliation for %s: %+v", row.Output, row.Comparison)
			}
		}
		return
	}
	t.Fatal("signed report did not classify Chrome and Firefox coverage")
}

func checkSavedSafariComparison(t *testing.T, opened *vault.Vault, report *model.Report, encrypted bool) {
	t.Helper()
	raw, err := opened.ReadVerified(iosSafariComparisonArtifact)
	if encrypted {
		if err == nil {
			t.Fatal("encrypted backup claimed an original Safari comparison")
		}
		return
	}
	var comparison iosSafariComparison
	if err != nil || json.Unmarshal(raw, &comparison) != nil || comparison.Schema != 1 || len(comparison.Modules) != 2 ||
		bytes.Contains(raw, []byte("private_test_marker")) || bytes.Contains(raw, []byte("example.invalid/session")) {
		t.Fatalf("missing or invalid comparison: %s (%v)", raw, err)
	}
	for i, mod := range comparison.Modules {
		expected := 2 - i
		if mod.Module != safariRecordModules[i].module || len(mod.Sources) != expected || mod.Reported != expected || mod.Unassigned != 0 {
			t.Fatalf("wrong Safari database coverage: %+v", mod)
		}
		for _, source := range mod.Sources {
			original, err := opened.ReadVerified(source.Artifact)
			if err != nil || source.Source.SHA256 != fmt.Sprintf("%x", sha256.Sum256(original)) || source.Status != "AGREES" ||
				source.Comparison == nil || *source.Comparison != (iosBrowserComparison{OriginalRows: 1, Matched: 1}) {
				t.Fatalf("wrong original Safari row comparison: %+v (%v)", source, err)
			}
		}
	}
	engine, err := opened.ReadVerified("mvt.analysis.json")
	if err != nil || comparison.EngineSHA256 != fmt.Sprintf("%x", sha256.Sum256(engine)) {
		t.Fatal("Safari comparison is detached from its engine result", err)
	}
	for _, check := range report.Checks {
		if check.ID == "ios-safari-original-coverage" && check.Status == "PARTIAL" && check.Artifact == iosSafariComparisonArtifact &&
			check.ArtifactSHA256 == fmt.Sprintf("%x", sha256.Sum256(raw)) {
			return
		}
	}
	t.Fatal("report did not cite its Safari original comparison")
}

func checkSavedSafariTimeline(t *testing.T, opened *vault.Vault, r *model.Report, encrypted bool) {
	t.Helper()
	data, err := opened.ReadVerified(iosWebTimelineArtifact)
	if encrypted {
		if err == nil {
			t.Fatal("encrypted backup returned Safari timeline")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	var timeline iosWebTimeline
	if err := json.Unmarshal(data, &timeline); err != nil || timeline.Schema != 2 || timeline.VerifiedProfiles != 1 ||
		timeline.Matched != 1 || len(timeline.Links) != 1 || len(timeline.Sources) != 2 || bytes.Contains(data, []byte("private_test_marker")) {
		t.Fatalf("incorrect signed Safari timeline: %s (%v)", data, err)
	}
	link := timeline.Links[0]
	if link.Hostname != "safari-fixture.example.com" || link.History.VisitID != "7" || link.History.Row != 1 || link.State.Row != 1 ||
		link.State.Time.Sub(link.History.Time) != time.Minute || link.History.Time.Nanosecond() != 500000000 {
		t.Fatalf("incorrect Safari refs or dates: %+v", link)
	}
	for _, entry := range opened.Entries {
		if source, ok := timeline.Sources[entry.Name]; ok && source.SHA256 != entry.SHA256 {
			t.Fatal("Safari link digest does not cite its preserved source")
		}
	}
	for _, check := range r.Checks {
		if check.ID == iosWebTimelineCheck && check.Status == "PARTIAL" && check.Artifact == iosWebTimelineArtifact &&
			check.ArtifactSHA256 == fmt.Sprintf("%x", sha256.Sum256(data)) {
			return
		}
	}
	t.Fatal("signed report did not cite the Safari timeline")
}
