package engine

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

const (
	gnomeDaemon = "/usr/bin/gnome-keyring-daemon"
	loginRing   = "keyrings/login.keyring"
	kdeWallet   = "kwalletd/kdewallet.kwl"
)

func keyringRead(t *testing.T, pid uint32, image, file string) *detect.Access {
	t.Helper()
	st := storeByID(t, "keyring")
	path := filepath.Join(st.Root, file)
	if !st.Matches(path) {
		t.Fatalf("%s isn't one of the store's files (%v)", path, st.Files)
	}
	r, _ := RealStoreOf(st, path)
	return &detect.Access{Time: time.Now(), Op: detect.OpRead, PID: pid, Image: image, Path: path, Real: &r}
}

// The Linux classifier checks the installed file when judging the process
// chain. The package and file combinations are tested in classify.
func TestKeyringReadByItsOwnDaemon(t *testing.T) {
	sig := provenance.Verify(gnomeDaemon)
	if !sig.Valid || sig.Signer != "gnome-keyring" {
		t.Skip("no packaged GNOME Keyring daemon here")
	}
	const pid = 426100
	for _, level := range []string{config.RealDataStandard, config.RealDataEvery} {
		e, ops, _ := realLevel(t, level)
		ops.images[pid], ops.sigs[gnomeDaemon] = gnomeDaemon, sig
		e.classifier.Environ = func(uint32) []string { return []string{} }
		e.HandleRealRead(keyringRead(t, pid, gnomeDaemon, loginRing))
		if len(ops.suspended) != 0 || len(ops.alerts()) != 0 {
			t.Errorf("%s: suspended %v, alerts %s", level, ops.suspended, alertWords(ops.alerts()))
		}
	}
}

func TestKeyringReadByACopy(t *testing.T) {
	for i, dir := range []string{realUser().Downloads, filepath.Join(realUser().Profile, ".local/bin"), "/tmp"} {
		pid := uint32(426200 + i)
		e, ops, _ := realEngine(t, true)
		image := filepath.Join(dir, filepath.Base(gnomeDaemon))
		ops.images[pid] = image
		e.HandleRealRead(keyringRead(t, pid, image, loginRing))
		onlyAlert(t, ops)
		if !ops.frozen(pid) {
			t.Errorf("%s not frozen: %v", image, ops.calls)
		}
	}
}

func TestKeyringDaemonUntrusted(t *testing.T) {
	const pid = 426300
	e, ops, dir := untrustedEngine(t)
	ops.images[pid] = gnomeDaemon
	ops.sigs[gnomeDaemon] = provenance.Result{Signed: true, Valid: true, Signer: "gnome-keyring"}
	e.classifier.Environ = func(uint32) []string { return []string{} }
	e.UntrustedMarked = func(p uint32) (string, string, bool) { return dir, downloaded(), p == pid }
	e.HandleRealRead(keyringRead(t, pid, gnomeDaemon, loginRing))
	if a := onlyAlert(t, ops); a.Verdict.Untrusted == nil || !ops.frozen(pid) {
		t.Fatalf("untrusted origin lost: %+v", a.Verdict)
	}
}

func TestKeyringDaemonBlocked(t *testing.T) {
	const pid = 426301
	e, ops, cfg := realEngine(t, true)
	cfg.Blocklist = []config.BlockEntry{{Path: gnomeDaemon, Signer: "gnome-keyring"}}
	e.Configure(cfg, config.NewState())
	ops.images[pid] = gnomeDaemon
	ops.sigs[gnomeDaemon] = provenance.Result{Signed: true, Valid: true, Signer: "gnome-keyring"}
	e.classifier.Environ = func(uint32) []string { return []string{} }
	e.HandleRealRead(keyringRead(t, pid, gnomeDaemon, loginRing))
	if a := onlyAlert(t, ops); !a.Verdict.Blocked || !ops.frozen(pid) {
		t.Fatalf("blocklist ignored: %+v", a.Verdict)
	}
}

func TestKeyringFirstReadPerDesktop(t *testing.T) {
	st := storeByID(t, "keyring")
	_, gnome := RealStoreOf(st, filepath.Join(st.Root, loginRing))
	_, kde := RealStoreOf(st, filepath.Join(st.Root, kdeWallet))
	if gnome == kde {
		t.Fatal("a read of one desktop's store would hide a read of the other")
	}
}

type keyringOps struct {
	*realOps
	cmd string
}

func (o *keyringOps) CommandLine(uint32) string                { return o.cmd }
func (o *keyringOps) RecordedCommandLine(uint32, int64) string { return o.cmd }

// How the daemon is started doesn't make it a driven app: its -r is
// --replace, not Node's --require, and its environment may not be readable.
func TestKeyringDaemonHoweverStarted(t *testing.T) {
	sig := provenance.Verify(gnomeDaemon)
	if !sig.Valid || sig.Signer != "gnome-keyring" {
		t.Skip("no packaged GNOME Keyring daemon here")
	}
	const pid = 426400
	for _, tc := range []struct {
		args string
		env  []string
	}{
		{"--foreground --components=pkcs11,secrets", []string{"LANG=C"}},
		{"--daemonize --login", []string{"LANG=C"}},
		{"-r -d", []string{"LANG=C"}},
		{"--daemonize --login", nil},
	} {
		_, ops, cfg := realEngine(t, true)
		e := New(&keyringOps{ops, gnomeDaemon + " " + tc.args}, 1)
		e.Configure(cfg, config.NewState())
		ops.images[pid], ops.sigs[gnomeDaemon] = gnomeDaemon, sig
		e.classifier.Environ = func(uint32) []string { return tc.env }
		e.HandleRealRead(keyringRead(t, pid, gnomeDaemon, loginRing))
		if len(ops.suspended) != 0 || len(ops.alerts()) != 0 {
			t.Errorf("%s (environment %v): suspended %v, alerts %s", tc.args, tc.env, ops.suspended, alertWords(ops.alerts()))
		}
	}
}
