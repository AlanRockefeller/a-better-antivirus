package engine

// The desktop's password store (GNOME Keyring, KWallet) is read by its own
// daemon all day: never told about. Anything else that reads it still is,
// and so is a program that only has the daemon's name.

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

func keyringRead(t *testing.T, pid uint32, image, file string) *detect.Access {
	t.Helper()
	home := t.TempDir()
	u := config.UserInfo{Profile: home, LocalAppData: filepath.Join(home, ".local/share"), RoamingAppData: filepath.Join(home, ".config")}
	f := filepath.Join(home, ".local/share", file)
	if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, st := range baits.RealStores(u, nil) {
		if st.ID == "keyring" {
			if !st.Matches(f) {
				t.Fatalf("%s isn't one of the store's files (%v)", f, st.Files)
			}
			r, _ := RealStoreOf(st, f)
			return &detect.Access{Time: time.Now(), Op: detect.OpRead, PID: pid, Image: image, Path: f, Real: &r}
		}
	}
	t.Fatal("no real keyring store")
	return nil
}

func TestKeyringReadByItsOwnDaemonIsLeftAlone(t *testing.T) {
	pid := uint32(426100)
	for _, c := range []struct{ image, pkg, file string }{
		{"/usr/bin/gnome-keyring-daemon", "gnome-keyring", "keyrings/login.keyring"},
		{"/usr/bin/kwalletd5", "libkf5wallet-bin", "kwalletd/kdewallet.kwl"},
		{"/usr/bin/kwalletd5", "kf5-kwallet", "kwalletd/kdewallet.kwl"},
		{"/usr/bin/kwalletd6", "kwallet", "kwalletd/kdewallet.kwl"},
		{"/usr/bin/kwalletd6", "kwallet6", "kwalletd/kdewallet.kwl"},
		{"/usr/bin/ksecretd", "kf6-kwallet", "kwalletd/kdewallet.kwl"},
	} {
		for _, level := range []string{config.RealDataStandard, config.RealDataEvery} {
			t.Run(filepath.Base(c.image)+" "+c.pkg+" "+level, func(t *testing.T) {
				e, ops, _ := realLevel(t, level)
				pid++
				ops.images[pid] = c.image
				ops.sigs[c.image] = provenance.Result{Signed: true, Valid: true, Signer: c.pkg}
				e.HandleRealRead(keyringRead(t, pid, c.image, c.file))
				if len(ops.suspended) != 0 || len(ops.alerts()) != 0 {
					t.Fatalf("suspended %v, alerts %s", ops.suspended, alertWords(ops.alerts()))
				}
			})
		}
	}
}

func TestKeyringReadByAnythingElseIsTold(t *testing.T) {
	const name = "gnome-keyring-daemon"
	pid := uint32(426200)
	for _, c := range []struct{ why, image, pkg string }{
		{"its name, in Downloads", filepath.Join(realUser().Downloads, name), ""},
		{"its name, in the home folder", filepath.Join(realUser().Profile, ".local/bin", name), ""},
		{"its name, in /tmp", "/tmp/" + name, ""},
		{"its name, from another package", "/usr/bin/" + name, "gnome-keyring-tools"},
		{"another package's program", "/usr/bin/kwalletmanager5", "kwalletmanager"},
	} {
		t.Run(c.why, func(t *testing.T) {
			e, ops, _ := realEngine(t, true)
			pid++
			ops.images[pid] = c.image
			if c.pkg != "" {
				ops.sigs[c.image] = provenance.Result{Signed: true, Valid: true, Signer: c.pkg}
			}
			e.HandleRealRead(keyringRead(t, pid, c.image, "keyrings/login.keyring"))
			if len(ops.alerts()) == 0 {
				t.Fatalf("%s: not told; calls: %v", c.image, ops.calls)
			}
			if c.pkg == "" && !ops.frozen(pid) {
				t.Fatalf("%s: not frozen; calls: %v", c.image, ops.calls)
			}
		})
	}
}

// The daemon installed on this computer, as its package manager names it.
func TestInstalledKeyringDaemonIsItsOwner(t *testing.T) {
	s, _, ok := baits.OwnerOf("keyring")
	if !ok {
		t.Fatal("no owner rule")
	}
	n := 0
	for _, p := range s.Host(realUser()) {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		n++
		if sig := provenance.Verify(p); !sig.Valid || !provenance.SignedBy(sig.Signer, s.Signer) {
			t.Errorf("%s: %+v isn't %q", p, sig, s.Signer)
		}
	}
	if n == 0 {
		t.Skip("no keyring daemon installed")
	}
}
