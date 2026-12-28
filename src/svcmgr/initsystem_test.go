package service

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDetectInitLinuxSystemd(t *testing.T) {
	fl := newFakeFileLookup("/run/systemd/system")
	pl := newFakePathLookup("systemctl")
	got, err := DetectInit("linux", fl, pl)
	if err != nil {
		t.Fatalf("DetectInit: %v", err)
	}
	if got != InitSystemd {
		t.Errorf("got %v, want %v", got, InitSystemd)
	}
}

func TestDetectInitLinuxSystemdUsesRunningInitMarker(t *testing.T) {
	got, err := DetectInit("linux", newFakeFileLookup("/run/systemd/system"), newFakePathLookup())
	if err != nil {
		t.Fatalf("DetectInit: %v", err)
	}
	if got != InitSystemd {
		t.Fatalf("got %v, want %v", got, InitSystemd)
	}
}

func TestDetectInitLinuxOpenRC(t *testing.T) {
	fl := newFakeFileLookup("/sbin/openrc-run", "/run/openrc")
	pl := newFakePathLookup()
	got, err := DetectInit("linux", fl, pl)
	if err != nil {
		t.Fatalf("DetectInit: %v", err)
	}
	if got != InitOpenRC {
		t.Errorf("got %v, want %v", got, InitOpenRC)
	}
}

func TestDetectInitLinuxDoesNotTreatInstalledSystemctlAsRunningSystemd(t *testing.T) {
	fl := newFakeFileLookup("/etc/init.d")
	pl := newFakePathLookup("systemctl", "update-rc.d")
	got, err := DetectInit("linux", fl, pl)
	if err != nil {
		t.Fatalf("DetectInit: %v", err)
	}
	if got != InitSysVinit {
		t.Fatalf("got %v, want %v", got, InitSysVinit)
	}
}

func TestDetectInitLinuxRunit(t *testing.T) {
	fl := newFakeFileLookup("/etc/sv")
	pl := newFakePathLookup("sv")
	got, err := DetectInit("linux", fl, pl)
	if err != nil {
		t.Fatalf("DetectInit: %v", err)
	}
	if got != InitRunit {
		t.Errorf("got %v, want %v", got, InitRunit)
	}
}

func TestDetectInitLinuxS6RequiresRunningSupervisor(t *testing.T) {
	root := t.TempDir()
	fl := newFakeFileLookup()
	pl := newFakePathLookup("s6-svc")
	if _, err := detectLinuxInitAt(fl, pl, root); err == nil {
		t.Fatal("detected s6 without a running s6-svscan")
	}
	cmdline := filepath.Join(root, "proc", "123", "cmdline")
	if err := os.MkdirAll(filepath.Dir(cmdline), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cmdline, []byte("/bin/s6-svscan\x00/run/service\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := detectLinuxInitAt(fl, pl, root)
	if err != nil {
		t.Fatalf("detectLinuxInitAt: %v", err)
	}
	if got != InitS6 {
		t.Fatalf("detected %v, want %v", got, InitS6)
	}
}

func TestDetectInitLinuxSysVinit(t *testing.T) {
	fl := newFakeFileLookup("/etc/init.d")
	pl := newFakePathLookup("update-rc.d")
	got, err := DetectInit("linux", fl, pl)
	if err != nil {
		t.Fatalf("DetectInit: %v", err)
	}
	if got != InitSysVinit {
		t.Errorf("got %v, want %v", got, InitSysVinit)
	}
}

func TestDetectInitLinuxSysVinitViaChkconfig(t *testing.T) {
	fl := newFakeFileLookup("/etc/init.d")
	pl := newFakePathLookup("chkconfig")
	got, err := DetectInit("linux", fl, pl)
	if err != nil {
		t.Fatalf("DetectInit: %v", err)
	}
	if got != InitSysVinit {
		t.Errorf("got %v, want %v", got, InitSysVinit)
	}
}

func TestDetectInitLinuxNoneDetected(t *testing.T) {
	fl := newFakeFileLookup()
	pl := newFakePathLookup()
	if _, err := DetectInit("linux", fl, pl); err == nil {
		t.Fatal("expected an error when no init system is detected")
	}
}

func TestDetectInitLinuxSystemdTakesPriorityOverOpenRC(t *testing.T) {
	fl := newFakeFileLookup("/run/systemd/system", "/sbin/openrc-run")
	pl := newFakePathLookup("systemctl")
	got, err := DetectInit("linux", fl, pl)
	if err != nil {
		t.Fatalf("DetectInit: %v", err)
	}
	if got != InitSystemd {
		t.Errorf("got %v, want %v (systemd must win when both are present)", got, InitSystemd)
	}
}

func TestDetectInitOtherPlatforms(t *testing.T) {
	fl := newFakeFileLookup()
	pl := newFakePathLookup()
	cases := []struct {
		goos string
		want InitSystem
	}{
		{"darwin", InitLaunchd},
		{"freebsd", InitRcd},
		{"openbsd", InitRcd},
		{"windows", InitWindowsSCM},
	}
	for _, tc := range cases {
		t.Run(tc.goos, func(t *testing.T) {
			got, err := DetectInit(tc.goos, fl, pl)
			if err != nil {
				t.Fatalf("DetectInit(%s): %v", tc.goos, err)
			}
			if got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDetectInitUnsupportedGOOS(t *testing.T) {
	if _, err := DetectInit("plan9", newFakeFileLookup(), newFakePathLookup()); err == nil {
		t.Fatal("expected error for unsupported GOOS")
	}
}

func TestUnitPathAndRunitPaths(t *testing.T) {
	root := "/tmproot"
	if got, want := UnitPath(InitSystemd, root, "redxt", ""), root+"/etc/systemd/system/redxt.service"; got != want {
		t.Errorf("systemd path: got %q, want %q", got, want)
	}
	if got, want := UnitPath(InitOpenRC, root, "redxt", ""), root+"/etc/init.d/redxt"; got != want {
		t.Errorf("openrc path: got %q, want %q", got, want)
	}
	if got, want := UnitPath(InitSysVinit, root, "redxt", ""), root+"/etc/init.d/redxt"; got != want {
		t.Errorf("sysvinit path: got %q, want %q", got, want)
	}
	if got, want := UnitPath(InitRcd, root, "redxt", ""), root+"/usr/local/etc/rc.d/redxt"; got != want {
		t.Errorf("rc.d path: got %q, want %q", got, want)
	}
	if got, want := UnitPath(InitS6, root, "redxt", ""), root+"/etc/s6/sv/redxt/run"; got != want {
		t.Errorf("s6 path: got %q, want %q", got, want)
	}
	if got, want := UnitPath(InitLaunchd, root, "redxt", "io.github.webappsgo.redxt"), root+"/Library/LaunchDaemons/io.github.webappsgo.redxt.plist"; got != want {
		t.Errorf("launchd path: got %q, want %q", got, want)
	}

	run, logRun := RunitPaths(root, "redxt")
	if want := root + "/etc/sv/redxt/run"; run != want {
		t.Errorf("runit run: got %q, want %q", run, want)
	}
	if want := root + "/etc/sv/redxt/log/run"; logRun != want {
		t.Errorf("runit log/run: got %q, want %q", logRun, want)
	}
	s6Run, s6LogRun := S6Paths(root, "redxt")
	if want := root + "/etc/s6/sv/redxt/run"; s6Run != want {
		t.Errorf("s6 run: got %q, want %q", s6Run, want)
	}
	if want := root + "/etc/s6/sv/redxt/log/run"; s6LogRun != want {
		t.Errorf("s6 log/run: got %q, want %q", s6LogRun, want)
	}
}

func TestSupervisorScanDirUsesRunningProcessAndFallbackOrder(t *testing.T) {
	root := t.TempDir()
	proc := filepath.Join(root, "proc", "123", "cmdline")
	if err := os.MkdirAll(filepath.Dir(proc), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(proc, []byte("/usr/bin/runsvdir\x00-P\x00/run/active\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, want := supervisorScanDir(root, "runsvdir", []string{"/var/service"}), root+"/run/active"; got != want {
		t.Fatalf("supervisorScanDir() = %q, want %q", got, want)
	}
	if err := os.Remove(proc); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(root+"/etc/service", 0o700); err != nil {
		t.Fatal(err)
	}
	if got, want := supervisorScanDir(root, "runsvdir", []string{"/var/service", "/etc/service", "/service"}), root+"/etc/service"; got != want {
		t.Fatalf("fallback scan dir = %q, want %q", got, want)
	}
}
