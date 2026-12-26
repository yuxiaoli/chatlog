//go:build windows

package main

import (
	"archive/zip"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type confirmationInput struct{ reads int }

func TestLauncherIdentificationRequiresEmbeddedCLIEntryPoint(t *testing.T) {
	p := filepath.Join(t.TempDir(), "WeChat.exe")
	if err := os.WriteFile(p, []byte("not a console launcher"), 0o600); err != nil {
		t.Fatal(err)
	}
	if isWeChatLauncher(p) {
		t.Fatal("process name alone is not proof of a CLI")
	}
	for _, name := range []string{"another_cli.cli", "wechat_cli.cli"} {
		var buf bytes.Buffer
		archive := zip.NewWriter(&buf)
		f, err := archive.Create("__main__.py")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.Write([]byte("import sys\r\nfrom " + name + " import main\r\nif __name__ == '__main__':\r\n    sys.exit(main())\r\n")); err != nil {
			t.Fatal(err)
		}
		if err := archive.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		if isWeChatLauncher(p) != (name == "wechat_cli.cli") {
			t.Fatalf("wrong classification of %s", name)
		}
	}
	if isWeChatCLIParent(-1) {
		t.Fatal("an unrelated process was classified as a CLI parent")
	}
}

func (input *confirmationInput) Read([]byte) (int, error) {
	input.reads++
	return 0, errors.New("confirmation input must not be read")
}

func TestWaitForWeChatExitNeverReadsConfirmation(t *testing.T) {
	checks := 0
	probe := func() ([]runningWeChatClient, error) {
		checks++
		return []runningWeChatClient{{Name: "WeChat", PID: 42}}, nil
	}
	input := &confirmationInput{}
	var output bytes.Buffer
	err := waitForWeChatExitWith(probe, input, &output, true, map[uint32]bool{42: true})
	if err == nil || !strings.Contains(err.Error(), "Exit WeChat and rerun") || input.reads != 0 || checks != 1 || output.Len() != 0 {
		t.Fatalf("expected a noninteractive process failure: err=%v reads=%d checks=%d output=%q", err, input.reads, checks, output.String())
	}
}

func TestWaitForWeChatExitNoRunningClient(t *testing.T) {
	checks := 0
	probe := func() ([]runningWeChatClient, error) {
		checks++
		return nil, nil
	}
	var output bytes.Buffer
	if err := waitForWeChatExitWith(probe, strings.NewReader(""), &output, false, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if checks != 1 || output.Len() != 0 {
		t.Fatalf("checks=%d output=%q", checks, output.String())
	}
}

func TestWaitForWeChatExitFailsWithoutPromptingWhenClientIsRunning(t *testing.T) {
	checks := 0
	probe := func() ([]runningWeChatClient, error) {
		checks++
		if checks == 1 {
			return []runningWeChatClient{{Name: "fixture", PID: 42}}, nil
		}
		return nil, nil
	}
	var output bytes.Buffer
	err := waitForWeChatExitWith(probe, strings.NewReader("\n"), &output, true, map[uint32]bool{42: true})
	if err == nil || !strings.Contains(err.Error(), "fixture (PID 42)") || checks != 1 || output.Len() != 0 {
		t.Fatalf("expected an actionable failure without confirmation: err=%v checks=%d output=%q", err, checks, output.String())
	}
}

func TestWaitForWeChatExitConfigOnlyModeDoesNotRequireLiveKeyAssociation(t *testing.T) {
	checks := 0
	probe := func() ([]runningWeChatClient, error) {
		checks++
		if checks == 1 {
			return []runningWeChatClient{{Name: "WeChat", PID: 77}}, nil
		}
		return nil, nil
	}
	var output bytes.Buffer
	err := waitForWeChatExitWith(probe, strings.NewReader("\n"), &output, true, nil)
	if err == nil || !strings.Contains(err.Error(), "WeChat (PID 77)") || strings.Contains(err.Error(), "live-key capture") || checks != 1 || output.Len() != 0 {
		t.Fatalf("config-only check incorrectly depended on live keys or confirmation: err=%v checks=%d output=%q", err, checks, output.String())
	}
}

func TestWaitForWeChatExitFailsClearlyWithoutInteractiveInput(t *testing.T) {
	probe := func() ([]runningWeChatClient, error) {
		return []runningWeChatClient{{Name: "fixture", PID: 43}}, nil
	}
	err := waitForWeChatExitWith(probe, strings.NewReader(""), &bytes.Buffer{}, false, map[uint32]bool{43: true})
	if err == nil || !strings.Contains(err.Error(), "Exit WeChat and rerun") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestWaitForWeChatExitReportsProbeFailure(t *testing.T) {
	probe := func() ([]runningWeChatClient, error) {
		return nil, errors.New("probe failed")
	}
	err := waitForWeChatExitWith(probe, strings.NewReader(""), &bytes.Buffer{}, true, nil)
	if err == nil || !strings.Contains(err.Error(), "could not recheck") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestWaitForWeChatExitRejectsProcessNotSeenDuringKeyCapture(t *testing.T) {
	probe := func() ([]runningWeChatClient, error) {
		return []runningWeChatClient{{Name: "WeChat", PID: 99}}, nil
	}
	err := waitForWeChatExitWith(
		probe,
		strings.NewReader("\n"),
		&bytes.Buffer{},
		true,
		map[uint32]bool{42: true},
	)
	if err == nil || !strings.Contains(err.Error(), "during live-key capture") ||
		!strings.Contains(err.Error(), "exit it completely") {
		t.Fatalf("unexpected error: %v", err)
	}
}
