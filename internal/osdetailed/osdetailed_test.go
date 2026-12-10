// SPDX-FileCopyrightText: Copyright (c) 2020 Oliver Kuckertz, Siderolabs and Equinix
// SPDX-License-Identifier: Apache-2.0

package osdetailed_test

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/siderolabs/talos-vmtoolsd/internal/osdetailed"
)

const (
	headerSize    = 648 // sizeof(HostinfoDetailedDataHeader)
	shortNameOff  = 4
	fullNameOff   = shortNameOff + 129
	fullNameField = 513
)

// cString returns the NUL-terminated string at the start of b.
func cString(t *testing.T, b []byte) string {
	t.Helper()

	n := bytes.IndexByte(b, 0)
	if n < 0 {
		t.Fatalf("no NUL terminator in %q", b)
	}

	return string(b[:n])
}

func TestEncode(t *testing.T) {
	d := osdetailed.Data{
		ShortName:     "Talos v1.14.7",
		FullName:      "Talos v1.14.7-abcdef0",
		Architecture:  "X86",
		Bitness:       "64",
		DistroName:    "Talos",
		DistroVersion: "v1.14.7",
		FamilyName:    "Linux",
		KernelVersion: "6.18.48-talos",
		PrettyName:    "Talos (v1.14.7)",
	}

	got := d.Encode()

	wantDetails := "architecture='X86' bitness='64' distroName='Talos' distroVersion='v1.14.7' " +
		"familyName='Linux' kernelVersion='6.18.48-talos' prettyName='Talos (v1.14.7)'"

	if len(got) != headerSize+len(wantDetails)+1 {
		t.Fatalf("length = %d, want %d", len(got), headerSize+len(wantDetails)+1)
	}

	if v := binary.LittleEndian.Uint32(got[:4]); v != 1 {
		t.Errorf("header version = %d, want 1", v)
	}

	if s := cString(t, got[shortNameOff:fullNameOff]); s != d.ShortName {
		t.Errorf("shortName = %q, want %q", s, d.ShortName)
	}

	if s := cString(t, got[fullNameOff:fullNameOff+fullNameField]); s != d.FullName {
		t.Errorf("fullName = %q, want %q", s, d.FullName)
	}

	if !bytes.Equal(got[fullNameOff+fullNameField:headerSize], make([]byte, headerSize-fullNameOff-fullNameField)) {
		t.Errorf("header padding is not zeroed: %v", got[fullNameOff+fullNameField:headerSize])
	}

	if s := cString(t, got[headerSize:]); s != wantDetails {
		t.Errorf("details =\n%q\nwant\n%q", s, wantDetails)
	}
}

func TestEncodeSkipsEmptyAndEscapes(t *testing.T) {
	d := osdetailed.Data{
		DistroName: `it's a\b`,
		FamilyName: "Linux  ",
		PrettyName: "   ",
	}

	got := d.Encode()

	want := `distroName='it\'s a\\b' familyName='Linux'`
	if s := cString(t, got[headerSize:]); s != want {
		t.Errorf("details = %q, want %q", s, want)
	}

	if s := cString(t, got[shortNameOff:fullNameOff]); s != "" {
		t.Errorf("shortName = %q, want empty", s)
	}
}

func TestEncodeTruncatesNames(t *testing.T) {
	d := osdetailed.Data{
		ShortName: strings.Repeat("s", 200),
		FullName:  strings.Repeat("f", 600),
	}

	got := d.Encode()

	if s := cString(t, got[shortNameOff:fullNameOff]); s != strings.Repeat("s", 128) {
		t.Errorf("shortName has length %d, want 128", len(s))
	}

	if s := cString(t, got[fullNameOff:fullNameOff+fullNameField]); s != strings.Repeat("f", 512) {
		t.Errorf("fullName has length %d, want 512", len(s))
	}
}

func TestArch(t *testing.T) {
	for _, tc := range []struct {
		goarch, arch, bitness string
	}{
		{"amd64", "X86", "64"},
		{"arm64", "Arm", "64"},
		{"riscv64", "", ""},
		{"", "", ""},
	} {
		arch, bitness := osdetailed.Arch(tc.goarch)
		if arch != tc.arch || bitness != tc.bitness {
			t.Errorf("Arch(%q) = (%q, %q), want (%q, %q)", tc.goarch, arch, bitness, tc.arch, tc.bitness)
		}
	}
}
