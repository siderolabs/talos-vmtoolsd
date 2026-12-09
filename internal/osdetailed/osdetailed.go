// SPDX-FileCopyrightText: Copyright (c) 2020 Oliver Kuckertz, Siderolabs and Equinix
// SPDX-License-Identifier: Apache-2.0

// Package osdetailed encodes the detailed guest OS data (INFO_OS_DETAILED), mirroring open-vm-tools:
// a HostinfoDetailedDataHeader (lib/include/hostinfo.h) followed by a NUL-terminated
// string of space-separated key='value' pairs (HostinfoOSDetailedData in lib/misc/hostinfoPosix.c).
package osdetailed

import (
	"encoding/binary"
	"strings"
	"unicode"
)

const (
	headerVersion  = 1   // HOSTINFO_STRUCT_HEADER_VERSION
	maxOSName      = 128 // MAX_OS_NAME_LEN
	maxOSFullName  = 512 // MAX_OS_FULLNAME_LEN
	versionSize    = 4   // uint32 version
	headerSize     = 648 // sizeof(HostinfoDetailedDataHeader): 4 + 129 + 513, padded to 4-byte alignment
	fieldDelimiter = " " // DETAILED_DATA_DELIMITER
)

// escaper escapes single quotes and backslashes in values.
var escaper = strings.NewReplacer(`\`, `\\`, `'`, `\'`)

// Data is the detailed guest OS data. Empty fields are omitted from the encoding.
type Data struct {
	ShortName     string
	FullName      string
	Architecture  string
	Bitness       string
	DistroName    string
	DistroVersion string
	FamilyName    string
	KernelVersion string
	PrettyName    string
}

// Encode returns the payload for SetGuestInfo INFO_OS_DETAILED.
func (d Data) Encode() []byte {
	// keep sorted by key, as open-vm-tools does
	fields := []struct{ key, value string }{
		{"architecture", d.Architecture},
		{"bitness", d.Bitness},
		{"distroName", d.DistroName},
		{"distroVersion", d.DistroVersion},
		{"familyName", d.FamilyName},
		{"kernelVersion", d.KernelVersion},
		{"prettyName", d.PrettyName},
	}

	pairs := make([]string, 0, len(fields))

	for _, f := range fields {
		v := strings.TrimRightFunc(f.value, unicode.IsSpace)
		if v == "" {
			continue
		}

		pairs = append(pairs, f.key+"='"+escaper.Replace(v)+"'")
	}

	details := strings.Join(pairs, fieldDelimiter)

	buf := make([]byte, headerSize+len(details)+1) // zeroed: NUL terminators and padding
	binary.LittleEndian.PutUint32(buf, headerVersion)
	copy(buf[versionSize:versionSize+maxOSName], d.ShortName)
	copy(buf[versionSize+maxOSName+1:versionSize+maxOSName+1+maxOSFullName], d.FullName)
	copy(buf[headerSize:], details)

	return buf
}

// Arch maps a Go architecture name (as reported by Talos) to the open-vm-tools
// architecture and bitness values. It returns empty strings for unknown architectures.
func Arch(goarch string) (arch, bitness string) {
	switch goarch {
	case "amd64":
		return "X86", "64"
	case "arm64":
		return "Arm", "64"
	default:
		return "", ""
	}
}
